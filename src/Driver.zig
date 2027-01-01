//! Runtime-neutral QUIC connection driver over `Conn` and `RecoveryDriver`.
//!
//! No `std.Io`, no sockets, no mutexes, no conditions, no clock, and no
//! allocator. The caller supplies monotonic time (`Duration` in nanoseconds),
//! feeds received datagrams with optional source addresses, advances timers,
//! polls outgoing datagrams one at a time into caller-owned buffers, and
//! drains connection and stream events.
//!
//! `pollTransmit` checks the caller's output buffer length against
//! `maxTransmit()` before sealing or mutating connection state, returning
//! `error.BufferTooSmall` without advancing cursors or packet numbers when the
//! buffer is too short.
//!
//! Local closes and protocol errors that warrant a `CONNECTION_CLOSE` frame
//! transition the driver to `.closing` instead of transmitting inside `feed`,
//! `advance`, or `close`; the next `pollTransmit` seals and returns the close
//! datagram and moves the phase to `.closed`.
//!
//! Opening a stream never blocks: `tryOpenStream` returns `error.NotEstablished`
//! while handshaking and `error.NoStreamCredit` when peer stream credit is
//! exhausted, letting a higher layer queue pending opens and retry when
//! `.established` or `.stream_credit` arrives.

const std = @import("std");
const assert = std.debug.assert;
const math = std.math;
const mem = std.mem;
const testing = std.testing;

const Congestion = @import("Congestion.zig");
const Conn = @import("Conn.zig");
const connection_setup = @import("connection_setup.zig");
const Defaults = @import("Defaults.zig");
const error_code = @import("error_code.zig");
const frame = @import("frame.zig");
const handshake = @import("handshake.zig");
const Pacer = @import("Pacer.zig");
const packet = @import("packet.zig");
const protection = @import("protection.zig");
const ReceiveStream = @import("ReceiveStream.zig");
const Recovery = @import("Recovery.zig");
const RecoveryDriver = @import("RecoveryDriver.zig");
const SendStream = @import("SendStream.zig");
const stream_id = @import("stream_id.zig");
const StreamTable = @import("StreamTable.zig");
const TransportParameters = @import("TransportParameters.zig");
const varint = @import("varint.zig");
const Writer = @import("Writer.zig");

pub const Duration = Conn.Duration;

const Driver = @This();

/// The width of the connection IDs this driver assumes when sizing framing
/// overhead.
pub const id_len = 8;

/// The most bytes of a caller-chosen prefix `Options.cid_prefix` can put at the
/// front of each connection ID this driver issues.
pub const max_cid_prefix: usize = 4;

/// §17.2: the widest connection ID a peer may ask this endpoint to send back.
const max_peer_id_len = 20;

/// §14.1: the smallest Initial payload whose sealed packet reaches 1,200 bytes.
/// Header overhead for a client Initial with 8-byte connection IDs, no token,
/// two-byte Length, two-byte packet number, and 16-byte AEAD tag is 34 bytes.
pub const initial_payload_floor = Conn.min_initial_datagram - 34;

/// A CRYPTO frame's own framing: type byte, up to 8-byte offset, up to 8-byte
/// length.
const max_crypto_frame_overhead = 1 + 8 + 8;

/// Worst-case long-header + tag framing overhead for anti-amplification budget
/// accounting.
pub const packet_overhead = 1 + 4 + 1 + max_peer_id_len + 1 + id_len + 4 + 4 + protection.tag_length;

/// RFC 8899 DPLPMTUD probe ladder above the 1452-byte standard MTU.
const pmtud_steps = [_]u32{ 4096, Defaults.jumbo_datagram };
/// RFC 8899 §5.1 `MAX_PROBES`: consecutive unacknowledged probes before giving
/// up on a larger size.
const pmtud_max_probes: u8 = 3;
/// Distinct RTT loss epochs without an oversized ACK before reverting to
/// standard MTU (RFC 8899 §5.2 blackhole detection).
const pmtud_blackhole_loss_epochs: u8 = 3;
/// RFC 8899 §5.1.1 periodic raise interval (600 s) before re-probing a path
/// whose probing previously stopped below `pmtud.max_size`.
const pmtud_raise_interval: Duration = 600 * Recovery.ms(1000);
/// Maximum consecutive interactive-preempted packets while bulk streams are
/// waiting at the same explicit priority before granting bulk one turn.
const interactive_aging_limit: u8 = 8;

/// Wire size of a PATH_CHALLENGE or PATH_RESPONSE frame (type byte + 8 data bytes).
const path_frame_len: u32 = 1 + 8;

/// Pure transport-independent peer address (IPv4 or IPv6 + port).
pub const Address = struct {
    family: Family,
    port: u16,
    scope_id: u32,
    ip: [16]u8,

    pub const Family = enum(u8) { ip4 = 4, ip6 = 6 };

    pub const unspecified: Address = .{
        .family = .ip4,
        .port = 0,
        .scope_id = 0,
        .ip = @splat(0),
    };

    pub fn ip4(octets: [4]u8, port: u16) Address {
        var bytes: [16]u8 = @splat(0);
        @memcpy(bytes[0..4], &octets);
        return .{ .family = .ip4, .port = port, .scope_id = 0, .ip = bytes };
    }

    pub fn ip6(octets: [16]u8, port: u16, scope_id: u32) Address {
        return .{ .family = .ip6, .port = port, .scope_id = scope_id, .ip = octets };
    }

    pub fn eql(a: Address, b: Address) bool {
        if (a.family != b.family or a.port != b.port) return false;
        return sameIp(a, b);
    }

    pub fn sameIp(a: Address, b: Address) bool {
        if (a.family != b.family) return false;
        return switch (a.family) {
            .ip4 => mem.eql(u8, a.ip[0..4], b.ip[0..4]),
            .ip6 => a.scope_id == b.scope_id and mem.eql(u8, &a.ip, &b.ip),
        };
    }
};

/// Connection lifecycle phase.
pub const Phase = enum {
    /// Not started yet (or reset for reuse).
    idle,
    /// Handshake in progress.
    handshaking,
    /// Usable for application streams.
    established,
    /// `CONNECTION_CLOSE` queued; next `pollTransmit` emits it and moves to `.closed`.
    closing,
    /// Terminal. `failure` records why it ended.
    closed,
};

/// Why a connection ended.
pub const Failure = error{
    /// Peer sent `CONNECTION_CLOSE` (§10.2.2) or local `close` ran.
    ConnectionClosed,
    /// §10.1: idle timeout elapsed with no packet opening.
    IdleTimeout,
    /// §6.2: Version Negotiation offered no version this connection speaks.
    VersionNegotiation,
} || Conn.Error;

/// Ownership state of one stream slot.
pub const Handle = enum {
    /// Free, or a closed stream nobody owns.
    none,
    /// Opened by the peer; waiting for `acceptStream`.
    pending,
    /// Held by the caller.
    held,
    /// Released by the caller; reclaimed once both stream halves terminate.
    released,
};

/// Default per-generation 1-RTT packet budget (RFC 9001 §6.6).
pub const default_max_packets_per_key: u64 = Conn.default_max_packets_per_key;

/// Default RFC 9218 stream urgency (0 = highest priority, 7 = lowest).
pub const default_stream_priority: u8 = 3;
/// Lowest RFC 9218 stream urgency.
pub const max_stream_priority: u8 = 7;

/// Sans-I/O bookkeeping for one stream slot beside `Conn.Stream`.
pub const Slot = struct {
    generation: u32,
    handle: Handle,
    owe_reset: bool,
    owe_stop: bool,
    /// RFC 9218 urgency (0 = highest, 7 = lowest, default `default_stream_priority`).
    priority: u8,

    pub const empty: Slot = .{
        .generation = 0,
        .handle = .none,
        .owe_reset = false,
        .owe_stop = false,
        .priority = default_stream_priority,
    };
};

/// Maximum simultaneously active local connection IDs per connection
/// (sequence 0 from the handshake plus up to 3 spare CIDs issued via
/// `NEW_CONNECTION_ID`, bounded by the peer's `active_connection_id_limit`).
pub const max_local_cids: usize = 4;

/// One locally issued connection ID tracked for `NEW_CONNECTION_ID` issuance,
/// loss retransmission (§13.3), and `RETIRE_CONNECTION_ID` retirement (§5.1).
pub const LocalCid = struct {
    sequence: u64,
    len: u8,
    active: bool,
    owed: bool,
    bytes: [max_peer_id_len]u8,
    reset_token: [16]u8,

    pub const empty: LocalCid = .{
        .sequence = 0,
        .len = 0,
        .active = false,
        .owed = false,
        .bytes = @splat(0),
        .reset_token = @splat(0),
    };

    pub fn slice(self: *const LocalCid) []const u8 {
        return self.bytes[0..self.len];
    }
};

/// One driver-composed control frame tracked against its packet number for loss
/// retransmission (§13.3).
pub const Entry = union(enum) {
    reset_stream: u64,
    stop_sending: u64,
    new_connection_id: u64,
};

pub const Record = struct {
    packet_number: u64,
    entry: ?Entry,

    pub const empty: Record = .{ .packet_number = 0, .entry = null };
};

/// One stream's send and receive ring buffers.
pub const Buffers = struct {
    send: []u8,
    recv: []u8,
    /// The initial receive-window limit advertised for the stream. Zero uses
    /// `recv.len`, which disables autotuning beyond the initial window. A
    /// smaller value lets the receive window grow up to `recv.len`.
    recv_limit: u64,
};

/// Optional buffer pool callbacks for on-demand stream buffer allocation.
/// When `Options.pool` is null, the caller pre-places buffers in `Storage.streams`.
pub const Pool = struct {
    context: *anyopaque,
    create: *const fn (context: *anyopaque) error{OutOfMemory}!Buffers,
    destroy: *const fn (context: *anyopaque, buffers: Buffers) void,
};

/// A stream slot handle with generation check against ABA reuse.
pub const Held = struct {
    index: u16,
    generation: u32,
    id: u64,
};

/// One sealed datagram returned by `pollTransmit`.
pub const Transmit = struct {
    len: u32,
    dest: Address,
};

/// Options for `pollTransmitBatch` GSO burst assembly.
// ast-grep-ignore: public-struct-field-default -- options bag: callers override individual knobs
pub const BatchOptions = struct {
    /// Maximum datagrams to coalesce into one batch.
    max_segments: u16 = Defaults.gso_max_segments,
    /// Maximum total bytes in the batch (IPv4 UDP GSO ceiling is 65,507 B).
    max_bytes: u32 = Defaults.udp_payload_max,
    /// Datagrams shorter than this (e.g., bare ACKs) are returned alone.
    min_gso_segment: u32 = Defaults.gso_min_segment,
    /// Set false after a runtime kernel GSO refusal (`EIO`/`EINVAL`/`EOPNOTSUPP`)
    /// so `pollTransmitBatch` drains one packet at a time including any stashed
    /// datagram.
    allow_gso: bool = true,
};

/// One GSO-ready burst returned by `pollTransmitBatch`: `segments` datagrams
/// addressed to `dest`, each `segment_size` bytes except possibly the last,
/// which may be shorter (matching Linux `UDP_SEGMENT` rules).
pub const TxBatch = struct {
    len: u32,
    segment_size: u16,
    segments: u16,
    dest: Address,
};

pub const TransmitError = error{BufferTooSmall};

pub const OpenError = Failure || error{
    /// Handshake has not reached `.established` yet; retry after `.established`.
    NotEstablished,
    /// Peer has not granted stream credit; retry after `.stream_credit`.
    NoStreamCredit,
    /// Local stream table has no free slot past the peer reserve.
    StreamLimit,
    /// Pool could not supply stream buffers.
    OutOfMemory,
};

pub const StreamReadError = Failure || error{
    StreamClosed,
    StreamReset,
    WrongDirection,
    WouldBlock,
};

pub const StreamWriteError = Failure || error{
    StreamClosed,
    StreamReset,
    WrongDirection,
    WouldBlock,
};

/// Application-visible send completion, distinguishing FIN and reset ACKs.
pub const SendAckState = enum {
    open,
    fin_queued,
    data_acked,
    reset_sent,
    reset_acked,
};

/// The peer's CONNECTION_CLOSE, retained after the connection closes.
pub const PeerClose = struct {
    error_code: u64,
    application: bool,
    /// Null for an application close, which has no frame-type field (§19.19).
    frame_type: ?u64,
};

/// Events produced by `feed`, `advance`, `pollTransmit`, `close`, and `fail`.
pub const Event = union(enum) {
    established,
    /// A client received HANDSHAKE_DONE, distinct from 1-RTT establishment.
    handshake_done,
    stream_opened: u64,
    stream_readable: u64,
    stream_writable: u64,
    stream_reset: struct { stream_id: u64, error_code: u64, final_size: u64 },
    stream_stopped: struct { stream_id: u64, error_code: u64 },
    stream_closed: u64,
    stream_credit: stream_id.Direction,
    failed: Failure,
    closed,
};

/// Caller-owned reusable scratch buffers passed to `feed`, `advance`, and
/// `pollTransmit`. Can be shared across connections on the same thread.
pub const Scratch = struct {
    scratch: []u8,
    plaintext: []u8,
    frames: []frame.Frame,
    stream_events: []Conn.StreamEvent,
    offers: []Conn.Offer,
    written: []Conn.Written,
    control: []frame.Frame,
    events: *Recovery.Events,
};

/// Per-connection storage owned by the caller.
// ast-grep-ignore: public-struct-field-default -- `events` is optional: empty keeps the inline queue
pub const Storage = struct {
    streams: []Conn.Stream,
    stream_slots: []StreamTable.Slot,
    slots: []Slot,
    records: []Record,
    max_datagram: u32,
    /// Optional caller-owned queue behind `pollEvent`. Empty keeps the inline
    /// `event_queue_capacity` entries; a longer slice absorbs a larger burst of
    /// events between polls before `takeEventsOverflowed` reports a drop.
    events: []Event = &.{},
    /// Optional caller-owned single-datagram stash buffer (at least
    /// `max_datagram` bytes) used by `pollTransmitBatch` when a polled packet
    /// does not fit or match the current GSO segment size/destination.
    stash: []u8 = &.{},
};

// ast-grep-ignore: public-struct-field-default -- options bag: callers override individual knobs
pub const Options = struct {
    peer: Address,
    conn: *Conn,
    storage: Storage,
    loss: Conn.Loss,
    idle_timeout_ms: u64,
    max_ack_delay_ms: u64,
    /// Optional keepalive PING interval in milliseconds while established and
    /// idle (0 disables keepalive). Capped to half the negotiated idle timeout
    /// when one is active.
    keep_alive_ms: u64 = 0,
    /// Number of ack-eliciting 1-RTT packets that triggers an ACK before the
    /// delayed-ACK timer. Two is RFC 9000 §13.2.1's recommendation; larger
    /// values reduce ACK traffic for bulk transfers.
    ack_eliciting_threshold: u8 = 2,
    /// Automatic 1-RTT key rotation budget for packets sealed or opened under
    /// one key generation. The default is half RFC 9001 §6.6's AES-GCM limit.
    max_packets_per_key: u64 = default_max_packets_per_key,
    /// Congestion-control algorithm (defaults to RFC 9438 CUBIC).
    congestion: Congestion.Algorithm = .cubic,
    pool: ?Pool,
    peer_streams: Conn.StreamLimits,
    /// §3.5: synchronously selects the RESET_STREAM code that answers a peer's
    /// STOP_SENDING. Null copies the peer code. The mapper runs before the
    /// reset is stored or queued, so event draining cannot race the wire code.
    stop_sending_mapper: ?SendStream.StopSendingMapper = null,
    /// Optional in-order STREAM callback that bypasses the receive ring.
    /// `Conn.DirectRecvHook` defines the borrowed-data and consumption contract.
    direct_recv: ?Conn.DirectRecvHook = null,
    /// Bytes every connection ID this driver issues via `NEW_CONNECTION_ID`
    /// begins with, so a router in front of many endpoints can pick the owner
    /// from the first bytes of a short header (RFC 9000 §5.1). Only the first
    /// `cid_prefix_len` bytes count; the rest of the ID stays keyed and
    /// unpredictable. The connection ID from the handshake (sequence 0) is the
    /// caller's and is not rewritten.
    cid_prefix: [max_cid_prefix]u8 = @splat(0),
    cid_prefix_len: u8 = 0,
    /// Enable RFC 8899 DPLPMTUD probing up to `storage.max_datagram` (clamped by
    /// peer `max_udp_payload_size`) once established. When true, 1-RTT starts at
    /// `min(storage.max_datagram, 1452)` and promotes only after padded PING
    /// probes are acknowledged, reverting on blackhole detection.
    enable_pmtud: bool = false,
};

/// Events the driver queues inline when `Storage.events` is empty.
const event_queue_capacity = 64;

const EventQueue = struct {
    /// The caller's queue, or empty to use `inline_items`.
    external: []Event,
    inline_items: [event_queue_capacity]Event,
    head: u32,
    len: u32,
    overflowed: bool,

    fn init(external: []Event) EventQueue {
        assert(external.len <= math.maxInt(u32));
        return .{
            .external = external,
            .inline_items = undefined,
            .head = 0,
            .len = 0,
            .overflowed = false,
        };
    }

    fn items(self: *EventQueue) []Event {
        return if (self.external.len > 0) self.external else &self.inline_items;
    }

    fn push(self: *EventQueue, event: Event) void {
        const buffer = self.items();
        if (self.len == buffer.len) {
            self.overflowed = true;
            return;
        }
        const tail = (@as(usize, self.head) + self.len) % buffer.len;
        buffer[tail] = event;
        self.len += 1;
    }

    fn pop(self: *EventQueue) ?Event {
        if (self.len == 0) return null;
        const buffer = self.items();
        const item = buffer[self.head];
        self.head = @intCast((@as(usize, self.head) + 1) % buffer.len);
        self.len -= 1;
        return item;
    }

    fn clear(self: *EventQueue) void {
        self.head = 0;
        self.len = 0;
        self.overflowed = false;
    }
};

const PmtudEvidence = struct {
    time_sent: Duration = 0,
    packet_number: u64 = 0,
    sent_bytes: u32 = 0,

    fn init(pkt: Recovery.SentPacket) PmtudEvidence {
        return .{
            .time_sent = pkt.time_sent,
            .packet_number = pkt.packet_number,
            .sent_bytes = pkt.sent_bytes,
        };
    }

    fn newerThan(self: PmtudEvidence, other: PmtudEvidence) bool {
        if (self.time_sent != other.time_sent) return self.time_sent > other.time_sent;
        return self.packet_number > other.packet_number;
    }

    /// Whether this acknowledged delivery also proves the lost packet's size
    /// was deliverable at an earlier point in the send order.
    fn covers(self: PmtudEvidence, lost: PmtudEvidence) bool {
        if (self.sent_bytes < lost.sent_bytes) return false;
        return !lost.newerThan(self);
    }
};

/// Two probe sizes, an intermediate size, and the observed 8909-byte wire size.
const pmtud_evidence_capacity = 4;

const Pmtud = struct {
    enabled: bool = false,
    max_size: u32 = Defaults.standard_datagram,
    step: u8 = 0,
    attempts: u8 = 0,
    probe_pn: ?u64 = null,
    probe_size: u32 = 0,
    probe_deadline: ?Duration = null,
    oversized_loss_epochs: u8 = 0,
    oversized_loss_epoch_end: Duration = 0,
    /// Actual oversized ACKs. Newer equal/larger packets prune dominated entries;
    /// a full table evicts the oldest rather than merging size with another time.
    acked_oversized: [pmtud_evidence_capacity]PmtudEvidence = undefined,
    acked_oversized_len: u8 = 0,
    lost_oversized: [pmtud_evidence_capacity]PmtudEvidence = undefined,
    lost_oversized_len: u8 = 0,
    /// Independent bounds over evicted losses, never a synthetic packet.
    evicted_oversized: PmtudEvidence = .{},
    evicted_loss_bytes_max: u32 = 0,
    raise_at: ?Duration = null,
    done: bool = false,

    fn init(enabled: bool, max_datagram: u32) Pmtud {
        return .{
            .enabled = enabled,
            .max_size = max_datagram,
            .done = !enabled or max_datagram <= Defaults.standard_datagram,
        };
    }

    fn clearOversizedLosses(self: *Pmtud) void {
        self.oversized_loss_epochs = 0;
        self.oversized_loss_epoch_end = 0;
        self.lost_oversized_len = 0;
        self.evicted_oversized = .{};
        self.evicted_loss_bytes_max = 0;
    }

    fn resetEvidence(self: *Pmtud) void {
        self.clearOversizedLosses();
        self.acked_oversized_len = 0;
    }

    fn covers(self: *const Pmtud, lost: PmtudEvidence, bytes_min: u32) bool {
        for (self.acked_oversized[0..self.acked_oversized_len]) |evidence| {
            if (evidence.sent_bytes < bytes_min) continue;
            if (evidence.covers(lost)) return true;
        }
        return false;
    }

    fn noteEvicted(self: *Pmtud, evidence: PmtudEvidence) void {
        self.evicted_loss_bytes_max = @max(self.evicted_loss_bytes_max, evidence.sent_bytes);
        if (evidence.newerThan(self.evicted_oversized)) self.evicted_oversized = evidence;
    }

    fn noteLost(self: *Pmtud, evidence: PmtudEvidence) void {
        const current = self.lost_oversized[0..self.lost_oversized_len];
        for (current) |existing| {
            if (existing.sent_bytes >= evidence.sent_bytes) {
                if (!evidence.newerThan(existing)) return;
            }
        }

        var kept: usize = 0;
        for (current) |existing| {
            if (evidence.sent_bytes >= existing.sent_bytes) {
                if (evidence.newerThan(existing)) continue;
            }
            self.lost_oversized[kept] = existing;
            kept += 1;
        }
        self.lost_oversized_len = @intCast(kept);
        if (kept < pmtud_evidence_capacity) {
            self.lost_oversized[kept] = evidence;
            self.lost_oversized_len += 1;
            return;
        }

        var oldest: usize = 0;
        for (self.lost_oversized[1..], 1..) |existing, index| {
            if (self.lost_oversized[oldest].newerThan(existing)) oldest = index;
        }
        if (!evidence.newerThan(self.lost_oversized[oldest])) {
            self.noteEvicted(evidence);
            return;
        }
        self.noteEvicted(self.lost_oversized[oldest]);
        self.lost_oversized[oldest] = evidence;
    }

    fn coverLosses(self: *Pmtud, evidence: PmtudEvidence) void {
        var kept: usize = 0;
        for (self.lost_oversized[0..self.lost_oversized_len]) |lost| {
            if (evidence.covers(lost)) continue;
            self.lost_oversized[kept] = lost;
            kept += 1;
        }
        self.lost_oversized_len = @intCast(kept);
        if (self.evicted_loss_bytes_max == 0) return;
        if (evidence.sent_bytes < self.evicted_loss_bytes_max) return;
        if (self.evicted_oversized.newerThan(evidence)) return;
        self.evicted_oversized = .{};
        self.evicted_loss_bytes_max = 0;
    }

    fn noteAcked(self: *Pmtud, evidence: PmtudEvidence) void {
        const current = self.acked_oversized[0..self.acked_oversized_len];
        for (current) |existing| {
            if (existing.sent_bytes >= evidence.sent_bytes) {
                if (!evidence.newerThan(existing)) return;
            }
        }

        var kept: usize = 0;
        for (current) |existing| {
            if (evidence.sent_bytes >= existing.sent_bytes) {
                if (evidence.newerThan(existing)) continue;
            }
            self.acked_oversized[kept] = existing;
            kept += 1;
        }
        self.acked_oversized_len = @intCast(kept);
        if (kept < pmtud_evidence_capacity) {
            self.acked_oversized[kept] = evidence;
            self.acked_oversized_len += 1;
            return;
        }

        var oldest: usize = 0;
        for (self.acked_oversized[1..], 1..) |existing, index| {
            if (self.acked_oversized[oldest].newerThan(existing)) oldest = index;
        }
        if (!evidence.newerThan(self.acked_oversized[oldest])) return;
        self.acked_oversized[oldest] = evidence;
    }
};

const PendingClose = struct {
    error_code: u64,
    application: bool,
};

const PendingReplay = struct {
    space: Conn.SpaceId,
    offset: usize,
    bypass_congestion: bool,
};

const PendingProbe = struct {
    space: Conn.SpaceId,
    remaining: u8,
};

const max_early_hs_packets = 4;
const max_early_hs_bytes = 1500;

/// Queued RFC 9000 §8.2.2 PATH_RESPONSE to echo a peer's PATH_CHALLENGE back
/// to the source address it arrived from.
const PendingPathResponse = struct {
    data: [8]u8,
    dest: Address,
};

/// RFC 9000 §8.2 & §9.3 server-side path validation for NAT rebinding /
/// passive migration. Tracks the unvalidated peer address, its 8-byte
/// challenge token, 3x anti-amplification budget, and retry/abandon timers.
pub const PathValidation = struct {
    peer: Address,
    previous_peer: Address,
    token: [8]u8,
    retry_at: Duration,
    abandon_at: Duration,
    challenge_owed: bool,
    bytes_received: u64,
    bytes_sent: u64,
};

peer: Address,
storage: Storage,
phase: Phase,
failure: Failure,
conn: *Conn,
recovery_spaces: [3]*Recovery.Space,
recovery: RecoveryDriver,
/// RFC 9002 §7 NewReno congestion controller for this connection.
congestion: Congestion,
/// RFC 9002 §7.7 send pacer smoothing congestion-controlled bursts.
pacer: Pacer,
/// §10.1: monotonic time when a packet last opened, restarting the idle timer.
received_at: Duration,
idle_timeout: Duration,
keep_alive: Duration,
keepalive_sent_at: Duration,
keepalive_owed: bool,
max_ack_delay: Duration,
app_ack_deadline: ?Duration,
app_ack_eliciting: u8,
ack_eliciting_threshold: u8,
max_packets_per_key: u64,
app_ack_immediate: bool,
app_last_pn: ?u64,
app_prev_rx_at: Duration,
app_bulk_rx: u16,
owe_control: u16,
released_streams: u16,
active_records: u16,
opened: Conn.StreamLimits,
pool: ?Pool,
stop_sending_mapper: ?SendStream.StopSendingMapper,
direct_recv: ?Conn.DirectRecvHook,
peer_opened: Conn.StreamLimits,
peer_backlog: Conn.StreamLimits,
own_parameters_revision: u32,
pending_close: ?PendingClose,
peer_close: ?PeerClose,
pending_replay: ?PendingReplay,
pending_probe: ?PendingProbe,
pending_path_response: ?PendingPathResponse,
path_validation: ?PathValidation,
path_challenge_seq: u32,
local_cids: [max_local_cids]LocalCid,
next_local_cid_seq: u64,
active_local_cids: u8,
owe_local_cids: u8,
local_cids_gen: u32,
early_hs_buf: [max_early_hs_packets][max_early_hs_bytes]u8,
early_hs_lens: [max_early_hs_packets]u16,
early_hs_count: u8,
events: EventQueue,
/// RFC 9000 §18.2: the datagram size this driver sends, `storage.max_datagram`
/// until the peer's `max_udp_payload_size` says less.
effective_max_datagram: u32,
/// Where the next packet's stream scan starts, so no stream is always first.
send_rr_cursor: usize,
/// Consecutive packets where an interactive stream preempted a waiting bulk
/// stream at the same explicit priority (prevents 100% bulk starvation).
interactive_streak: u8,
cid_prefix: [max_cid_prefix]u8,
cid_prefix_len: u8,
/// Single-datagram stash held in `storage.stash` for `pollTransmitBatch`.
stash_len: u32,
stash_dest: Address,
stash_is_probe: bool,
/// True when the most recent `pollTransmit` returned a DPLPMTUD probe so
/// `pollTransmitBatch` emits it solo without coalescing data into the same GSO.
last_tx_was_probe: bool,
/// True after `begin` initialized `self.conn` and before `reset`/`deinit`
/// releases its AEAD contexts.
conn_initialized: bool,
pmtud: Pmtud,

/// Initialize in place. `recovery` borrows `self.recovery_spaces`, so `Driver`
/// must not be moved after `init` or `begin`.
pub fn init(self: *Driver, options: Options) void {
    const storage = options.storage;
    assert(storage.records.len > 0);
    assert(storage.max_datagram > packet_overhead);
    assert(storage.streams.len == storage.slots.len);
    assert(options.cid_prefix_len <= max_cid_prefix);
    for (storage.slots) |*slot| slot.* = Slot.empty;
    for (storage.records) |*record| record.* = Record.empty;
    const initial_dg: u32 = if (options.enable_pmtud)
        @min(storage.max_datagram, Defaults.standard_datagram)
    else
        storage.max_datagram;
    self.* = .{
        .peer = options.peer,
        .storage = storage,
        .phase = .idle,
        .failure = error.ConnectionClosed,
        .conn = options.conn,
        .recovery_spaces = .{ &options.loss.spaces[0], &options.loss.spaces[1], &options.loss.spaces[2] },
        .recovery = undefined,
        .congestion = .initWith(initial_dg, options.congestion),
        .pacer = .init(initial_dg),
        .received_at = 0,
        .idle_timeout = options.idle_timeout_ms *| std.time.ns_per_ms,
        .keep_alive = options.keep_alive_ms *| std.time.ns_per_ms,
        .keepalive_sent_at = 0,
        .keepalive_owed = false,
        .max_ack_delay = options.max_ack_delay_ms *| std.time.ns_per_ms,
        .app_ack_deadline = null,
        .app_ack_eliciting = 0,
        .ack_eliciting_threshold = options.ack_eliciting_threshold,
        .max_packets_per_key = options.max_packets_per_key,
        .app_ack_immediate = false,
        .app_last_pn = null,
        .app_prev_rx_at = 0,
        .app_bulk_rx = 0,
        .owe_control = 0,
        .released_streams = 0,
        .active_records = 0,
        .opened = Conn.StreamLimits.empty,
        .pool = options.pool,
        .stop_sending_mapper = options.stop_sending_mapper,
        .direct_recv = options.direct_recv,
        .peer_opened = Conn.StreamLimits.empty,
        .peer_backlog = options.peer_streams,
        .own_parameters_revision = 0,
        .pending_close = null,
        .peer_close = null,
        .pending_replay = null,
        .pending_probe = null,
        .pending_path_response = null,
        .path_validation = null,
        .path_challenge_seq = 0,
        .local_cids = @splat(LocalCid.empty),
        .next_local_cid_seq = 0,
        .active_local_cids = 0,
        .owe_local_cids = 0,
        .local_cids_gen = 0,
        .early_hs_buf = undefined,
        .early_hs_lens = @splat(0),
        .early_hs_count = 0,
        .events = .init(storage.events),
        .effective_max_datagram = initial_dg,
        .send_rr_cursor = 0,
        .interactive_streak = 0,
        .cid_prefix = options.cid_prefix,
        .cid_prefix_len = options.cid_prefix_len,
        .stash_len = 0,
        .stash_dest = Address.unspecified,
        .stash_is_probe = false,
        .last_tx_was_probe = false,
        .conn_initialized = false,
        .pmtud = .init(options.enable_pmtud, storage.max_datagram),
    };
    self.recovery = .init(options.loss.shared, &self.recovery_spaces);
}

/// Attach stream storage allocated after `init`.
pub fn attach(self: *Driver, streams: []Conn.Stream, slots: []Slot) void {
    assert(self.phase == .idle);
    assert(streams.len == slots.len);
    for (streams) |*entry| entry.* = Conn.Stream.empty;
    for (slots) |*slot| slot.* = Slot.empty;
    self.storage.streams = streams;
    self.storage.slots = slots;
}

/// Reset a closed driver for reuse on a new connection.
pub fn reset(self: *Driver, loss: Conn.Loss) void {
    assert(self.phase == .closed);
    if (self.conn_initialized) {
        self.conn.deinit();
        self.conn_initialized = false;
    }
    for (self.storage.streams) |*entry| {
        if (entry.send_buffer.len > 0) {
            if (self.pool) |pool| {
                pool.destroy(pool.context, .{ .send = entry.send_buffer, .recv = entry.recv_buffer, .recv_limit = 0 });
            }
        }
        entry.* = Conn.Stream.empty;
    }
    for (self.storage.slots) |*slot| {
        slot.generation +%= 1;
        slot.handle = .none;
        slot.owe_reset = false;
        slot.owe_stop = false;
        slot.priority = default_stream_priority;
    }
    for (self.storage.records) |*record| record.* = Record.empty;
    self.phase = .idle;
    self.failure = error.ConnectionClosed;
    self.received_at = 0;
    self.keepalive_sent_at = 0;
    self.keepalive_owed = false;
    self.app_ack_deadline = null;
    self.app_ack_eliciting = 0;
    self.app_ack_immediate = false;
    self.app_last_pn = null;
    self.app_prev_rx_at = 0;
    self.app_bulk_rx = 0;
    self.owe_control = 0;
    self.released_streams = 0;
    self.active_records = 0;
    self.opened = Conn.StreamLimits.empty;
    self.peer_opened = Conn.StreamLimits.empty;
    self.own_parameters_revision = 0;
    self.pending_close = null;
    self.peer_close = null;
    self.pending_replay = null;
    self.pending_probe = null;
    self.pending_path_response = null;
    self.path_validation = null;
    self.path_challenge_seq = 0;
    self.local_cids = @splat(LocalCid.empty);
    self.next_local_cid_seq = 0;
    self.active_local_cids = 0;
    self.owe_local_cids = 0;
    self.local_cids_gen +%= 1;
    self.early_hs_count = 0;
    self.events.clear();
    self.recovery_spaces = .{ &loss.spaces[0], &loss.spaces[1], &loss.spaces[2] };
    self.recovery = .init(loss.shared, &self.recovery_spaces);
    const initial_dg: u32 = if (self.pmtud.enabled)
        @min(self.storage.max_datagram, Defaults.standard_datagram)
    else
        self.storage.max_datagram;
    self.congestion = .initWith(initial_dg, self.congestion.algorithm);
    self.pacer = .init(initial_dg);
    self.effective_max_datagram = initial_dg;
    self.send_rr_cursor = 0;
    self.interactive_streak = 0;
    self.stash_len = 0;
    self.stash_dest = Address.unspecified;
    self.stash_is_probe = false;
    self.last_tx_was_probe = false;
    self.pmtud = .init(self.pmtud.enabled, self.storage.max_datagram);
}

/// Release any live `Conn` AEAD contexts held by this driver. Call when
/// tearing down a driver without calling `reset`.
pub fn deinit(self: *Driver) void {
    if (self.conn_initialized) {
        self.conn.deinit();
        self.conn_initialized = false;
    }
    self.* = undefined;
}

/// Start a connection at monotonic time `now`. For a server, `first` is the
/// client's opening Initial datagram.
pub fn begin(
    self: *Driver,
    config: Conn.Config,
    now: Duration,
    scratch: *Scratch,
    first: ?[]u8,
) void {
    assert(self.phase == .idle);
    assert(scratch.scratch.len >= initial_payload_floor);
    assert(self.cid_prefix_len == 0 or self.cid_prefix_len < config.source_connection_id.len);
    var next_config = config;
    next_config.max_packets_per_key = self.max_packets_per_key;
    if (self.stop_sending_mapper) |mapper| next_config.stop_sending_mapper = mapper;
    if (self.direct_recv) |hook| next_config.direct_recv = hook;
    self.conn.* = .init(next_config);
    self.conn_initialized = true;
    self.phase = .handshaking;
    self.own_parameters_revision = 0;
    const initial_dg: u32 = if (self.pmtud.enabled)
        @min(self.storage.max_datagram, Defaults.standard_datagram)
    else
        self.storage.max_datagram;
    self.effective_max_datagram = initial_dg;
    self.send_rr_cursor = 0;
    self.interactive_streak = 0;
    self.stash_len = 0;
    self.stash_dest = Address.unspecified;
    self.stash_is_probe = false;
    self.last_tx_was_probe = false;
    self.pmtud = .init(self.pmtud.enabled, self.storage.max_datagram);
    self.received_at = now;
    self.keepalive_sent_at = 0;
    self.keepalive_owed = false;
    self.local_cids = @splat(LocalCid.empty);
    self.owe_local_cids = 0;
    if (config.source_connection_id.len > 0 and config.source_connection_id.len <= max_peer_id_len) {
        self.local_cids[0].sequence = 0;
        self.local_cids[0].len = @intCast(config.source_connection_id.len);
        self.local_cids[0].active = true;
        self.local_cids[0].owed = false;
        @memcpy(self.local_cids[0].bytes[0..config.source_connection_id.len], config.source_connection_id);
        self.active_local_cids = 1;
        self.next_local_cid_seq = 1;
    } else {
        self.active_local_cids = 0;
        self.next_local_cid_seq = 0;
    }
    self.local_cids_gen +%= 1;
    if (first) |data| self.feed(now, null, data, scratch);
}

/// Maximum datagram size `pollTransmit` can emit.
pub fn maxTransmit(self: *const Driver) u32 {
    return self.storage.max_datagram;
}

/// Pop the next queued event, or null when empty.
pub fn pollEvent(self: *Driver) ?Event {
    return self.events.pop();
}

/// Returns true if the event queue overflowed since the last call, and clears
/// the sticky flag.
pub fn takeEventsOverflowed(self: *Driver) bool {
    const was = self.events.overflowed;
    self.events.overflowed = false;
    return was;
}

/// Check if the connection is still usable (neither closing nor closed).
pub fn alive(self: *const Driver) Failure!void {
    if (self.phase == .closed or self.phase == .closing) return self.failure;
}

/// Feed one received datagram at `now`.
///
/// `source` is validated against `self.peer`; null means the configured peer
/// (connected UDP socket). On a client or pre-confirmation server, foreign-
/// source datagrams are dropped silently without updating the idle timer. On a
/// confirmed server, authenticated 1-RTT packets from a new source address
/// trigger RFC 9000 §9.3 passive migration / NAT rebinding with §8.2 path
/// validation and §9.3.1 3x anti-amplification; unauthenticated datagrams from
/// foreign sources are dropped silently without touching state or timers.
pub fn feed(
    self: *Driver,
    now: Duration,
    source: ?Address,
    datagram: []u8,
    scratch: *Scratch,
) void {
    if (self.phase == .idle or self.phase == .closing or self.phase == .closed) return;
    const foreign_source = if (source) |from| !from.eql(self.peer) else false;
    if (foreign_source) {
        if (self.conn.role != .server or self.phase != .established or !self.conn.handshakeConfirmed()) {
            return;
        }
    }
    if (datagram.len == 0) return;

    if (self.phase == .handshaking and self.conn.role == .client) {
        self.onSetupResponse(datagram) catch |err| return self.fail(err);
        if (self.phase == .closing or self.phase == .closed) return;
        // RFC 9000 §12.2: buffer Handshake datagrams that arrive before
        // Handshake keys are derived from Initial (ServerHello) rather than
        // dropping them and forcing a handshake retransmit + cwnd cutback.
        if (!self.conn.spaces_installed.handshake and
            self.conn.handshake == null and
            datagram.len <= max_early_hs_bytes and
            (datagram[0] & 0xf0) == 0xe0)
        {
            if (self.early_hs_count < max_early_hs_packets) {
                const slot = self.early_hs_count;
                @memcpy(self.early_hs_buf[slot][0..datagram.len], datagram);
                self.early_hs_lens[slot] = @intCast(datagram.len);
                self.early_hs_count += 1;
            }
            return;
        }
    }

    const prev_streams = self.conn.stream_table.count();
    const prev_bidi_credit = self.conn.peer_max_streams.bidi;
    const prev_uni_credit = self.conn.peer_max_streams.uni;
    self.feedDatagram(datagram, source, now, scratch);
    if (self.phase == .closing or self.phase == .closed) return;

    if (self.early_hs_count > 0 and self.conn.handshake != null) {
        const count = self.early_hs_count;
        self.early_hs_count = 0;
        for (0..count) |i| {
            const len = self.early_hs_lens[i];
            self.feedDatagram(self.early_hs_buf[i][0..len], source, now, scratch);
            if (self.phase == .closing or self.phase == .closed) return;
        }
    }

    self.syncPeerDatagramLimit();
    if (self.conn.peer_max_streams.bidi > prev_bidi_credit) {
        self.events.push(.{ .stream_credit = .bidi });
    }
    if (self.conn.peer_max_streams.uni > prev_uni_credit) {
        self.events.push(.{ .stream_credit = .uni });
    }
    self.pacer.refillWithGain(
        now,
        self.congestion.window,
        self.smoothedRtt(),
        self.congestion.inSlowStart(),
    );
    self.settle(prev_streams);
}

/// RFC 9000 §18.2: "max_udp_payload_size ... limits the size of UDP payloads
/// that the endpoint is willing to receive", so no datagram this driver sends
/// may exceed the peer's value. §14.1's 1,200-byte floor still applies, and
/// `storage.max_datagram` still caps it from above. The congestion window and
/// pacer follow, because both are sized in datagrams.
fn syncPeerDatagramLimit(self: *Driver) void {
    const peer = self.conn.peer orelse return;
    const advertised: u32 = @intCast(@min(peer.max_udp_payload_size, math.maxInt(u32)));
    // A caller whose own buffer is under the floor keeps it: the floor is for
    // the peer's advertisement, not a licence to outgrow `max_datagram`.
    const clamped = @min(self.storage.max_datagram, @max(Conn.min_initial_datagram, advertised));
    if (self.pmtud.enabled) {
        self.pmtud.max_size = clamped;
        if (clamped <= self.effective_max_datagram) {
            self.pmtud.done = true;
            if (clamped < self.effective_max_datagram) {
                self.effective_max_datagram = clamped;
                self.congestion.setMaxDatagramSize(clamped);
                self.pacer.setMaxDatagramSize(clamped);
                self.pmtud.resetEvidence();
            }
        }
        return;
    }
    if (clamped == self.effective_max_datagram) return;
    self.effective_max_datagram = clamped;
    self.congestion.setMaxDatagramSize(clamped);
    self.pacer.setMaxDatagramSize(clamped);
}

fn feedDatagram(
    self: *Driver,
    datagram: []u8,
    source: ?Address,
    now: Duration,
    scratch: *Scratch,
) void {
    var path_bytes_counted = false;
    var walk: Conn.Datagram = .init(datagram);
    while (true) {
        const prev_init = self.spaceInFlightBytes(.initial);
        const prev_hs = self.spaceInFlightBytes(.handshake);
        const prev_hs_done = self.conn.handshake_done;
        const opened = walk.next(
            self.conn,
            scratch.plaintext,
            scratch.frames,
            scratch.stream_events,
            scratch.events,
            now,
        ) catch |err| return self.fail(err);
        const pkt = opened orelse break;
        self.received_at = now;
        self.keepalive_owed = false;
        if (!path_bytes_counted) {
            if (self.path_validation) |*pv| {
                if (source == null or source.?.eql(pv.peer)) {
                    pv.bytes_received +|= datagram.len;
                    path_bytes_counted = true;
                }
            }
        }
        self.onPacket(pkt, source, datagram.len, now, scratch) catch |err| return self.fail(err);
        if (self.conn.role == .client and !prev_hs_done and self.conn.handshake_done) {
            self.events.push(.handshake_done);
        }
        // RFC 9002 §6.4: when Initial or Handshake keys are discarded, any
        // remaining unacknowledged/unlost packets from that space leave flight.
        if (prev_init > 0 and self.conn.initial == null) {
            const accounted = if (pkt.space == .initial) eventsInFlightBytes(scratch.events) else 0;
            self.congestion.bytes_in_flight -|= prev_init -| accounted;
        }
        if (prev_hs > 0 and self.conn.handshake == null) {
            const accounted = if (pkt.space == .handshake) eventsInFlightBytes(scratch.events) else 0;
            self.congestion.bytes_in_flight -|= prev_hs -| accounted;
        }
        // If handshake completed faster than one min_rtt after a Handshake
        // loss cutback, the peer must have received the original flight
        // (reordered, not lost); undo the false cutback before 1-RTT starts.
        if (!prev_hs_done and self.conn.handshake_done and
            self.recovery.shared.rtt.first)
        {
            if (self.congestion.pendingUndoAt()) |cutback_at| {
                const rtt_bound = @max(self.recovery.shared.rtt.min_rtt, self.recovery.shared.rtt.smoothed);
                if (now < cutback_at +| rtt_bound) {
                    scratch.events.clear();
                    self.recovery.shared.resolveSpuriousHandshake(scratch.events);
                    for (scratch.events.spuriousLosses()) |sp| {
                        _ = self.congestion.onSpuriousLossEpisode(sp.episode_id, sp.time_sent, sp.count);
                    }
                }
            }
        }
        if (self.phase == .closing or self.phase == .closed) return;
    }
}

/// Advance idle, loss, probe, path-validation, and pacing timers to `now`.
/// Does not transmit; call `pollTransmit` afterward to drain any queued
/// retransmissions, probes, challenges, or paced packets.
pub fn advance(self: *Driver, now: Duration, scratch: *Scratch) void {
    if (self.phase == .idle or self.phase == .closing or self.phase == .closed) return;
    if (self.idleDeadline()) |deadline| {
        if (now >= deadline) return self.fail(error.IdleTimeout);
    }
    if (self.keepaliveDeadline()) |ka_at| {
        if (now >= ka_at) self.keepalive_owed = true;
    }
    if (self.path_validation) |*pv| {
        if (now >= pv.abandon_at) {
            // RFC 9000 §8.2.4: path validation failed; revert to last validated peer.
            self.peer = pv.previous_peer;
            self.path_validation = null;
        } else if (now >= pv.retry_at) {
            pv.challenge_owed = true;
            pv.retry_at = now +| self.pathProbeInterval();
        }
    }
    if (self.pmtud.probe_deadline) |probe_at| {
        if (now >= probe_at) {
            self.pmtud.probe_pn = null;
            self.pmtud.probe_deadline = null;
            if (self.pmtud.attempts >= pmtud_max_probes) {
                self.finishPmtudProbing(now);
            }
        }
    }
    if (self.pmtud.enabled and self.pmtud.done) {
        if (self.pmtud.raise_at) |raise_at| {
            if (now >= raise_at) {
                self.pmtud.done = false;
                self.pmtud.step = 0;
                self.pmtud.attempts = 0;
                self.pmtud.raise_at = null;
            }
        } else if (self.effective_max_datagram < self.pmtud.max_size) {
            self.pmtud.raise_at = now +| pmtud_raise_interval;
        }
    }
    self.pacer.refillWithGain(
        now,
        self.congestion.window,
        self.smoothedRtt(),
        self.congestion.inSlowStart(),
    );
    const due = self.recovery.deadline(self.conn.recoveryOptions());
    if (due.kind != .none and !self.recoveryAffordable(due)) return;
    self.pollRecovery(now, scratch) catch |err| self.fail(err);
}

/// React to a kernel-reported path UDP payload limit (for example `IP_MTU`
/// minus IP+UDP header overhead on a connected UDP socket where an ICMP
/// Fragmentation Needed error latches `EMSGSIZE` in `sk_err` and surfaces on
/// any subsequent syscall).
///
/// - If `path_payload_limit < effective_max_datagram`: reverts
///   `effective_max_datagram` to `max(min_initial_datagram, limit)`, updates
///   congestion/pacing MDS, drops oversized stashed packets, and immediately
///   re-queues oversized in-flight 1-RTT packets in 0 RTTs without reducing
///   `cwnd`.
/// - If `path_payload_limit >= effective_max_datagram`: keeps the validated
///   datagram size intact, cancels any in-flight DPLPMTUD probe larger than
///   `path_payload_limit`, and stops probing past that limit.
pub fn onPathMtu(self: *Driver, path_payload_limit: u32) void {
    if (self.phase == .closed) return;
    const clamped: u32 = @max(
        @as(u32, Conn.min_initial_datagram),
        @min(self.storage.max_datagram, path_payload_limit),
    );
    if (clamped < self.effective_max_datagram) {
        self.revertPathMtu(clamped, self.received_at);
        return;
    }
    if (self.pmtud.probe_size > clamped) {
        self.pmtud.probe_pn = null;
        self.pmtud.probe_deadline = null;
        self.finishPmtudProbing(self.received_at);
        return;
    }
    if (clamped <= self.effective_max_datagram) {
        self.finishPmtudProbing(self.received_at);
        return;
    }
    if (self.pmtudNextProbeSize()) |next_probe| {
        if (next_probe > clamped) {
            self.finishPmtudProbing(self.received_at);
        }
    }
}

/// React to a local socket `EMSGSIZE` error after sending a datagram (or GSO
/// segment) of `failed_size` bytes under `IP_PMTUDISC_DO`.
///
/// - If `failed_size > effective_max_datagram`, the failed send was a DPLPMTUD
///   probe: stop probing above `effective_max_datagram` and keep the validated
///   datagram size.
/// - Otherwise, the path MTU shrank below `effective_max_datagram`: revert
///   `effective_max_datagram` to `Defaults.standard_datagram` (or
///   `Conn.min_initial_datagram` if already at or below 1,452 B), update
///   congestion/pacing MDS, stop probing, and immediately re-queue oversized
///   in-flight 1-RTT packets for 0-RTT retransmission without penalizing
///   congestion control.
pub fn onPathMtuExceeded(self: *Driver, failed_size: u32) void {
    if (self.phase == .closed) return;
    if (failed_size > self.effective_max_datagram) {
        self.pmtud.probe_pn = null;
        self.pmtud.probe_deadline = null;
        self.finishPmtudProbing(self.received_at);
        return;
    }
    const fallback: u32 = if (self.effective_max_datagram > Defaults.standard_datagram)
        @min(self.storage.max_datagram, Defaults.standard_datagram)
    else
        @min(self.storage.max_datagram, Conn.min_initial_datagram);
    if (fallback >= self.effective_max_datagram) return;
    self.revertPathMtu(fallback, self.received_at);
}

fn finishPmtudProbing(self: *Driver, now: Duration) void {
    self.pmtud.done = true;
    if (self.pmtud.enabled and self.effective_max_datagram < self.pmtud.max_size and now > 0) {
        self.pmtud.raise_at = now +| pmtud_raise_interval;
    }
}

fn revertPathMtu(self: *Driver, fallback: u32, now: Duration) void {
    assert(fallback < self.effective_max_datagram);
    self.effective_max_datagram = fallback;
    self.congestion.setMaxDatagramSize(fallback);
    self.pacer.setMaxDatagramSize(fallback);
    self.pmtud.probe_pn = null;
    self.pmtud.probe_deadline = null;
    self.pmtud.resetEvidence();
    self.finishPmtudProbing(now);
    if (self.stash_len > fallback) {
        self.stash_len = 0;
        self.stash_is_probe = false;
    }

    const space = self.conn.app orelse return;
    var popped_buf: [64]Recovery.SentPacket = undefined;
    while (true) {
        const popped = space.recovery.popOversized(fallback, &popped_buf);
        if (popped.len == 0) break;
        for (popped) |pkt| {
            if (pkt.in_flight) {
                self.congestion.bytes_in_flight -|= pkt.sent_bytes;
            }
            if (self.findRecord(pkt.packet_number)) |index| {
                const entry = self.storage.records[index].entry.?;
                self.storage.records[index] = Record.empty;
                self.active_records -= 1;
                self.reowe(entry);
            }
        }
        self.conn.onPacketsLost(.app, popped);
    }
}

/// Set a held stream's RFC 9218 scheduling urgency (0 = highest priority,
/// `max_stream_priority` = 7 = lowest; default `default_stream_priority` = 3).
/// Higher-priority streams preempt lower-priority streams in `pollTransmit`.
/// Within the same priority tier, streams with at most one datagram unacked
/// automatically preempt bulk streams so interactive RPCs avoid queueing
/// behind bulk transfers.
pub fn setStreamPriority(self: *Driver, h: Held, priority: u8) error{StreamClosed}!void {
    _ = try self.heldStream(h);
    self.storage.slots[h.index].priority = @min(priority, max_stream_priority);
}

/// Seal and return at most one outgoing datagram into `out`.
///
/// Checks `out.len >= maxTransmit()` before mutating any state. Returns null
/// when nothing is currently due to transmit.
pub fn pollTransmit(
    self: *Driver,
    now: Duration,
    out: []u8,
    scratch: *Scratch,
) TransmitError!?Transmit {
    if (out.len < self.storage.max_datagram) return error.BufferTooSmall;
    self.last_tx_was_probe = false;

    if (self.stash_len > 0) {
        const n = self.stash_len;
        @memcpy(out[0..n], self.storage.stash[0..n]);
        self.stash_len = 0;
        self.last_tx_was_probe = self.stash_is_probe;
        self.stash_is_probe = false;
        return .{ .len = n, .dest = self.stash_dest };
    }

    const buf = out[0..self.effective_max_datagram];

    if (self.phase == .idle or self.phase == .closed) return null;
    if (self.phase == .closing) return self.emitPendingClose(now, buf, scratch);
    self.syncOwnParameters();

    if (self.pollPathPacket(now, buf, scratch) catch |err| {
        self.fail(err);
        if (self.phase == .closing) return self.emitPendingClose(now, buf, scratch);
        return null;
    }) |tx| {
        if (self.path_validation) |*pv| {
            if (tx.dest.eql(pv.peer)) pv.bytes_sent +|= tx.len;
        }
        return tx;
    }

    // RFC 8899 DPLPMTUD probe: emits a padded 1-RTT PING up to `pmtud.max_size`
    // (which exceeds `effective_max_datagram` while probing, so pass `out`).
    if (self.pollPmtudProbe(now, out, scratch) catch |err| {
        self.fail(err);
        if (self.phase == .closing) return self.emitPendingClose(now, buf, scratch);
        return null;
    }) |n| {
        if (self.path_validation) |*pv| {
            if (self.peer.eql(pv.peer)) pv.bytes_sent +|= n;
        }
        self.last_tx_was_probe = true;
        return .{ .len = n, .dest = self.peer };
    }

    const len = self.pollOnePacket(now, buf, scratch) catch |err| {
        self.fail(err);
        if (self.phase == .closing) return self.emitPendingClose(now, buf, scratch);
        return null;
    };
    if (!self.conn.ackOwed(.app)) {
        self.app_ack_eliciting = 0;
        self.app_ack_immediate = false;
        self.app_ack_deadline = null;
    }
    if (len) |n| {
        if (self.path_validation) |*pv| {
            if (self.peer.eql(pv.peer)) pv.bytes_sent +|= n;
        }
        return .{ .len = n, .dest = self.peer };
    }
    return null;
}

/// Assemble one GSO-ready burst into `out`, coalescing consecutive datagrams
/// to the same destination that match Linux `UDP_SEGMENT` rules (equal segment
/// sizes with an optional shorter final segment).
///
/// When `Storage.stash` has at least `maxTransmit()` bytes, any polled packet
/// that does not match the burst's destination, exceeds `segment_size`, or
/// would exceed `options.max_bytes` is stashed internally and drained on the
/// next `pollTransmit` or `pollTransmitBatch` call. Without a stash buffer, or
/// when `options.allow_gso` is false, this returns a single packet per call.
pub fn pollTransmitBatch(
    self: *Driver,
    now: Duration,
    out: []u8,
    scratch: *Scratch,
    options: BatchOptions,
) TransmitError!?TxBatch {
    const max_tx = self.storage.max_datagram;
    if (out.len < max_tx) return error.BufferTooSmall;
    const limit: usize = @min(@as(usize, options.max_bytes), out.len);
    if (limit < max_tx) return error.BufferTooSmall;

    const first = (try self.pollTransmit(now, out[0..max_tx], scratch)) orelse return null;
    var total: usize = first.len;
    const seg_size: usize = first.len;
    var segments: u16 = 1;
    const dest = first.dest;

    if (!options.allow_gso or
        self.last_tx_was_probe or
        options.max_segments <= 1 or
        seg_size < options.min_gso_segment or
        self.storage.stash.len < max_tx or
        self.phase == .closed)
    {
        return .{
            .len = @intCast(total),
            .segment_size = @intCast(seg_size),
            .segments = segments,
            .dest = dest,
        };
    }

    while (segments < options.max_segments and total + seg_size <= limit) {
        if (self.phase == .closed) break;
        if (total + max_tx <= out.len) {
            const pkt = (try self.pollTransmit(now, out[total..][0..max_tx], scratch)) orelse break;
            if (!self.last_tx_was_probe and
                pkt.dest.eql(dest) and
                total + pkt.len <= limit and
                pkt.len <= seg_size)
            {
                total += pkt.len;
                segments += 1;
                if (pkt.len < seg_size) break;
                continue;
            }
            @memcpy(self.storage.stash[0..pkt.len], out[total..][0..pkt.len]);
            self.stash_len = pkt.len;
            self.stash_dest = pkt.dest;
            self.stash_is_probe = self.last_tx_was_probe;
            break;
        }
        // `out` has room for another `seg_size` packet (e.g. `out.len == 65507`
        // with `effective_max_datagram < max_tx`), so poll into `storage.stash`
        // and copy into `out` if it fits.
        const pkt = (try self.pollTransmit(now, self.storage.stash[0..max_tx], scratch)) orelse break;
        if (!self.last_tx_was_probe and
            pkt.dest.eql(dest) and
            total + pkt.len <= limit and
            pkt.len <= seg_size)
        {
            @memcpy(out[total..][0..pkt.len], self.storage.stash[0..pkt.len]);
            total += pkt.len;
            segments += 1;
            if (pkt.len < seg_size) break;
            continue;
        }
        self.stash_len = pkt.len;
        self.stash_dest = pkt.dest;
        self.stash_is_probe = self.last_tx_was_probe;
        break;
    }

    return .{
        .len = @intCast(total),
        .segment_size = @intCast(seg_size),
        .segments = segments,
        .dest = dest,
    };
}

fn pmtudNextProbeSize(self: *const Driver) ?u32 {
    if (!self.pmtud.enabled or self.pmtud.done) return null;
    if (self.phase != .established or self.conn.app == null) return null;
    if (self.pmtud.probe_pn != null) return null;
    if (self.pmtud.max_size <= self.effective_max_datagram) return null;
    var step = self.pmtud.step;
    while (step < pmtud_steps.len) : (step += 1) {
        const candidate = @min(pmtud_steps[step], self.pmtud.max_size);
        if (candidate > self.effective_max_datagram) return candidate;
    }
    return if (self.pmtud.max_size > self.effective_max_datagram) self.pmtud.max_size else null;
}

fn pollPmtudProbe(
    self: *Driver,
    now: Duration,
    out: []u8,
    scratch: *Scratch,
) Failure!?u32 {
    const probe_size = self.pmtudNextProbeSize() orelse return null;
    if (out.len < probe_size or !self.sentHasRoom(.app)) return null;
    const overhead = self.shortHeaderOverhead();
    if (probe_size <= overhead + 1) return null;
    const payload_len: usize = probe_size - overhead;
    if (scratch.scratch.len < payload_len) return null;

    // Advance `step` past any ladder values already <= effective_max_datagram.
    while (self.pmtud.step < pmtud_steps.len and
        @min(pmtud_steps[self.pmtud.step], self.pmtud.max_size) <= self.effective_max_datagram)
    {
        self.pmtud.step += 1;
    }

    const space = self.conn.app orelse return null;
    const pn = space.next_packet_number;
    scratch.scratch[0] = 0x01; // PING
    @memset(scratch.scratch[1..payload_len], 0x00); // PADDING
    // RFC 9000 §14.4: PMTUD probes are ack-eliciting so we observe ACK/loss,
    // but `in_flight = false` keeps probe loss from cutting cwnd or triggering
    // spurious PTOs.
    const len = try self.conn.writeFrames(.app, scratch.scratch[0..payload_len], out[0..probe_size], .{
        .now = now,
        .ack_eliciting = true,
        .in_flight = false,
    });
    self.pmtud.probe_pn = pn;
    self.pmtud.probe_size = len;
    self.pmtud.attempts += 1;
    const peer_mad = self.conn.recoveryOptions().max_ack_delay;
    self.pmtud.probe_deadline = now +| @max(
        self.recovery.shared.rtt.ptoBase() +| peer_mad,
        Recovery.ms(25),
    );
    return len;
}

/// Next monotonic deadline (in the same units as `now`), or null when no timer
/// is pending. Includes idle, recovery (loss/PTO), delayed-ACK, path-validation,
/// and send-pacing deadlines when congestion-controlled data is waiting to leave.
pub fn nextDeadline(self: *const Driver) ?Duration {
    if (self.phase == .idle or self.phase == .closed) return null;
    var at = self.idleDeadline();
    if (self.keepaliveDeadline()) |ka_at| {
        at = if (at) |existing| @min(existing, ka_at) else ka_at;
    }
    const due = self.recovery.deadline(self.conn.recoveryOptions());
    if (due.kind != .none and self.recoveryAffordable(due)) {
        at = if (at) |idle| @min(idle, due.at) else due.at;
    }
    if (self.conn.ackOwed(.app)) {
        if (self.app_ack_deadline) |ack_at| {
            at = if (at) |existing| @min(existing, ack_at) else ack_at;
        }
    }
    if (self.path_validation) |pv| {
        const pv_at = @min(pv.retry_at, pv.abandon_at);
        at = if (at) |existing| @min(existing, pv_at) else pv_at;
    }
    if (self.pmtud.probe_deadline) |probe_at| {
        at = if (at) |existing| @min(existing, probe_at) else probe_at;
    }
    if (self.pmtud.raise_at) |raise_at| {
        at = if (at) |existing| @min(existing, raise_at) else raise_at;
    }
    if (self.pacer.deadlineWithGain(
        self.congestion.window,
        self.smoothedRtt(),
        self.congestion.inSlowStart(),
    )) |pace_at| {
        const cc_cap = self.congestionPayloadCap();
        if (cc_cap > 0 and self.hasCongestionControlledWork(cc_cap)) {
            at = if (at) |existing| @min(existing, pace_at) else pace_at;
        }
    }
    return at;
}

/// Whether the pacer currently lacks burst credit for another datagram, so
/// refreshing the clock after a batch send may immediately unlock more work.
pub fn isPacerBlocked(self: *const Driver) bool {
    return self.pacer.deadlineWithGain(
        self.congestion.window,
        self.smoothedRtt(),
        self.congestion.inSlowStart(),
    ) != null;
}

/// Whether `pollTransmit` currently has a packet ready to emit without waiting
/// for a timer (including pacing) or another application write.
pub fn hasImmediateTransmit(self: *const Driver, now: Duration) bool {
    if (self.stash_len > 0) return true;
    if (self.phase == .closing) return true;
    if (self.phase == .idle or self.phase == .closed) return false;
    if (self.pmtudNextProbeSize() != null and self.sentHasRoom(.app)) return true;
    if (self.pending_path_response != null and self.conn.app != null and self.sentHasRoom(.app)) {
        return true;
    }
    if (self.path_validation) |pv| {
        if (pv.challenge_owed and self.conn.app != null and self.sentHasRoom(.app) and
            self.pathFrameCap(pv.bytes_received *| 3 -| pv.bytes_sent) >= path_frame_len)
        {
            return true;
        }
    }
    // RFC 9002 §6.2.4 / §7 / §7.7: PTO probes and standalone ACKs bypass cwnd and pacing.
    if (self.pending_probe != null) return true;
    if (self.pending_replay) |replay| {
        if (replay.bypass_congestion) return true;
    }
    if (self.conn.ackOwed(.initial) or self.conn.ackOwed(.handshake)) return true;
    if (self.conn.ackOwed(.app) and self.appAckDue(now) and self.payloadCap() > 0) return true;

    const cc_cap = self.congestionPayloadCap();
    if (cc_cap == 0) return false;
    if (self.pacer.nextSendAtWithGain(
        now,
        self.congestion.window,
        self.smoothedRtt(),
        self.congestion.inSlowStart(),
    ) != null) return false;
    return self.hasCongestionControlledWork(cc_cap);
}

fn hasCongestionControlledWork(self: *const Driver, cc_cap: u32) bool {
    if (self.pending_replay) |replay| {
        return replay.space != .initial or cc_cap >= initial_payload_floor;
    }
    if (self.phase != .established) {
        if (self.conn.initial != null and self.conn.handshake == null) {
            return cc_cap >= initial_payload_floor;
        }
        return true;
    }
    const unsent_initial = self.conn.initial != null and
        self.conn.crypto_sent[0].sent < self.conn.crypto_sent[0].len;
    const unsent_handshake = self.conn.handshake != null and
        self.conn.crypto_sent[1].sent < self.conn.crypto_sent[1].len;
    if (unsent_initial and cc_cap >= initial_payload_floor) return true;
    if (unsent_handshake) return true;
    if (self.conn.role == .server and
        (!self.conn.confirmation_sent or self.conn.confirmation == .lost)) return true;
    if (self.owe_control > 0 or self.owe_local_cids > 0) return true;
    if (self.conn.hasFlowControlOwed()) return true;
    if (self.keepalive_owed and self.conn.app != null and self.sentHasRoom(.app) and cc_cap >= 1) {
        return true;
    }
    const stream_cap = self.streamPayloadCap();
    if (stream_cap > 0) {
        for (self.conn.stream_table.iterator()) |slot| {
            const send = slot.send orelse continue;
            const seg = send.peekSegment(1) orelse continue;
            const overhead = streamFrameOverhead(slot.id, seg.offset);
            if (stream_cap <= overhead) continue;
            if (seg.retransmit or seg.data.len == 0 or self.conn.sendCreditFor(slot.id) > 0) {
                return true;
            }
        }
    }
    return false;
}

fn streamFrameOverhead(id: u64, offset: u64) u32 {
    const size = 1 + varint.size(@intCast(id)) + varint.size(@intCast(offset)) + 8;
    return @intCast(size);
}

/// Request a graceful application close (`CONNECTION_CLOSE` type 0x1d, §10.2).
/// Transitions to `.closing`; the next `pollTransmit` emits the close datagram.
pub fn close(self: *Driver, code: u64) void {
    if (self.phase == .idle or self.phase == .closing or self.phase == .closed) return;
    self.failure = error.ConnectionClosed;
    self.pending_close = .{ .error_code = code, .application = true };
    self.phase = .closing;
}

/// End the connection with transport/protocol error `err`.
///
/// Errors that forbid sending `CONNECTION_CLOSE` (`ConnectionClosed`,
/// `IdleTimeout`, `VersionNegotiation`) transition straight to `.closed`.
/// All other errors transition to `.closing` and queue a transport
/// `CONNECTION_CLOSE` for the next `pollTransmit`.
pub fn fail(self: *Driver, err: Failure) void {
    if (self.phase == .closed or self.phase == .closing) return;
    self.failure = err;
    self.events.push(.{ .failed = err });
    switch (err) {
        error.ConnectionClosed, error.IdleTimeout, error.VersionNegotiation => {
            self.phase = .closed;
            self.events.push(.closed);
        },
        else => {
            self.pending_close = .{
                .error_code = self.transportCode(err),
                .application = false,
            };
            self.phase = .closing;
        },
    }
}

// -- Non-blocking stream operations ----------------------------------------

/// Open the next local stream of `direction` without blocking.
///
/// Returns `error.NotEstablished` while handshaking, `error.NoStreamCredit`
/// when peer credit is exhausted, and `error.StreamLimit` when the local table
/// has no free slot past the peer reserve.
pub fn tryOpenStream(self: *Driver, direction: stream_id.Direction) OpenError!Held {
    try self.alive();
    if (self.phase != .established) return error.NotEstablished;
    const kind: stream_id.Kind = .{ .initiator = self.initiator(), .direction = direction };
    const count = switch (direction) {
        .bidi => &self.opened.bidi,
        .uni => &self.opened.uni,
    };
    const id = kind.at(count.*) catch return error.StreamLimit;
    const reserved = self.reserve();
    if (self.freeEntries() <= reserved) return error.StreamLimit;
    try self.arm(reserved + 1);
    const entry = self.conn.openStream(id) catch |err| switch (err) {
        error.NoStreamCredit => return error.NoStreamCredit,
        else => |e| return e,
    };
    count.* += 1;
    const index = self.indexOf(entry);
    assert(self.storage.slots[index].handle == .none);
    return self.hold(index);
}

/// Accept the lowest-numbered peer-opened stream, or return null if none are
/// pending.
pub fn acceptStream(self: *Driver) Failure!?Held {
    if (try self.takePending()) |index| {
        const taken = self.hold(index);
        self.replenish();
        return taken;
    }
    try self.alive();
    return null;
}

/// Validate a stream handle and return its underlying `Conn.Stream`.
pub fn heldStream(self: *Driver, h: Held) error{StreamClosed}!*Conn.Stream {
    const slot = &self.storage.slots[h.index];
    if (slot.generation != h.generation) return error.StreamClosed;
    assert(slot.handle == .held);
    return &self.conn.streams[h.index];
}

/// Read available bytes from a held stream into `dest`. Returns 0 on peer FIN,
/// `error.WouldBlock` when open with no bytes yet, and `error.StreamReset` on
/// peer `RESET_STREAM`.
pub fn readStream(self: *Driver, h: Held, dest: []u8) StreamReadError!usize {
    var slices = [_][]u8{dest};
    return self.readStreamVec(h, &slices);
}

/// Borrow the longest contiguous readable byte slice directly from a held
/// stream's receive ring (up to the ring wrap boundary). Returns an empty slice
/// on clean FIN, `error.WouldBlock` when open with no contiguous bytes yet, and
/// `error.StreamReset` on peer `RESET_STREAM`. Call `advanceStream` after
/// consuming bytes from the returned slice.
pub fn peekStream(self: *Driver, h: Held) StreamReadError![]const u8 {
    const entry = try self.heldStream(h);
    if (!entry.canRecv()) return error.WrongDirection;
    const recv = &entry.recv;
    if (recv.state == .reset_recvd) return error.StreamReset;
    if (recv.state == .reset_read) return error.StreamClosed;
    const slice = recv.peekContiguous() catch unreachable;
    if (slice.len > 0) return slice;
    if (recv.state == .data_read) return &.{};
    try self.alive();
    return error.WouldBlock;
}

/// Consume `n` bytes previously borrowed via `peekStream`, advancing the stream
/// read cursor and releasing flow-control credit on the next transmit.
pub fn advanceStream(self: *Driver, h: Held, n: usize) StreamReadError!void {
    const entry = try self.heldStream(h);
    if (!entry.canRecv()) return error.WrongDirection;
    const recv = &entry.recv;
    if (recv.state == .reset_recvd) return error.StreamReset;
    if (recv.state == .reset_read) return error.StreamClosed;
    recv.advanceRead(n) catch unreachable;
}

/// Scatter-read available bytes from a held stream into `data`.
pub fn readStreamVec(self: *Driver, h: Held, data: [][]u8) StreamReadError!usize {
    const entry = try self.heldStream(h);
    if (!entry.canRecv()) return error.WrongDirection;
    const recv = &entry.recv;
    if (recv.state == .reset_recvd) return error.StreamReset;
    if (recv.state == .reset_read) return error.StreamClosed;
    var copied: usize = 0;
    for (data) |slice| {
        const n = recv.readInto(slice) catch unreachable;
        copied += n;
        if (n < slice.len) break;
    }
    if (copied > 0) return copied;
    if (recv.state == .data_read) return 0;
    try self.alive();
    return error.WouldBlock;
}

/// Queue bytes into a held stream's send ring. Returns `error.WouldBlock` when
/// the send ring is full.
pub fn writeStream(self: *Driver, h: Held, bytes: []const u8) StreamWriteError!usize {
    if (bytes.len == 0) return 0;
    const room = try self.streamSendRoom(h);
    if (room == 0) return error.WouldBlock;
    const count = @min(room, bytes.len);
    const entry = try self.heldStream(h);
    entry.send.write(bytes[0..count]) catch unreachable;
    return count;
}

/// Borrow the longest contiguous writable byte slice directly in a held
/// stream's send ring (up to the ring wrap boundary). Returns
/// `error.WouldBlock` when the send ring is full. Call `commitStream` after
/// writing up to the returned slice's length into it.
pub fn writableStream(self: *Driver, h: Held) StreamWriteError![]u8 {
    const room = try self.streamSendRoom(h);
    if (room == 0) return error.WouldBlock;
    const entry = try self.heldStream(h);
    const slice = entry.send.writableContiguous() catch unreachable;
    assert(slice.len > 0);
    return slice;
}

/// Publish `n` bytes previously written into the slice returned by
/// `writableStream`, making them eligible for packetization.
pub fn commitStream(self: *Driver, h: Held, n: usize) StreamWriteError!void {
    const room = try self.streamSendRoom(h);
    if (n == 0) return;
    assert(n <= room);
    const entry = try self.heldStream(h);
    entry.send.commitWrite(n) catch unreachable;
}

/// Free send-ring bytes available on a held stream.
pub fn streamSendRoom(
    self: *Driver,
    h: Held,
) (Failure || error{ StreamClosed, StreamReset, WrongDirection })!usize {
    const entry = try self.heldStream(h);
    try self.alive();
    if (!entry.canSend()) return error.WrongDirection;
    const send = &entry.send;
    if (send.stop_sending_code != null) return error.StreamReset;
    if (send.reset_code != null or send.final_size != null) return error.StreamClosed;
    assert(send.acked <= send.written);
    assert(send.written - send.acked <= send.buffer.len);
    return send.buffer.len - @as(usize, @intCast(send.written - send.acked));
}

/// Errors returned when replacing a live stream's send or receive ring buffer.
pub const StreamResizeError = error{ StreamClosed, WrongDirection, NoSpace };

/// Replace a held stream's backing send ring with `new_buf`, re-indexing all
/// unacknowledged bytes and returning the previous buffer. Updates the slot's
/// `send_buffer` so `Pool.destroy` returns the current buffer on reclaim.
/// Caller must ensure no slice borrowed via `writableStream` is in flight.
pub fn resizeSendStream(self: *Driver, h: Held, new_buf: []u8) StreamResizeError![]u8 {
    const entry = try self.heldStream(h);
    if (!entry.canSend()) return error.WrongDirection;
    assert(!slicesOverlap(new_buf, entry.recv_buffer));
    const old = try entry.send.resize(new_buf);
    entry.send_buffer = new_buf;
    return old;
}

/// Replace a held stream's backing receive ring with `new_buf`, re-indexing
/// unread contiguous and out-of-order bytes, updating `max_window = new_buf.len`,
/// and returning the previous buffer. Updates the slot's `recv_buffer` so
/// `Pool.destroy` returns the current buffer on reclaim. Caller must ensure no
/// slice borrowed via `peekStream` is in flight.
pub fn resizeRecvStream(self: *Driver, h: Held, new_buf: []u8) StreamResizeError![]u8 {
    const entry = try self.heldStream(h);
    if (!entry.canRecv()) return error.WrongDirection;
    assert(!slicesOverlap(new_buf, entry.send_buffer));
    const old = try entry.recv.resize(new_buf);
    entry.recv_buffer = new_buf;
    return old;
}

/// Whether a held stream's receive autotuning wants a larger ring buffer than
/// its current ceiling (`recv.max_window`).
pub fn streamRecvAtCeiling(
    self: *Driver,
    h: Held,
) error{ StreamClosed, WrongDirection }!bool {
    const entry = try self.heldStream(h);
    if (!entry.canRecv()) return error.WrongDirection;
    return entry.recv.isAtWindowCeiling(self.received_at, self.recovery.shared.rtt.smoothed);
}

/// Current backing send-ring capacity in bytes for a held stream.
pub fn streamSendCap(self: *Driver, h: Held) error{ StreamClosed, WrongDirection }!usize {
    const entry = try self.heldStream(h);
    if (!entry.canSend()) return error.WrongDirection;
    return entry.send.buffer.len;
}

/// Current backing receive-ring capacity in bytes for a held stream.
pub fn streamRecvCap(self: *Driver, h: Held) error{ StreamClosed, WrongDirection }!usize {
    const entry = try self.heldStream(h);
    if (!entry.canRecv()) return error.WrongDirection;
    return entry.recv.buffer.len;
}

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return a_start < b_start + b.len and b_start < a_start + a.len;
}

/// Queue a FIN on the send half of a held stream.
pub fn finishSending(self: *Driver, h: Held) (Failure || error{StreamClosed})!void {
    _ = try self.heldStream(h);
    try self.alive();
    self.finishSendingIndex(h.index);
}

pub fn finishSendingIndex(self: *Driver, index: u16) void {
    const entry = &self.conn.streams[index];
    if (!entry.canSend()) return;
    if (entry.send.final_size != null or entry.send.reset_code != null) return;
    entry.send.finish() catch unreachable;
}

/// Queue a `RESET_STREAM` with `code` on a held stream.
pub fn resetSending(self: *Driver, h: Held, code: u64) (Failure || error{StreamClosed})!void {
    _ = try self.heldStream(h);
    try self.alive();
    self.resetSendingIndex(h.index, code);
}

pub fn resetSendingIndex(self: *Driver, index: u16, code: u64) void {
    const entry = &self.conn.streams[index];
    if (!entry.canSend()) return;
    entry.send.reset(code) catch return;
    self.setOweReset(index);
}

/// Queue a `STOP_SENDING` with `code` on a held stream.
pub fn stopReceiving(self: *Driver, h: Held, code: u64) (Failure || error{StreamClosed})!void {
    _ = try self.heldStream(h);
    try self.alive();
    self.stopReceivingIndex(h.index, code);
}

pub fn stopReceivingIndex(self: *Driver, index: u16, code: u64) void {
    const entry = &self.conn.streams[index];
    if (!entry.canRecv()) return;
    if (entry.recv.onStopSending(code) == null) return;
    self.setOweStop(index);
}

/// Release a held stream slot so it can be reclaimed once both halves terminate.
pub fn releaseStream(self: *Driver, h: Held) void {
    if (self.storage.slots[h.index].generation != h.generation) return;
    self.releaseIndex(h.index);
}

pub fn releaseIndex(self: *Driver, index: u16) void {
    const slot = &self.storage.slots[index];
    assert(slot.handle == .held);
    slot.handle = .released;
    self.released_streams += 1;
    slot.generation +%= 1;
    self.reclaim(index);
}

/// Give buffers to the lowest `count` free stream entries when using a `Pool`.
pub fn arm(self: *Driver, count: usize) error{OutOfMemory}!void {
    const pool = self.pool orelse return;
    const entries = self.storage.streams;
    var cut: usize = 0;
    var free: usize = 0;
    while (free < count) : (cut += 1) {
        assert(cut < entries.len);
        free += @intFromBool(!entries[cut].isOpen());
    }
    var hole: usize = 0;
    for (entries[cut..]) |*donor| {
        if (donor.isOpen() or donor.send_buffer.len == 0) continue;
        const buffers = disarm(donor);
        if (nextBare(entries[0..cut], hole)) |index| {
            place(&entries[index], buffers);
            hole = index + 1;
        } else {
            pool.destroy(pool.context, buffers);
        }
    }
    while (nextBare(entries[0..cut], hole)) |index| : (hole = index + 1) {
        place(&entries[index], try pool.create(pool.context));
    }
}

// -- Internal protocol mechanics -------------------------------------------

fn emitPendingClose(self: *Driver, now: Duration, out: []u8, scratch: *Scratch) ?Transmit {
    const args = self.pending_close orelse {
        self.phase = .closed;
        self.events.push(.closed);
        return null;
    };
    self.pending_close = null;
    const sealed = self.conn.close(
        .{
            .error_code = args.error_code,
            .application = args.application,
            .frame_type = 0,
            .reason = "",
        },
        scratch.scratch,
        out,
        self.payloadCap(),
        now,
    ) catch null;
    self.phase = .closed;
    self.events.push(.closed);
    if (sealed) |length| return .{ .len = length, .dest = self.peer };
    return null;
}

const PacerGate = enum { unchecked, ready, blocked };

fn pollOnePacket(self: *Driver, now: Duration, out: []u8, scratch: *Scratch) Failure!?u32 {
    const cc_cap = self.congestionPayloadCap();
    var pacer_state: PacerGate = if (cc_cap > 0) .unchecked else .blocked;

    // 1. Queued crypto replay (Retry, loss, or PTO in Initial/Handshake space).
    if (self.pending_replay) |*replay| {
        if (replay.bypass_congestion or self.checkPacerReady(&pacer_state, now)) {
            if (try self.pollReplayChunk(replay, now, out, scratch)) |len| return len;
        }
    }

    // 2. Queued PTO probes (RFC 9002 §6.2.4 / §7.1 / §7.7: exempt from cwnd and pacing).
    if (self.pending_probe) |*probe_state| {
        if (try self.pollProbePacket(probe_state, now, out, scratch)) |len| return len;
    }

    // 3. Handshake CRYPTO bytes (congestion-controlled and paced).
    if ((!self.conn.handshake_done or self.conn.initial != null or self.conn.handshake != null) and
        self.checkPacerReady(&pacer_state, now))
    {
        const prev_init = self.spaceInFlightBytes(.initial);
        const prev_hs = self.spaceInFlightBytes(.handshake);
        const hs_out = out[0..@min(out.len, Defaults.standard_datagram)];
        const hs_cap = @min(cc_cap, capFor(null, hs_out.len));
        const sent = try self.conn.writeHandshake(scratch.scratch, hs_out, hs_cap, now);
        // RFC 9002 §6.4: sending the first Handshake packet discards Initial keys.
        if (prev_init > 0 and self.conn.initial == null) {
            self.congestion.bytes_in_flight -|= prev_init;
        }
        if (prev_hs > 0 and self.conn.handshake == null) {
            self.congestion.bytes_in_flight -|= prev_hs;
        }
        if (sent) |len| {
            self.notePacedSend(now, len);
            self.noteEstablished();
            return len;
        }
    }
    self.noteEstablished();

    // 4. Server HANDSHAKE_DONE confirmation (congestion-controlled and paced).
    if (self.conn.role == .server and
        (!self.conn.confirmation_sent or self.conn.confirmation == .lost) and
        self.checkPacerReady(&pacer_state, now))
    {
        if (self.sentHasRoom(.app)) {
            if (try self.conn.writeConfirmation(out, cc_cap, now)) |len| {
                self.notePacedSend(now, len);
                return len;
            }
        }
    }

    // 5. 1-RTT control, flow control, stream data, and keepalive PING (congestion-controlled and paced).
    if (cc_cap > 0 and self.conn.app != null and pacer_state != .blocked) {
        if ((self.owe_local_cids > 0 or self.owe_control > 0) and
            self.checkPacerReady(&pacer_state, now))
        {
            if (try self.pollControl(now, out, cc_cap, scratch)) |len| {
                self.keepalive_owed = false;
                self.keepalive_sent_at = now;
                return len;
            }
        }
        if (self.sentHasRoom(.app) and self.conn.flowControlOwed(scratch.control, now).len > 0 and
            self.checkPacerReady(&pacer_state, now))
        {
            if (try self.conn.writeFlowControl(
                scratch.control,
                scratch.scratch,
                out,
                cc_cap,
                now,
            )) |len| {
                self.notePacedSend(now, len);
                self.keepalive_owed = false;
                self.keepalive_sent_at = now;
                return len;
            }
        }
        const stream_cap = self.streamPayloadCap();
        if (stream_cap > 0 and self.hasStreamOffer(out.len) and
            self.checkPacerReady(&pacer_state, now))
        {
            if (try self.pollStreamPacket(now, out, stream_cap, scratch)) |len| {
                self.keepalive_owed = false;
                self.keepalive_sent_at = now;
                return len;
            }
        }
        if (self.keepalive_owed and self.sentHasRoom(.app) and cc_cap >= 1 and
            self.checkPacerReady(&pacer_state, now))
        {
            const len = try self.conn.writeFrames(.app, &.{0x01}, out, .data(now));
            self.notePacedSend(now, len);
            self.keepalive_owed = false;
            self.keepalive_sent_at = now;
            return len;
        }
    }

    // 6. Standalone ACKs (RFC 9002 §7 / §7.7: not congestion-controlled, not paced).
    var owed: [3]Conn.SpaceId = undefined;
    for (self.conn.acksOwed(&owed)) |id| {
        if (id == .app and !self.appAckDue(now)) continue;
        if (try self.conn.writeAck(id, out, self.payloadCap(), now)) |len| return len;
    }
    return null;
}

fn checkPacerReady(
    self: *const Driver,
    state: *PacerGate,
    now: Duration,
) bool {
    switch (state.*) {
        .ready => return true,
        .blocked => return false,
        .unchecked => {
            const ok = self.pacer.nextSendAtWithGain(
                now,
                self.congestion.window,
                self.smoothedRtt(),
                self.congestion.inSlowStart(),
            ) == null;
            state.* = if (ok) .ready else .blocked;
            return ok;
        },
    }
}

/// Whether any stream has something to send, looking from the round-robin
/// cursor so a busy connection answers at the first stream it asks.
fn hasStreamOffer(self: *const Driver, out_len: usize) bool {
    if (!self.sentHasRoom(.app)) return false;
    const active = self.conn.stream_table.iterator();
    if (active.len == 0) return false;
    const start = self.send_rr_cursor % active.len;
    for (0..active.len) |step| {
        const slot = &active[(start + step) % active.len];
        const send = slot.send orelse continue;
        if (send.sent == send.written and send.lost_len == 0 and
            !send.fin_lost and send.final_size == null) continue;
        const seg = send.peekSegment(@intCast(out_len)) orelse continue;
        if (seg.retransmit or seg.data.len == 0 or self.conn.sendCreditFor(slot.id) > 0) return true;
    }
    return false;
}

fn notePacedSend(self: *Driver, now: Duration, length: u32) void {
    self.congestion.onPacketSentAt(length, true, now);
    self.pacer.onPacketSentWithGain(
        now,
        length,
        self.congestion.window,
        self.smoothedRtt(),
        self.congestion.inSlowStart(),
    );
}

fn smoothedRtt(self: *const Driver) Duration {
    return self.recovery.shared.rtt.smoothed;
}

fn pollReplayChunk(
    self: *Driver,
    replay: *PendingReplay,
    now: Duration,
    out: []u8,
    scratch: *Scratch,
) Failure!?u32 {
    const id = replay.space;
    const bytes = self.conn.replayCrypto(id);
    if (replay.offset >= bytes.len or !self.sentHasRoom(id)) {
        if (replay.offset >= bytes.len) self.pending_replay = null;
        return null;
    }
    const cap = if (replay.bypass_congestion) self.payloadCap() else self.congestionPayloadCap();
    const packet_room: usize = self.conn.payloadRoom(id, out);
    const bound = @min(@as(usize, cap), @min(scratch.scratch.len, packet_room));
    const room = bound -| max_crypto_frame_overhead;
    if (room == 0) return null;
    const chunk = @min(room, bytes.len - replay.offset);
    var writer: Writer = .init(scratch.scratch);
    try frame.write(&writer, .{ .crypto = .{
        .offset = replay.offset,
        .data = bytes[replay.offset..][0..chunk],
    } });
    const payload = self.padded(id, &writer, scratch.scratch, out, bound) orelse return null;
    const length = try self.conn.writeFrames(id, payload, out, .data(now));
    if (replay.bypass_congestion) {
        self.congestion.onPacketSentAt(length, true, now);
    } else {
        self.notePacedSend(now, length);
    }
    replay.offset += chunk;
    replay.bypass_congestion = false;
    if (replay.offset >= bytes.len) self.pending_replay = null;
    return length;
}

fn pollProbePacket(
    self: *Driver,
    probe_state: *PendingProbe,
    now: Duration,
    out: []u8,
    scratch: *Scratch,
) Failure!?u32 {
    const id = probe_state.space;
    if (id != .app and self.conn.replayCrypto(id).len > 0) {
        self.pending_probe = null;
        self.pending_replay = .{ .space = id, .offset = 0, .bypass_congestion = true };
        return if (self.pending_replay) |*replay|
            try self.pollReplayChunk(replay, now, out, scratch)
        else
            null;
    }
    const has_space = switch (id) {
        .initial => self.conn.initial != null,
        .handshake => self.conn.handshake != null,
        .app => self.conn.app != null,
    };
    if (probe_state.remaining == 0 or !has_space) {
        self.pending_probe = null;
        return null;
    }
    if (!self.sentHasRoom(id)) return null;
    // RFC 9002 §6.2.4: on 1-RTT PTO expiration, prefer sending new/lost STREAM
    // data or retransmitting oldest unacknowledged STREAM data directly so a
    // tail loss recovers in one PTO without an extra PING round trip.
    if (id == .app) {
        if (try self.pollAppStreamProbe(now, out, scratch)) |length| {
            self.congestion.onPacketSentAt(length, true, now);
            probe_state.remaining -= 1;
            if (probe_state.remaining == 0) self.pending_probe = null;
            return length;
        }
    }
    var writer: Writer = .init(scratch.scratch);
    try frame.write(&writer, .ping);
    const payload = self.padded(id, &writer, scratch.scratch, out, self.ptoPayloadCap(id)) orelse return null;
    const length = try self.conn.writeFrames(id, payload, out, .data(now));
    self.congestion.onPacketSentAt(length, true, now);
    probe_state.remaining -= 1;
    if (probe_state.remaining == 0) self.pending_probe = null;
    return length;
}

fn pollAppStreamProbe(
    self: *Driver,
    now: Duration,
    out: []u8,
    scratch: *Scratch,
) Failure!?u32 {
    const cap = self.ptoPayloadCap(.app);
    if (cap == 0) return null;
    // 1. Prefer unsent or already-declared-lost STREAM data (bypassing cwnd/pacer),
    //    skipping new-data offers that are blocked on zero connection credit.
    var count: usize = 0;
    for (self.conn.stream_table.iterator()) |slot| {
        const send = slot.send orelse continue;
        const seg = send.peekSegment(@intCast(out.len)) orelse continue;
        if (!seg.retransmit and seg.data.len > 0 and self.conn.sendCreditFor(slot.id) == 0) continue;
        if (count >= scratch.offers.len) break;
        scratch.offers[count] = .{ .stream_id = slot.id, .length = @intCast(out.len) };
        count += 1;
    }
    if (count > 0) {
        const pkt = self.conn.writeStreams(.{
            .offers = scratch.offers[0..count],
            .frames = scratch.scratch,
            .out = out,
            .written = scratch.written,
            .max_payload = cap,
            .now = now,
        }) catch |err| switch (err) {
            error.NoSpace => null,
            else => return err,
        };
        if (pkt) |sent| return sent.length;
    }
    // 2. Otherwise retransmit oldest unacknowledged in-flight STREAM bytes.
    return self.conn.writeStreamProbe(scratch.scratch, out, cap, now) catch |err| switch (err) {
        error.NoSpace => null,
        else => return err,
    };
}

fn syncOwnParameters(self: *Driver) void {
    if (self.own_parameters_revision == self.conn.own_parameters_revision) return;
    self.own_parameters_revision = self.conn.own_parameters_revision;
    self.peer_backlog = self.conn.streams_advertised;
}

fn pollControl(
    self: *Driver,
    now: Duration,
    out: []u8,
    cap: u32,
    scratch: *Scratch,
) Failure!?u32 {
    if (self.owe_local_cids > 0) {
        for (&self.local_cids) |*cid| {
            if (!cid.active or !cid.owed) continue;
            if (!self.appHasRoom()) return null;
            const len = try self.sealOwed(.{ .new_connection_id = cid.sequence }, now, out, cap, scratch);
            if (len) |n| {
                cid.owed = false;
                self.owe_local_cids -= 1;
                return n;
            }
        }
    }
    if (self.owe_control == 0) return null;
    for (self.storage.slots, self.conn.streams, 0..) |*slot, *entry, index| {
        if (!entry.isOpen()) continue;
        if (slot.owe_reset) {
            if (!self.appHasRoom()) return null;
            const len = try self.sealOwed(.{ .reset_stream = idOf(entry) }, now, out, cap, scratch);
            if (len) |n| {
                self.clearOweReset(@intCast(index));
                return n;
            }
            if (!try self.needsOwed(.{ .reset_stream = idOf(entry) })) {
                self.clearOweReset(@intCast(index));
            }
        }
        if (slot.owe_stop) {
            if (!self.appHasRoom()) return null;
            const len = try self.sealOwed(.{ .stop_sending = idOf(entry) }, now, out, cap, scratch);
            if (len) |n| {
                self.clearOweStop(@intCast(index));
                return n;
            }
            if (!try self.needsOwed(.{ .stop_sending = idOf(entry) })) {
                self.clearOweStop(@intCast(index));
            }
        }
    }
    return null;
}

fn needsOwed(self: *Driver, owed: Entry) Failure!bool {
    return switch (owed) {
        .reset_stream => |id| blk: {
            const entry = self.conn.stream(id) orelse break :blk false;
            break :blk entry.canSend() and entry.send.reset_code != null;
        },
        .stop_sending => |id| blk: {
            const entry = self.conn.stream(id) orelse break :blk false;
            break :blk entry.canRecv() and entry.recv.stop_sending_code != null;
        },
        .new_connection_id => |seq| self.findLocalCid(seq) != null,
    };
}

fn sealOwed(
    self: *Driver,
    owed: Entry,
    now: Duration,
    out: []u8,
    cap: u32,
    scratch: *Scratch,
) Failure!?u32 {
    var writer: Writer = .init(scratch.scratch);
    if (!try self.rewrite(&writer, owed)) return null;
    if (writer.written().len > cap) return null;
    const number = self.conn.app.?.next_packet_number;
    const length = try self.conn.writeFrames(.app, writer.written(), out, .data(now));
    self.notePacedSend(now, length);
    self.claimRecord(number, owed);
    return length;
}

fn pollStreamPacket(
    self: *Driver,
    now: Duration,
    out: []u8,
    cap: u32,
    scratch: *Scratch,
) Failure!?u32 {
    if (!self.sentHasRoom(.app)) return null;
    // RFC 9000 §2.3 & §13.3 & RFC 9218:
    // - Skip new-data heads blocked on zero connection credit so retransmits
    //   and zero-length FINs behind them never wedge the connection.
    // - Schedule retransmissions ahead of new data.
    // - Within each class, pick the highest-priority tier (lowest `priority`,
    //   and within the same priority, interactive streams with
    //   `written - acked <= effective_max_datagram` ahead of bulk streams),
    //   with lightweight aging (`interactive_aging_limit`) so saturated
    //   interactive traffic cannot 100% starve waiting bulk streams.
    const active = self.conn.stream_table.iterator();
    if (active.len == 0) return null;
    const wanted = @min(scratch.offers.len, Conn.stream_frames_per_packet * 2);
    const start = self.send_rr_cursor % active.len;
    const aged_out = self.interactive_streak >= interactive_aging_limit;
    var best_rank: u16 = math.maxInt(u16);
    var bulk_waiting_at_best_prio = false;
    var best_is_interactive = false;
    var count: usize = 0;

    if (active.len == 1) {
        const slot = &active[0];
        const send = slot.send orelse return null;
        const seg = send.peekSegment(@intCast(out.len)) orelse return null;
        if (!seg.retransmit and seg.data.len > 0 and self.conn.sendCreditFor(slot.id) == 0) return null;
        scratch.offers[0] = .{ .stream_id = slot.id, .length = @intCast(out.len) };
        count = 1;
    } else {
        for (0..active.len) |step| {
            const slot = &active[(start + step) % active.len];
            const send = slot.send orelse continue;
            if (send.sent == send.written and send.lost_len == 0 and
                !send.fin_lost and send.final_size == null) continue;
            const seg = send.peekSegment(@intCast(out.len)) orelse continue;
            if (!seg.retransmit and seg.data.len > 0 and self.conn.sendCreditFor(slot.id) == 0) continue;

            const entry: *const Conn.Stream = @fieldParentPtr("send", send);
            const idx = self.indexOf(entry);
            const prio: u16 = self.storage.slots[idx].priority;
            const is_new: u16 = @intFromBool(!seg.retransmit);
            const raw_bulk = send.written - send.acked > self.effective_max_datagram;
            const is_bulk: u16 = if (aged_out) 0 else @intFromBool(raw_bulk);
            const rank: u16 = (is_new << 4) | (prio << 1) | is_bulk;

            if (rank < best_rank) {
                const same_tier_bulk = !raw_bulk and best_rank == (rank | 1);
                best_rank = rank;
                best_is_interactive = !raw_bulk;
                bulk_waiting_at_best_prio = same_tier_bulk;
                count = 0;
            } else if (rank > best_rank) {
                if (raw_bulk and best_is_interactive and rank == (best_rank | 1)) {
                    bulk_waiting_at_best_prio = true;
                }
                continue;
            }
            if (count < wanted) {
                scratch.offers[count] = .{ .stream_id = slot.id, .length = @intCast(out.len) };
                count += 1;
            }
        }
    }
    if (count == 0) return null;
    const pkt = (try self.conn.writeStreams(.{
        .offers = scratch.offers[0..count],
        .frames = scratch.scratch,
        .out = out,
        .written = scratch.written,
        .max_payload = cap,
        .now = now,
    })) orelse return null;
    self.notePacedSend(now, pkt.length);

    if (aged_out or !best_is_interactive) {
        self.interactive_streak = 0;
    } else if (bulk_waiting_at_best_prio) {
        self.interactive_streak +|= 1;
    }

    // Resume just past the last stream the packet touched. Frames are written
    // in offer order, so that is the last frame's stream.
    assert(pkt.frames.len > 0);
    const last = self.conn.stream_table.get(pkt.frames[pkt.frames.len - 1].stream_id).?;
    const last_index = (@intFromPtr(last) - @intFromPtr(active.ptr)) / @sizeOf(StreamTable.Slot);
    self.send_rr_cursor = last_index + 1;
    return pkt.length;
}

fn onSetupResponse(self: *Driver, data: []u8) Failure!void {
    switch (setupResponse(data) orelse return) {
        .version_negotiation => |*response| switch (try self.conn.onVersionNegotiation(response)) {
            .ignore => return,
            .abandon, .negotiate => return error.VersionNegotiation,
        },
        .retry => |*retry| {
            const prev_init = self.spaceInFlightBytes(.initial);
            const outcome = self.conn.onRetry(retry, data) catch |err| switch (err) {
                error.IntegrityCheckFailed, error.EmptyToken, error.NoSpace => return,
                else => return err,
            };
            switch (outcome) {
                .ignored => return,
                .accepted => {
                    // RFC 9002 §6.4 / RFC 9000 §17.2.5.3: Retry discards the
                    // prior Initial space's sent packets without loss events.
                    self.congestion.bytes_in_flight -|= prev_init;
                    self.queueReplay(.initial);
                },
            }
        },
    }
}

pub const SetupResponse = union(enum) {
    version_negotiation: packet.VersionNegotiation,
    retry: packet.Retry,
};

pub fn setupResponse(data: []const u8) ?SetupResponse {
    const invariant = packet.parseInvariant(data) catch return null;
    if (invariant.version == .negotiation) {
        return .{ .version_negotiation = packet.parseVersionNegotiation(invariant) catch return null };
    }
    const kind = packet.kindFromWire(invariant.version, @intCast((invariant.first >> 4) & 0x03));
    if (kind != .retry) return null;
    return .{ .retry = packet.parseRetry(invariant) catch return null };
}

fn onPacket(
    self: *Driver,
    opened: Conn.Opened,
    source: ?Address,
    datagram_len: usize,
    now: Duration,
    scratch: *Scratch,
) Failure!void {
    var is_highest_app_pn = false;
    if (opened.space == .app) {
        const pn = opened.packet_number;
        const forward_gap = if (self.app_last_pn) |last| pn > last + 1 else false;
        is_highest_app_pn = self.app_last_pn == null or pn > self.app_last_pn.?;
        if (is_highest_app_pn) {
            self.app_last_pn = pn;
        }
        if (opened.ack_eliciting) {
            self.app_ack_eliciting +|= 1;
            const burst_gap = @max(self.max_ack_delay *| 2, Recovery.ms(10));
            if (self.app_prev_rx_at > 0 and now -| self.app_prev_rx_at <= burst_gap) {
                self.app_bulk_rx +|= 1;
            } else {
                self.app_bulk_rx = 1;
            }
            self.app_prev_rx_at = now;
            // Send an immediate ACK on an isolated forward gap (single loss or
            // PTO probe), but during sustained multi-gap reordering fall back
            // to `effectiveAckThreshold` to avoid an ACK-per-packet storm.
            if (forward_gap and self.conn.app != null and self.conn.app.?.range_count <= 2) {
                self.app_ack_immediate = true;
            }
            if (self.app_ack_deadline == null) {
                self.app_ack_deadline = now +| self.max_ack_delay;
            }
        }
    }
    try self.onAcked(opened.space, now, scratch.events.ackedPackets());
    self.onLost(opened.space, now, scratch.events);
    for (scratch.events.spuriousLosses()) |sp| {
        _ = self.congestion.onSpuriousLossEpisode(sp.episode_id, sp.time_sent, sp.count);
    }
    for (opened.streams) |event| self.onStreamEvent(event);
    for (opened.frames) |value| switch (value) {
        .connection_close => |close_value| {
            self.peer_close = .{
                .error_code = close_value.error_code,
                .application = close_value.application,
                .frame_type = close_value.frame_type,
            };
            return self.fail(error.ConnectionClosed);
        },
        .path_challenge => |data| {
            // RFC 9000 §8.2.2: echo PATH_CHALLENGE on the path it arrived from.
            self.pending_path_response = .{ .data = data, .dest = source orelse self.peer };
        },
        .path_response => |data| {
            // RFC 9000 §8.2.3: matching PATH_RESPONSE validates the peer path
            // and lifts the 3x anti-amplification limit.
            if (self.path_validation) |pv| {
                const from_match = source == null or source.?.eql(pv.peer);
                if (from_match and mem.eql(u8, &pv.token, &data)) {
                    self.path_validation = null;
                }
            }
        },
        .retire_connection_id => |seq| self.onLocalCidRetired(seq),
        else => {},
    };
    if (self.phase == .established) self.replenishLocalCids();

    // RFC 9000 §9.3: passive migration / NAT rebinding on a confirmed server.
    // Only a non-probing 1-RTT packet with the highest packet number seen so
    // far switches the active peer address, preventing reordered packets from
    // an old port from bouncing the path back.
    if (self.conn.role == .server and
        opened.space == .app and
        self.conn.handshakeConfirmed() and
        opened.non_probing and
        is_highest_app_pn)
    {
        if (source) |from| {
            if (!from.eql(self.peer)) {
                self.onPeerAddressChange(from, opened.packet_number, datagram_len, now);
            }
        }
    }
}

fn onPeerAddressChange(
    self: *Driver,
    new_peer: Address,
    packet_number: u64,
    datagram_len: usize,
    now: Duration,
) void {
    const prev_validated = if (self.path_validation) |pv| pv.previous_peer else self.peer;
    const same_ip = self.peer.sameIp(new_peer);
    self.peer = new_peer;

    // RFC 9000 §9.3.3 & §14.3 / RFC 8899 §5.2: retain cwnd/RTT on NAT port
    // rebinding (same IP); reset congestion state when the IP changes; and
    // reset DPLPMTUD to base MTU on any new path so a validated jumbo MTU from
    // the old path is never carried blindly onto an unvalidated path.
    if (self.pmtud.enabled) {
        const base = @min(self.storage.max_datagram, Defaults.standard_datagram);
        if (self.effective_max_datagram > base) {
            self.revertPathMtu(base, now);
        }
        self.pmtud.step = 0;
        self.pmtud.attempts = 0;
        self.pmtud.probe_pn = null;
        self.pmtud.probe_deadline = null;
        self.pmtud.resetEvidence();
        self.pmtud.raise_at = null;
        self.pmtud.done = self.pmtud.max_size <= self.effective_max_datagram;
    }
    if (!same_ip) {
        self.congestion = .initWith(self.effective_max_datagram, self.congestion.algorithm);
        self.pacer = .init(self.effective_max_datagram);
    }

    // Returning to the already-validated previous peer completes validation.
    if (new_peer.eql(prev_validated)) {
        self.path_validation = null;
        return;
    }

    const pto = self.pathProbeInterval();
    self.path_validation = .{
        .peer = new_peer,
        .previous_peer = prev_validated,
        .token = self.generateChallengeToken(new_peer, packet_number, now),
        .retry_at = now +| pto,
        .abandon_at = now +| (3 *| pto),
        .challenge_owed = true,
        .bytes_received = datagram_len,
        .bytes_sent = 0,
    };
}

fn pathProbeInterval(self: *const Driver) Duration {
    return @max(self.recovery.shared.rtt.ptoBase(), Recovery.ms(25));
}

fn generateChallengeToken(
    self: *Driver,
    peer_addr: Address,
    packet_number: u64,
    now: Duration,
) [8]u8 {
    self.path_challenge_seq +%= 1;
    const key: [16]u8 = self.conn.app_keys.receive_secret[0..16].*;
    var mac: std.crypto.auth.siphash.SipHash64(2, 4) = .init(&key);
    mac.update(self.conn.source_connection_id);
    mac.update(&peer_addr.ip);
    mac.update(&mem.toBytes(peer_addr.port));
    mac.update(&mem.toBytes(packet_number));
    mac.update(&mem.toBytes(now));
    mac.update(&mem.toBytes(self.path_challenge_seq));
    var token: [8]u8 = undefined;
    mac.final(&token);
    return token;
}

fn shortHeaderOverhead(self: *const Driver) u32 {
    return 1 + @as(u32, @intCast(self.conn.destination_connection_id.len)) +
        @as(u32, self.conn.packet_number_len) + protection.tag_length;
}

fn pathFrameCap(self: *const Driver, budget: ?u64) u32 {
    const overhead: u64 = self.shortHeaderOverhead();
    const packet_room: u64 = @as(u64, self.effective_max_datagram) -| overhead;
    const limit = if (budget) |remaining| @min(remaining -| overhead, packet_room) else packet_room;
    return @intCast(@min(limit, math.maxInt(u32)));
}

fn pollPathPacket(
    self: *Driver,
    now: Duration,
    out: []u8,
    scratch: *Scratch,
) Failure!?Transmit {
    if (self.conn.app == null or !self.sentHasRoom(.app)) return null;

    if (self.pending_path_response) |pr| {
        const budget: ?u64 = if (self.path_validation) |pv|
            if (pr.dest.eql(pv.peer)) pv.bytes_received *| 3 -| pv.bytes_sent else null
        else
            self.conn.amplificationBudget();
        const cap = self.pathFrameCap(budget);
        if (cap >= path_frame_len) {
            const len = try self.sealPathFrame(.{ .path_response = pr.data }, cap, now, out, scratch);
            self.pending_path_response = null;
            return .{ .len = len, .dest = pr.dest };
        }
    }

    if (self.path_validation) |*pv| {
        if (pv.challenge_owed) {
            const budget = pv.bytes_received *| 3 -| pv.bytes_sent;
            const cap = self.pathFrameCap(budget);
            if (cap >= path_frame_len) {
                const len = try self.sealPathFrame(.{ .path_challenge = pv.token }, cap, now, out, scratch);
                pv.challenge_owed = false;
                return .{ .len = len, .dest = pv.peer };
            }
        }
    }

    return null;
}

fn sealPathFrame(
    self: *Driver,
    path_frame: frame.Frame,
    cap: u32,
    now: Duration,
    out: []u8,
    scratch: *Scratch,
) Failure!u32 {
    var writer: Writer = .init(scratch.scratch);
    try frame.write(&writer, path_frame);

    // RFC 9000 §8.2.1 & §8.2.2: expand PATH_CHALLENGE and PATH_RESPONSE
    // datagrams to at least 1,200 bytes unless bounded by anti-amplification
    // or datagram capacity.
    const min_payload: u32 = Conn.min_initial_datagram -| self.shortHeaderOverhead();
    const target = @min(min_payload, @min(cap, @as(u32, @intCast(scratch.scratch.len))));
    if (writer.pos < target) {
        @memset(scratch.scratch[writer.pos..target], 0);
        writer.pos = target;
    }

    const length = try self.conn.writeFrames(.app, writer.written(), out, .data(now));
    self.congestion.onPacketSentAt(length, true, now);
    return length;
}

fn onAcked(
    self: *Driver,
    id: Conn.SpaceId,
    now: Duration,
    packets: []const Recovery.SentPacket,
) Failure!void {
    const rtt = self.smoothedRtt();
    for (packets) |pkt| {
        self.congestion.onPacketAckedWithTime(pkt.sent_bytes, pkt.in_flight, pkt.time_sent, now, rtt);
    }
    if (id != .app) return;
    if (packets.len > 0) {
        var max_acked_bytes: u32 = 0;
        var probe_acked = false;
        for (packets) |pkt| {
            if (pkt.sent_bytes > max_acked_bytes) max_acked_bytes = pkt.sent_bytes;
            if (self.pmtud.probe_pn) |probe_pn| {
                if (pkt.packet_number == probe_pn) probe_acked = true;
            }
        }
        self.notePmtudAcked(packets);
        // Promote on ACK of any packet larger than `effective_max_datagram`
        // (including an earlier probe acknowledged after a retry went out).
        if (self.pmtud.enabled and
            max_acked_bytes > self.effective_max_datagram and
            max_acked_bytes <= self.pmtud.max_size)
        {
            self.effective_max_datagram = max_acked_bytes;
            self.congestion.setMaxDatagramSize(max_acked_bytes);
            self.pacer.setMaxDatagramSize(max_acked_bytes);
            self.pmtud.probe_pn = null;
            self.pmtud.probe_deadline = null;
            self.pmtud.attempts = 0;
            self.pmtud.raise_at = null;
            while (self.pmtud.step < pmtud_steps.len and
                @min(pmtud_steps[self.pmtud.step], self.pmtud.max_size) <= self.effective_max_datagram)
            {
                self.pmtud.step += 1;
            }
            if (self.effective_max_datagram >= self.pmtud.max_size) {
                self.pmtud.done = true;
            }
        } else if (probe_acked) {
            self.pmtud.probe_pn = null;
            self.pmtud.probe_deadline = null;
            self.pmtud.attempts = 0;
        }
    }
    if (self.active_records > 0) {
        for (packets) |pkt| {
            const index = self.findRecord(pkt.packet_number) orelse continue;
            switch (self.storage.records[index].entry.?) {
                .reset_stream => |id_reset| reset_blk: {
                    const stream = self.conn.stream(id_reset) orelse break :reset_blk;
                    if (!stream.canSend() or stream.send.state != .reset_sent) break :reset_blk;
                    stream.send.onResetAcked() catch unreachable;
                },
                .stop_sending, .new_connection_id => {},
            }
            self.storage.records[index] = Record.empty;
            self.active_records -= 1;
        }
    }
    if (packets.len > 0) {
        self.events.push(.{ .stream_writable = 0 });
    }
}

fn onLost(self: *Driver, id: Conn.SpaceId, now: Duration, events: *const Recovery.Events) void {
    const packets = events.lostPackets();
    if (packets.len == 0) return;
    var lost_bytes: u32 = 0;
    var lost_count: u32 = 0;
    for (packets) |pkt| {
        if (pkt.in_flight) {
            lost_bytes += pkt.sent_bytes;
            if (pkt.ack_eliciting) lost_count += 1;
        }
    }
    if (lost_bytes > 0) {
        const loss = self.congestion.onPacketsLostCounted(
            lost_bytes,
            @max(lost_count, 1),
            events.largest_lost_sent_time,
            now,
            events.persistent_congestion,
        );
        self.recovery.shared.tagLostEpisode(loss.episode_id);
    }
    if (id != .app) {
        self.queueReplay(id);
        return;
    }
    if (self.pmtud.probe_pn) |probe_pn| {
        for (packets) |pkt| {
            if (pkt.packet_number == probe_pn) {
                self.pmtud.probe_pn = null;
                self.pmtud.probe_deadline = null;
                if (self.pmtud.attempts >= pmtud_max_probes) {
                    self.finishPmtudProbing(now);
                }
                break;
            }
        }
    }
    self.onPmtudLost(now, packets);
    for (packets) |pkt| {
        const index = self.findRecord(pkt.packet_number) orelse continue;
        const entry = self.storage.records[index].entry.?;
        self.storage.records[index] = Record.empty;
        self.active_records -= 1;
        self.reowe(entry);
    }
}

fn notePmtudAcked(self: *Driver, packets: []const Recovery.SentPacket) void {
    if (!self.pmtud.enabled) return;
    var saw_oversized = false;
    for (packets) |pkt| {
        if (pkt.sent_bytes <= Defaults.standard_datagram) continue;
        saw_oversized = true;
        const evidence: PmtudEvidence = .init(pkt);
        self.pmtud.noteAcked(evidence);
        self.pmtud.coverLosses(evidence);
    }
    if (!saw_oversized) return;
    if (self.pmtud.lost_oversized_len == 0 and self.pmtud.evicted_loss_bytes_max == 0) {
        self.pmtud.clearOversizedLosses();
    }
}

fn onPmtudLost(self: *Driver, now: Duration, packets: []const Recovery.SentPacket) void {
    if (!self.pmtud.enabled or self.effective_max_datagram <= Defaults.standard_datagram) return;
    var saw_new_epoch = false;
    for (packets) |pkt| {
        if (!pkt.in_flight or pkt.sent_bytes <= Defaults.standard_datagram) continue;
        const evidence: PmtudEvidence = .init(pkt);
        if (self.pmtud.covers(evidence, evidence.sent_bytes)) continue;
        self.pmtud.noteLost(evidence);
        if (pkt.time_sent > self.pmtud.oversized_loss_epoch_end) saw_new_epoch = true;
    }
    if (!saw_new_epoch) return;

    self.pmtud.oversized_loss_epochs +|= 1;
    self.pmtud.oversized_loss_epoch_end = now;
    if (self.pmtud.oversized_loss_epochs < pmtud_blackhole_loss_epochs) return;
    const fallback = @min(self.storage.max_datagram, Defaults.standard_datagram);
    if (fallback < self.effective_max_datagram) self.revertPathMtu(fallback, now);
}

fn onStreamEvent(self: *Driver, event: Conn.StreamEvent) void {
    const entry = self.conn.stream(event.stream_id) orelse return;
    const index = self.indexOf(entry);
    if (event.reset_owed) |code| {
        self.setOweReset(index);
        self.events.push(.{ .stream_stopped = .{ .stream_id = event.stream_id, .error_code = code } });
    }
    if (event.reset) {
        assert(entry.canRecv());
        self.events.push(.{ .stream_reset = .{
            .stream_id = event.stream_id,
            .error_code = entry.recv.reset_code orelse unreachable,
            .final_size = entry.recv.final_size orelse unreachable,
        } });
    }
    if (event.readable or event.finished or event.reset) {
        self.events.push(.{ .stream_readable = event.stream_id });
    }
}

fn settle(self: *Driver, prev_streams: usize) void {
    const streams_changed = self.conn.stream_table.count() != prev_streams;
    if (streams_changed) {
        for (self.conn.stream_table.iterator()) |table_slot| {
            const entry = self.conn.stream(table_slot.id) orelse unreachable;
            const index = self.indexOf(entry);
            const slot = &self.storage.slots[index];
            if (slot.handle != .none) continue;
            if (stream_id.isLocal(table_slot.id, self.initiator())) continue;
            slot.handle = .pending;
            switch (stream_id.direction(table_slot.id)) {
                .bidi => self.peer_opened.bidi += 1,
                .uni => self.peer_opened.uni += 1,
            }
            self.events.push(.{ .stream_opened = table_slot.id });
        }
    }
    const had_released = self.released_streams > 0;
    if (had_released) {
        for (0..self.storage.slots.len) |index| {
            self.reclaim(@intCast(index));
            if (self.released_streams == 0) break;
        }
    }
    if (streams_changed or had_released or self.phase == .handshaking) {
        self.rearm();
        self.replenish();
    }
    self.noteEstablished();
}

pub fn noteEstablished(self: *Driver) void {
    if (self.phase != .handshaking or !self.isEstablished()) return;
    self.phase = .established;
    self.replenishLocalCids();
    self.events.push(.established);
}

fn findLocalCid(self: *Driver, sequence: u64) ?*LocalCid {
    for (&self.local_cids) |*cid| {
        if (cid.active and cid.sequence == sequence) return cid;
    }
    return null;
}

fn findFreeLocalCid(self: *Driver) ?*LocalCid {
    for (&self.local_cids) |*cid| {
        if (!cid.active) return cid;
    }
    return null;
}

fn onLocalCidRetired(self: *Driver, sequence: u64) void {
    const cid = self.findLocalCid(sequence) orelse return;
    if (cid.owed) {
        cid.owed = false;
        self.owe_local_cids -= 1;
    }
    cid.* = LocalCid.empty;
    self.active_local_cids -= 1;
    self.local_cids_gen +%= 1;
    self.replenishLocalCids();
}

/// RFC 9000 §5.1.1: maintain spare local connection IDs up to the peer's
/// `active_connection_id_limit` (capped at `max_local_cids`) once the
/// handshake is confirmed and peer transport parameters exist.
fn replenishLocalCids(self: *Driver) void {
    const scid = self.conn.source_connection_id;
    if (scid.len == 0 or scid.len > max_peer_id_len) return;
    if (!self.conn.handshakeConfirmed()) return;
    if (self.conn.app == null) return;
    const peer = self.conn.peer orelse return;
    const target: usize = @intCast(@min(peer.active_connection_id_limit, max_local_cids));
    while (self.active_local_cids < target) {
        const slot = self.findFreeLocalCid() orelse break;
        const seq = self.next_local_cid_seq;
        slot.* = LocalCid.empty;
        slot.sequence = seq;
        slot.len = @intCast(scid.len);
        slot.active = true;
        slot.owed = true;
        self.deriveLocalCid(seq, slot.bytes[0..scid.len], &slot.reset_token);
        self.conn.noteIssuedConnectionId(seq);
        self.next_local_cid_seq += 1;
        self.active_local_cids += 1;
        self.owe_local_cids += 1;
        self.local_cids_gen +%= 1;
    }
}

fn deriveLocalCid(self: *const Driver, sequence: u64, cid_out: []u8, token_out: *[16]u8) void {
    const key: [16]u8 = self.conn.app_keys.receive_secret[0..16].*;
    const seq_bytes = mem.toBytes(sequence);
    var offset: usize = 0;
    var chunk_index: u8 = 0;
    while (offset < cid_out.len) : (chunk_index += 1) {
        var mac: std.crypto.auth.siphash.SipHash64(2, 4) = .init(&key);
        mac.update("cid");
        mac.update(&[_]u8{chunk_index});
        mac.update(self.conn.source_connection_id);
        mac.update(&seq_bytes);
        var digest: [8]u8 = undefined;
        mac.final(&digest);
        const take = @min(digest.len, cid_out.len - offset);
        @memcpy(cid_out[offset..][0..take], digest[0..take]);
        offset += take;
    }
    if (self.cid_prefix_len > 0) {
        assert(self.cid_prefix_len <= max_cid_prefix);
        assert(self.cid_prefix_len < cid_out.len);
        @memcpy(cid_out[0..self.cid_prefix_len], self.cid_prefix[0..self.cid_prefix_len]);
    }
    inline for (0..2) |half| {
        var mac: std.crypto.auth.siphash.SipHash64(2, 4) = .init(&key);
        mac.update("srt");
        mac.update(&[_]u8{@intCast(half)});
        mac.update(self.conn.source_connection_id);
        mac.update(&seq_bytes);
        mac.final(token_out[half * 8 ..][0..8]);
    }
}

pub fn isEstablished(self: *const Driver) bool {
    return switch (self.conn.role) {
        .server => self.conn.handshakeConfirmed(),
        .client => self.conn.app != null and self.conn.peer != null,
    };
}

/// Whether a client received HANDSHAKE_DONE, not merely 1-RTT establishment.
pub fn receivedHandshakeDone(self: *const Driver) bool {
    return self.conn.role == .client and self.conn.handshake_done;
}

/// The validated peer transport parameters, or null before they arrive.
pub fn peerTransportParameters(self: *const Driver) ?TransportParameters {
    return self.conn.peer_transport_parameters;
}

/// The peer's close fields, preserved after `.closed` for protocol checks.
pub fn peerClose(self: *const Driver) ?PeerClose {
    return self.peer_close;
}

/// The send half's ACK state, with FIN and reset completion kept distinct.
pub fn streamSendState(self: *Driver, h: Held) error{ StreamClosed, WrongDirection }!SendAckState {
    const entry = try self.heldStream(h);
    if (!entry.canSend()) return error.WrongDirection;
    return switch (entry.send.state) {
        .ready, .send => .open,
        .data_sent => .fin_queued,
        .data_recvd => .data_acked,
        .reset_sent => .reset_sent,
        .reset_recvd => .reset_acked,
    };
}

/// Effective 1-RTT ACK packet threshold: keeps `ack_eliciting_threshold` (2)
/// during startup and short request/response traffic, then steps up to 4
/// during continuous bulk receives (matching `Pacer.min_burst_packets` so each
/// 4-packet WAN micro-burst triggers an ACK without waiting for `max_ack_delay`).
pub fn effectiveAckThreshold(self: *const Driver) u8 {
    const base = self.ack_eliciting_threshold;
    if (base > 2) return base;
    if (self.app_bulk_rx >= 32) return 4;
    return base;
}

pub fn appAckDue(self: *const Driver, now: Duration) bool {
    if (!self.conn.handshakeConfirmed()) return true;
    if (self.app_ack_eliciting >= self.effectiveAckThreshold()) return true;
    if (self.app_ack_immediate) return true;
    if (self.app_ack_deadline) |deadline| {
        if (now >= deadline) return true;
    }
    return self.max_ack_delay == 0;
}

fn pollRecovery(self: *Driver, now: Duration, scratch: *Scratch) Failure!void {
    const side: Recovery.Side = switch (self.conn.role) {
        .client => .client,
        .server => .server,
    };
    const options = self.conn.recoveryOptions();
    const fired = (try self.recovery.poll(now, options, side, scratch.events)) orelse return;
    const id: Conn.SpaceId = @fromBackingInt(@intCast(fired.space));
    switch (fired.kind) {
        .loss => {
            self.conn.onPacketsLost(id, scratch.events.lostPackets());
            self.onLost(id, now, scratch.events);
        },
        .probe => {
            self.pending_probe = .{ .space = id, .remaining = @max(fired.probes, 1) };
        },
    }
}

pub fn queueReplay(self: *Driver, id: Conn.SpaceId) void {
    if (self.conn.replayCrypto(id).len == 0) return;
    self.pending_replay = .{ .space = id, .offset = 0, .bypass_congestion = false };
}

fn padded(self: *const Driver, id: Conn.SpaceId, writer: *const Writer, buf: []u8, out: []u8, cap: usize) ?[]const u8 {
    const packet_room: usize = self.conn.payloadRoom(id, out);
    if (writer.pos > cap or writer.pos > packet_room) return null;
    if (id != .initial) return writer.written();
    // §14.1: reach 1,200 bytes with this connection's token and packet number.
    // The floor is a packet, not a payload, so a token leaves less of the
    // datagram for the payload and a fixed floor would ask for too many bytes.
    const target: usize = self.conn.paddedInitialPayload(@intCast(writer.pos)) catch return null;
    if (target > cap or target > packet_room or target > buf.len) return null;
    if (target > writer.pos) @memset(buf[writer.pos..target], 0);
    return buf[0..target];
}

fn reowe(self: *Driver, owed: Entry) void {
    switch (owed) {
        .new_connection_id => |seq| {
            const cid = self.findLocalCid(seq) orelse return;
            if (!cid.owed) {
                cid.owed = true;
                self.owe_local_cids += 1;
            }
            return;
        },
        .reset_stream => |id| {
            const stream = self.conn.stream(id) orelse return;
            self.setOweReset(self.indexOf(stream));
        },
        .stop_sending => |id| {
            const stream = self.conn.stream(id) orelse return;
            self.setOweStop(self.indexOf(stream));
        },
    }
}

fn rewrite(self: *Driver, writer: *Writer, entry: Entry) Failure!bool {
    return switch (entry) {
        .reset_stream => |id| writeReset(writer, self.conn.stream(id) orelse return false),
        .stop_sending => |id| writeStop(writer, self.conn.stream(id) orelse return false),
        .new_connection_id => |seq| blk: {
            const cid = self.findLocalCid(seq) orelse break :blk false;
            try frame.write(writer, .{ .new_connection_id = .{
                .sequence = cid.sequence,
                .retire_prior_to = 0,
                .connection_id = cid.slice(),
                .reset_token = cid.reset_token,
            } });
            break :blk true;
        },
    };
}

fn writeReset(writer: *Writer, entry: *const Conn.Stream) Failure!bool {
    if (!entry.canSend() or entry.send.state != .reset_sent) return false;
    try frame.write(writer, .{ .reset_stream = .{
        .stream_id = entry.send.id,
        .error_code = entry.send.reset_code.?,
        .final_size = entry.send.sent,
    } });
    return true;
}

fn writeStop(writer: *Writer, entry: *const Conn.Stream) Failure!bool {
    if (!entry.canRecv()) return false;
    const code = entry.recv.stop_sending_code orelse return false;
    switch (entry.recv.state) {
        .recv, .size_known => {},
        .data_recvd, .data_read, .reset_recvd, .reset_read => return false,
    }
    try frame.write(writer, .{ .stop_sending = .{
        .stream_id = entry.recv.id,
        .error_code = code,
    } });
    return true;
}

fn setOweReset(self: *Driver, index: u16) void {
    const slot = &self.storage.slots[index];
    if (!slot.owe_reset) {
        slot.owe_reset = true;
        self.owe_control += 1;
    }
}

fn setOweStop(self: *Driver, index: u16) void {
    const slot = &self.storage.slots[index];
    if (!slot.owe_stop) {
        slot.owe_stop = true;
        self.owe_control += 1;
    }
}

fn clearOweReset(self: *Driver, index: u16) void {
    const slot = &self.storage.slots[index];
    if (slot.owe_reset) {
        slot.owe_reset = false;
        self.owe_control -= 1;
    }
}

fn clearOweStop(self: *Driver, index: u16) void {
    const slot = &self.storage.slots[index];
    if (slot.owe_stop) {
        slot.owe_stop = false;
        self.owe_control -= 1;
    }
}

fn reclaim(self: *Driver, index: u16) void {
    const slot = &self.storage.slots[index];
    if (slot.handle != .released) return;
    const entry = &self.conn.streams[index];
    const id = idOf(entry);
    if (entry.canRecv()) drain(&entry.recv);
    self.conn.closeStream(id) catch return;
    self.resetSlot(index);
    self.events.push(.{ .stream_closed = id });
}

fn resetSlot(self: *Driver, index: u16) void {
    self.clearOweReset(index);
    self.clearOweStop(index);
    if (self.storage.slots[index].handle == .released) {
        self.released_streams -= 1;
    }
    self.storage.slots[index].handle = .none;
    self.storage.slots[index].priority = default_stream_priority;
}

fn drain(recv: *ReceiveStream) void {
    if (recv.state == .reset_recvd) {
        _ = recv.readReset() catch unreachable;
        return;
    }
    if (recv.state != .data_recvd) return;
    var sink: [256]u8 = undefined;
    while (recv.readable() > 0) _ = recv.readInto(&sink) catch unreachable;
    _ = recv.readInto(sink[0..0]) catch unreachable;
}

fn takePending(self: *Driver) Failure!?u16 {
    var best: ?usize = null;
    for (self.storage.slots, 0..) |slot, index| {
        if (slot.handle != .pending) continue;
        if (best) |other| {
            if (idOf(&self.conn.streams[other]) < idOf(&self.conn.streams[index])) continue;
        }
        best = index;
    }
    const index = best orelse return null;
    const entry = &self.conn.streams[index];
    const id = idOf(entry);
    if (stream_id.direction(id) == .bidi and !entry.canSend()) _ = try self.conn.joinStream(id);
    return @intCast(index);
}

fn hold(self: *Driver, index: u16) Held {
    const slot = &self.storage.slots[index];
    assert(slot.handle == .none or slot.handle == .pending);
    slot.handle = .held;
    const entry = &self.conn.streams[index];
    const id = idOf(entry);
    return .{ .index = index, .generation = slot.generation, .id = id };
}

fn unspent(self: *const Driver, direction: stream_id.Direction) u64 {
    return switch (direction) {
        .bidi => self.conn.streams_allowed.bidi -| self.peer_opened.bidi,
        .uni => self.conn.streams_allowed.uni -| self.peer_opened.uni,
    };
}

fn reserve(self: *const Driver) usize {
    return @intCast(self.unspent(.bidi) + self.unspent(.uni));
}

fn freeEntries(self: *const Driver) usize {
    var count: usize = 0;
    for (self.storage.streams) |*entry| count += @intFromBool(!entry.isOpen());
    return count;
}

fn pendingCount(self: *const Driver, direction: stream_id.Direction) u64 {
    var count: u64 = 0;
    for (self.storage.slots, self.storage.streams) |slot, *entry| {
        if (slot.handle != .pending) continue;
        count += @intFromBool(stream_id.direction(idOf(entry)) == direction);
    }
    return count;
}

pub fn rearm(self: *Driver) void {
    self.arm(self.reserve()) catch |err| switch (err) {
        error.OutOfMemory => return,
    };
}

/// Change the peer-stream backlog and advertise the resulting new credit.
/// A decrease never retracts credit already advertised. A large backlog is a
/// target, not an immediate allocation: each replenish grants only what free
/// slots can back, bounded by RFC 9000 §19.11's 2^60 maximum.
pub fn setPeerStreamLimit(self: *Driver, direction: stream_id.Direction, backlog: u64) void {
    switch (direction) {
        .bidi => self.peer_backlog.bidi = backlog,
        .uni => self.peer_backlog.uni = backlog,
    }
    self.replenish();
}

pub fn replenish(self: *Driver) void {
    assert(self.phase != .idle);
    if (self.phase == .closed or self.phase == .closing) return;
    for ([_]stream_id.Direction{ .bidi, .uni }) |direction| {
        const backlog = switch (direction) {
            .bidi => self.peer_backlog.bidi,
            .uni => self.peer_backlog.uni,
        };
        while (self.unspent(direction) + self.pendingCount(direction) < backlog) {
            const reserved = self.reserve();
            if (self.freeEntries() <= reserved) break;
            self.arm(reserved + 1) catch break;
            self.conn.allowStreams(direction, 1) catch break;
        }
    }
}

fn nextBare(entries: []const Conn.Stream, from: usize) ?usize {
    for (entries[from..], from..) |*entry, index| {
        if (!entry.isOpen() and entry.send_buffer.len == 0) return index;
    }
    return null;
}

fn place(entry: *Conn.Stream, buffers: Buffers) void {
    assert(!entry.isOpen());
    assert(entry.send_buffer.len == 0);
    assert(buffers.send.len > 0);
    assert(buffers.recv.len > 0);
    const initial = if (buffers.recv_limit == 0) buffers.recv.len else buffers.recv_limit;
    assert(initial <= buffers.recv.len);
    entry.send_buffer = buffers.send;
    entry.recv_buffer = buffers.recv;
    entry.recv_limit_bytes = initial;
}

fn disarm(entry: *Conn.Stream) Buffers {
    assert(!entry.isOpen());
    const buffers: Buffers = .{ .send = entry.send_buffer, .recv = entry.recv_buffer, .recv_limit = 0 };
    entry.* = Conn.Stream.empty;
    return buffers;
}

pub fn effectiveIdleTimeout(self: *const Driver) Duration {
    var timeout = self.idle_timeout;
    if (self.conn.peer) |peer| {
        if (peer.max_idle_timeout != 0) {
            timeout = if (timeout == 0) peer.max_idle_timeout else @min(timeout, peer.max_idle_timeout);
        }
    }
    return timeout;
}

pub fn idleDeadline(self: *const Driver) ?Duration {
    const timeout = self.effectiveIdleTimeout();
    if (timeout == 0) return null;
    return self.received_at +| timeout;
}

/// Effective keepalive interval, capped at half the negotiated idle timeout
/// when one is active so keepalive probes fire before idle expiry.
pub fn effectiveKeepAlive(self: *const Driver) ?Duration {
    if (self.keep_alive == 0) return null;
    const timeout = self.effectiveIdleTimeout();
    if (timeout == 0) return self.keep_alive;
    return @min(self.keep_alive, @max(timeout / 2, Recovery.ms(1)));
}

/// Next keepalive PING deadline, or null when keepalive is disabled, a PING is
/// already owed, or ack-eliciting 1-RTT packets are already in flight.
pub fn keepaliveDeadline(self: *const Driver) ?Duration {
    if (self.phase != .established or self.conn.app == null or !self.conn.handshakeConfirmed()) {
        return null;
    }
    if (self.keepalive_owed) return null;
    if (self.recovery_spaces[2].hasAckElicitingInFlight()) return null;
    const interval = self.effectiveKeepAlive() orelse return null;
    const anchor = @max(self.received_at, self.keepalive_sent_at);
    return anchor +| interval;
}

pub fn effectiveAmplificationBudget(self: *const Driver) ?u64 {
    if (self.conn.amplificationBudget()) |hs_budget| return hs_budget;
    if (self.path_validation) |pv| {
        return pv.bytes_received *| 3 -| pv.bytes_sent;
    }
    return null;
}

pub fn payloadCap(self: *const Driver) u32 {
    return capFor(self.effectiveAmplificationBudget(), self.effective_max_datagram);
}

/// PTO probes on a PMTUD-enabled jumbo path use the standard datagram size.
/// Their ACKs can then distinguish an oversized-packet blackhole from a peer
/// that is simply not acknowledging anything.
fn ptoPayloadCap(self: *const Driver, id: Conn.SpaceId) u32 {
    const datagram = if (id == .app and self.pmtud.enabled)
        @min(self.effective_max_datagram, Defaults.standard_datagram)
    else
        self.effective_max_datagram;
    return capFor(self.effectiveAmplificationBudget(), datagram);
}

/// Payload cap for congestion-controlled packets: the smaller of the
/// anti-amplification/datagram cap and the remaining congestion window
/// (RFC 9002 §7.1). Zero means the congestion window is currently full.
pub fn congestionPayloadCap(self: *const Driver) u32 {
    const room = self.congestion.window -| self.congestion.bytes_in_flight;
    return @min(self.payloadCap(), capFor(room, self.effective_max_datagram));
}

/// Payload cap for STREAM frames. When bytes are already in flight, require a
/// full datagram of congestion window headroom (SWS avoidance) so fractional
/// cwnd growth under congestion avoidance does not emit sub-MSS runt packets.
/// When nothing is in flight, allow whatever room fits so a small or
/// minimum-window flight never stalls.
pub fn streamPayloadCap(self: *const Driver) u32 {
    const cc_cap = self.congestionPayloadCap();
    if (self.congestion.bytes_in_flight == 0) return cc_cap;
    const full = self.payloadCap();
    return if (cc_cap >= full) full else 0;
}

fn spaceInFlightBytes(self: *const Driver, id: Conn.SpaceId) u64 {
    const space = switch (id) {
        .initial => self.conn.initial,
        .handshake => self.conn.handshake,
        .app => self.conn.app,
    } orelse return 0;
    var sum: u64 = 0;
    for (space.recovery.inFlight()) |pkt| {
        if (pkt.in_flight) sum += pkt.sent_bytes;
    }
    return sum;
}

fn eventsInFlightBytes(events: *const Recovery.Events) u64 {
    var sum: u64 = 0;
    for (events.ackedPackets()) |pkt| {
        if (pkt.in_flight) sum += pkt.sent_bytes;
    }
    for (events.lostPackets()) |pkt| {
        if (pkt.in_flight) sum += pkt.sent_bytes;
    }
    return sum;
}

pub fn capFor(budget: ?u64, datagram: usize) u32 {
    const packet_room: u64 = datagram -| packet_overhead;
    const limit = if (budget) |remaining| @min(remaining -| packet_overhead, packet_room) else packet_room;
    return @intCast(@min(limit, math.maxInt(u32)));
}

fn recoveryAffordable(self: *const Driver, due: RecoveryDriver.Deadline) bool {
    return recoveryFits(
        self.effectiveAmplificationBudget(),
        self.effective_max_datagram,
        @fromBackingInt(@intCast(due.space)),
    );
}

pub fn recoveryFits(budget: ?u64, datagram: usize, space: Conn.SpaceId) bool {
    const cap = capFor(budget, datagram);
    return switch (space) {
        .initial => cap >= initial_payload_floor,
        .handshake => cap > max_crypto_frame_overhead,
        .app => cap > 0,
    };
}

fn transportCode(self: *const Driver, err: Failure) u64 {
    if (err == error.HandshakeFailed) {
        return if (self.conn.tls) |tls| tls.errorCode() else error_code.Transport.internal_error.toInt();
    }
    return error_code.forConnectionError(err).toInt();
}

fn appHasRoom(self: *const Driver) bool {
    return self.sentHasRoom(.app) and self.freeRecord() != null;
}

fn sentHasRoom(self: *const Driver, id: Conn.SpaceId) bool {
    const space = switch (id) {
        .initial => self.conn.initial,
        .handshake => self.conn.handshake,
        .app => self.conn.app,
    } orelse return false;
    return space.recovery.hasRoom();
}

fn findRecord(self: *const Driver, number: u64) ?usize {
    for (self.storage.records, 0..) |record, index| {
        if (record.entry != null and record.packet_number == number) return index;
    }
    return null;
}

fn freeRecord(self: *const Driver) ?usize {
    for (self.storage.records, 0..) |record, index| {
        if (record.entry == null) return index;
    }
    return null;
}

fn claimRecord(self: *Driver, number: u64, entry: Entry) void {
    const index = self.freeRecord().?;
    self.storage.records[index] = .{ .packet_number = number, .entry = entry };
    self.active_records += 1;
}

pub fn indexOf(self: *const Driver, entry: *const Conn.Stream) u16 {
    const base = @intFromPtr(self.conn.streams.ptr);
    const at = @intFromPtr(entry);
    assert(at >= base);
    const offset = (at - base) / @sizeOf(Conn.Stream);
    assert(offset < self.conn.streams.len);
    return @intCast(offset);
}

fn initiator(self: *const Driver) stream_id.Initiator {
    return switch (self.conn.role) {
        .client => .client,
        .server => .server,
    };
}

fn idOf(entry: *const Conn.Stream) u64 {
    return if (entry.canSend()) entry.send.id else entry.recv.id;
}

// -- Tests -----------------------------------------------------------------

const TestPair = struct {
    const max_dg = 1452;
    // Eight streams to open plus the entry the client keeps for the peer.
    const stream_cap = 9;

    client_conn: Conn = undefined,
    server_conn: Conn = undefined,
    client_driver: Driver = undefined,
    server_driver: Driver = undefined,

    client_shared: Recovery = undefined,
    server_shared: Recovery = undefined,
    client_spaces: [3]Recovery.Space = undefined,
    server_spaces: [3]Recovery.Space = undefined,
    client_sent: [3][256]Recovery.SentPacket = undefined,
    server_sent: [3][256]Recovery.SentPacket = undefined,
    client_sent_streams: [256]Conn.SentStreams = undefined,
    server_sent_streams: [256]Conn.SentStreams = undefined,

    client_streams: [stream_cap]Conn.Stream = @splat(Conn.Stream.empty),
    server_streams: [stream_cap]Conn.Stream = @splat(Conn.Stream.empty),
    client_stream_slots: [stream_cap]StreamTable.Slot = undefined,
    server_stream_slots: [stream_cap]StreamTable.Slot = undefined,
    client_slots: [stream_cap]Slot = @splat(Slot.empty),
    server_slots: [stream_cap]Slot = @splat(Slot.empty),
    client_records: [32]Record = @splat(Record.empty),
    server_records: [32]Record = @splat(Record.empty),

    client_send_bufs: [stream_cap][4096]u8 = undefined,
    client_recv_bufs: [stream_cap][4096]u8 = undefined,
    server_send_bufs: [stream_cap][4096]u8 = undefined,
    server_recv_bufs: [stream_cap][4096]u8 = undefined,

    client_crypto_in: [3][1024]u8 = undefined,
    server_crypto_in: [3][1024]u8 = undefined,
    client_crypto_sent: [3][1024]u8 = undefined,
    server_crypto_sent: [3][1024]u8 = undefined,
    client_param_bytes: [128]u8 = undefined,
    server_param_bytes: [128]u8 = undefined,
    client_cid: [8]u8 = .{ 0xc1, 0, 0, 0, 0, 0, 0, 1 },
    server_cid: [8]u8 = .{ 0x5e, 0, 0, 0, 0, 0, 0, 2 },
    orig_dcid: [8]u8 = .{ 0xd0, 0, 0, 0, 0, 0, 0, 3 },
    adopted_cid: [20]u8 = undefined,

    client_stub: handshake.Stub = undefined,
    server_stub: handshake.Stub = undefined,
    app_client_secret: [protection.secret_length]u8 = @splat(0x31),
    app_server_secret: [protection.secret_length]u8 = @splat(0x42),

    scratch_buf: [max_dg]u8 = undefined,
    plaintext_buf: [max_dg]u8 = undefined,
    frames_buf: [64]frame.Frame = undefined,
    stream_events_buf: [64]Conn.StreamEvent = undefined,
    offers_buf: [stream_cap]Conn.Offer = undefined,
    written_buf: [32]Conn.Written = undefined,
    control_buf: [16]frame.Frame = undefined,
    acked_buf: [256]Recovery.SentPacket = undefined,
    lost_buf: [256]Recovery.SentPacket = undefined,
    events_rep: Recovery.Events = undefined,

    /// Set before `init`: the `max_udp_payload_size` the client advertises, §18.2.
    client_max_udp_payload: ?u64 = null,
    /// Set before `init`: connection ID prefix for the server's issued IDs.
    server_cid_prefix: [max_cid_prefix]u8 = @splat(0),
    server_cid_prefix_len: u8 = 0,
    /// Set before `init`: use `server_event_buf` as the server's event queue.
    server_events_external: bool = false,
    server_event_buf: [128]Event = undefined,
    /// Set before `init`: whether the server's TLS handshake has completed.
    server_confirmed: bool = true,
    /// Set before `init`: maps a peer's STOP_SENDING code to the reset response.
    client_stop_sending_mapper: ?SendStream.StopSendingMapper = null,
    /// Set before `init`: the client's connection MAX_DATA and uni stream credit.
    client_initial_max_data: ?u64 = null,
    client_peer_uni: u64 = 0,
    /// Set before `init`: the server's advertised uni stream credit.
    server_peer_uni: u64 = 0,
    /// Set before `init`: reserve connection credit for server stream 3.
    server_control_data_reserve: ?Conn.ControlDataReserve = null,
    /// Set before `init`: direct receive hooks for either endpoint.
    client_direct_recv: ?Conn.DirectRecvHook = null,
    server_direct_recv: ?Conn.DirectRecvHook = null,
    /// Set before `init`: automatic key-rotation budgets for either endpoint.
    client_max_packets_per_key: u64 = default_max_packets_per_key,
    server_max_packets_per_key: u64 = default_max_packets_per_key,

    const client_addr: Address = .ip4(.{ 127, 0, 0, 1 }, 40001);
    const server_addr: Address = .ip4(.{ 127, 0, 0, 1 }, 40002);

    fn scratch(self: *TestPair) Scratch {
        return .{
            .scratch = &self.scratch_buf,
            .plaintext = &self.plaintext_buf,
            .frames = &self.frames_buf,
            .stream_events = &self.stream_events_buf,
            .offers = &self.offers_buf,
            .written = &self.written_buf,
            .control = &self.control_buf,
            .events = &self.events_rep,
        };
    }

    fn init(self: *TestPair, idle_ms: u64, peer_bidi: u64, now: Duration) !void {
        self.client_shared = .init;
        self.server_shared = .init;
        for (0..3) |i| {
            self.client_spaces[i] = self.client_shared.space(&self.client_sent[i]);
            self.server_spaces[i] = self.server_shared.space(&self.server_sent[i]);
        }
        self.events_rep = .init(&self.acked_buf, &self.lost_buf);
        for (0..stream_cap) |i| {
            self.client_streams[i] = Conn.Stream.init(&self.client_send_bufs[i], &self.client_recv_bufs[i], 4096);
            self.server_streams[i] = Conn.Stream.init(&self.server_send_bufs[i], &self.server_recv_bufs[i], 4096);
        }

        const c_loss: Conn.Loss = .{
            .shared = &self.client_shared,
            .spaces = &self.client_spaces,
            .sent_initial = &self.client_sent[0],
            .sent_handshake = &self.client_sent[1],
            .sent_app = &self.client_sent[2],
            .sent_streams = &self.client_sent_streams,
        };
        const s_loss: Conn.Loss = .{
            .shared = &self.server_shared,
            .spaces = &self.server_spaces,
            .sent_initial = &self.server_sent[0],
            .sent_handshake = &self.server_sent[1],
            .sent_app = &self.server_sent[2],
            .sent_streams = &self.server_sent_streams,
        };

        var c_tp = TransportParameters.empty;
        c_tp.initial_source_connection_id = &self.client_cid;
        c_tp.initial_max_data = self.client_initial_max_data orelse 4 * 4096;
        c_tp.initial_max_stream_data_bidi_local = 4096;
        c_tp.initial_max_stream_data_bidi_remote = 4096;
        c_tp.initial_max_stream_data_uni = 4096;
        c_tp.initial_max_streams_bidi = 1;
        c_tp.initial_max_streams_uni = if (self.client_peer_uni == 0) null else self.client_peer_uni;
        c_tp.max_udp_payload_size = self.client_max_udp_payload;
        c_tp.max_idle_timeout = idle_ms;
        var cw: Writer = .init(&self.client_param_bytes);
        try TransportParameters.encode(&cw, c_tp, .client);

        var s_tp = TransportParameters.empty;
        s_tp.original_destination_connection_id = &self.orig_dcid;
        s_tp.initial_source_connection_id = &self.server_cid;
        s_tp.initial_max_data = 4 * 4096;
        s_tp.initial_max_stream_data_bidi_local = 4096;
        s_tp.initial_max_stream_data_bidi_remote = 4096;
        s_tp.initial_max_stream_data_uni = 4096;
        s_tp.initial_max_streams_bidi = peer_bidi;
        s_tp.initial_max_streams_uni = if (self.server_peer_uni == 0) null else self.server_peer_uni;
        s_tp.max_idle_timeout = idle_ms;
        var sw: Writer = .init(&self.server_param_bytes);
        try TransportParameters.encode(&sw, s_tp, .server);

        self.client_stub = .{
            .app_secrets = .{ .client = &self.app_client_secret, .server = &self.app_server_secret },
            .peer_parameters = sw.written(),
        };
        self.server_stub = .{
            .app_secrets = .{ .client = &self.app_client_secret, .server = &self.app_server_secret },
            .confirmed = self.server_confirmed,
            .peer_parameters = cw.written(),
        };

        self.client_driver.init(.{
            .peer = server_addr,
            .conn = &self.client_conn,
            .storage = .{
                .streams = &self.client_streams,
                .stream_slots = &self.client_stream_slots,
                .slots = &self.client_slots,
                .records = &self.client_records,
                .max_datagram = max_dg,
            },
            .loss = c_loss,
            .idle_timeout_ms = idle_ms,
            .max_ack_delay_ms = TransportParameters.default_max_ack_delay,
            .pool = null,
            .peer_streams = .{ .bidi = 1, .uni = self.client_peer_uni },
            .stop_sending_mapper = self.client_stop_sending_mapper,
            .direct_recv = self.client_direct_recv,
            .max_packets_per_key = self.client_max_packets_per_key,
        });
        self.server_driver.init(.{
            .peer = client_addr,
            .conn = &self.server_conn,
            .storage = .{
                .streams = &self.server_streams,
                .stream_slots = &self.server_stream_slots,
                .slots = &self.server_slots,
                .records = &self.server_records,
                .max_datagram = max_dg,
                .events = if (self.server_events_external) &self.server_event_buf else &.{},
            },
            .loss = s_loss,
            .idle_timeout_ms = idle_ms,
            .max_ack_delay_ms = TransportParameters.default_max_ack_delay,
            .pool = null,
            .peer_streams = .{ .bidi = @intCast(peer_bidi), .uni = self.server_peer_uni },
            .direct_recv = self.server_direct_recv,
            .max_packets_per_key = self.server_max_packets_per_key,
            .cid_prefix = self.server_cid_prefix,
            .cid_prefix_len = self.server_cid_prefix_len,
        });

        var c_cfg = Conn.clientConfig(&self.orig_dcid, &self.client_cid, c_loss);
        c_cfg.destination_connection_id = &self.server_cid;
        c_cfg.connection_id_storage = &self.adopted_cid;
        c_cfg.tls = self.client_stub.driver();
        c_cfg.transport_parameters = cw.written();
        c_cfg.crypto = .{
            .initial = &self.client_crypto_in[0],
            .handshake = &self.client_crypto_in[1],
            .app = &self.client_crypto_in[2],
        };
        c_cfg.crypto_sent = .{
            .initial = &self.client_crypto_sent[0],
            .handshake = &self.client_crypto_sent[1],
            .app = &self.client_crypto_sent[2],
        };
        c_cfg.stream_slots = &self.client_stream_slots;
        c_cfg.streams = &self.client_streams;
        c_cfg.receive_limit = self.client_initial_max_data orelse 4 * 4096;
        c_cfg.max_streams_bidi = 1;
        c_cfg.max_streams_uni = self.client_peer_uni;

        const s_cfg: Conn.Config = .{
            .role = .server,
            .loss = s_loss,
            .original_destination_connection_id = &self.orig_dcid,
            .destination_connection_id = &self.client_cid,
            .source_connection_id = &self.server_cid,
            .peer_address_validated = true,
            .tls = self.server_stub.driver(),
            .transport_parameters = sw.written(),
            .crypto = .{
                .initial = &self.server_crypto_in[0],
                .handshake = &self.server_crypto_in[1],
                .app = &self.server_crypto_in[2],
            },
            .crypto_sent = .{
                .initial = &self.server_crypto_sent[0],
                .handshake = &self.server_crypto_sent[1],
                .app = &self.server_crypto_sent[2],
            },
            .stream_slots = &self.server_stream_slots,
            .streams = &self.server_streams,
            .receive_limit = 4 * 4096,
            .max_streams_bidi = peer_bidi,
            .max_streams_uni = self.server_peer_uni,
            .control_data_reserve = self.server_control_data_reserve,
        };

        var sc = self.scratch();
        self.client_driver.begin(c_cfg, now, &sc, null);
        self.server_driver.begin(s_cfg, now, &sc, null);
    }

    fn pump(self: *TestPair, now: Duration) !void {
        var sc = self.scratch();
        var out: [max_dg]u8 = undefined;
        for (0..16) |_| {
            var moved = false;
            while (try self.client_driver.pollTransmit(now, &out, &sc)) |tx| {
                self.server_driver.feed(now, client_addr, out[0..tx.len], &sc);
                moved = true;
            }
            while (try self.server_driver.pollTransmit(now, &out, &sc)) |tx| {
                self.client_driver.feed(now, server_addr, out[0..tx.len], &sc);
                moved = true;
            }
            if (!moved) break;
        }
    }
};

const TestBufferPool = struct {
    sends: [TestPair.stream_cap][4096]u8 = undefined,
    recvs: [TestPair.stream_cap][4096]u8 = undefined,
    used: [TestPair.stream_cap]bool = @splat(false),

    fn create(ctx: *anyopaque) error{OutOfMemory}!Buffers {
        const self: *TestBufferPool = @ptrCast(@alignCast(ctx));
        for (&self.used, 0..) |*used, index| {
            if (used.*) continue;
            used.* = true;
            return .{ .send = &self.sends[index], .recv = &self.recvs[index], .recv_limit = 0 };
        }
        return error.OutOfMemory;
    }

    fn destroy(ctx: *anyopaque, buffers: Buffers) void {
        const self: *TestBufferPool = @ptrCast(@alignCast(ctx));
        for (&self.sends, 0..) |*send, index| {
            if (buffers.send.ptr != send) continue;
            self.used[index] = false;
            return;
        }
        unreachable;
    }
};

var test_pair: TestPair = undefined;

test "RFC 9001 §5.7, a server drops 1-RTT until the handshake completes" {
    const pair = &test_pair;
    pair.* = .{};
    pair.server_confirmed = false;
    const t0: Duration = 1_000_000_000;
    try pair.init(5_000, 1, t0);
    try pair.pump(t0);

    // The server may send with these early keys. It may not receive with them
    // until the client's Finished completes the handshake.
    try testing.expect(pair.server_conn.app != null);
    try testing.expect(!pair.server_conn.handshakeConfirmed());

    const h = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(h, "ping");
    var sc = pair.scratch();
    var wire: [TestPair.max_dg]u8 = undefined;
    const tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(1), &wire, &sc)).?;

    pair.server_driver.feed(t0 + Recovery.ms(1), TestPair.client_addr, wire[0..tx.len], &sc);
    try testing.expect(pair.server_conn.stream(0) == null);
    try testing.expect((try pair.server_driver.acceptStream()) == null);
    try testing.expect(!pair.server_conn.ackOwed(.app));
    try testing.expectEqual(@as(?u64, null), pair.server_conn.app.?.largest_received);

    // The drop did not unprotect or account for the packet. Completion makes
    // the same wire bytes valid, and the stream arrives exactly once.
    pair.server_stub.confirmed = true;
    pair.server_driver.feed(t0 + Recovery.ms(2), TestPair.client_addr, wire[0..tx.len], &sc);
    try testing.expect(pair.server_conn.handshakeConfirmed());
    try testing.expectEqual(Phase.established, pair.server_driver.phase);
    const sh = (try pair.server_driver.acceptStream()) orelse return error.TestUnexpectedResult;
    var buf: [4]u8 = undefined;
    const n = try pair.server_driver.readStream(sh, &buf);
    try testing.expectEqualStrings("ping", buf[0..n]);
    try testing.expect(pair.server_conn.ackOwed(.app));
}

fn feedClientStopSending(pair: *TestPair, id: u64, code: u64, now: Duration) !void {
    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    var payload: [16]u8 = undefined;
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .stop_sending = .{ .stream_id = id, .error_code = code } });
    const len = try pair.server_conn.writeFrames(.app, writer.written(), &out, .data(now));
    pair.client_driver.feed(now, TestPair.server_addr, out[0..len], &sc);
    try testing.expect(pair.client_driver.phase != .closed);
}

fn expectClientReset(
    pair: *TestPair,
    id: u64,
    code: u64,
    final_size: u64,
    now: Duration,
) !void {
    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    for (0..4) |_| {
        const tx = (try pair.client_driver.pollTransmit(now, &out, &sc)) orelse break;
        _ = try pair.server_conn.feed(
            out[0..tx.len],
            sc.plaintext,
            sc.frames,
            sc.stream_events,
            sc.events,
            now,
        );
        const entry = pair.server_conn.stream(id) orelse continue;
        if (!entry.canRecv()) continue;
        if (entry.recv.state != .reset_recvd) continue;
        try testing.expectEqual(code, entry.recv.reset_code.?);
        try testing.expectEqual(final_size, entry.recv.final_size.?);
        return;
    }
    return error.TestUnexpectedResult;
}

fn expectResetEvent(driver: *Driver, id: u64, code: u64, final_size: u64) !void {
    while (driver.pollEvent()) |event| {
        switch (event) {
            .stream_reset => |received| {
                if (received.stream_id != id) continue;
                try testing.expectEqual(code, received.error_code);
                try testing.expectEqual(final_size, received.final_size);
                return;
            },
            else => {},
        }
    }
    return error.TestUnexpectedResult;
}

test "RFC 9000 §19.4, Driver reset events and reads surface exact final sizes" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 1_000_000_000;
    try pair.init(5_000, 2, t0);
    try pair.pump(t0);

    const empty = try pair.client_driver.tryOpenStream(.bidi);
    try pair.client_driver.finishSending(empty);
    const full = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(full, "abcde");
    try pair.pump(t0 + Recovery.ms(1));
    const server_empty = (try pair.server_driver.acceptStream()).?;
    const server_full = (try pair.server_driver.acceptStream()).?;

    try pair.server_driver.resetSending(server_empty, 0x104);
    try pair.pump(t0 + Recovery.ms(2));
    try expectResetEvent(&pair.client_driver, empty.id, 0x104, 0);

    _ = try pair.server_driver.writeStream(server_full, "12345");
    try pair.pump(t0 + Recovery.ms(3));
    try pair.server_driver.resetSending(server_full, 0x105);
    try pair.pump(t0 + Recovery.ms(4));
    try expectResetEvent(&pair.client_driver, full.id, 0x105, 5);

    const client_empty = try pair.client_driver.heldStream(empty);
    const empty_reset = try client_empty.recv.readReset();
    try testing.expectEqual(@as(u64, 0x104), empty_reset.error_code);
    try testing.expectEqual(@as(u64, 0), empty_reset.final_size);

    // §4.5: an unconsumed duplicate cannot change the final size.
    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    var payload: [16]u8 = undefined;
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .reset_stream = .{
        .stream_id = full.id,
        .error_code = 0x105,
        .final_size = 6,
    } });
    const len = try pair.server_conn.writeFrames(.app, writer.written(), &out, .data(t0 + Recovery.ms(5)));
    pair.client_driver.feed(t0 + Recovery.ms(5), TestPair.server_addr, out[0..len], &sc);
    try testing.expectEqual(error.FinalSize, pair.client_driver.failure);
}

test "RFC 9000 §3.5, STOP_SENDING response codes are mapped before every applicable reset" {
    const Mapper = struct {
        const Self = @This();

        calls: u32 = 0,
        stream_id: u64 = 0,
        peer_code: u64 = 0,
        response_code: u64,

        fn map(ctx: ?*anyopaque, id: u64, peer_code: u64) u64 {
            const self: *Self = @ptrCast(@alignCast(ctx.?));
            self.calls += 1;
            self.stream_id = id;
            self.peer_code = peer_code;
            return self.response_code;
        }
    };
    const Case = struct {
        state: SendStream.State,
        peer_code: u64,
        mapped_code: ?u64,
        expected_code: u64,
        final_size: u64,
    };
    const cases = [_]Case{
        .{ .state = .ready, .peer_code = 0, .mapped_code = null, .expected_code = 0, .final_size = 0 },
        .{ .state = .send, .peer_code = 5, .mapped_code = null, .expected_code = 5, .final_size = 5 },
        .{ .state = .ready, .peer_code = 0x104, .mapped_code = 0x101, .expected_code = 0x101, .final_size = 0 },
        .{ .state = .send, .peer_code = 0x104, .mapped_code = 0x101, .expected_code = 0x101, .final_size = 5 },
        .{ .state = .data_sent, .peer_code = 0x104, .mapped_code = 0x105, .expected_code = 0x105, .final_size = 5 },
        .{
            .state = .ready,
            .peer_code = 0x104,
            .mapped_code = varint.max,
            .expected_code = varint.max,
            .final_size = 0,
        },
    };

    for (cases) |case| {
        const pair = &test_pair;
        pair.* = .{};
        var mapper: Mapper = .{ .response_code = case.mapped_code orelse 0 };
        if (case.mapped_code != null) {
            pair.client_stop_sending_mapper = .{ .ctx = &mapper, .map = Mapper.map };
        }
        const t0: Duration = 2_000_000_000;
        try pair.init(5_000, 1, t0);
        try pair.pump(t0);
        const held = try pair.client_driver.tryOpenStream(.bidi);
        var sc = pair.scratch();
        var out: [TestPair.max_dg]u8 = undefined;
        switch (case.state) {
            .ready => {},
            .send, .data_sent => {
                _ = try pair.client_driver.writeStream(held, "12345");
                if (case.state == .data_sent) try pair.client_driver.finishSending(held);
                _ = (try pair.client_driver.pollTransmit(t0, &out, &sc)).?;
            },
            else => unreachable,
        }

        try feedClientStopSending(pair, held.id, case.peer_code, t0 + Recovery.ms(1));
        const entry = try pair.client_driver.heldStream(held);
        try testing.expectEqual(SendStream.State.reset_sent, entry.send.state);
        try testing.expectEqual(case.peer_code, entry.send.stop_sending_code.?);
        try testing.expectEqual(case.expected_code, entry.send.reset_code.?);
        if (case.mapped_code != null) {
            try testing.expectEqual(@as(u32, 1), mapper.calls);
            try testing.expectEqual(held.id, mapper.stream_id);
            try testing.expectEqual(case.peer_code, mapper.peer_code);
        }
        try expectClientReset(pair, held.id, case.expected_code, case.final_size, t0 + Recovery.ms(2));
    }
}

test "RFC 9000 §3.5, terminal send states neither map nor answer STOP_SENDING" {
    const Mapper = struct {
        const Self = @This();

        calls: u32 = 0,

        fn map(ctx: ?*anyopaque, _: u64, _: u64) u64 {
            const self: *Self = @ptrCast(@alignCast(ctx.?));
            self.calls += 1;
            return 0x101;
        }
    };

    inline for (.{
        SendStream.State.data_recvd,
        SendStream.State.reset_sent,
        SendStream.State.reset_recvd,
    }) |state| {
        const pair = &test_pair;
        pair.* = .{};
        var mapper: Mapper = .{};
        pair.client_stop_sending_mapper = .{ .ctx = &mapper, .map = Mapper.map };
        const t0: Duration = 3_000_000_000;
        try pair.init(5_000, 1, t0);
        try pair.pump(t0);
        const held = try pair.client_driver.tryOpenStream(.bidi);
        _ = try pair.client_driver.writeStream(held, "12345");
        try pair.client_driver.finishSending(held);
        var sc = pair.scratch();
        var out: [TestPair.max_dg]u8 = undefined;
        _ = (try pair.client_driver.pollTransmit(t0, &out, &sc)).?;
        const entry = try pair.client_driver.heldStream(held);
        switch (state) {
            .data_recvd => try entry.send.onAck(0, 5, true),
            .reset_sent => try pair.client_driver.resetSending(held, 9),
            .reset_recvd => {
                try pair.client_driver.resetSending(held, 9);
                try entry.send.onResetAcked();
            },
            else => unreachable,
        }
        pair.client_driver.clearOweReset(held.index);

        try feedClientStopSending(pair, held.id, 0x104, t0 + Recovery.ms(1));
        try testing.expectEqual(@as(u32, 0), mapper.calls);
        try testing.expectEqual(state, entry.send.state);
        try testing.expect(!pair.client_slots[held.index].owe_reset);
        try testing.expectEqual(@as(?Transmit, null), try pair.client_driver.pollTransmit(
            t0 + Recovery.ms(2),
            &out,
            &sc,
        ));
    }
}

test "RFC 9001 §8.2, Driver adopts selected ALPN parameters on both sides" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 4_000_000_000;
    try pair.init(5_000, 1, t0);

    var parameter_bytes: [256]u8 = undefined;
    var writer: Writer = .init(&parameter_bytes);
    try TransportParameters.encode(&writer, .{
        .original_destination_connection_id = &pair.orig_dcid,
        .initial_source_connection_id = &pair.server_cid,
        .initial_max_data = 4098,
        .initial_max_stream_data_bidi_remote = 4098,
        .initial_max_stream_data_uni = 64,
        .initial_max_streams_bidi = 2,
        .initial_max_streams_uni = 3,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    }, .server);
    const selected = writer.written();
    pair.server_stub.selected_parameters = selected;
    pair.server_stub.outbox = &.{.{ .level = .initial, .bytes = "ServerHello" }};
    pair.client_stub.peer_parameters = selected;

    try pair.pump(t0);
    try testing.expectEqual(@as(u64, 4098), pair.server_conn.receive_window.limit);
    try testing.expectEqual(@as(u64, 2), pair.server_conn.streams_allowed.bidi);
    try testing.expectEqual(@as(u64, 3), pair.server_conn.streams_allowed.uni);
    try testing.expectEqual(@as(u64, 2), pair.server_driver.peer_backlog.bidi);
    try testing.expectEqual(@as(u64, 3), pair.server_driver.peer_backlog.uni);
    try testing.expectEqual(@as(u64, 4098), pair.client_conn.peer.?.max_data);
    try testing.expectEqual(@as(u64, 4098), pair.client_conn.peer.?.stream_data.bidi_remote);
    try testing.expectEqual(@as(u64, 64), pair.client_conn.peer.?.stream_data.uni);
    try testing.expectEqual(@as(u64, 2), pair.client_conn.peer.?.max_streams.bidi);
    try testing.expectEqual(@as(u64, 3), pair.client_conn.peer.?.max_streams.uni);
}

test "RFC 9001 §4.1.2, Driver reports HANDSHAKE_DONE after establishment" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 5_000_000_000;
    try pair.init(5_000, 1, t0);
    pair.server_stub.confirmed = false;
    try pair.pump(t0);

    try testing.expectEqual(Phase.established, pair.client_driver.phase);
    try testing.expect(!pair.client_driver.receivedHandshakeDone());
    try testing.expect(!pair.server_driver.receivedHandshakeDone());
    while (pair.client_driver.pollEvent()) |event| {
        try testing.expect(event != .handshake_done);
    }
    const parameters = pair.client_driver.peerTransportParameters().?;
    try testing.expectEqual(@as(?u64, 4 * 4096), parameters.initial_max_data);
    try testing.expectEqual(@as(?u64, 1), parameters.initial_max_streams_bidi);
    try testing.expectEqual(@as(?u64, 4096), parameters.initial_max_stream_data_bidi_remote);
    try testing.expectEqual(@as(u64, 65527), parameters.maxUdpPayloadSize());
    try testing.expectEqual(@as(?u64, 5_000), parameters.max_idle_timeout);

    pair.server_stub.confirmed = true;
    try pair.pump(t0 + Recovery.ms(1));
    try testing.expect(pair.client_driver.receivedHandshakeDone());
    var done_events: u32 = 0;
    while (pair.client_driver.pollEvent()) |event| {
        if (event == .handshake_done) done_events += 1;
    }
    try testing.expectEqual(@as(u32, 1), done_events);

    // §19.20: a server receiving the frame still fails with PROTOCOL_VIOLATION.
    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    const len = try pair.client_conn.writeFrames(.app, &.{0x1e}, &out, .data(t0 + Recovery.ms(2)));
    pair.server_driver.feed(t0 + Recovery.ms(2), TestPair.client_addr, out[0..len], &sc);
    try testing.expectEqual(error.ProtocolViolation, pair.server_driver.failure);
}

test "RFC 9000 §19.19, Driver preserves the peer's close code after teardown" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 6_000_000_000;
    try pair.init(5_000, 1, t0);
    try pair.pump(t0);

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    var payload: [64]u8 = undefined;
    const len = try pair.server_conn.close(.{
        .error_code = 0x174,
        .application = false,
        .frame_type = 0,
        .reason = "certificate required",
    }, &payload, &out, @intCast(out.len), t0);
    pair.client_driver.feed(t0, TestPair.server_addr, out[0..len.?], &sc);

    try testing.expectEqual(Phase.closed, pair.client_driver.phase);
    const received = pair.client_driver.peerClose().?;
    try testing.expectEqual(@as(u64, 0x174), received.error_code);
    try testing.expect(!received.application);
    try testing.expectEqual(@as(?u64, 0), received.frame_type);
}

test "RFC 9000 §3.1, Driver distinguishes FIN and reset acknowledgment state" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 7_000_000_000;
    try pair.init(5_000, 2, t0);
    try pair.pump(t0);

    const held = try pair.client_driver.tryOpenStream(.bidi);
    try testing.expectEqual(SendAckState.open, try pair.client_driver.streamSendState(held));
    _ = try pair.client_driver.writeStream(held, "12345");
    try pair.client_driver.finishSending(held);
    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    _ = (try pair.client_driver.pollTransmit(t0, &out, &sc)).?;
    try testing.expectEqual(SendAckState.fin_queued, try pair.client_driver.streamSendState(held));

    const entry = try pair.client_driver.heldStream(held);
    try entry.send.onAck(0, 5, false);
    try testing.expectEqual(SendAckState.fin_queued, try pair.client_driver.streamSendState(held));
    try entry.send.onAck(5, 0, true);
    try testing.expectEqual(SendAckState.data_acked, try pair.client_driver.streamSendState(held));

    const reset_held = try pair.client_driver.tryOpenStream(.bidi);
    try pair.client_driver.resetSending(reset_held, 5);
    try testing.expectEqual(SendAckState.reset_sent, try pair.client_driver.streamSendState(reset_held));
    const reset_entry = try pair.client_driver.heldStream(reset_held);
    try reset_entry.send.onResetAcked();
    try testing.expectEqual(SendAckState.reset_acked, try pair.client_driver.streamSendState(reset_held));
}

test "RFC 9000 §4.1, control reserve withholds MAX_DATA only from other streams" {
    const pair = &test_pair;
    pair.* = .{
        .client_initial_max_data = 128,
        .client_peer_uni = 1,
        .server_control_data_reserve = .{ .stream_id = 3, .bytes = 64 },
    };
    const t0: Duration = 8_000_000_000;
    try pair.init(5_000, 1, t0);
    try pair.pump(t0);

    const data = try pair.server_driver.tryOpenStream(.bidi);
    try testing.expectEqual(@as(u64, 1), data.id);
    const payload: [200]u8 = @splat(0x5a);
    _ = try pair.server_driver.writeStream(data, &payload);
    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    _ = (try pair.server_driver.pollTransmit(t0, &out, &sc)).?;
    const data_entry = try pair.server_driver.heldStream(data);
    try testing.expectEqual(@as(u64, 64), data_entry.send.sent);
    try testing.expectEqual(@as(u64, 128), pair.server_conn.send_window.limit);

    const control = try pair.server_driver.tryOpenStream(.uni);
    try testing.expectEqual(@as(u64, 3), control.id);
    _ = try pair.server_driver.writeStream(control, payload[0..23]);
    pair.server_driver.advance(t0 + Recovery.ms(1), &sc);
    _ = (try pair.server_driver.pollTransmit(t0 + Recovery.ms(1), &out, &sc)).?;
    const control_entry = try pair.server_driver.heldStream(control);
    try testing.expectEqual(@as(u64, 23), control_entry.send.sent);
    try testing.expectEqual(@as(u64, 87), pair.server_conn.send_window.sent);

    pair.server_conn.releaseControlDataReserve();
    _ = try pair.server_driver.writeStream(data, payload[64..]);
    pair.server_driver.advance(t0 + Recovery.ms(2), &sc);
    _ = (try pair.server_driver.pollTransmit(t0 + Recovery.ms(2), &out, &sc)).?;
    try testing.expectEqual(@as(u64, 105), data_entry.send.sent);
    try testing.expectEqual(@as(u64, 128), pair.server_conn.send_window.sent);
}

test "RFC 9000 §4.6, Driver expands peer stream credit after bootstrap" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 9_000_000_000;
    try pair.init(5_000, 1, t0);
    try pair.pump(t0);

    const bootstrap = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(bootstrap, "boot");
    try pair.pump(t0 + Recovery.ms(1));
    _ = (try pair.server_driver.acceptStream()).?;
    try testing.expectError(error.NoStreamCredit, pair.client_driver.tryOpenStream(.bidi));

    pair.server_driver.setPeerStreamLimit(.bidi, 4);
    try pair.pump(t0 + Recovery.ms(2));
    try testing.expectEqual(@as(u64, 5), pair.client_conn.peer_max_streams.bidi);
    const second = try pair.client_driver.tryOpenStream(.bidi);
    const third = try pair.client_driver.tryOpenStream(.bidi);
    try testing.expectEqual(@as(u64, 4), second.id);
    try testing.expectEqual(@as(u64, 8), third.id);
}

test "RFC 9000 §4.6, peer backlog changes are directional and never retract credit" {
    const pair = &test_pair;
    pair.* = .{ .server_peer_uni = 1 };
    const t0: Duration = 11_000_000_000;
    try pair.init(5_000, 1, t0);
    try pair.pump(t0);

    const bootstrap = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(bootstrap, "boot");
    try pair.pump(t0 + Recovery.ms(1));
    _ = (try pair.server_driver.acceptStream()).?;
    pair.server_driver.setPeerStreamLimit(.bidi, 4);
    pair.server_driver.setPeerStreamLimit(.uni, 2);
    try pair.pump(t0 + Recovery.ms(2));
    try testing.expectEqual(@as(u64, 5), pair.server_conn.streams_allowed.bidi);
    try testing.expectEqual(@as(u64, 2), pair.server_conn.streams_allowed.uni);
    try testing.expectEqual(@as(u64, 5), pair.client_conn.peer_max_streams.bidi);
    try testing.expectEqual(@as(u64, 2), pair.client_conn.peer_max_streams.uni);

    pair.server_driver.setPeerStreamLimit(.bidi, 1);
    try pair.pump(t0 + Recovery.ms(3));
    try testing.expectEqual(@as(u64, 5), pair.server_conn.streams_allowed.bidi);
    try testing.expectEqual(@as(u64, 5), pair.server_conn.streams_advertised.bidi);
    try testing.expectEqual(@as(u64, 2), pair.server_conn.streams_allowed.uni);
    try testing.expectEqual(@as(u64, 5), pair.client_conn.peer_max_streams.bidi);
    try testing.expectEqual(@as(u64, 2), pair.client_conn.peer_max_streams.uni);
}

test "RFC 9000 §19.11, an excessive peer backlog grants only backed credit" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 12_000_000_000;
    try pair.init(5_000, 1, t0);
    try pair.pump(t0);

    pair.server_driver.setPeerStreamLimit(.bidi, math.maxInt(u64));
    try pair.pump(t0 + Recovery.ms(1));
    try testing.expect(pair.server_conn.streams_allowed.bidi <= TestPair.stream_cap);
    try testing.expectEqual(
        pair.server_conn.streams_allowed.bidi,
        pair.server_conn.streams_advertised.bidi,
    );
    try testing.expect(pair.server_conn.streams_allowed.bidi <= TransportParameters.max_stream_count);
    try testing.expect(pair.client_conn.peer_max_streams.bidi <= TestPair.stream_cap);
    try testing.expect(pair.server_driver.phase != .closed);
}

test "RFC 9000 §19.5, pooled unidirectional streams carry STOP_SENDING and release cleanly" {
    const pair = &test_pair;
    pair.* = .{ .server_peer_uni = 1 };
    const t0: Duration = 10_000_000_000;
    try pair.init(5_000, 1, t0);
    try pair.pump(t0);

    var client_pool: TestBufferPool = .{};
    var server_pool: TestBufferPool = .{};
    pair.client_driver.pool = .{
        .context = &client_pool,
        .create = TestBufferPool.create,
        .destroy = TestBufferPool.destroy,
    };
    pair.server_driver.pool = .{
        .context = &server_pool,
        .create = TestBufferPool.create,
        .destroy = TestBufferPool.destroy,
    };
    for (&pair.client_streams) |*entry| entry.* = Conn.Stream.empty;
    for (&pair.server_streams) |*entry| entry.* = Conn.Stream.empty;
    try pair.client_driver.arm(1);
    try pair.server_driver.arm(1);

    const held = try pair.client_driver.tryOpenStream(.uni);
    try testing.expectEqual(@as(u64, 2), held.id);
    _ = try pair.client_driver.writeStream(held, "unknown");
    try pair.pump(t0 + Recovery.ms(1));
    const server_held = (try pair.server_driver.acceptStream()).?;
    const server_entry = try pair.server_driver.heldStream(server_held);
    try testing.expect(server_entry.canRecv());
    try testing.expect(!server_entry.canSend());
    try testing.expectError(error.WrongDirection, pair.server_driver.streamSendState(server_held));

    try pair.server_driver.stopReceiving(server_held, 0x100);
    try pair.pump(t0 + Recovery.ms(2));
    const client_entry = try pair.client_driver.heldStream(held);
    try testing.expectEqual(@as(?u64, 0x100), client_entry.send.stop_sending_code);
    try testing.expectEqual(@as(?u64, 0x100), server_entry.recv.stop_sending_code);

    pair.client_driver.releaseStream(held);
    pair.server_driver.releaseStream(server_held);
    try pair.pump(t0 + Recovery.ms(3));

    const next = try pair.client_driver.tryOpenStream(.uni);
    try testing.expectEqual(@as(u64, 6), next.id);
    _ = try pair.client_driver.writeStream(next, "next");
    try pair.pump(t0 + Recovery.ms(4));
    const next_server = (try pair.server_driver.acceptStream()).?;
    try testing.expectEqual(@as(u64, 6), next_server.id);
    pair.client_driver.releaseStream(next);
    pair.server_driver.releaseStream(next_server);
    try pair.pump(t0 + Recovery.ms(5));
}

// RFC 9000 §10.2 — local close enters `.closing` and emits CONNECTION_CLOSE on
// the next `pollTransmit`, without sending inside `close()` or `feed()`.
test "Driver: pull-mode close queues CONNECTION_CLOSE for pollTransmit and enforces buffer cap" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 1_000_000_000;
    try pair.init(5_000, 2, t0);
    try pair.pump(t0);
    try testing.expectEqual(Phase.established, pair.client_driver.phase);
    try testing.expectEqual(Phase.established, pair.server_driver.phase);

    // A short output buffer fails with BufferTooSmall before mutating state.
    var sc = pair.scratch();
    var tiny: [64]u8 = undefined;
    try testing.expectError(
        error.BufferTooSmall,
        pair.client_driver.pollTransmit(t0, &tiny, &sc),
    );
    try testing.expectEqual(Phase.established, pair.client_driver.phase);

    // Local close queues CONNECTION_CLOSE; phase stays `.closing` until polled.
    pair.client_driver.close(42);
    try testing.expectEqual(Phase.closing, pair.client_driver.phase);
    var out: [TestPair.max_dg]u8 = undefined;
    const tx = (try pair.client_driver.pollTransmit(t0, &out, &sc)) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(TestPair.server_addr, tx.dest);
    try testing.expectEqual(Phase.closed, pair.client_driver.phase);

    // Feeding that datagram to the server closes the server cleanly.
    pair.server_driver.feed(t0, TestPair.client_addr, out[0..tx.len], &sc);
    try testing.expectEqual(Phase.closed, pair.server_driver.phase);
    try testing.expectEqual(error.ConnectionClosed, pair.server_driver.failure);
}

test "Driver: mid-handshake close sends a padded transport Initial close" {
    const pair = &test_pair;
    pair.* = .{};
    pair.server_confirmed = false;
    const t0: Duration = 1_100_000_000;
    try pair.init(5_000, 2, t0);
    pair.client_stub.outbox = &.{.{ .level = .initial, .bytes = "ClientHello" }};
    pair.client_stub.outbox_at = 0;
    pair.client_stub.app_secrets = null;
    pair.server_stub.app_secrets = null;

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    const first = (try pair.client_driver.pollTransmit(t0, &out, &sc)) orelse return error.TestUnexpectedResult;
    try testing.expect(packet.isInitial(out[0..first.len]));
    pair.server_driver.feed(t0, TestPair.client_addr, out[0..first.len], &sc);
    try testing.expectEqual(Phase.handshaking, pair.server_driver.phase);

    // The client closes before it receives the server's first response, so
    // Initial is still its highest packet number space with keys.
    pair.client_driver.close(0x100);
    const tx = (try pair.client_driver.pollTransmit(t0, &out, &sc)) orelse return error.TestUnexpectedResult;
    try testing.expect(tx.len >= Conn.min_initial_datagram);
    try testing.expect(packet.isInitial(out[0..tx.len]));

    pair.server_driver.feed(t0, TestPair.client_addr, out[0..tx.len], &sc);
    try testing.expectEqual(Phase.closed, pair.server_driver.phase);
    try testing.expectEqual(error.ConnectionClosed, pair.server_driver.failure);
    const received = sc.frames[0].connection_close;
    try testing.expect(!received.application);
    try testing.expectEqual(error_code.Transport.application_error.toInt(), received.error_code);
    try testing.expectEqual(@as(?u64, 0), received.frame_type);
    try testing.expectEqualStrings("", received.reason);
}

// RFC 9000 §4.6 — opening a stream before establishment or without peer credit
// returns a retryable error rather than blocking, and succeeds once credit lands.
test "Driver: non-blocking tryOpenStream before established and without peer credit" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 1_000_000_000;
    // Start with zero peer bidi stream credit.
    try pair.init(5_000, 0, t0);
    try testing.expectEqual(Phase.handshaking, pair.client_driver.phase);
    try testing.expectError(error.NotEstablished, pair.client_driver.tryOpenStream(.bidi));

    try pair.pump(t0);
    try testing.expectEqual(Phase.established, pair.client_driver.phase);
    try testing.expectError(error.NoStreamCredit, pair.client_driver.tryOpenStream(.bidi));

    // Server grants 1 bidi stream; client receives MAX_STREAMS + `.stream_credit`.
    try pair.server_driver.conn.allowStreams(.bidi, 1);
    while (pair.client_driver.pollEvent() != null) {}
    try pair.pump(t0 + Recovery.ms(1));

    var saw_credit = false;
    while (pair.client_driver.pollEvent()) |ev| {
        if (ev == .stream_credit and ev.stream_credit == .bidi) saw_credit = true;
    }
    try testing.expect(saw_credit);

    const h = try pair.client_driver.tryOpenStream(.bidi);
    try testing.expectEqual(@as(u64, 0), h.id);
    try testing.expectEqual(@as(usize, 4), try pair.client_driver.writeStream(h, "ping"));
    try pair.pump(t0 + Recovery.ms(2));

    const sh = (try pair.server_driver.acceptStream()) orelse return error.TestUnexpectedResult;
    var buf: [16]u8 = undefined;
    const n = try pair.server_driver.readStream(sh, &buf);
    try testing.expectEqualStrings("ping", buf[0..n]);
}

// RFC 9000 §9 & §10.1 — foreign-source datagrams are silently dropped without
// resetting the idle timer, and `advance` closes on idle expiry.
test "Driver: foreign-source drop, idle timeout, and dropped/reordered/duplicated delivery" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 5_000_000_000;
    try pair.init(100, 2, t0);
    try pair.pump(t0);

    const h = try pair.client_driver.tryOpenStream(.bidi);
    var sc = pair.scratch();
    var pkt1: [TestPair.max_dg]u8 = undefined;
    var pkt2: [TestPair.max_dg]u8 = undefined;

    // Emit two packets carrying distinct stream writes; deliver them out of
    // order and duplicate the second, plus inject a foreign-source copy.
    _ = try pair.client_driver.writeStream(h, "hello ");
    const tx1 = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(1), &pkt1, &sc)).?;
    _ = try pair.client_driver.writeStream(h, "world");
    const tx2 = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(2), &pkt2, &sc)).?;

    // Unauthenticated foreign datagram is dropped silently without touching server state.
    const foreign: Address = .ip4(.{ 127, 0, 0, 2 }, 55555);
    var copy_foreign = pkt1;
    copy_foreign[tx1.len - 1] ^= 0xff;
    pair.server_driver.feed(t0 + Recovery.ms(50), foreign, copy_foreign[0..tx1.len], &sc);
    try testing.expectEqual(t0, pair.server_driver.received_at);
    try testing.expect(pair.server_driver.peer.eql(TestPair.client_addr));

    // Clients always drop foreign-source datagrams silently.
    var client_foreign = pkt1;
    pair.client_driver.feed(t0 + Recovery.ms(50), foreign, client_foreign[0..tx1.len], &sc);
    try testing.expectEqual(t0, pair.client_driver.received_at);

    // Reordered delivery (pkt2 before pkt1) + duplicate of pkt2.
    var dup2 = pkt2;
    pair.server_driver.feed(t0 + Recovery.ms(5), TestPair.client_addr, pkt2[0..tx2.len], &sc);
    pair.server_driver.feed(t0 + Recovery.ms(6), TestPair.client_addr, dup2[0..tx2.len], &sc);
    pair.server_driver.feed(t0 + Recovery.ms(7), TestPair.client_addr, pkt1[0..tx1.len], &sc);

    const sh = (try pair.server_driver.acceptStream()) orelse return error.TestUnexpectedResult;
    var read_buf: [32]u8 = undefined;
    const n = try pair.server_driver.readStream(sh, &read_buf);
    try testing.expectEqualStrings("hello world", read_buf[0..n]);

    // Drop a third packet, then let the PTO timer fire via `advance` and prove
    // recovery retransmits the dropped bytes.
    try pair.pump(t0 + Recovery.ms(8));
    _ = try pair.client_driver.writeStream(h, "!");
    var dropped: [TestPair.max_dg]u8 = undefined;
    _ = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(9), &dropped, &sc)).?;
    // Advance past PTO (initial_rtt 333ms -> ~1s) while keeping idle alive on client.
    pair.client_driver.idle_timeout = 5_000 * std.time.ns_per_ms;
    pair.server_driver.idle_timeout = 5_000 * std.time.ns_per_ms;
    const deadline = pair.client_driver.nextDeadline().?;
    pair.client_driver.advance(deadline, &sc);
    // Probe + retransmit delivers "!" after recovery declares the dropped packet lost.
    try pair.pump(deadline + Recovery.ms(1));
    // Trigger loss detection by delivering the probe + ACK, then advancing loss timer.
    if (pair.client_driver.nextDeadline()) |d2| {
        pair.client_driver.advance(d2, &sc);
        try pair.pump(d2 + Recovery.ms(1));
    }
    const n2 = try pair.server_driver.readStream(sh, &read_buf);
    try testing.expectEqualStrings("!", read_buf[0..n2]);

    // Idle timeout closes the connection without queuing CONNECTION_CLOSE.
    pair.client_driver.idle_timeout = 50 * std.time.ns_per_ms;
    const idle_at = pair.client_driver.idleDeadline().?;
    pair.client_driver.advance(idle_at, &sc);
    try testing.expectEqual(Phase.closed, pair.client_driver.phase);
    try testing.expectEqual(error.IdleTimeout, pair.client_driver.failure);
    try testing.expectEqual(@as(?Transmit, null), try pair.client_driver.pollTransmit(idle_at, &pkt1, &sc));
}

// RFC 9000 §10.2 — a protocol error transitions to `.closing` without sending
// inline; `BufferTooSmall` leaves `.closing` intact for retry, and the next
// adequately sized `pollTransmit` emits transport CONNECTION_CLOSE.
test "Driver: protocol fail queues transport CONNECTION_CLOSE and survives BufferTooSmall" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 2_000_000_000;
    try pair.init(5_000, 2, t0);
    try pair.pump(t0);

    var sc = pair.scratch();
    pair.client_driver.fail(error.ProtocolViolation);
    try testing.expectEqual(Phase.closing, pair.client_driver.phase);

    var tiny: [32]u8 = undefined;
    try testing.expectError(
        error.BufferTooSmall,
        pair.client_driver.pollTransmit(t0, &tiny, &sc),
    );
    try testing.expectEqual(Phase.closing, pair.client_driver.phase);

    var out: [TestPair.max_dg]u8 = undefined;
    const tx = (try pair.client_driver.pollTransmit(t0, &out, &sc)) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(Phase.closed, pair.client_driver.phase);

    pair.server_driver.feed(t0, TestPair.client_addr, out[0..tx.len], &sc);
    try testing.expectEqual(Phase.closed, pair.server_driver.phase);
    try testing.expectEqual(error.ConnectionClosed, pair.server_driver.failure);
}

// RFC 9001 §6 — peer-initiated 1-RTT key update succeeds through `Driver` and
// application streams continue seamlessly on the new key phase.
test "Driver: peer-initiated 1-RTT key update" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 3_000_000_000;
    try pair.init(5_000, 2, t0);
    try pair.pump(t0);

    const h = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(h, "before");
    try pair.pump(t0 + Recovery.ms(1));

    const sh = (try pair.server_driver.acceptStream()) orelse return error.TestUnexpectedResult;
    var buf: [32]u8 = undefined;
    try testing.expectEqualStrings("before", buf[0..try pair.server_driver.readStream(sh, &buf)]);

    // Server rotates 1-RTT keys and replies on key phase 1.
    try pair.server_driver.conn.initiateKeyUpdate();
    _ = try pair.server_driver.writeStream(sh, "after-ku");
    try pair.pump(t0 + Recovery.ms(2));

    try testing.expectEqualStrings("after-ku", buf[0..try pair.client_driver.readStream(h, &buf)]);
    try testing.expectEqual(
        pair.server_driver.conn.app_keys.key_phase,
        pair.client_driver.conn.app_keys.key_phase,
    );
    try testing.expect(pair.client_driver.conn.app_keys.key_phase);
}

const auto_key_bulk_len = 256 * 1024 + 137;

fn autoKeyByte(offset: u64, salt: u64) u8 {
    return @truncate((offset *% 131 +% salt) % 251);
}

fn writeAutoKeyBulk(driver: *Driver, h: Held, written: *usize, salt: u64) !void {
    if (written.* == auto_key_bulk_len) return;
    var bytes: [2048]u8 = undefined;
    const count = @min(bytes.len, auto_key_bulk_len - written.*);
    for (bytes[0..count], 0..) |*byte, index| {
        byte.* = autoKeyByte(@intCast(written.* + index), salt);
    }
    const accepted = driver.writeStream(h, bytes[0..count]) catch |err| switch (err) {
        error.WouldBlock => return,
        else => |e| return e,
    };
    written.* += accepted;
    if (written.* == auto_key_bulk_len) try driver.finishSending(h);
}

fn readAutoKeyBulk(driver: *Driver, h: Held, read_total: *usize, salt: u64) !void {
    var bytes: [2048]u8 = undefined;
    const count = driver.readStream(h, &bytes) catch |err| switch (err) {
        error.WouldBlock => return,
        else => |e| return e,
    };
    if (count == 0) return;
    for (bytes[0..count], 0..) |byte, index| {
        try testing.expectEqual(autoKeyByte(@intCast(read_total.* + index), salt), byte);
    }
    read_total.* += count;
    try testing.expect(read_total.* <= auto_key_bulk_len);
}

fn runAutoKeyBulk(active_role: Conn.Role) !void {
    const pair = &test_pair;
    pair.* = .{};
    if (active_role == .client) {
        pair.client_max_packets_per_key = 16;
    } else {
        pair.server_max_packets_per_key = 16;
    }
    const t0: Duration = 3_100_000_000;
    try pair.init(5_000, 1, t0);
    try pair.pump(t0);

    const client_handle = try pair.client_driver.tryOpenStream(.bidi);
    var server_handle: ?Held = null;
    var client_written: usize = 0;
    var server_written: usize = 0;
    var client_read: usize = 0;
    var server_read: usize = 0;
    var rounds: usize = 0;
    while (rounds < 4096) : (rounds += 1) {
        try writeAutoKeyBulk(&pair.client_driver, client_handle, &client_written, 17);
        if (server_handle) |handle| {
            try writeAutoKeyBulk(&pair.server_driver, handle, &server_written, 203);
        }
        try pair.pump(t0 + Recovery.ms(@intCast(rounds + 1)));
        if (server_handle == null) server_handle = try pair.server_driver.acceptStream();
        try readAutoKeyBulk(&pair.client_driver, client_handle, &client_read, 203);
        if (server_handle) |handle| {
            try readAutoKeyBulk(&pair.server_driver, handle, &server_read, 17);
        }
        if (client_written == auto_key_bulk_len and server_written == auto_key_bulk_len and
            client_read == auto_key_bulk_len and server_read == auto_key_bulk_len) break;
    }

    try testing.expectEqual(auto_key_bulk_len, client_written);
    try testing.expectEqual(auto_key_bulk_len, server_written);
    try testing.expectEqual(auto_key_bulk_len, client_read);
    try testing.expectEqual(auto_key_bulk_len, server_read);
    const active = if (active_role == .client) &pair.client_conn else &pair.server_conn;
    const passive = if (active_role == .client) &pair.server_conn else &pair.client_conn;
    try testing.expect(active.key_update_count >= 4);
    try testing.expect(passive.key_update_count >= 4);
    try testing.expectEqual(active.key_update_count % 2 == 1, active.app_keys.key_phase);
    try testing.expectEqual(passive.key_update_count % 2 == 1, passive.app_keys.key_phase);
    try testing.expectEqual(@as(u64, 0), active.app_auth_failures);
    try testing.expectEqual(@as(u64, 0), passive.app_auth_failures);
    try testing.expect(pair.client_driver.phase == .established);
    try testing.expect(pair.server_driver.phase == .established);
}

// RFC 9001 §6.2 & §6.6 — the client rotates automatically through many key
// generations while 256 KiB travels in each direction without changing a byte.
test "Driver: client-initiated automatic key updates carry bulk streams" {
    try runAutoKeyBulk(.client);
}

// RFC 9001 §6.2 & §6.6 — the same transfer with only the server's budget low.
test "Driver: server-initiated automatic key updates carry bulk streams" {
    try runAutoKeyBulk(.server);
}

// RFC 9001 §4.1.2 & §6.2 — a server does not initiate its first key update
// until HANDSHAKE_DONE is acknowledged, so losing that frame cannot make an
// early phase change arrive while the client's handshake is unconfirmed.
test "Driver: lost HANDSHAKE_DONE holds the server's first automatic key update" {
    const pair = &test_pair;
    pair.* = .{ .server_max_packets_per_key = 4 };
    const t0: Duration = 3_125_000_000;
    try pair.init(5_000, 1, t0);

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    var dropped_done = false;
    var handshake_rounds: usize = 0;
    while (!dropped_done and handshake_rounds < 16) : (handshake_rounds += 1) {
        while (try pair.client_driver.pollTransmit(t0, &out, &sc)) |tx| {
            pair.server_driver.feed(t0, TestPair.client_addr, out[0..tx.len], &sc);
        }
        while (true) {
            const sent_before = pair.server_conn.confirmation_sent;
            const tx = (try pair.server_driver.pollTransmit(t0, &out, &sc)) orelse break;
            if (!sent_before and pair.server_conn.confirmation_sent) {
                dropped_done = true;
                break;
            }
            pair.client_driver.feed(t0, TestPair.server_addr, out[0..tx.len], &sc);
        }
    }
    try testing.expect(dropped_done);
    try testing.expectEqual(Phase.established, pair.client_driver.phase);
    try testing.expectEqual(Phase.established, pair.server_driver.phase);
    try testing.expect(!pair.client_driver.receivedHandshakeDone());

    const client_handle = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(client_handle, "before-done");
    while (try pair.client_driver.pollTransmit(t0 + Recovery.ms(1), &out, &sc)) |tx| {
        pair.server_driver.feed(t0 + Recovery.ms(1), TestPair.client_addr, out[0..tx.len], &sc);
    }
    const server_handle = (try pair.server_driver.acceptStream()) orelse
        return error.TestUnexpectedResult;
    var request: [32]u8 = undefined;
    try testing.expectEqualStrings(
        "before-done",
        request[0..try pair.server_driver.readStream(server_handle, &request)],
    );

    // Cross the server's small budget while its only HANDSHAKE_DONE is lost.
    // This must remain the original key phase until the retransmission is ACKed.
    var response: [4096]u8 = undefined;
    for (&response, 0..) |*byte, index| byte.* = @truncate(index);
    const response_len = try pair.server_driver.writeStream(server_handle, &response);
    try testing.expect(response_len > 0);
    while (try pair.server_driver.pollTransmit(t0 + Recovery.ms(2), &out, &sc)) |tx| {
        pair.client_driver.feed(t0 + Recovery.ms(2), TestPair.server_addr, out[0..tx.len], &sc);
    }
    try testing.expectEqual(Phase.established, pair.client_driver.phase);
    try testing.expectEqual(Phase.established, pair.server_driver.phase);
    try testing.expect(pair.server_conn.app_keys_sealed >= pair.server_conn.max_packets_per_key);
    try testing.expectEqual(@as(u64, 0), pair.server_conn.key_update_count);
    var received_response: [4096]u8 = undefined;
    const received_len = try pair.client_driver.readStream(client_handle, &received_response);
    try testing.expectEqualSlices(u8, response[0..response_len], received_response[0..received_len]);

    // Loss recovery retransmits HANDSHAKE_DONE; its ACK then releases the
    // deferred update without ever exposing an unconfirmed client to it.
    var now = t0 + Recovery.ms(3);
    var recovery_rounds: usize = 0;
    while (recovery_rounds < 256) : (recovery_rounds += 1) {
        pair.client_driver.advance(now, &sc);
        pair.server_driver.advance(now, &sc);
        try pair.pump(now);
        if (pair.client_driver.receivedHandshakeDone() and
            pair.server_conn.confirmation_sent and
            pair.server_conn.confirmation == .idle) break;
        now += Recovery.ms(1);
    }
    try testing.expect(pair.client_driver.receivedHandshakeDone());
    try testing.expect(pair.server_conn.confirmation == .idle);
    try testing.expect(pair.client_driver.failure != error.KeyUpdate);
    try testing.expect(pair.server_driver.failure != error.KeyUpdate);
    try testing.expectEqual(Phase.established, pair.client_driver.phase);
    try testing.expectEqual(Phase.established, pair.server_driver.phase);

    _ = try pair.client_driver.writeStream(client_handle, "after-done");
    try pair.pump(now + Recovery.ms(1));
    try testing.expectEqualStrings(
        "after-done",
        request[0..try pair.server_driver.readStream(server_handle, &request)],
    );
    _ = try pair.server_driver.writeStream(server_handle, "reply");
    try pair.pump(now + Recovery.ms(2));
    try testing.expectEqualStrings(
        "reply",
        received_response[0..try pair.client_driver.readStream(client_handle, &received_response)],
    );
    try testing.expect(pair.server_conn.key_update_count > 0);
}

// RFC 9001 §6.6 — the final permitted AES-GCM seal is reserved for the close
// that reports AEAD_LIMIT_REACHED, rather than consumed by queued stream data.
test "Driver: AES-GCM limit delivers CONNECTION_CLOSE with the reserved seal" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 3_150_000_000;
    try pair.init(5_000, 1, t0);
    try pair.pump(t0);

    const h = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(h, "must not consume the final seal");
    pair.client_conn.app_keys_sealed = Conn.aead_aes_gcm_confidentiality_limit - 1;
    pair.client_conn.app_keys.send_acked = false;
    const updates = pair.client_conn.key_update_count;
    const next_pn = pair.client_conn.app.?.next_packet_number;

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    const close_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(1), &out, &sc)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(Phase.closed, pair.client_driver.phase);
    try testing.expectEqual(error.AeadLimit, pair.client_driver.failure);
    try testing.expectEqual(updates, pair.client_conn.key_update_count);
    try testing.expectEqual(next_pn + 1, pair.client_conn.app.?.next_packet_number);
    try testing.expectEqual(
        Conn.aead_aes_gcm_confidentiality_limit,
        pair.client_conn.app_keys_sealed,
    );

    pair.server_driver.feed(t0 + Recovery.ms(1), TestPair.client_addr, out[0..close_tx.len], &sc);
    try testing.expectEqual(Phase.closed, pair.server_driver.phase);
    try testing.expectEqual(error.ConnectionClosed, pair.server_driver.failure);
    const received = pair.server_driver.peerClose() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 0x0f), received.error_code);
    try testing.expect(!received.application);
    try testing.expect(pair.client_conn.app_keys_sealed <= Conn.aead_aes_gcm_confidentiality_limit);
}

// RFC 9000 §10.2.1 — a closing endpoint may repeat CONNECTION_CLOSE without an
// automatic key update trying to rotate keys on an already-closing connection.
test "Conn: repeated close skips automatic key rotation" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 3_175_000_000;
    try pair.init(5_000, 1, t0);
    try pair.pump(t0);

    const conn = &pair.client_conn;
    conn.max_packets_per_key = 1;
    conn.app_keys_sealed = 1;
    conn.app_keys.send_acked = false;
    const updates = conn.key_update_count;
    const args: Conn.Close = .{
        .error_code = 0,
        .application = true,
        .frame_type = 0,
        .reason = "",
    };
    var frames: [64]u8 = undefined;
    var out: [TestPair.max_dg]u8 = undefined;
    _ = (try conn.close(args, &frames, &out, @intCast(out.len), t0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(Conn.State.closing, conn.state);

    // This used to enter initiateKeyUpdate from the repeated close and return
    // error.Closed because the connection was already in `.closing`.
    conn.app_keys.send_acked = true;
    _ = (try conn.close(args, &frames, &out, @intCast(out.len), t0 + 1)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(updates, conn.key_update_count);
    try testing.expectEqual(@as(u64, 3), conn.app_keys_sealed);
}

// RFC 9001 §6.2 — crossing the budget without a current-phase ACK neither
// starts another update nor spins; the first later ACK permits the pending one.
test "Driver: automatic key update waits for current key phase acknowledgment" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 3_200_000_000;
    try pair.init(5_000, 1, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));
    try testing.expect(pair.client_conn.app_keys.send_acked);

    pair.client_conn.max_packets_per_key = 1;
    const initial_count = pair.client_conn.key_update_count;
    const initial_phase = pair.client_conn.app_keys.key_phase;
    var packets: [6][128]u8 = undefined;
    var lengths: [6]u32 = undefined;
    lengths[0] = try pair.client_conn.writeFrames(.app, &.{0x01}, &packets[0], .data(t0 + Recovery.ms(31)));
    try testing.expectEqual(initial_count + 1, pair.client_conn.key_update_count);
    try testing.expectEqual(!initial_phase, pair.client_conn.app_keys.key_phase);
    try testing.expect(!pair.client_conn.app_keys.send_acked);

    // No packet from this new phase is acknowledged. More sends are legal, but
    // none may initiate a second update, however far past the soft budget they go.
    for (1..packets.len) |index| {
        lengths[index] = try pair.client_conn.writeFrames(
            .app,
            &.{0x01},
            &packets[index],
            .data(t0 + Recovery.ms(@intCast(31 + index))),
        );
        try testing.expectEqual(initial_count + 1, pair.client_conn.key_update_count);
        try testing.expectEqual(!initial_phase, pair.client_conn.app_keys.key_phase);
        try testing.expectError(error.KeyUpdate, pair.client_conn.initiateKeyUpdate());
    }

    var sc = pair.scratch();
    for (&packets, lengths) |*bytes, len| {
        pair.server_driver.feed(t0 + Recovery.ms(40), TestPair.client_addr, bytes[0..len], &sc);
    }
    try pair.pump(t0 + Recovery.ms(41));
    try testing.expect(pair.client_conn.key_update_count > initial_count + 1);
    try testing.expect(pair.client_driver.phase == .established);
    try testing.expect(pair.server_driver.phase == .established);

    // The configurable budget is soft while an update is unconfirmed; the RFC's
    // absolute AES-GCM ceiling is not. Refuse before sealing past that ceiling.
    pair.client_conn.app_keys_sealed = Conn.aead_aes_gcm_confidentiality_limit;
    pair.client_conn.app_keys.send_acked = false;
    var blocked: [128]u8 = undefined;
    try testing.expectError(
        error.AeadLimit,
        pair.client_conn.writeFrames(.app, &.{0x01}, &blocked, .data(t0 + Recovery.ms(42))),
    );
}

const lossy_batch_capacity = 16;

fn exchangeLossyBatch(
    sender: *Driver,
    receiver: *Driver,
    source: Address,
    sequence: *u64,
    dropped: *u64,
    now: Duration,
    scratch: *Scratch,
) !u64 {
    var packets: [lossy_batch_capacity][TestPair.max_dg]u8 = undefined;
    var lengths: [lossy_batch_capacity]u32 = undefined;
    var count: usize = 0;
    var polled: u64 = 0;
    while (count < packets.len) {
        const tx = (try sender.pollTransmit(now, &packets[count], scratch)) orelse break;
        polled += 1;
        const index = sequence.*;
        sequence.* += 1;
        if (index % 7 == 0) {
            dropped.* += 1;
            continue;
        }
        lengths[count] = tx.len;
        count += 1;
    }
    // Reverse every surviving flight: adjacent packets, including packets on
    // opposite sides of a key-phase boundary, arrive in the opposite order.
    mem.reverse([TestPair.max_dg]u8, packets[0..count]);
    mem.reverse(u32, lengths[0..count]);
    for (0..count) |index| receiver.feed(now, source, packets[index][0..lengths[index]], scratch);
    return polled;
}

// RFC 9001 §6.2, §6.5 & §6.6 — both endpoints rotate at a 16-packet budget
// while deterministic 1-in-7 loss and reversed flights exercise old-key opens.
test "Driver: simultaneous automatic key updates survive loss and reordering" {
    const pair = &test_pair;
    pair.* = .{
        .client_max_packets_per_key = 16,
        .server_max_packets_per_key = 16,
    };
    const t0: Duration = 3_300_000_000;
    try pair.init(5_000, 1, t0);
    try pair.pump(t0);

    const client_handle = try pair.client_driver.tryOpenStream(.bidi);
    var server_handle: ?Held = null;
    var client_written: usize = 0;
    var server_written: usize = 0;
    var client_read: usize = 0;
    var server_read: usize = 0;
    var client_sequence: u64 = 0;
    var server_sequence: u64 = 0;
    var client_dropped: u64 = 0;
    var server_dropped: u64 = 0;
    var sc = pair.scratch();
    var now = t0 + Recovery.ms(1);
    var rounds: usize = 0;
    while (rounds < 20_000) : (rounds += 1) {
        try writeAutoKeyBulk(&pair.client_driver, client_handle, &client_written, 29);
        if (server_handle) |handle| {
            try writeAutoKeyBulk(&pair.server_driver, handle, &server_written, 211);
        }
        const up = try exchangeLossyBatch(
            &pair.client_driver,
            &pair.server_driver,
            TestPair.client_addr,
            &client_sequence,
            &client_dropped,
            now,
            &sc,
        );
        if (server_handle == null) server_handle = try pair.server_driver.acceptStream();
        const down = try exchangeLossyBatch(
            &pair.server_driver,
            &pair.client_driver,
            TestPair.server_addr,
            &server_sequence,
            &server_dropped,
            now,
            &sc,
        );
        try readAutoKeyBulk(&pair.client_driver, client_handle, &client_read, 211);
        if (server_handle) |handle| {
            try readAutoKeyBulk(&pair.server_driver, handle, &server_read, 29);
        }
        if (client_written == auto_key_bulk_len and server_written == auto_key_bulk_len and
            client_read == auto_key_bulk_len and server_read == auto_key_bulk_len) break;

        if (up == 0 and down == 0) {
            const client_deadline = pair.client_driver.nextDeadline();
            const server_deadline = pair.server_driver.nextDeadline();
            const next = if (client_deadline != null and server_deadline != null)
                @min(client_deadline.?, server_deadline.?)
            else
                client_deadline orelse server_deadline orelse return error.TestUnexpectedResult;
            now = @max(next, now + 1);
        } else {
            now += Recovery.ms(1);
        }
        pair.client_driver.advance(now, &sc);
        pair.server_driver.advance(now, &sc);
        try testing.expect(pair.client_driver.phase == .established);
        try testing.expect(pair.server_driver.phase == .established);
    }

    try testing.expectEqual(auto_key_bulk_len, client_written);
    try testing.expectEqual(auto_key_bulk_len, server_written);
    try testing.expectEqual(auto_key_bulk_len, client_read);
    try testing.expectEqual(auto_key_bulk_len, server_read);
    try testing.expect(client_dropped > 0 and server_dropped > 0);
    try testing.expect(
        pair.client_conn.app_prev_keys_opened + pair.server_conn.app_prev_keys_opened > 0,
    );
    try testing.expect(pair.client_conn.key_update_count >= 4);
    try testing.expect(pair.server_conn.key_update_count >= 4);
    try testing.expectEqual(@as(u64, 0), pair.client_conn.app_auth_failures);
    try testing.expectEqual(@as(u64, 0), pair.server_conn.app_auth_failures);
    try testing.expect(pair.client_driver.phase == .established);
    try testing.expect(pair.server_driver.phase == .established);
}

// RFC 9000 §4.6 — a bounded pending-open queue above `Driver` drains
// deterministically on `.established` and `.stream_credit` and fails cleanly on close.
test "Driver: bounded pending-open queue drains on credit and fails on close" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 4_000_000_000;
    try pair.init(5_000, 1, t0);

    // Queue 3 pending opens while handshaking.
    var pending: [32]u8 = undefined;
    var pending_head: usize = 0;
    var pending_len: usize = 0;
    for (0..3) |tag| {
        try testing.expectError(error.NotEstablished, pair.client_driver.tryOpenStream(.bidi));
        pending[pending_len] = @intCast(tag);
        pending_len += 1;
    }

    // Establish: exactly 1 credit available -> first pending open succeeds, second gets NoStreamCredit.
    try pair.pump(t0);
    var opened: [3]?Held = .{ null, null, null };
    while (pending_len > 0) {
        const h = pair.client_driver.tryOpenStream(.bidi) catch |err| switch (err) {
            error.NotEstablished, error.NoStreamCredit => break,
            else => return err,
        };
        opened[pending[pending_head]] = h;
        pending_head += 1;
        pending_len -= 1;
    }
    try testing.expect(opened[0] != null);
    try testing.expectEqual(@as(u64, 0), opened[0].?.id);
    try testing.expectEqual(@as(usize, 2), pending_len);

    // Server grants 1 more bidi credit -> second pending open succeeds in FIFO order.
    try pair.server_driver.conn.allowStreams(.bidi, 1);
    try pair.pump(t0 + Recovery.ms(1));
    while (pending_len > 0) {
        const h = pair.client_driver.tryOpenStream(.bidi) catch |err| switch (err) {
            error.NotEstablished, error.NoStreamCredit => break,
            else => return err,
        };
        opened[pending[pending_head]] = h;
        pending_head += 1;
        pending_len -= 1;
    }
    try testing.expect(opened[1] != null);
    try testing.expectEqual(@as(u64, 4), opened[1].?.id);
    try testing.expectEqual(@as(usize, 1), pending_len);

    // Connection closes -> remaining pending open fails deterministically with ConnectionClosed.
    pair.server_driver.close(0);
    try pair.pump(t0 + Recovery.ms(2));
    try testing.expectError(error.ConnectionClosed, pair.client_driver.tryOpenStream(.bidi));
}

test "Driver.Buffers.recv_limit separates the initial window from the ring ceiling" {
    var entry: Conn.Stream = Conn.Stream.empty;
    var send: [8]u8 = undefined;
    var recv: [64]u8 = undefined;
    place(&entry, .{ .send = &send, .recv = &recv, .recv_limit = 16 });
    try testing.expectEqual(@as(u64, 16), entry.recv_limit_bytes);
    try testing.expectEqual(@as(usize, 64), entry.recv_buffer.len);

    var full_entry: Conn.Stream = Conn.Stream.empty;
    place(&full_entry, .{ .send = &send, .recv = &recv, .recv_limit = 0 });
    try testing.expectEqual(@as(u64, 64), full_entry.recv_limit_bytes);
}

fn totalRecoveryInFlight(driver: *const Driver) u64 {
    return driver.spaceInFlightBytes(.initial) +
        driver.spaceInFlightBytes(.handshake) +
        driver.spaceInFlightBytes(.app);
}

// RFC 9002 §6.4, §7.2, §7.3.1 — slow start grows cwnd by acknowledged bytes,
// and in-flight accounting stays exact across handshake space discard and 1-RTT.
test "Driver: slow start growth and exact in-flight accounting" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 10_000_000_000;
    try pair.init(5_000, 2, t0);

    try testing.expectEqual(@as(u64, 10 * TestPair.max_dg), pair.client_driver.congestion.window);
    try testing.expect(pair.client_driver.congestion.inSlowStart());

    try pair.pump(t0);
    // Flush delayed 1-RTT ACK for the post-confirmation NEW_CONNECTION_ID.
    try pair.pump(t0 + Recovery.ms(30));
    // All Initial/Handshake packets are acked or discarded; nothing leaked in flight.
    try testing.expectEqual(@as(u64, 0), pair.client_driver.congestion.bytes_in_flight);
    try testing.expectEqual(
        totalRecoveryInFlight(&pair.client_driver),
        pair.client_driver.congestion.bytes_in_flight,
    );

    const before_window = pair.client_driver.congestion.window;
    const h = try pair.client_driver.tryOpenStream(.bidi);
    var payload_data: [1000]u8 = @splat(0xab);
    _ = try pair.client_driver.writeStream(h, &payload_data);

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    const tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(1), &out, &sc)).?;
    try testing.expectEqual(@as(u64, tx.len), pair.client_driver.congestion.bytes_in_flight);
    try testing.expectEqual(
        totalRecoveryInFlight(&pair.client_driver),
        pair.client_driver.congestion.bytes_in_flight,
    );

    // Deliver to server and feed back the ACK (advance past max_ack_delay so ACK leaves).
    pair.server_driver.feed(t0 + Recovery.ms(2), TestPair.client_addr, out[0..tx.len], &sc);
    const ack_t = t0 + Recovery.ms(50);
    while (try pair.server_driver.pollTransmit(ack_t, &out, &sc)) |stx| {
        pair.client_driver.feed(ack_t, TestPair.server_addr, out[0..stx.len], &sc);
    }

    try testing.expectEqual(@as(u64, 0), pair.client_driver.congestion.bytes_in_flight);
    try testing.expectEqual(before_window + tx.len, pair.client_driver.congestion.window);
    try testing.expect(pair.client_driver.congestion.inSlowStart());
}

// RFC 9002 §7.1 & §6.2.4 — congestion window blocks new stream data and
// `hasImmediateTransmit`, while standalone ACKs and PTO probes bypass cwnd,
// and incoming ACKs unblock transmission.
test "Driver: cwnd blocks stream data, allows standalone ACK and PTO probe, unblocks on ACK" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 20_000_000_000;
    try pair.init(5_000, 2, t0);
    try pair.pump(t0);

    // Tighten cwnd to 2 * max_datagram (2560 B) while stream ring holds 4096 B.
    pair.client_driver.congestion.window = pair.client_driver.congestion.minimumWindow();
    const cwnd = pair.client_driver.congestion.window;

    const h = try pair.client_driver.tryOpenStream(.bidi);
    var big: [4000]u8 = @splat(0x55);
    const written = try pair.client_driver.writeStream(h, &big);
    try testing.expectEqual(@as(usize, 4000), written);

    var sc = pair.scratch();
    var sent_pkts: [8][TestPair.max_dg]u8 = undefined;
    var sent_lens: [8]u32 = undefined;
    var sent_count: usize = 0;

    // Drain until cwnd blocks further transmission.
    while (try pair.client_driver.pollTransmit(t0 + Recovery.ms(1), &sent_pkts[sent_count], &sc)) |tx| {
        sent_lens[sent_count] = tx.len;
        sent_count += 1;
        try testing.expect(pair.client_driver.congestion.bytes_in_flight <= cwnd);
        try testing.expect(sent_count < sent_pkts.len);
    }
    try testing.expect(sent_count >= 1);
    try testing.expect(pair.client_driver.congestion.bytes_in_flight > 0);
    try testing.expect(pair.client_driver.congestion.bytes_in_flight <= cwnd);
    try testing.expect(!pair.client_driver.hasImmediateTransmit(t0 + Recovery.ms(1)));

    // Standalone ACK still bypasses cwnd when server sends ack-eliciting packets.
    var srv_ping: [64]u8 = undefined;
    const sp1 = try pair.server_driver.conn.writeFrames(.app, &.{0x01}, &srv_ping, .data(t0 + Recovery.ms(2)));
    pair.client_driver.feed(t0 + Recovery.ms(2), TestPair.server_addr, srv_ping[0..sp1], &sc);
    const sp2 = try pair.server_driver.conn.writeFrames(.app, &.{0x01}, &srv_ping, .data(t0 + Recovery.ms(2)));
    pair.client_driver.feed(t0 + Recovery.ms(2), TestPair.server_addr, srv_ping[0..sp2], &sc);
    try testing.expect(pair.client_driver.hasImmediateTransmit(t0 + Recovery.ms(2)));

    const in_flight_before_ack = pair.client_driver.congestion.bytes_in_flight;
    var ack_buf: [TestPair.max_dg]u8 = undefined;
    const ack_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(2), &ack_buf, &sc)) orelse
        return error.TestUnexpectedResult;
    try testing.expect(ack_tx.len > 0);
    // Standalone ACK is not in-flight and does not change bytes_in_flight.
    try testing.expectEqual(in_flight_before_ack, pair.client_driver.congestion.bytes_in_flight);
    try testing.expect(!pair.client_driver.hasImmediateTransmit(t0 + Recovery.ms(2)));

    // PTO probe also bypasses cwnd and adds its wire bytes to bytes_in_flight.
    const pto_at = pair.client_driver.nextDeadline().?;
    pair.client_driver.advance(pto_at, &sc);
    try testing.expect(pair.client_driver.hasImmediateTransmit(pto_at));
    var probe_buf: [TestPair.max_dg]u8 = undefined;
    const probe_tx = (try pair.client_driver.pollTransmit(pto_at, &probe_buf, &sc)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(
        in_flight_before_ack + probe_tx.len,
        pair.client_driver.congestion.bytes_in_flight,
    );

    // Deliver all queued packets + probe to server and feed ACKs back; remaining
    // stream bytes unblock and arrive completely.
    for (0..sent_count) |i| {
        pair.server_driver.feed(pto_at + Recovery.ms(1), TestPair.client_addr, sent_pkts[i][0..sent_lens[i]], &sc);
    }
    pair.server_driver.feed(pto_at + Recovery.ms(1), TestPair.client_addr, probe_buf[0..probe_tx.len], &sc);
    try pair.pump(pto_at + Recovery.ms(50));
    try pair.pump(pto_at + Recovery.ms(80));

    const sh = (try pair.server_driver.acceptStream()) orelse return error.TestUnexpectedResult;
    var got: [4096]u8 = undefined;
    const n = try pair.server_driver.readStream(sh, &got);
    try testing.expectEqual(@as(usize, 4000), n);
    try testing.expectEqualSlices(u8, &big, got[0..n]);
    try testing.expectEqual(@as(u64, 0), pair.client_driver.congestion.bytes_in_flight);
}

// RFC 9002 §7.3.2 & §7.3.3 — packet loss enters recovery, halves cwnd once per
// recovery period, and an ACK of a post-recovery packet exits recovery into
// congestion avoidance.
test "Driver: loss halves cwnd into recovery and exits to congestion avoidance" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 30_000_000_000;
    try pair.init(5_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    const h = try pair.client_driver.tryOpenStream(.bidi);
    var sc = pair.scratch();
    var pkts: [4][TestPair.max_dg]u8 = undefined;
    var lens: [4]u32 = undefined;

    const send_base = t0 + Recovery.ms(30);
    for (0..4) |i| {
        _ = try pair.client_driver.writeStream(h, "chunk");
        const tx = (try pair.client_driver.pollTransmit(send_base + Recovery.ms(1 + i), &pkts[i], &sc)).?;
        lens[i] = tx.len;
    }

    const before_loss_window = pair.client_driver.congestion.window;
    // Pin NewReno for the exact RFC 9002 §7.3.2 halving and CA residue check.
    pair.client_driver.congestion.algorithm = .reno;
    // Drop packet 0; deliver packets 1, 2, 3 so packet threshold (3) declares packet 0 lost.
    for (1..4) |i| {
        pair.server_driver.feed(send_base + Recovery.ms(10 + i), TestPair.client_addr, pkts[i][0..lens[i]], &sc);
    }
    const ack_t = send_base + Recovery.ms(50);
    var out: [TestPair.max_dg]u8 = undefined;
    while (try pair.server_driver.pollTransmit(ack_t, &out, &sc)) |stx| {
        pair.client_driver.feed(ack_t, TestPair.server_addr, out[0..stx.len], &sc);
    }

    try testing.expect(pair.client_driver.congestion.inRecovery());
    try testing.expectEqual(@as(u64, 0), pair.client_driver.congestion.bytes_in_flight);
    try testing.expectEqual(
        totalRecoveryInFlight(&pair.client_driver),
        pair.client_driver.congestion.bytes_in_flight,
    );
    // In slow start, packets 1..3 acked grew the window before packet 0 loss halved it.
    const expected_ssthresh = (before_loss_window + lens[1] + lens[2] + lens[3]) / 2;
    try testing.expectEqual(expected_ssthresh, pair.client_driver.congestion.ssthresh);
    try testing.expectEqual(expected_ssthresh, pair.client_driver.congestion.window);
    try testing.expect(!pair.client_driver.congestion.inSlowStart());

    // Send a new packet AFTER recovery_start and ACK it -> exits recovery into
    // congestion avoidance (window grows by mds * acked / window, not full acked).
    const post_t = ack_t + Recovery.ms(5);
    const re_tx = (try pair.client_driver.pollTransmit(post_t, &out, &sc)).?;
    pair.server_driver.feed(post_t + Recovery.ms(1), TestPair.client_addr, out[0..re_tx.len], &sc);
    const post_ack_t = post_t + Recovery.ms(50);
    var srv_out: [TestPair.max_dg]u8 = undefined;
    while (try pair.server_driver.pollTransmit(post_ack_t, &srv_out, &sc)) |stx| {
        pair.client_driver.feed(post_ack_t, TestPair.server_addr, srv_out[0..stx.len], &sc);
    }

    try testing.expect(!pair.client_driver.congestion.inRecovery());
    try testing.expect(!pair.client_driver.congestion.inSlowStart());
    const expected_ca_inc = (@as(u64, TestPair.max_dg) * re_tx.len) / expected_ssthresh;
    try testing.expectEqual(expected_ssthresh + expected_ca_inc, pair.client_driver.congestion.window);
}

test "Driver: default CUBIC reduces cwnd by 0.7x into recovery" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 30_000_000_000;
    try pair.init(5_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));
    try testing.expectEqual(Congestion.Algorithm.cubic, pair.client_driver.congestion.algorithm);

    const h = try pair.client_driver.tryOpenStream(.bidi);
    var sc = pair.scratch();
    const send_base = t0 + Recovery.ms(30);
    var pkts: [4][TestPair.max_dg]u8 = undefined;
    var lens: [4]u32 = undefined;
    for (0..4) |i| {
        _ = try pair.client_driver.writeStream(h, "cubic-probe-payload");
        const tx = (try pair.client_driver.pollTransmit(send_base + Recovery.ms(1 + i), &pkts[i], &sc)).?;
        lens[i] = tx.len;
    }

    const before_loss_window = pair.client_driver.congestion.window;
    for (1..4) |i| {
        pair.server_driver.feed(send_base + Recovery.ms(10 + i), TestPair.client_addr, pkts[i][0..lens[i]], &sc);
    }
    const ack_t = send_base + Recovery.ms(50);
    var out: [TestPair.max_dg]u8 = undefined;
    while (try pair.server_driver.pollTransmit(ack_t, &out, &sc)) |stx| {
        pair.client_driver.feed(ack_t, TestPair.server_addr, out[0..stx.len], &sc);
    }

    const peak = before_loss_window + lens[1] + lens[2] + lens[3];
    const expected_ssthresh = (peak * 7) / 10;
    try testing.expect(pair.client_driver.congestion.inRecovery());
    try testing.expectEqual(expected_ssthresh, pair.client_driver.congestion.ssthresh);
    try testing.expectEqual(expected_ssthresh, pair.client_driver.congestion.window);
    try testing.expectEqual(peak, pair.client_driver.congestion.w_max);
}

// RFC 9002 §7.6.2 — persistent congestion collapses cwnd to minimumWindow and
// re-enters slow start.
test "Driver: persistent congestion drops cwnd to minimum window" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 40_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);

    const h = try pair.client_driver.tryOpenStream(.bidi);
    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;

    // 1. Seed a real RTT sample first (§7.6.2 requires an RTT sample prior to
    //    the persistent congestion window).
    _ = try pair.client_driver.writeStream(h, "seed");
    const seed_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(10), &out, &sc)).?;
    pair.server_driver.feed(t0 + Recovery.ms(15), TestPair.client_addr, out[0..seed_tx.len], &sc);
    var ack_out: [TestPair.max_dg]u8 = undefined;
    while (try pair.server_driver.pollTransmit(t0 + Recovery.ms(50), &ack_out, &sc)) |stx| {
        pair.client_driver.feed(t0 + Recovery.ms(50), TestPair.server_addr, ack_out[0..stx.len], &sc);
    }
    try testing.expect(pair.client_shared.rtt.first);

    // 2. Send two packets spaced further apart than persistentPeriod, dropping both.
    const period = Recovery.persistentPeriod(
        &pair.client_shared.rtt,
        pair.client_driver.conn.recoveryOptions().max_ack_delay,
    );
    const t_lost1 = t0 + Recovery.ms(100);
    _ = try pair.client_driver.writeStream(h, "a");
    _ = (try pair.client_driver.pollTransmit(t_lost1, &out, &sc)).?;

    const t_lost2 = t_lost1 + period + Recovery.ms(10);
    _ = try pair.client_driver.writeStream(h, "b");
    _ = (try pair.client_driver.pollTransmit(t_lost2, &out, &sc)).?;

    // 3. Deliver 3 subsequent packets and ACK them to declare both dropped
    //    packets lost in one episode spanning > persistentPeriod.
    const t_ok = t_lost2 + Recovery.ms(10);
    for (0..3) |i| {
        _ = try pair.client_driver.writeStream(h, "c");
        const tx = (try pair.client_driver.pollTransmit(t_ok + Recovery.ms(i), &out, &sc)).?;
        pair.server_driver.feed(t_ok + Recovery.ms(i), TestPair.client_addr, out[0..tx.len], &sc);
    }
    while (try pair.server_driver.pollTransmit(t_ok + Recovery.ms(50), &ack_out, &sc)) |stx| {
        pair.client_driver.feed(t_ok + Recovery.ms(50), TestPair.server_addr, ack_out[0..stx.len], &sc);
    }

    try testing.expectEqual(
        pair.client_driver.congestion.minimumWindow(),
        pair.client_driver.congestion.window,
    );
    try testing.expect(pair.client_driver.congestion.inSlowStart());
    try testing.expectEqual(@as(u64, 0), pair.client_driver.congestion.bytes_in_flight);
}

// RFC 9002 §6.4 & RFC 9000 §17.2.5.3 — accepting a Retry removes the prior
// Initial packets from `bytes_in_flight` before replaying under the new keys.
test "Driver: Retry clears prior Initial bytes from bytes_in_flight" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 50_000_000_000;
    try pair.init(5_000, 2, t0);

    var retry_storage: [128]u8 = undefined;
    pair.client_driver.conn.retry_storage = &retry_storage;
    pair.client_stub.app_secrets = null;
    pair.client_stub.outbox = &.{.{ .level = .initial, .bytes = "ClientHello" }};
    pair.client_stub.outbox_at = 0;

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    const init_tx = (try pair.client_driver.pollTransmit(t0, &out, &sc)).?;
    try testing.expect(init_tx.len >= Conn.min_initial_datagram);
    try testing.expectEqual(@as(u64, init_tx.len), pair.client_driver.congestion.bytes_in_flight);

    const retry_scid = [_]u8{ 0x7a, 0x7b, 0x7c, 0x7d };
    var retry_pkt: [256]u8 = undefined;
    const rlen = try connection_setup.Retry.write(
        &retry_pkt,
        &pair.orig_dcid,
        .{
            .destination_connection_id = pair.client_driver.conn.source_connection_id,
            .source_connection_id = &retry_scid,
            .token = "tok",
        },
    );
    pair.client_driver.feed(t0 + Recovery.ms(1), TestPair.server_addr, retry_pkt[0..rlen], &sc);
    try testing.expectEqual(@as(u64, 0), pair.client_driver.congestion.bytes_in_flight);

    const replay_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(2), &out, &sc)).?;
    try testing.expectEqual(@as(u64, replay_tx.len), pair.client_driver.congestion.bytes_in_flight);
    try testing.expectEqual(
        totalRecoveryInFlight(&pair.client_driver),
        pair.client_driver.congestion.bytes_in_flight,
    );
}

// RFC 9000 §17.2.5.3 and §14.1 — after a Retry, the token shares the Initial
// datagram with the replayed CRYPTO frame, so the replay chunk must be sized
// against the header that actually carries the token and padded to the 1,200
// byte floor with that same header.
test "Driver: a Retry token leaves room for a large replay in fitting Initial packets" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 51_000_000_000;
    try pair.init(5_000, 2, t0);

    var retry_storage: [1024]u8 = undefined;
    pair.client_driver.conn.retry_storage = &retry_storage;
    pair.client_stub.app_secrets = null;

    var token: [400]u8 = undefined;
    for (&token, 0..) |*byte, index| byte.* = @intCast(index % 251);
    var flight: [1024]u8 = undefined;
    for (&flight, 0..) |*byte, index| byte.* = @intCast((index + 7) % 251);
    pair.client_stub.outbox = &.{.{ .level = .initial, .bytes = &flight }};
    pair.client_stub.outbox_at = 0;

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    const init_tx = (try pair.client_driver.pollTransmit(t0, &out, &sc)).?;
    try testing.expect(init_tx.len >= Conn.min_initial_datagram);
    try testing.expectEqualSlices(u8, &flight, pair.client_driver.conn.replayCrypto(.initial));

    const retry_scid = [_]u8{ 0x7a, 0x7b, 0x7c, 0x7d };
    var retry_pkt: [1024]u8 = undefined;
    const rlen = try connection_setup.Retry.write(
        &retry_pkt,
        &pair.orig_dcid,
        .{
            .destination_connection_id = pair.client_driver.conn.source_connection_id,
            .source_connection_id = &retry_scid,
            .token = &token,
        },
    );
    pair.client_driver.feed(t0 + Recovery.ms(1), TestPair.server_addr, retry_pkt[0..rlen], &sc);
    try testing.expectEqual(@as(u64, 0), pair.client_driver.congestion.bytes_in_flight);
    try testing.expect(pair.client_driver.pending_replay != null);

    var packets: usize = 0;
    while (pair.client_driver.pending_replay != null) {
        const tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(2 + packets), &out, &sc)) orelse break;
        packets += 1;
        try testing.expect(tx.len <= TestPair.max_dg);
        const long = try packet.parseLong(out[0..tx.len]);
        try testing.expectEqual(packet.Kind.initial, long.kind);
        try testing.expectEqualSlices(u8, &token, long.token);
        if (packets > 8) return error.TestUnexpectedResult;
    }
    try testing.expect(pair.client_driver.phase != .closing and pair.client_driver.phase != .closed);
    try testing.expect(pair.client_driver.pending_replay == null);
    try testing.expect(packets >= 2);
    try testing.expectEqual(@as(usize, flight.len), pair.client_driver.conn.crypto_sent[0].sent);
}

// RFC 9002 §7.7 — at a large cwnd (1 MiB), Driver caps the unpaced burst to
// `pacer.max_burst`, exposes the pacing deadline via `nextDeadline()`, reports
// `hasImmediateTransmit == false` (no busy-spin), and resumes cleanly on
// `advance(deadline)`.
test "Driver: pacing caps large-cwnd bursts, arms nextDeadline, and avoids busy-spin" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 60_000_000_000;
    try pair.init(60_000, 4, t0);
    try pair.pump(t0);

    // Open a wide 1 MiB cwnd and flow-control windows, and seed a 10 ms RTT so
    // the pacing interval is well-separated from recovery/idle timers.
    pair.client_driver.congestion.window = 1024 * 1024;
    pair.client_shared.rtt.smoothed = Recovery.ms(10);
    pair.client_shared.rtt.min_rtt = Recovery.ms(10);
    pair.client_shared.rtt.first = true;
    pair.client_driver.conn.send_window.limit = 1024 * 1024;

    // Use 4 streams × 4096 B = 16,384 B (> 12,800 B max_burst) so one unpaced
    // pass would otherwise blast all ~14 packets at once.
    pair.client_driver.conn.streams_allowed.bidi = 0;
    var streams: [4]Held = undefined;
    var chunk: [4096]u8 = @splat(0x44);
    try pair.server_driver.conn.allowStreams(.bidi, 2);
    try pair.pump(t0 + Recovery.ms(1));
    for (0..4) |i| {
        streams[i] = try pair.client_driver.tryOpenStream(.bidi);
        const entry = try pair.client_driver.heldStream(streams[i]);
        entry.send.limit = 4096;
        _ = try pair.client_driver.writeStream(streams[i], &chunk);
    }

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    const t_send = t0 + Recovery.ms(20);
    // Refill pacer cleanly at t_send so initial burst starts full (12,800 B).
    pair.client_driver.advance(t_send, &sc);

    var burst_bytes: u64 = 0;
    var burst_packets: usize = 0;
    while (try pair.client_driver.pollTransmit(t_send, &out, &sc)) |tx| {
        burst_bytes += tx.len;
        burst_packets += 1;
        // Never emit a giant burst exceeding max_burst + one datagram rounding.
        try testing.expect(burst_bytes <= pair.client_driver.pacer.max_burst + TestPair.max_dg);
    }

    // Burst stopped before draining all 16 KiB because pacing engaged while
    // cwnd still has ~1 MiB of room!
    try testing.expect(burst_packets >= 9 and burst_packets <= 11);
    try testing.expect(pair.client_driver.congestionPayloadCap() > 0);
    try testing.expect(!pair.client_driver.hasImmediateTransmit(t_send));

    // `nextDeadline()` must expose the pacing deadline (< recovery/idle).
    const pace_at = pair.client_driver.nextDeadline() orelse return error.TestUnexpectedResult;
    try testing.expect(pace_at > t_send);
    try testing.expect(pace_at < t_send + Recovery.ms(5));

    // Polling before the deadline emits nothing and stays non-immediate.
    try testing.expectEqual(
        @as(?Transmit, null),
        try pair.client_driver.pollTransmit(pace_at - 1, &out, &sc),
    );
    try testing.expect(!pair.client_driver.hasImmediateTransmit(pace_at - 1));

    // At `pace_at`, `advance` refills tokens, `hasImmediateTransmit` turns true,
    // and the next paced packet leaves immediately.
    pair.client_driver.advance(pace_at, &sc);
    try testing.expect(pair.client_driver.hasImmediateTransmit(pace_at));
    const next_tx = (try pair.client_driver.pollTransmit(pace_at, &out, &sc)) orelse
        return error.TestUnexpectedResult;
    try testing.expect(next_tx.len > 0);
}

// RFC 9002 §7.7 & §6.2.4 — standalone ACKs, PTO probes, and pull-mode
// CONNECTION_CLOSE bypass the pacer even when tokens are exhausted.
test "Driver: standalone ACK, PTO probe, and CONNECTION_CLOSE bypass pacing" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 70_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);

    const h = try pair.client_driver.tryOpenStream(.bidi);
    var data: [2048]u8 = @splat(0x77);
    _ = try pair.client_driver.writeStream(h, &data);

    // Force pacer tokens to 0 with a pending 10 ms pacing delay.
    pair.client_shared.rtt.smoothed = Recovery.ms(100);
    pair.client_driver.pacer.started = true;
    pair.client_driver.pacer.tokens = 0;
    pair.client_driver.pacer.debt = 0;
    pair.client_driver.pacer.last_send = t0;

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    // Stream data is paced and blocked right now.
    try testing.expect(!pair.client_driver.hasImmediateTransmit(t0));
    try testing.expectEqual(@as(?Transmit, null), try pair.client_driver.pollTransmit(t0, &out, &sc));

    // 1. Standalone ACK bypasses pacing immediately.
    var ping: [64]u8 = undefined;
    const p1 = try pair.server_driver.conn.writeFrames(.app, &.{0x01}, &ping, .data(t0));
    pair.client_driver.feed(t0, TestPair.server_addr, ping[0..p1], &sc);
    const p2 = try pair.server_driver.conn.writeFrames(.app, &.{0x01}, &ping, .data(t0));
    pair.client_driver.feed(t0, TestPair.server_addr, ping[0..p2], &sc);
    try testing.expect(pair.client_driver.hasImmediateTransmit(t0));
    const ack_tx = (try pair.client_driver.pollTransmit(t0, &out, &sc)) orelse
        return error.TestUnexpectedResult;
    try testing.expect(ack_tx.len > 0);
    // Stream data is still paced afterward.
    try testing.expect(!pair.client_driver.hasImmediateTransmit(t0));

    // 2. PTO probe bypasses pacing immediately.
    pair.client_driver.pending_probe = .{ .space = .app, .remaining = 1 };
    try testing.expect(pair.client_driver.hasImmediateTransmit(t0));
    const probe_tx = (try pair.client_driver.pollTransmit(t0, &out, &sc)) orelse
        return error.TestUnexpectedResult;
    try testing.expect(probe_tx.len > 0);
    try testing.expect(!pair.client_driver.hasImmediateTransmit(t0));

    // 3. Pull-mode CONNECTION_CLOSE bypasses pacing immediately.
    pair.client_driver.close(0);
    try testing.expect(pair.client_driver.hasImmediateTransmit(t0));
    const close_tx = (try pair.client_driver.pollTransmit(t0, &out, &sc)) orelse
        return error.TestUnexpectedResult;
    try testing.expect(close_tx.len > 0);
    try testing.expectEqual(Phase.closed, pair.client_driver.phase);
}

// RFC 9002 §7.7 — when no congestion-controlled work remains, exhausting the
// pacer's tokens does not arm a spurious pacing deadline.
test "Driver: idle connection does not arm spurious pacing deadline" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 80_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    // Flush the handshake's delayed 1-RTT ACK so only the idle timer remains.
    try pair.pump(t0 + Recovery.ms(30));

    // Exhaust pacer tokens with nothing left to send.
    pair.client_shared.rtt.smoothed = Recovery.ms(10);
    pair.client_driver.pacer.started = true;
    pair.client_driver.pacer.tokens = 0;
    pair.client_driver.pacer.last_send = t0 + Recovery.ms(30);

    // Only the idle timeout should be armed — NOT a sub-millisecond pacing timer.
    const due = pair.client_driver.nextDeadline() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(pair.client_driver.idleDeadline().?, due);
}

// RFC 9000 §8.2 & §9.3 — mid-stream NAT source-port rebinding triggers server
// path validation with PATH_CHALLENGE, client answers padded PATH_RESPONSE,
// same-IP port rebind retains cwnd, and in-flight stream traffic completes.
test "Driver: NAT source-port rebinding validates path with PATH_CHALLENGE/PATH_RESPONSE" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 90_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);

    const h = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(h, "before-rebind ");
    try pair.pump(t0 + Recovery.ms(1));

    const sh = (try pair.server_driver.acceptStream()) orelse return error.TestUnexpectedResult;
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings(
        "before-rebind ",
        buf[0..try pair.server_driver.readStream(sh, &buf)],
    );

    // Raise cwnd on server to verify same-IP port rebinding retains cwnd (§9.3.3).
    pair.server_driver.congestion.window = 32_768;
    const saved_cwnd = pair.server_driver.congestion.window;

    // NAT rebinds client source port 40001 -> 49999 mid-query.
    const rebound: Address = .ip4(.{ 127, 0, 0, 1 }, 49999);
    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;

    _ = try pair.client_driver.writeStream(h, "after-rebind");
    const c_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(5), &out, &sc)).?;
    pair.server_driver.feed(t0 + Recovery.ms(6), rebound, out[0..c_tx.len], &sc);

    // Server migrated to rebound address, retained cwnd, and started path validation.
    try testing.expect(pair.server_driver.peer.eql(rebound));
    try testing.expectEqual(saved_cwnd, pair.server_driver.congestion.window);
    try testing.expect(pair.server_driver.path_validation != null);
    try testing.expect(pair.server_driver.path_validation.?.challenge_owed);

    // Server emits PATH_CHALLENGE to `rebound`, bounded by 3x anti-amplification.
    const chal_tx = (try pair.server_driver.pollTransmit(t0 + Recovery.ms(6), &out, &sc)) orelse
        return error.TestUnexpectedResult;
    try testing.expect(chal_tx.dest.eql(rebound));
    try testing.expect(chal_tx.len <= c_tx.len * 3);

    // Client receives PATH_CHALLENGE and replies with a padded (>= 1200 B) PATH_RESPONSE.
    pair.client_driver.feed(t0 + Recovery.ms(7), TestPair.server_addr, out[0..chal_tx.len], &sc);
    try testing.expect(pair.client_driver.pending_path_response != null);
    const resp_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(7), &out, &sc)) orelse
        return error.TestUnexpectedResult;
    try testing.expect(resp_tx.len >= Conn.min_initial_datagram);
    try testing.expect(resp_tx.dest.eql(TestPair.server_addr));

    // Server receives PATH_RESPONSE from `rebound` -> path validated, 3x limit lifted.
    pair.server_driver.feed(t0 + Recovery.ms(8), rebound, out[0..resp_tx.len], &sc);
    try testing.expect(pair.server_driver.path_validation == null);
    try testing.expect(pair.server_driver.effectiveAmplificationBudget() == null);

    // Server replies on the same stream and client reads it cleanly.
    try testing.expectEqualStrings(
        "after-rebind",
        buf[0..try pair.server_driver.readStream(sh, &buf)],
    );
    _ = try pair.server_driver.writeStream(sh, "migrated-ok");
    while (try pair.server_driver.pollTransmit(t0 + Recovery.ms(9), &out, &sc)) |stx| {
        try testing.expect(stx.dest.eql(rebound));
        pair.client_driver.feed(t0 + Recovery.ms(10), TestPair.server_addr, out[0..stx.len], &sc);
    }
    try testing.expectEqualStrings(
        "migrated-ok",
        buf[0..try pair.client_driver.readStream(h, &buf)],
    );
}

// RFC 9000 §8.2.4 & §9.3 — a reordered packet from the old port does not
// bounce `peer` back, an IP change resets congestion state, and unanswered
// path validation reverts `peer` to `previous_peer` after 3 * PTO.
test "Driver: reordered old-port packet ignored, IP change resets cwnd, timeout reverts peer" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 100_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);

    const h = try pair.client_driver.tryOpenStream(.bidi);
    var sc = pair.scratch();
    var old_pkt: [TestPair.max_dg]u8 = undefined;
    var new_pkt: [TestPair.max_dg]u8 = undefined;

    // Emit two packets in sequence: old_pkt (lower PN) and new_pkt (higher PN).
    _ = try pair.client_driver.writeStream(h, "old");
    const old_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(1), &old_pkt, &sc)).?;
    _ = try pair.client_driver.writeStream(h, "new");
    const new_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(2), &new_pkt, &sc)).?;

    // Deliver new_pkt from a new IP address first -> migrates and resets cwnd.
    pair.server_driver.congestion.window = 40_000;
    const new_ip: Address = .ip4(.{ 127, 0, 0, 2 }, 50001);
    pair.server_driver.feed(t0 + Recovery.ms(3), new_ip, new_pkt[0..new_tx.len], &sc);
    try testing.expect(pair.server_driver.peer.eql(new_ip));
    try testing.expectEqual(@as(u64, 10 * TestPair.max_dg), pair.server_driver.congestion.window);
    try testing.expect(pair.server_driver.path_validation != null);

    // Late arrival of old_pkt (lower PN) from old client_addr must NOT bounce peer back.
    pair.server_driver.feed(t0 + Recovery.ms(4), TestPair.client_addr, old_pkt[0..old_tx.len], &sc);
    try testing.expect(pair.server_driver.peer.eql(new_ip));

    // Advance past abandon_at (3 * PTO) with no PATH_RESPONSE -> reverts to previous peer.
    const abandon_at = pair.server_driver.path_validation.?.abandon_at;
    pair.server_driver.advance(abandon_at, &sc);
    try testing.expect(pair.server_driver.path_validation == null);
    try testing.expect(pair.server_driver.peer.eql(TestPair.client_addr));
}

// RFC 9000 §5.1.1 & §5.1.2 — after handshake confirmation, Driver issues spare
// NEW_CONNECTION_ID frames up to min(peer.active_connection_id_limit, max_local_cids),
// replenishes on RETIRE_CONNECTION_ID, ignores duplicate retirements, and issues
// nothing when using a zero-length local connection ID.
test "Driver: issues spare NEW_CONNECTION_ID up to peer limit and replenishes on RETIRE_CONNECTION_ID" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 110_000_000_000;
    try pair.init(60_000, 2, t0);
    // Advertise active_connection_id_limit = 4 on the server side so the client
    // issues 3 spare CIDs (sequences 1, 2, 3) alongside handshake sequence 0.
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    // Default peer active_connection_id_limit is 2: sequence 0 + 1 spare (seq 1).
    try testing.expectEqual(@as(u8, 2), pair.client_driver.active_local_cids);
    try testing.expectEqual(@as(u64, 2), pair.client_driver.next_local_cid_seq);
    try testing.expectEqual(@as(u8, 0), pair.client_driver.owe_local_cids);
    const seq1 = pair.client_driver.findLocalCid(1) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u8, 8), seq1.len);
    try testing.expect(!mem.eql(u8, &pair.client_cid, seq1.slice()));
    const zero_token: [16]u8 = @splat(0);
    try testing.expect(!mem.eql(u8, &zero_token, &seq1.reset_token));

    // Raise peer limit to 4 and replenish: client issues sequences 2 and 3.
    pair.client_driver.conn.peer.?.active_connection_id_limit = 4;
    pair.client_driver.replenishLocalCids();
    try testing.expectEqual(@as(u8, 4), pair.client_driver.active_local_cids);
    try testing.expectEqual(@as(u8, 2), pair.client_driver.owe_local_cids);

    // Inspect transmitted NEW_CONNECTION_ID frames on the server side.
    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    var received_seqs: [4]u64 = @splat(0);
    var received_count: usize = 0;
    while (try pair.client_driver.pollTransmit(t0 + Recovery.ms(35), &out, &sc)) |tx| {
        const opened = try pair.server_driver.conn.feed(
            out[0..tx.len],
            sc.plaintext,
            sc.frames,
            sc.stream_events,
            sc.events,
            t0 + Recovery.ms(35),
        );
        for (opened.frames) |f| switch (f) {
            .new_connection_id => |ncid| {
                try testing.expectEqual(@as(u64, 0), ncid.retire_prior_to);
                try testing.expectEqual(@as(usize, 8), ncid.connection_id.len);
                received_seqs[received_count] = ncid.sequence;
                received_count += 1;
            },
            else => {},
        };
    }
    try testing.expectEqual(@as(usize, 2), received_count);
    try testing.expectEqual(@as(u64, 2), received_seqs[0]);
    try testing.expectEqual(@as(u64, 3), received_seqs[1]);

    // Server retires sequence 0 -> client retires it and immediately queues seq 4.
    var retire_buf: [16]u8 = undefined;
    var rw: Writer = .init(&retire_buf);
    try frame.write(&rw, .{ .retire_connection_id = 0 });
    const retire_len = try pair.server_driver.conn.writeFrames(
        .app,
        rw.written(),
        &out,
        .data(t0 + Recovery.ms(40)),
    );
    pair.client_driver.feed(t0 + Recovery.ms(41), TestPair.server_addr, out[0..retire_len], &sc);
    try testing.expect(pair.client_driver.findLocalCid(0) == null);
    try testing.expect(pair.client_driver.findLocalCid(4) != null);
    try testing.expectEqual(@as(u8, 4), pair.client_driver.active_local_cids);
    try testing.expectEqual(@as(u8, 1), pair.client_driver.owe_local_cids);

    // Duplicate RETIRE_CONNECTION_ID(0) is ignored idempotently without issuing seq 5.
    const dup_len = try pair.server_driver.conn.writeFrames(
        .app,
        rw.written(),
        &out,
        .data(t0 + Recovery.ms(42)),
    );
    pair.client_driver.feed(t0 + Recovery.ms(43), TestPair.server_addr, out[0..dup_len], &sc);
    try testing.expectEqual(@as(u64, 5), pair.client_driver.next_local_cid_seq);
    try testing.expectEqual(@as(u8, 4), pair.client_driver.active_local_cids);

    // Zero-length local CID must never issue NEW_CONNECTION_ID (RFC 9000 §5.1.1).
    pair.client_driver.conn.source_connection_id = &.{};
    pair.client_driver.active_local_cids = 0;
    pair.client_driver.owe_local_cids = 0;
    pair.client_driver.replenishLocalCids();
    try testing.expectEqual(@as(u8, 0), pair.client_driver.active_local_cids);
    try testing.expectEqual(@as(u8, 0), pair.client_driver.owe_local_cids);
}

// RFC 9000 §13.3 — when a packet carrying NEW_CONNECTION_ID is declared lost,
// Driver retransmits the identical sequence, connection ID, and reset token.
test "Driver: retransmits lost NEW_CONNECTION_ID with identical bytes and reset token" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 120_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    // Trigger issuance of sequence 2 by retiring sequence 0 on the client.
    pair.client_driver.onLocalCidRetired(0);
    const issued = pair.client_driver.findLocalCid(2) orelse return error.TestUnexpectedResult;
    const expected_cid: [8]u8 = issued.bytes[0..8].*;
    const expected_token: [16]u8 = issued.reset_token;

    var sc = pair.scratch();
    var dropped: [TestPair.max_dg]u8 = undefined;
    // Transmit NEW_CONNECTION_ID(2) and drop it on the wire.
    const drop_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(40), &dropped, &sc)).?;
    try testing.expect(drop_tx.len > 0);
    try testing.expectEqual(@as(u8, 0), pair.client_driver.owe_local_cids);

    // Send 3 subsequent stream packets and deliver them to trigger packet-threshold loss.
    const h = try pair.client_driver.tryOpenStream(.bidi);
    var out: [TestPair.max_dg]u8 = undefined;
    for (0..3) |i| {
        _ = try pair.client_driver.writeStream(h, "pad");
        const tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(41 + i), &out, &sc)).?;
        pair.server_driver.feed(t0 + Recovery.ms(42 + i), TestPair.client_addr, out[0..tx.len], &sc);
    }
    // Deliver server ACK -> client marks NEW_CONNECTION_ID(2) lost and re-owes it.
    while (try pair.server_driver.pollTransmit(t0 + Recovery.ms(80), &out, &sc)) |stx| {
        pair.client_driver.feed(t0 + Recovery.ms(81), TestPair.server_addr, out[0..stx.len], &sc);
    }
    try testing.expectEqual(@as(u8, 1), pair.client_driver.owe_local_cids);

    // Next client transmit carries the exact same NEW_CONNECTION_ID(2).
    const retry_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(82), &out, &sc)).?;
    const opened = try pair.server_driver.conn.feed(
        out[0..retry_tx.len],
        sc.plaintext,
        sc.frames,
        sc.stream_events,
        sc.events,
        t0 + Recovery.ms(83),
    );
    var matched = false;
    for (opened.frames) |f| switch (f) {
        .new_connection_id => |ncid| {
            try testing.expectEqual(@as(u64, 2), ncid.sequence);
            try testing.expectEqual(@as(u64, 0), ncid.retire_prior_to);
            try testing.expectEqualSlices(u8, &expected_cid, ncid.connection_id);
            try testing.expectEqualSlices(u8, &expected_token, &ncid.reset_token);
            matched = true;
        },
        else => {},
    };
    try testing.expect(matched);
}

// RFC 9000 §5.1 & §9.5 — on NAT source-port rebinding, a peer that validates the
// rebound path using the client's spare CID (sequence 1) and retires sequence 0
// succeeds cleanly and receives a fresh replacement CID (sequence 2).
test "Driver: NAT rebinding with peer switching to spare local CID and retiring sequence 0" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 130_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    // Grab the spare CID (seq 1) the client issued to the server.
    const spare = pair.client_driver.findLocalCid(1) orelse return error.TestUnexpectedResult;
    var spare_cid_copy: [8]u8 = spare.bytes[0..8].*;

    // Open a stream before rebinding.
    const h = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(h, "before");
    try pair.pump(t0 + Recovery.ms(35));
    const sh = (try pair.server_driver.acceptStream()) orelse return error.TestUnexpectedResult;
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("before", buf[0..try pair.server_driver.readStream(sh, &buf)]);

    // Simulate NAT source-port rebinding; peer switches its DCID to client's spare CID (seq 1)
    // when sending PATH_CHALLENGE on the rebound path, matching RFC 9000 §9.5 peers.
    const rebound: Address = .ip4(.{ 127, 0, 0, 1 }, 52222);
    pair.server_driver.conn.destination_connection_id = &spare_cid_copy;

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    _ = try pair.client_driver.writeStream(h, "rebound-data");
    const c_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(40), &out, &sc)).?;
    pair.server_driver.feed(t0 + Recovery.ms(41), rebound, out[0..c_tx.len], &sc);

    // Server sends PATH_CHALLENGE addressed to client's spare CID (seq 1).
    const chal_tx = (try pair.server_driver.pollTransmit(t0 + Recovery.ms(42), &out, &sc)).?;
    try testing.expect(chal_tx.dest.eql(rebound));
    try testing.expectEqualSlices(u8, &spare_cid_copy, out[1..9]);

    // Client opens packet addressed to spare CID (seq 1) and echoes padded PATH_RESPONSE.
    pair.client_driver.feed(t0 + Recovery.ms(43), TestPair.server_addr, out[0..chal_tx.len], &sc);
    const resp_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(43), &out, &sc)).?;
    try testing.expect(resp_tx.len >= Conn.min_initial_datagram);
    pair.server_driver.feed(t0 + Recovery.ms(44), rebound, out[0..resp_tx.len], &sc);
    try testing.expect(pair.server_driver.path_validation == null);

    // Peer retires sequence 0 -> client retires seq 0 and emits fresh seq 2.
    var rbuf: [16]u8 = undefined;
    var rw: Writer = .init(&rbuf);
    try frame.write(&rw, .{ .retire_connection_id = 0 });
    const rlen = try pair.server_driver.conn.writeFrames(.app, rw.written(), &out, .data(t0 + Recovery.ms(45)));
    pair.client_driver.feed(t0 + Recovery.ms(46), TestPair.server_addr, out[0..rlen], &sc);
    try testing.expect(pair.client_driver.findLocalCid(0) == null);
    try testing.expect(pair.client_driver.findLocalCid(2) != null);
    try testing.expectEqual(@as(u8, 1), pair.client_driver.owe_local_cids);

    // Server replies on the rebound path using spare CID (seq 1) and client receives it.
    try testing.expectEqualStrings("rebound-data", buf[0..try pair.server_driver.readStream(sh, &buf)]);
    _ = try pair.server_driver.writeStream(sh, "ack-on-spare-cid");
    while (try pair.server_driver.pollTransmit(t0 + Recovery.ms(47), &out, &sc)) |stx| {
        try testing.expectEqualSlices(u8, &spare_cid_copy, out[1..9]);
        pair.client_driver.feed(t0 + Recovery.ms(48), TestPair.server_addr, out[0..stx.len], &sc);
    }
    try testing.expectEqualStrings("ack-on-spare-cid", buf[0..try pair.client_driver.readStream(h, &buf)]);
}

test "Driver: client buffers early Handshake datagrams arriving before Initial" {
    const pair = &test_pair;
    pair.* = .{};
    try pair.init(5_000, 1, 0);
    var sc = pair.scratch();

    // Feed a Long-Header Handshake datagram before Handshake keys exist:
    // the client must buffer it instead of dropping it immediately.
    var early_hs: [64]u8 = @splat(0);
    early_hs[0] = 0xe0; // Long header, fixed bit, Handshake type (0b10)
    pair.client_driver.feed(Recovery.ms(1), TestPair.server_addr, &early_hs, &sc);
    try testing.expectEqual(@as(u8, 1), pair.client_driver.early_hs_count);
    try testing.expectEqual(@as(u16, 64), pair.client_driver.early_hs_lens[0]);
    try testing.expectEqual(Phase.handshaking, pair.client_driver.phase);

    // Once Handshake secrets become available and a server Initial packet
    // carrying CRYPTO arrives, Handshake keys install and the buffered
    // Handshake datagram drains cleanly.
    pair.client_stub.handshake_secrets = .{
        .client = &pair.app_client_secret,
        .server = &pair.app_server_secret,
    };
    var pkt: [1500]u8 = undefined;
    const s_len = try pair.server_driver.conn.writeFrames(
        .initial,
        &.{ 0x06, 0x00, 0x01, 0xaa },
        &pkt,
        .data(Recovery.ms(2)),
    );
    pair.client_driver.feed(Recovery.ms(3), TestPair.server_addr, pkt[0..s_len], &sc);
    try testing.expect(pair.client_driver.conn.handshake != null);
    try testing.expectEqual(@as(u8, 0), pair.client_driver.early_hs_count);
}

test "Driver: keepalive PING keeps idle link alive past max_idle_timeout without PING storms" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = Recovery.ms(1_000);
    try pair.init(500, 1, t0);
    pair.client_driver.keep_alive = Recovery.ms(200);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    try testing.expectEqual(Phase.established, pair.client_driver.phase);
    try testing.expectEqual(Phase.established, pair.server_driver.phase);

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    var pings_sent: u32 = 0;
    var now = t0 + Recovery.ms(30);
    const target = t0 + Recovery.ms(1_600); // > 3x the 500 ms max_idle_timeout

    while (now < target) {
        const ka = pair.client_driver.keepaliveDeadline() orelse return error.TestUnexpectedResult;
        const next = pair.client_driver.nextDeadline() orelse return error.TestUnexpectedResult;
        try testing.expectEqual(ka, next);
        try testing.expect(ka < pair.client_driver.idleDeadline().?);

        now = ka;
        pair.client_driver.advance(now, &sc);
        try testing.expect(pair.client_driver.keepalive_owed);
        try testing.expect(pair.client_driver.hasImmediateTransmit(now));
        // No PING storm: keepaliveDeadline does not re-arm while owed.
        try testing.expectEqual(@as(?Duration, null), pair.client_driver.keepaliveDeadline());

        const tx = (try pair.client_driver.pollTransmit(now, &out, &sc)).?;
        pings_sent += 1;
        try testing.expect(!pair.client_driver.keepalive_owed);
        // No PING storm: keepaliveDeadline stays suppressed while PING is in flight.
        try testing.expectEqual(@as(?Duration, null), pair.client_driver.keepaliveDeadline());
        try testing.expectEqual(@as(?Transmit, null), try pair.client_driver.pollTransmit(now, &out, &sc));

        // Server receives PING and returns an ACK (after max_ack_delay).
        pair.server_driver.feed(now + Recovery.ms(2), TestPair.client_addr, out[0..tx.len], &sc);
        const ack_t = now + Recovery.ms(30);
        pair.server_driver.advance(ack_t, &sc);
        var acked = false;
        while (try pair.server_driver.pollTransmit(ack_t, &out, &sc)) |stx| {
            pair.client_driver.feed(ack_t + Recovery.ms(2), TestPair.server_addr, out[0..stx.len], &sc);
            acked = true;
        }
        try testing.expect(acked);
        now = ack_t + Recovery.ms(2);
    }

    try testing.expect(pings_sent >= 5);
    try testing.expectEqual(Phase.established, pair.client_driver.phase);
    try testing.expectEqual(Phase.established, pair.server_driver.phase);

    // Stream traffic still works after idling 3x past max_idle_timeout.
    const h = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(h, "alive");
    try pair.pump(now + Recovery.ms(10));
    const sh = (try pair.server_driver.acceptStream()) orelse return error.TestUnexpectedResult;
    var buf: [16]u8 = undefined;
    const n = try pair.server_driver.readStream(sh, &buf);
    try testing.expectEqualStrings("alive", buf[0..n]);
}

test "Driver: keepalive caps at half peer max_idle_timeout and dead peer still hits IdleTimeout" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = Recovery.ms(1_000);
    try pair.init(300, 1, t0);
    pair.client_driver.idle_timeout = Recovery.ms(1_000);
    pair.client_driver.keep_alive = Recovery.ms(400);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    // Peer max_idle_timeout is 300 ms, so effective keepalive caps to 150 ms.
    try testing.expectEqual(@as(?Duration, Recovery.ms(150)), pair.client_driver.effectiveKeepAlive());

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    const ka_at = pair.client_driver.keepaliveDeadline().?;
    const idle_at = pair.client_driver.idleDeadline().?;
    try testing.expect(ka_at < idle_at);

    // Fire keepalive and drop the packet (blackholed peer).
    pair.client_driver.advance(ka_at, &sc);
    _ = (try pair.client_driver.pollTransmit(ka_at, &out, &sc)).?;
    // With PING in flight, keepalive stays suppressed and idle_at is unchanged.
    try testing.expectEqual(@as(?Duration, null), pair.client_driver.keepaliveDeadline());
    try testing.expectEqual(idle_at, pair.client_driver.idleDeadline().?);

    // Advancing to idle_at closes the blackholed connection cleanly.
    pair.client_driver.advance(idle_at, &sc);
    try testing.expectEqual(Phase.closed, pair.client_driver.phase);
    try testing.expectEqual(error.IdleTimeout, pair.client_driver.failure);
}

test "Driver: keepalive suppressed while data in flight and cleared by incoming peer packet" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = Recovery.ms(1_000);
    try pair.init(1_000, 1, t0);
    pair.client_driver.keep_alive = Recovery.ms(200);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    const h = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(h, "data");
    const tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(40), &out, &sc)).?;
    // Ack-eliciting stream packet is in flight -> keepalive does not arm.
    try testing.expectEqual(@as(?Duration, null), pair.client_driver.keepaliveDeadline());

    // Deliver the packet and pump to quiescence so keepalive arms again.
    pair.server_driver.feed(t0 + Recovery.ms(41), TestPair.client_addr, out[0..tx.len], &sc);
    try pair.pump(t0 + Recovery.ms(80));
    const ka_at = pair.client_driver.keepaliveDeadline().?;
    pair.client_driver.advance(ka_at, &sc);
    try testing.expect(pair.client_driver.keepalive_owed);

    // Before client transmits the owed PING, a server packet arrives -> clears keepalive_owed.
    const ping_len = try pair.server_driver.conn.writeFrames(.app, &.{0x01}, &out, .data(ka_at));
    pair.client_driver.feed(ka_at + Recovery.ms(1), TestPair.server_addr, out[0..ping_len], &sc);
    try testing.expect(!pair.client_driver.keepalive_owed);
}

// RFC 9002 §7.1 / SWS avoidance — when bytes are already in flight and
// `cwnd - bytes_in_flight < max_datagram`, Driver withholds sub-MSS STREAM
// runts rather than fragmenting into tiny packets, while still allowing
// stream sends when nothing is in flight or a full datagram fits.
test "Driver: SWS guard suppresses sub-MSS stream runts while bytes are in flight" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 150_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    const h = try pair.client_driver.tryOpenStream(.bidi);
    var payload: [2048]u8 = @splat(0x5a);
    _ = try pair.client_driver.writeStream(h, &payload);

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;

    // Set cwnd to 1.4x max_datagram so one full packet fits and ~537 B remain.
    pair.client_driver.congestion.window = TestPair.max_dg + 500;
    const first = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(40), &out, &sc)).?;
    try testing.expect(first.len >= TestPair.max_dg - 64);
    try testing.expectEqual(@as(u64, first.len), pair.client_driver.congestion.bytes_in_flight);

    // Remaining cwnd room is 500 B (< max_datagram) with bytes in flight:
    // congestionPayloadCap is non-zero for control frames, but streamPayloadCap
    // is zero so no sub-MSS STREAM runt leaves and no pacing deadline arms.
    try testing.expect(pair.client_driver.congestionPayloadCap() > 0);
    try testing.expectEqual(@as(u32, 0), pair.client_driver.streamPayloadCap());
    try testing.expect(!pair.client_driver.hasImmediateTransmit(t0 + Recovery.ms(40)));
    try testing.expectEqual(@as(?Transmit, null), try pair.client_driver.pollTransmit(
        t0 + Recovery.ms(40),
        &out,
        &sc,
    ));

    // Raising cwnd to fit a second full datagram unlocks sending once the pacer refills.
    pair.client_driver.congestion.window = 2 * TestPair.max_dg;
    try testing.expect(pair.client_driver.streamPayloadCap() > 0);
    const second = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(500), &out, &sc)).?;
    try testing.expect(second.len > 0);

    // When nothing is in flight, even a sub-MSS cwnd allows sending so progress
    // never stalls.
    pair.client_driver.congestion.bytes_in_flight = 0;
    pair.client_driver.congestion.window = 500;
    try testing.expect(pair.client_driver.streamPayloadCap() > 0);
}

// RFC 9000 §13.2.1 — a new packet-number gap (`pn > app_last_pn + 1`) triggers
// an immediate ACK for fast loss detection, whereas a late packet filling an
// earlier gap (`pn < app_last_pn`) follows normal delayed-ACK cadence.
test "Driver: gap-opening packet triggers immediate ACK but late hole-fill does not" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 160_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    const h = try pair.client_driver.tryOpenStream(.bidi);
    var sc = pair.scratch();
    var p0: [TestPair.max_dg]u8 = undefined;
    var p1: [TestPair.max_dg]u8 = undefined;
    var p2: [TestPair.max_dg]u8 = undefined;

    _ = try pair.client_driver.writeStream(h, "aaa");
    const l0 = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(40), &p0, &sc)).?.len;
    _ = try pair.client_driver.writeStream(h, "bbb");
    const l1 = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(41), &p1, &sc)).?.len;
    _ = try pair.client_driver.writeStream(h, "ccc");
    const l2 = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(42), &p2, &sc)).?.len;

    // Deliver p0 in order -> delayed ACK (1 ack-eliciting packet, not immediate).
    pair.server_driver.feed(t0 + Recovery.ms(50), TestPair.client_addr, p0[0..l0], &sc);
    try testing.expect(!pair.server_driver.app_ack_immediate);
    try testing.expect(!pair.server_driver.appAckDue(t0 + Recovery.ms(50)));

    // Skip p1 and deliver p2 -> gap opened (`pn > last + 1`) -> immediate ACK.
    pair.server_driver.feed(t0 + Recovery.ms(51), TestPair.client_addr, p2[0..l2], &sc);
    try testing.expect(pair.server_driver.app_ack_immediate);
    try testing.expect(pair.server_driver.appAckDue(t0 + Recovery.ms(51)));

    // Flush the server's immediate ACK.
    var out: [TestPair.max_dg]u8 = undefined;
    const ack_tx = (try pair.server_driver.pollTransmit(t0 + Recovery.ms(51), &out, &sc)).?;
    try testing.expect(ack_tx.len > 0);
    try testing.expect(!pair.server_driver.app_ack_immediate);
    try testing.expectEqual(@as(u8, 0), pair.server_driver.app_ack_eliciting);

    // Deliver late p1 (`pn < app_last_pn`) -> fills hole without setting
    // `app_ack_immediate`; waits for normal threshold or max_ack_delay.
    pair.server_driver.feed(t0 + Recovery.ms(52), TestPair.client_addr, p1[0..l1], &sc);
    try testing.expect(!pair.server_driver.app_ack_immediate);
    try testing.expectEqual(@as(u8, 1), pair.server_driver.app_ack_eliciting);
    try testing.expect(!pair.server_driver.appAckDue(t0 + Recovery.ms(52)));
    try testing.expect(pair.server_driver.appAckDue(t0 + Recovery.ms(52) + pair.server_driver.max_ack_delay));
}

test "Driver: adaptive bulk ACK threshold stays 2 on startup and idle gaps, steps to 4 in bulk" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = Recovery.ms(1_000);
    try pair.init(5_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    // Startup starts at threshold 2.
    try testing.expectEqual(@as(u8, 2), pair.server_driver.effectiveAckThreshold());

    // Simulate continuous bulk arrivals within 2 * max_ack_delay -> steps to 4 at 32.
    var sc = pair.scratch();
    var pkt: [TestPair.max_dg]u8 = undefined;
    var ack_buf: [TestPair.max_dg]u8 = undefined;
    var now = t0 + Recovery.ms(40);
    for (0..32) |_| {
        const len = try pair.client_driver.conn.writeFrames(.app, &.{0x01}, &pkt, .data(now));
        pair.server_driver.feed(now, TestPair.client_addr, pkt[0..len], &sc);
        while (try pair.server_driver.pollTransmit(now, &ack_buf, &sc)) |atx| {
            pair.client_driver.feed(now, TestPair.server_addr, ack_buf[0..atx.len], &sc);
        }
        now += Recovery.ms(1);
    }
    try testing.expectEqual(@as(u8, 4), pair.server_driver.effectiveAckThreshold());

    // After an idle gap (> max(2 * max_ack_delay, 10 ms)), threshold resets to 2.
    now += Recovery.ms(100);
    const len = try pair.client_driver.conn.writeFrames(.app, &.{0x01}, &pkt, .data(now));
    pair.server_driver.feed(now, TestPair.client_addr, pkt[0..len], &sc);
    try testing.expectEqual(@as(u8, 2), pair.server_driver.effectiveAckThreshold());
}

// Verify `local_cids_gen` advances only on begin/replenish/retire/reset, and
// standalone ACKs still transmit when no congestion-controlled work exists even
// if pacer tokens are empty.
test "Driver: local_cids_gen tracks CID changes and ACK-only send skips pacer check" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 170_000_000_000;
    try pair.init(60_000, 2, t0);
    const gen_after_begin = pair.client_driver.local_cids_gen;
    try testing.expect(gen_after_begin > 0);

    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));
    const gen_after_est = pair.client_driver.local_cids_gen;
    try testing.expect(gen_after_est > gen_after_begin);

    // Exhaust client pacer tokens with zero congestion-controlled work owed;
    // receiving 2 server packets still emits a standalone ACK immediately.
    pair.client_driver.pacer.started = true;
    pair.client_driver.pacer.tokens = 0;
    pair.client_driver.pacer.last_send = t0 + Recovery.ms(40);
    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    for (0..2) |i| {
        const len = try pair.server_driver.conn.writeFrames(
            .app,
            &.{0x01},
            &out,
            .data(t0 + Recovery.ms(40 + i)),
        );
        pair.client_driver.feed(t0 + Recovery.ms(40 + i), TestPair.server_addr, out[0..len], &sc);
    }
    const ack_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(41), &out, &sc)).?;
    try testing.expect(ack_tx.len > 0);
    // Steady-state ACK traffic never bumps `local_cids_gen`.
    try testing.expectEqual(gen_after_est, pair.client_driver.local_cids_gen);
}

test "Driver: >128 packet false-loss wave coalesces, arms the floor, and undoes the cutback" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 60_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));
    try testing.expectEqual(Phase.established, pair.client_driver.phase);
    try testing.expectEqual(Phase.established, pair.server_driver.phase);

    const h = try pair.client_driver.tryOpenStream(.bidi);
    pair.client_driver.congestion.window = 1_000_000;
    const before_window = pair.client_driver.congestion.window;
    var sc = pair.scratch();

    const packet_count = 150;
    var pkts: [packet_count][256]u8 = undefined;
    var lens: [packet_count]u32 = undefined;
    var pkt_buf: [TestPair.max_dg]u8 = undefined;
    const base_time = t0 + Recovery.ms(100);
    for (0..packet_count) |i| {
        _ = try pair.client_driver.writeStream(h, "x");
        const now = base_time + Recovery.ms(i);
        const tx = (try pair.client_driver.pollTransmit(now, &pkt_buf, &sc)) orelse
            return error.TestUnexpectedResult;
        try testing.expect(tx.len > 0 and tx.len <= pkts[i].len);
        @memcpy(pkts[i][0..tx.len], pkt_buf[0..tx.len]);
        lens[i] = tx.len;
    }

    // The newest packet skips the reordering delay and is ACKed first. Packet
    // threshold declares the 147 older packets lost in one wave before the
    // reordering floor has armed.
    const newest = packet_count - 1;
    const short_deliver = base_time + Recovery.ms(packet_count);
    pair.server_driver.feed(short_deliver, TestPair.client_addr, pkts[newest][0..lens[newest]], &sc);
    const short_ack_time = short_deliver + Recovery.ms(30);
    var srv_out: [TestPair.max_dg]u8 = undefined;
    while (try pair.server_driver.pollTransmit(short_ack_time, &srv_out, &sc)) |stx| {
        pair.client_driver.feed(short_ack_time, TestPair.server_addr, srv_out[0..stx.len], &sc);
    }
    try testing.expect(pair.client_driver.congestion.inRecovery());
    try testing.expect(pair.client_driver.congestion.window < before_window);
    try testing.expectEqual(@as(Duration, 0), pair.client_driver.recovery.shared.reordering_delay_floor);

    // Deliver the delayed packets and ACK the whole flight. The coalesced lost
    // episode clears as one spurious batch, restoring the cutback and arming
    // the reordering floor.
    const late_deliver = short_ack_time + Recovery.ms(5);
    for (0..newest) |i| {
        pair.server_driver.feed(late_deliver, TestPair.client_addr, pkts[i][0..lens[i]], &sc);
    }
    const late_ack_time = late_deliver + Recovery.ms(30);
    while (try pair.server_driver.pollTransmit(late_ack_time, &srv_out, &sc)) |stx| {
        pair.client_driver.feed(late_ack_time, TestPair.server_addr, srv_out[0..stx.len], &sc);
    }
    try testing.expect(pair.client_driver.congestion.window >= before_window);
    try testing.expect(pair.client_driver.congestion.inSlowStart());
    try testing.expect(pair.client_driver.recovery.shared.reordering_delay_floor > 0);
    try testing.expectEqual(@as(u64, 0), pair.client_driver.congestion.bytes_in_flight);
}

test "RFC 9002 §6.2.4, 1-RTT PTO probe retransmits an unacknowledged FIN alone" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 80_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    const h = try pair.client_driver.tryOpenStream(.bidi);
    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;

    // Send the data packet without FIN, deliver and ACK it.
    _ = try pair.client_driver.writeStream(h, "abc");
    const data_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(40), &out, &sc)).?;
    pair.server_driver.feed(t0 + Recovery.ms(50), TestPair.client_addr, out[0..data_tx.len], &sc);
    const sh = (try pair.server_driver.acceptStream()).?;
    var got: [64]u8 = undefined;
    const n = try pair.server_driver.readStream(sh, &got);
    try testing.expectEqualStrings("abc", got[0..n]);

    const ack_at = t0 + Recovery.ms(80);
    pair.server_driver.advance(ack_at, &sc);
    const ack_tx = (try pair.server_driver.pollTransmit(ack_at, &out, &sc)).?;
    pair.client_driver.feed(ack_at + Recovery.ms(10), TestPair.server_addr, out[0..ack_tx.len], &sc);
    try testing.expectEqual(@as(u64, 3), pair.client_conn.streams[h.index].send.acked);
    try testing.expectEqual(@as(u64, 3), pair.client_conn.send_window.sent);

    // Finish the stream and drop the zero-length FIN packet.
    try pair.client_driver.finishSending(h);
    const fin_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(100), &out, &sc)).?;
    try testing.expect(fin_tx.len > 0);
    try testing.expectEqual(.data_sent, pair.client_conn.streams[h.index].send.state);
    try testing.expect(!pair.client_conn.streams[h.index].send.fin_acked);

    const pto_at = pair.client_driver.nextDeadline().?;
    pair.client_driver.advance(pto_at, &sc);
    const probe_tx = (try pair.client_driver.pollTransmit(pto_at, &out, &sc)).?;
    try testing.expect(probe_tx.len > 0);
    // The FIN probe carries no data and spends no additional flow-control credit.
    try testing.expectEqual(@as(u64, 3), pair.client_conn.send_window.sent);
    try testing.expectEqual(@as(u64, 3), pair.client_conn.streams[h.index].send.sent);

    pair.server_driver.feed(pto_at + Recovery.ms(10), TestPair.client_addr, out[0..probe_tx.len], &sc);
    // Peer FIN: a read with no bytes left returns 0.
    try testing.expectEqual(@as(usize, 0), try pair.server_driver.readStream(sh, &got));

    const probe_ack = (try pair.server_driver.pollTransmit(pto_at + Recovery.ms(20), &out, &sc)).?;
    pair.client_driver.feed(pto_at + Recovery.ms(30), TestPair.server_addr, out[0..probe_ack.len], &sc);
    try testing.expectEqual(.data_recvd, pair.client_conn.streams[h.index].send.state);
    try testing.expect(pair.client_conn.streams[h.index].send.fin_acked);
}

test "RFC 9002 §6.2.4, 1-RTT PTO probe packs ring-wrapped unacked data as two STREAM frames" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 85_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    const h = try pair.client_driver.tryOpenStream(.bidi);
    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;

    // Fill the 4 KiB send ring to just before its wrap point, then ACK it.
    // Both peers' stream limits are raised so the 12-byte tail can cross 4096.
    pair.client_conn.streams[h.index].send.limit = 8192;
    const prefix: [4092]u8 = @splat('a');
    _ = try pair.client_driver.writeStream(h, &prefix);
    const now = t0 + Recovery.ms(40);
    var pkt_count: usize = 0;
    while (try pair.client_driver.pollTransmit(now, &out, &sc)) |tx| {
        pair.server_driver.feed(now, TestPair.client_addr, out[0..tx.len], &sc);
        pkt_count += 1;
        try testing.expect(pkt_count <= 8);
    }
    try testing.expect(pkt_count > 1);
    const sh = (try pair.server_driver.acceptStream()).?;
    pair.server_conn.streams[sh.index].recv.limit = 8192;

    var got: [4096]u8 = undefined;
    const total = try pair.server_driver.readStream(sh, &got);
    try testing.expectEqual(@as(usize, 4092), total);
    try testing.expectEqual(@as(u8, 'a'), got[0]);
    try testing.expectEqual(@as(u8, 'a'), got[4091]);

    const ack_at = t0 + Recovery.ms(80);
    pair.server_driver.advance(ack_at, &sc);
    while (try pair.server_driver.pollTransmit(ack_at, &out, &sc)) |tx| {
        pair.client_driver.feed(ack_at + Recovery.ms(10), TestPair.server_addr, out[0..tx.len], &sc);
    }
    try testing.expectEqual(@as(u64, 4092), pair.client_conn.streams[h.index].send.acked);

    // Send 12 bytes starting at offset 4092: 4 bytes wrap to the ring start.
    _ = try pair.client_driver.writeStream(h, "BCDEFGHIJKLM");
    const tail_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(100), &out, &sc)).?;
    try testing.expect(tail_tx.len > 0);
    const sent_before = pair.client_conn.send_window.sent;
    const stream_sent_before = pair.client_conn.streams[h.index].send.sent;
    try testing.expectEqual(@as(u64, 4104), stream_sent_before);

    const pto_at = pair.client_driver.nextDeadline().?;
    pair.client_driver.advance(pto_at, &sc);
    const probe_tx = (try pair.client_driver.pollTransmit(pto_at, &out, &sc)).?;
    try testing.expect(probe_tx.len > 0);
    try testing.expectEqual(sent_before, pair.client_conn.send_window.sent);
    try testing.expectEqual(stream_sent_before, pair.client_conn.streams[h.index].send.sent);

    // The probe must carry the two ring-contiguous slices as two STREAM frames.
    var found = false;
    for (pair.client_sent_streams) |rec| {
        if (rec.len != 2) continue;
        try testing.expectEqual(@as(u64, 4092), rec.frames[0].offset);
        try testing.expectEqual(@as(u32, 4), rec.frames[0].length);
        try testing.expectEqual(@as(u64, 4096), rec.frames[1].offset);
        try testing.expectEqual(@as(u32, 8), rec.frames[1].length);
        found = true;
    }
    try testing.expect(found);

    pair.server_driver.feed(pto_at + Recovery.ms(10), TestPair.client_addr, out[0..probe_tx.len], &sc);
    const n = try pair.server_driver.readStream(sh, got[0..]);
    try testing.expectEqualStrings("BCDEFGHIJKLM", got[0..n]);
}

test "RFC 9002 §6.2.4, 1-RTT PTO probe retransmits unacked tail STREAM data directly" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 90_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    const h = try pair.client_driver.tryOpenStream(.bidi);
    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;

    // Send first packet and deliver it cleanly so server opens the stream.
    _ = try pair.client_driver.writeStream(h, "head-");
    const head_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(40), &out, &sc)).?;
    pair.server_driver.feed(t0 + Recovery.ms(50), TestPair.client_addr, out[0..head_tx.len], &sc);
    const sh = (try pair.server_driver.acceptStream()).?;

    // ACK the head packet so only the tail packet is unacknowledged in flight.
    const head_ack_at = t0 + Recovery.ms(80);
    pair.server_driver.advance(head_ack_at, &sc);
    const head_ack = (try pair.server_driver.pollTransmit(head_ack_at, &out, &sc)).?;
    pair.client_driver.feed(head_ack_at + Recovery.ms(10), TestPair.server_addr, out[0..head_ack.len], &sc);
    try testing.expectEqual(@as(u64, 5), pair.client_conn.streams[h.index].send.acked);
    var got: [64]u8 = undefined;
    const head_n = try pair.server_driver.readStream(sh, &got);
    try testing.expectEqualStrings("head-", got[0..head_n]);

    // Send tail packet (with FIN) and DROP it on the wire — no further data follows.
    _ = try pair.client_driver.writeStream(h, "tail-payload");
    try pair.client_driver.finishSending(h);
    const tail_tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(100), &out, &sc)).?;
    try testing.expect(tail_tx.len > 0);
    const sent_window_before = pair.client_conn.send_window.sent;

    // Advance directly to PTO deadline: PTO #1 must retransmit the actual
    // unacked tail STREAM frame (not just a 1-byte PING), so the server reads
    // the full payload immediately upon receiving PTO #1 without an extra RTT.
    const pto_at = pair.client_driver.nextDeadline().?;
    pair.client_driver.advance(pto_at, &sc);
    const probe_tx = (try pair.client_driver.pollTransmit(pto_at, &out, &sc)).?;
    try testing.expect(probe_tx.len > 0);
    // Retransmitting unacked STREAM data must not consume flow-control credit twice.
    try testing.expectEqual(sent_window_before, pair.client_conn.send_window.sent);
    try testing.expectEqual(@as(u64, 17), pair.client_conn.streams[h.index].send.sent);

    pair.server_driver.feed(pto_at + Recovery.ms(10), TestPair.client_addr, out[0..probe_tx.len], &sc);
    const n = try pair.server_driver.readStream(sh, &got);
    try testing.expectEqualStrings("tail-payload", got[0..n]);

    // Server ACKs the PTO probe; client acknowledges the stream cleanly.
    const ack_tx = (try pair.server_driver.pollTransmit(pto_at + Recovery.ms(20), &out, &sc)).?;
    pair.client_driver.feed(pto_at + Recovery.ms(30), TestPair.server_addr, out[0..ack_tx.len], &sc);
    try testing.expectEqual(.data_recvd, pair.client_conn.streams[h.index].send.state);
}

test "RFC 9000 §§2.1,3.2, Driver accepts implicit peer streams once in order" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 19_000_000_000;
    try pair.init(5_000, 3, t0);
    try pair.pump(t0);
    var server_pool: TestBufferPool = .{};
    pair.server_driver.pool = .{
        .context = &server_pool,
        .create = TestBufferPool.create,
        .destroy = TestBufferPool.destroy,
    };
    for (&pair.server_streams) |*entry| entry.* = Conn.Stream.empty;
    try pair.server_driver.arm(3);

    var client_handles: [3]Held = undefined;
    for (&client_handles, 0..) |*held, ordinal| {
        held.* = try pair.client_driver.tryOpenStream(.bidi);
        try testing.expectEqual(@as(u64, ordinal * 4), held.id);
    }
    // Only stream 8 ever carries a frame. Streams 0 and 4 exist implicitly.
    _ = try pair.client_driver.writeStream(client_handles[2], "eight");
    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    const tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(1), &out, &sc)) orelse
        return error.TestUnexpectedResult;
    pair.server_driver.feed(t0 + Recovery.ms(1), TestPair.client_addr, out[0..tx.len], &sc);

    var server_handles: [3]Held = undefined;
    for (&server_handles, 0..) |*held, ordinal| {
        held.* = (try pair.server_driver.acceptStream()) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(u64, ordinal * 4), held.id);
    }
    try testing.expectEqual(@as(?Held, null), try pair.server_driver.acceptStream());

    // The implicit holes are full bidirectional streams, not accept-only names.
    for (server_handles) |held| {
        try pair.server_driver.resetSending(held, 0x102);
        try pair.server_driver.stopReceiving(held, 0x102);
    }
    try pair.pump(t0 + Recovery.ms(2));
    for (client_handles) |held| {
        const entry = try pair.client_driver.heldStream(held);
        try testing.expectEqual(ReceiveStream.State.reset_recvd, entry.recv.state);
        try testing.expectEqual(@as(?u64, 0x102), entry.recv.reset_code);
        switch (entry.send.state) {
            .reset_sent, .reset_recvd => {},
            else => return error.TestUnexpectedResult,
        }
        try testing.expectEqual(@as(?u64, 0x102), entry.send.stop_sending_code);
    }
}

test "RFC 9000 §§2.1,19.13, Driver accepts blocked implicit streams without data" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 19_100_000_000;
    try pair.init(5_000, 3, t0);
    try pair.pump(t0);
    var server_pool: TestBufferPool = .{};
    pair.server_driver.pool = .{
        .context = &server_pool,
        .create = TestBufferPool.create,
        .destroy = TestBufferPool.destroy,
    };
    for (&pair.server_streams) |*entry| entry.* = Conn.Stream.empty;
    try pair.server_driver.arm(3);
    while (pair.server_driver.pollEvent()) |_| {}

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    var payload: [16]u8 = undefined;
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .stream_data_blocked = .{ .stream_id = 8, .maximum = 0 } });
    const len = try pair.client_conn.writeFrames(.app, writer.written(), &out, .data(t0 + Recovery.ms(1)));
    pair.server_driver.feed(t0 + Recovery.ms(1), TestPair.client_addr, out[0..len], &sc);

    for (0..3) |ordinal| {
        const held = (try pair.server_driver.acceptStream()) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(u64, ordinal * 4), held.id);
        var byte: [1]u8 = undefined;
        try testing.expectError(error.WouldBlock, pair.server_driver.readStream(held, &byte));
        try testing.expectError(error.WouldBlock, pair.server_driver.peekStream(held));
    }
    try testing.expectEqual(@as(?Held, null), try pair.server_driver.acceptStream());
    while (pair.server_driver.pollEvent()) |event| {
        try testing.expect(event != .stream_readable);
    }
}

// RFC 9000 §2.3: an endpoint "SHOULD ... not starve" one stream for another.
// Eight backlogged streams and eight packets: every stream must get a frame,
// not just the first few in ID order.
test "Driver: round-robin stream scheduling serves every backlogged stream" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 20_000_000_000;
    try pair.init(5_000, 8, t0);
    try pair.pump(t0);
    try testing.expectEqual(Phase.established, pair.client_driver.phase);

    // Each stream holds more than one packet of payload, so a packet is filled
    // by the first stream offered and the rest wait their turn.
    var payload: [2000]u8 = undefined;
    @memset(&payload, 0xab);
    var held: [8]Held = undefined;
    for (&held) |*h| {
        h.* = try pair.client_driver.tryOpenStream(.bidi);
        try testing.expectEqual(payload.len, try pair.client_driver.writeStream(h.*, &payload));
    }

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    for (0..held.len) |i| {
        const tx = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(i), &out, &sc)) orelse
            return error.TestUnexpectedResult;
        pair.server_driver.feed(t0 + Recovery.ms(i), TestPair.client_addr, out[0..tx.len], &sc);
    }

    var served: usize = 0;
    var buf: [payload.len]u8 = undefined;
    while (try pair.server_driver.acceptStream()) |sh| {
        try testing.expect(try pair.server_driver.readStream(sh, &buf) > 0);
        served += 1;
    }
    try testing.expectEqual(held.len, served);
}

// RFC 9000 §18.2: max_udp_payload_size is "the maximum size of UDP payloads that
// the endpoint is willing to receive". A server whose buffers hold 1,452 bytes
// must still never send the client one longer than the 1,280 it advertised.
test "Driver: peer max_udp_payload_size clamps every datagram" {
    const pair = &test_pair;
    pair.* = .{};
    pair.client_max_udp_payload = 1280;
    const t0: Duration = 21_000_000_000;
    try pair.init(5_000, 2, t0);
    try testing.expectEqual(@as(u32, 1452), pair.server_driver.maxTransmit());
    try pair.pump(t0);
    try testing.expectEqual(@as(u32, 1280), pair.server_driver.effective_max_datagram);
    try testing.expectEqual(@as(u32, 1280), pair.server_driver.congestion.max_datagram_size);
    try testing.expectEqual(@as(u32, 1280), pair.server_driver.pacer.max_datagram_size);
    // The client advertised nothing about the server, so its own side is whole.
    try testing.expectEqual(@as(u32, 1452), pair.client_driver.effective_max_datagram);

    const ch = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(ch, "go");
    try pair.pump(t0 + Recovery.ms(1));
    const sh = (try pair.server_driver.acceptStream()) orelse return error.TestUnexpectedResult;

    var sc = pair.scratch();
    var out: [TestPair.max_dg]u8 = undefined;
    var data: [4096]u8 = undefined;
    @memset(&data, 0x5a);
    var sent_bytes: usize = 0;
    var read_bytes: usize = 0;
    var longest: u32 = 0;
    var now = t0 + Recovery.ms(2);
    var rounds: usize = 0;
    while (read_bytes < 8192) : (rounds += 1) {
        try testing.expect(rounds < 200);
        now += Recovery.ms(1);
        if (sent_bytes < 8192) {
            const chunk = data[0..@min(data.len, 8192 - sent_bytes)];
            sent_bytes += pair.server_driver.writeStream(sh, chunk) catch |err| switch (err) {
                error.WouldBlock => 0,
                else => return err,
            };
        }
        pair.client_driver.advance(now, &sc);
        pair.server_driver.advance(now, &sc);
        while (try pair.server_driver.pollTransmit(now, &out, &sc)) |tx| {
            longest = @max(longest, tx.len);
            try testing.expect(tx.len <= 1280);
            pair.client_driver.feed(now, TestPair.server_addr, out[0..tx.len], &sc);
        }
        while (try pair.client_driver.pollTransmit(now, &out, &sc)) |tx| {
            pair.server_driver.feed(now, TestPair.client_addr, out[0..tx.len], &sc);
        }
        read_bytes += pair.client_driver.readStream(ch, &data) catch |err| switch (err) {
            error.WouldBlock => 0,
            else => return err,
        };
    }
    // The clamp is the limit in use, not a smaller one by accident: a full
    // packet is a little under the datagram size, never past it.
    try testing.expect(longest > 1200);
}

// RFC 9000 §5.1: connection IDs are the endpoint's to choose, so a router can
// be told which endpoint owns one by the first bytes. Every spare ID the driver
// issues carries the caller's prefix, and the rest stays keyed.
test "Driver: issued connection IDs begin with the configured prefix" {
    const pair = &test_pair;
    pair.* = .{};
    pair.server_cid_prefix = .{ 0xfe, 0xed, 0xbe, 0xef };
    pair.server_cid_prefix_len = 3;
    const t0: Duration = 22_000_000_000;
    try pair.init(5_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    var spares: usize = 0;
    for (pair.server_driver.local_cids[1..]) |cid| {
        if (!cid.active) continue;
        spares += 1;
        try testing.expectEqual(pair.server_cid.len, cid.len);
        try testing.expectEqualSlices(u8, &.{ 0xfe, 0xed, 0xbe }, cid.slice()[0..3]);
        // Past the prefix the bytes are the keyed derivation, not the caller's.
        try testing.expect(!mem.eql(u8, cid.slice()[3..], pair.server_cid[3..]));
    }
    try testing.expect(spares > 0);
}

// The queue behind `pollEvent` is the caller's when it supplies one: pushing
// past the inline 64 entries must not overflow, and order is preserved.
test "Driver: caller-supplied event queue absorbs more than the inline capacity" {
    const pair = &test_pair;
    pair.* = .{};
    pair.server_events_external = true;
    const t0: Duration = 23_000_000_000;
    try pair.init(5_000, 2, t0);

    const driver = &pair.server_driver;
    try testing.expectEqual(@as(usize, 128), driver.events.items().len);
    for (0..100) |i| driver.events.push(.{ .stream_readable = i });
    try testing.expect(!driver.takeEventsOverflowed());
    for (0..100) |i| {
        const event = driver.pollEvent() orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(u64, i), event.stream_readable);
    }
    try testing.expectEqual(@as(?Event, null), driver.pollEvent());

    // Past 128 it still reports the drop rather than growing.
    for (0..129) |i| driver.events.push(.{ .stream_readable = i });
    try testing.expect(driver.takeEventsOverflowed());
}

test "Driver: inline event queue holds 64 and reports the 65th as overflow" {
    var queue: EventQueue = .init(&.{});
    for (0..event_queue_capacity) |i| queue.push(.{ .stream_readable = i });
    try testing.expect(!queue.overflowed);
    queue.push(.established);
    try testing.expect(queue.overflowed);
    try testing.expectEqual(@as(u32, event_queue_capacity), queue.len);
}

// RFC 9000 §2.1 & Driver.Pool: `Driver.arm(count)` places buffers on the lowest
// free entries; `Conn.freeStream` must therefore always pick the lowest free
// index across open/close churn so a peer-opened stream never lands on an
// unarmed entry.
test "Driver: pooled server keeps freeStream aligned with lowest-index arm across churn" {
    const FixedPool = struct {
        const Self = @This();
        const capacity = TestPair.stream_cap;
        const ring = 4096;
        sends: [capacity][ring]u8 = undefined,
        recvs: [capacity][ring]u8 = undefined,
        used: [capacity]bool = @splat(false),

        fn create(ctx: *anyopaque) error{OutOfMemory}!Buffers {
            const self: *Self = @ptrCast(@alignCast(ctx));
            for (&self.used, 0..) |*slot, i| {
                if (!slot.*) {
                    slot.* = true;
                    return .{ .send = &self.sends[i], .recv = &self.recvs[i], .recv_limit = 0 };
                }
            }
            return error.OutOfMemory;
        }

        fn destroy(ctx: *anyopaque, buffers: Buffers) void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            for (&self.sends, 0..) |*buf, i| {
                if (buffers.send.ptr == buf) {
                    self.used[i] = false;
                    return;
                }
            }
            unreachable;
        }
    };

    const pair = &test_pair;
    pair.* = .{};
    var pool: FixedPool = .{};
    const t0: Duration = 24_000_000_000;

    // Set up a pooled server that initially arms only 1 peer stream slot.
    try pair.init(5_000, 1, t0);
    // Replace server streams with pool-managed empty entries and re-arm 1.
    for (&pair.server_streams) |*entry| entry.* = Conn.Stream.empty;
    pair.server_driver.pool = .{
        .context = &pool,
        .create = FixedPool.create,
        .destroy = FixedPool.destroy,
    };
    try pair.server_driver.arm(1);
    try pair.pump(t0);

    // Open 5 streams (one at a time as MAX_STREAMS replenishes), close the first
    // two on both sides, then open 3 more — reproducing the exact churn where a
    // non-lowest-index hint would skip armed entry 0 and hit an unarmed entry.
    var client_handles: [5]Held = undefined;
    var server_handles: [5]Held = undefined;
    for (0..5) |i| {
        client_handles[i] = try pair.client_driver.tryOpenStream(.bidi);
        _ = try pair.client_driver.writeStream(client_handles[i], "hi");
        try pair.pump(t0 + @as(Duration, i + 1) * Recovery.ms(5));
        server_handles[i] = (try pair.server_driver.acceptStream()) orelse
            return error.TestUnexpectedResult;
        try pair.pump(t0 + @as(Duration, i + 1) * Recovery.ms(5) + Recovery.ms(1));
    }

    // Close and reclaim the first two streams on both sides.
    for (0..2) |i| {
        try pair.client_driver.finishSending(client_handles[i]);
        try pair.server_driver.finishSending(server_handles[i]);
        pair.client_driver.releaseStream(client_handles[i]);
        pair.server_driver.releaseStream(server_handles[i]);
    }
    try pair.pump(t0 + Recovery.ms(60));
    try pair.pump(t0 + Recovery.ms(80));

    // Open 3 more streams: every one must land on an armed entry without panic.
    for (0..3) |i| {
        const ch = try pair.client_driver.tryOpenStream(.bidi);
        _ = try pair.client_driver.writeStream(ch, "ok");
        try pair.pump(t0 + Recovery.ms(100 + @as(u64, i) * 10));
        const sh = (try pair.server_driver.acceptStream()) orelse
            return error.TestUnexpectedResult;
        var buf: [8]u8 = undefined;
        const n = try pair.server_driver.readStream(sh, &buf);
        try testing.expectEqualStrings("ok", buf[0..n]);
    }
}

test "Driver: pollTransmitBatch coalesces GSO runs, handles shorter tail, and stashes overflow" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 90_000_000_000;
    try pair.init(60_000, 2, t0);
    var stash_buf: [TestPair.max_dg]u8 = undefined;
    pair.client_driver.storage.stash = &stash_buf;
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    // Write 3.5 datagrams (~5000 B): expect 3 full segments + 1 shorter tail.
    const ch = try pair.client_driver.tryOpenStream(.bidi);
    var payload: [4000]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i);
    try testing.expectEqual(payload.len, try pair.client_driver.writeStream(ch, &payload));

    var sc = pair.scratch();
    var out: [8192]u8 = undefined;
    // Cap max_bytes so only 2 full segments fit; the 3rd packet must stash cleanly.
    const b1 = (try pair.client_driver.pollTransmitBatch(t0 + Recovery.ms(31), &out, &sc, .{
        .max_segments = 16,
        .max_bytes = 2 * TestPair.max_dg,
    })) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u16, 2), b1.segments);
    try testing.expectEqual(@as(u32, @as(u32, b1.segment_size) * 2), b1.len);
    // The 3rd packet is stashed or pending: hasImmediateTransmit must stay true.
    try testing.expect(pair.client_driver.hasImmediateTransmit(t0 + Recovery.ms(31)));

    // Feed batch 1 segments into server.
    var off: usize = 0;
    while (off < b1.len) {
        const seg = @min(@as(usize, b1.segment_size), b1.len - off);
        pair.server_driver.feed(t0 + Recovery.ms(32), TestPair.client_addr, out[off..][0..seg], &sc);
        off += seg;
    }

    // Drain remaining packets with allow_gso = false (runtime fallback path).
    var got_single = false;
    while (try pair.client_driver.pollTransmitBatch(t0 + Recovery.ms(32), &out, &sc, .{
        .allow_gso = false,
    })) |b| {
        try testing.expectEqual(@as(u16, 1), b.segments);
        got_single = true;
        pair.server_driver.feed(t0 + Recovery.ms(33), TestPair.client_addr, out[0..b.len], &sc);
    }
    try testing.expect(got_single);
    try testing.expectEqual(@as(u32, 0), pair.client_driver.stash_len);

    const sh = (try pair.server_driver.acceptStream()) orelse return error.TestUnexpectedResult;
    var received: [4096]u8 = undefined;
    const n = try pair.server_driver.readStream(sh, &received);
    try testing.expectEqual(payload.len, n);
    try testing.expectEqualSlices(u8, &payload, received[0..n]);
}

test "Driver: RFC 8899 DPLPMTUD promotes 1452 -> 4096 -> 8952 and keeps MTU while peer is quiet" {
    const jumbo_dg: u32 = Defaults.jumbo_datagram;
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 100_000_000_000;
    // Configure both sides with 8952-byte max_udp_payload_size and enable_pmtud on client.
    pair.client_max_udp_payload = jumbo_dg;
    try pair.init(60_000, 2, t0);
    // Re-init client with jumbo storage + enable_pmtud, and server peer limit = jumbo_dg.
    pair.client_driver.storage.max_datagram = jumbo_dg;
    pair.client_driver.pmtud = Pmtud.init(true, jumbo_dg);
    pair.client_driver.effective_max_datagram = Defaults.standard_datagram;
    pair.server_driver.storage.max_datagram = jumbo_dg;
    pair.server_driver.effective_max_datagram = jumbo_dg;

    var jumbo_scratch_buf: [jumbo_dg]u8 = undefined;
    var jumbo_plain_buf: [jumbo_dg]u8 = undefined;
    var sc = pair.scratch();
    sc.scratch = &jumbo_scratch_buf;
    sc.plaintext = &jumbo_plain_buf;

    // Complete handshake at standard MTU (<= 1452 B).
    var pkt_buf: [jumbo_dg]u8 = undefined;
    var progressed = true;
    var tick = t0;
    while (progressed) {
        progressed = false;
        while (try pair.client_driver.pollTransmit(tick, &pkt_buf, &sc)) |tx| {
            // While handshaking, no packet may exceed 1452 B.
            if (pair.client_driver.phase == .handshaking) {
                try testing.expect(tx.len <= Defaults.standard_datagram);
            }
            pair.server_driver.feed(tick, TestPair.client_addr, pkt_buf[0..tx.len], &sc);
            progressed = true;
        }
        while (try pair.server_driver.pollTransmit(tick, &pkt_buf, &sc)) |tx| {
            pair.client_driver.feed(tick, TestPair.server_addr, pkt_buf[0..tx.len], &sc);
            progressed = true;
        }
        tick += Recovery.ms(1);
        if (pair.client_driver.phase == .established and pair.server_driver.phase == .established) break;
    }
    try testing.expectEqual(Phase.established, pair.client_driver.phase);
    // Allow peer max_udp_payload_size = jumbo_dg (TestPair server advertises default 65527).
    pair.client_driver.pmtud.max_size = jumbo_dg;

    // Step 1: client emits 4096-byte probe -> deliver & ACK -> promotes to 4096.
    const p1 = (try pair.client_driver.pollTransmit(tick, &pkt_buf, &sc)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u32, 4096), p1.len);
    pair.server_driver.feed(tick, TestPair.client_addr, pkt_buf[0..p1.len], &sc);
    // Advance past server max_ack_delay (25 ms) so server ACKs the single probe.
    tick += Recovery.ms(30);
    const ack1 = (try pair.server_driver.pollTransmit(tick, &pkt_buf, &sc)) orelse
        return error.TestUnexpectedResult;
    pair.client_driver.feed(tick, TestPair.server_addr, pkt_buf[0..ack1.len], &sc);
    try testing.expectEqual(@as(u32, 4096), pair.client_driver.effective_max_datagram);
    try testing.expectEqual(@as(u32, 4096), pair.client_driver.congestion.max_datagram_size);

    // Step 2: client emits 8952-byte probe -> drop first attempt (probe timeout),
    // verify zero congestion cutback, then deliver retry -> promotes to 8952!
    const cwnd_before = pair.client_driver.congestion.window;
    const p2_drop = (try pair.client_driver.pollTransmit(tick, &pkt_buf, &sc)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(jumbo_dg, p2_drop.len);
    const probe_due = pair.client_driver.pmtud.probe_deadline.?;
    pair.client_driver.advance(probe_due, &sc);
    try testing.expectEqual(cwnd_before, pair.client_driver.congestion.window);
    try testing.expect(pair.client_driver.congestion.inSlowStart());

    // Retry 8952-byte probe and deliver -> promotes to 8952 and finishes probing.
    tick = probe_due + Recovery.ms(1);
    const p2 = (try pair.client_driver.pollTransmit(tick, &pkt_buf, &sc)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(jumbo_dg, p2.len);
    pair.server_driver.feed(tick, TestPair.client_addr, pkt_buf[0..p2.len], &sc);
    tick += Recovery.ms(30);
    const ack2 = (try pair.server_driver.pollTransmit(tick, &pkt_buf, &sc)) orelse
        return error.TestUnexpectedResult;
    pair.client_driver.feed(tick, TestPair.server_addr, pkt_buf[0..ack2.len], &sc);
    try testing.expectEqual(jumbo_dg, pair.client_driver.effective_max_datagram);
    try testing.expect(pair.client_driver.pmtud.done);

    // Step 3: pause the peer for 1 s with an oversized packet in flight.
    // Every PTO probe uses the standard size, but zero ACKs means there is no
    // blackhole evidence and the validated jumbo MTU must be retained.
    const ch = try pair.client_driver.tryOpenStream(.bidi);
    const oversized_payload: [Defaults.standard_datagram + 512]u8 = @splat('b');
    _ = try pair.client_driver.writeStream(ch, &oversized_payload);
    var oversized_in_flight = false;
    for (0..8) |_| {
        const dropped = (try pair.client_driver.pollTransmit(tick, &pkt_buf, &sc)) orelse break;
        if (dropped.len <= 1500) continue;
        oversized_in_flight = true;
        break;
    }
    try testing.expect(oversized_in_flight);

    const pause_end = tick + Recovery.ms(1_000);
    var saw_pto_probe = false;
    while (true) {
        const due = pair.client_driver.recovery.deadline(pair.client_driver.conn.recoveryOptions());
        try testing.expectEqual(@as(@TypeOf(due.kind), .probe), due.kind);
        if (due.at > pause_end) break;
        tick = due.at;
        pair.client_driver.advance(tick, &sc);
        while (pair.client_driver.pending_probe != null) {
            const probe = (try pair.client_driver.pollTransmit(tick, &pkt_buf, &sc)) orelse
                return error.TestUnexpectedResult;
            try testing.expect(probe.len <= Defaults.standard_datagram);
            saw_pto_probe = true;
        }
    }
    try testing.expect(saw_pto_probe);
    tick = pause_end;
    pair.client_driver.advance(tick, &sc);
    try testing.expectEqual(jumbo_dg, pair.client_driver.effective_max_datagram);
}

test "Driver: DPLPMTUD standard PTO probes revert a silent oversized-packet blackhole" {
    const jumbo_dg: u32 = Defaults.jumbo_datagram;
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 101_000_000_000;
    try pair.init(60_000, 4, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    pair.client_driver.storage.max_datagram = jumbo_dg;
    pair.client_driver.pmtud = Pmtud.init(true, jumbo_dg);
    pair.client_driver.pmtud.done = true;
    pair.client_driver.effective_max_datagram = jumbo_dg;
    pair.client_driver.congestion.setMaxDatagramSize(jumbo_dg);
    pair.client_driver.pacer.setMaxDatagramSize(jumbo_dg);
    pair.server_driver.storage.max_datagram = jumbo_dg;
    pair.server_driver.max_ack_delay = 0;

    var scratch_buf: [jumbo_dg]u8 = undefined;
    var plaintext_buf: [jumbo_dg]u8 = undefined;
    var sc = pair.scratch();
    sc.scratch = &scratch_buf;
    sc.plaintext = &plaintext_buf;
    var wire: [jumbo_dg]u8 = undefined;
    const payload: [3000]u8 = @splat('x');
    var now = t0 + Recovery.ms(40);
    var saw_oversized_drop = false;
    var saw_standard_pto = false;

    // Each round leaves fresh oversized data in flight. The path drops it,
    // delivers the standard-sized PTO retransmission, and returns its ACK.
    // That ACK declares the older oversized packets lost; three distinct loss
    // epochs revert the path MTU without relying on a blind PTO count.
    for (0..pmtud_blackhole_loss_epochs) |_| {
        const ch = try pair.client_driver.tryOpenStream(.bidi);
        _ = try pair.client_driver.writeStream(ch, &payload);

        now += Recovery.ms(1);
        while (try pair.client_driver.pollTransmit(now, &wire, &sc)) |tx| {
            if (tx.len > 1500) {
                saw_oversized_drop = true;
                continue;
            }
            pair.server_driver.feed(now, TestPair.client_addr, wire[0..tx.len], &sc);
        }

        const due = pair.client_driver.recovery.deadline(pair.client_driver.conn.recoveryOptions());
        try testing.expectEqual(@as(@TypeOf(due.kind), .probe), due.kind);
        now = due.at;
        pair.client_driver.advance(now, &sc);
        while (pair.client_driver.pending_probe != null) {
            const probe = (try pair.client_driver.pollTransmit(now, &wire, &sc)) orelse
                return error.TestUnexpectedResult;
            try testing.expect(probe.len <= Defaults.standard_datagram);
            saw_standard_pto = true;
            pair.server_driver.feed(now, TestPair.client_addr, wire[0..probe.len], &sc);
        }
        while (try pair.server_driver.pollTransmit(now, &wire, &sc)) |ack| {
            pair.client_driver.feed(now, TestPair.server_addr, wire[0..ack.len], &sc);
        }
    }

    try testing.expect(saw_oversized_drop);
    try testing.expect(saw_standard_pto);
    try testing.expectEqual(Defaults.standard_datagram, pair.client_driver.effective_max_datagram);
}

test "Driver: peekStream and advanceStream deliver zero-copy slices through FIN" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 110_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    const ch = try pair.client_driver.tryOpenStream(.bidi);
    var payload: [3200]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i * 7 + 1);
    try testing.expectEqual(payload.len, try pair.client_driver.writeStream(ch, &payload));
    try pair.client_driver.finishSending(ch);
    try pair.pump(t0 + Recovery.ms(40));

    const sh = (try pair.server_driver.acceptStream()) orelse return error.TestUnexpectedResult;
    var collected: [3200]u8 = undefined;
    var got: usize = 0;
    while (true) {
        const slice = try pair.server_driver.peekStream(sh);
        if (slice.len == 0) break;
        @memcpy(collected[got..][0..slice.len], slice);
        got += slice.len;
        try pair.server_driver.advanceStream(sh, slice.len);
    }
    try testing.expectEqual(payload.len, got);
    try testing.expectEqualSlices(u8, &payload, &collected);
}

test "Driver: writableStream and commitStream deliver zero-copy sends across ring wrap" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 115_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    const ch = try pair.client_driver.tryOpenStream(.bidi);
    // Fill the entire send ring first without pumping to verify WouldBlock.
    const ring_len = pair.client_driver.streamSendRoom(ch) catch unreachable;
    var payload: [6000]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i * 11 + 5);
    try testing.expect(payload.len > ring_len);

    var sent: usize = 0;
    while (sent < ring_len) {
        const dst = try pair.client_driver.writableStream(ch);
        const n = @min(dst.len, ring_len - sent);
        @memcpy(dst[0..n], payload[sent..][0..n]);
        try pair.client_driver.commitStream(ch, n);
        sent += n;
    }
    try testing.expectError(error.WouldBlock, pair.client_driver.writableStream(ch));

    // Pump until all bytes (including the wrapped tail past `ring_len`) arrive.
    var sh: ?Held = null;
    var collected: [6000]u8 = undefined;
    var got: usize = 0;
    var now = t0 + Recovery.ms(40);

    while (got < payload.len) {
        now += Recovery.ms(5);
        try pair.pump(now);
        if (sent < payload.len) {
            if (pair.client_driver.writableStream(ch)) |dst| {
                const n = @min(dst.len, payload.len - sent);
                @memcpy(dst[0..n], payload[sent..][0..n]);
                try pair.client_driver.commitStream(ch, n);
                sent += n;
                if (sent == payload.len) try pair.client_driver.finishSending(ch);
            } else |err| switch (err) {
                error.WouldBlock => {},
                else => return err,
            }
        }
        if (sh == null) sh = try pair.server_driver.acceptStream();
        if (sh) |h| {
            while (true) {
                const slice = pair.server_driver.peekStream(h) catch |err| switch (err) {
                    error.WouldBlock => break,
                    else => return err,
                };
                if (slice.len == 0) break;
                @memcpy(collected[got..][0..slice.len], slice);
                got += slice.len;
                try pair.server_driver.advanceStream(h, slice.len);
            }
        }
    }
    try testing.expectEqual(payload.len, got);
    try testing.expectEqualSlices(u8, &payload, &collected);
    try testing.expectEqual(@as(usize, 0), (try pair.server_driver.peekStream(sh.?)).len);
}

test "Driver: stream priority and automatic interactive preemption beat bulk streams" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 120_000_000_000;
    try pair.init(60_000, 4, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    // Open two bulk streams first, then one small interactive stream.
    const bulk_a = try pair.client_driver.tryOpenStream(.bidi);
    const bulk_b = try pair.client_driver.tryOpenStream(.bidi);
    const small = try pair.client_driver.tryOpenStream(.bidi);

    const bulk_data: [3000]u8 = @splat('B');
    _ = try pair.client_driver.writeStream(bulk_a, &bulk_data);
    _ = try pair.client_driver.writeStream(bulk_b, &bulk_data);
    _ = try pair.client_driver.writeStream(small, "SELECT 1");

    // First packet polled from client must carry the interactive stream ahead
    // of both bulk streams even though bulk_a/bulk_b sit first in the table.
    var sc = pair.scratch();
    var wire: [TestPair.max_dg]u8 = undefined;
    const pkt1 = (try pair.client_driver.pollTransmit(
        t0 + Recovery.ms(40),
        &wire,
        &sc,
    )).?;
    pair.server_driver.feed(t0 + Recovery.ms(41), TestPair.client_addr, wire[0..pkt1.len], &sc);
    // Stream 8 implicitly opens both lower-numbered bulk streams first.
    const accepted_a = (try pair.server_driver.acceptStream()).?;
    const accepted_b = (try pair.server_driver.acceptStream()).?;
    try testing.expectEqual(bulk_a.id, accepted_a.id);
    try testing.expectEqual(bulk_b.id, accepted_b.id);
    const first_accepted = (try pair.server_driver.acceptStream()).?;
    try testing.expectEqual(small.id, first_accepted.id);
    try testing.expectEqualStrings("SELECT 1", try pair.server_driver.peekStream(first_accepted));
    try testing.expectError(error.WouldBlock, pair.server_driver.peekStream(accepted_b));

    // Explicit priority 0 on bulk_b must preempt default-priority bulk_a even
    // though both have > effective_max_datagram queued.
    try pair.client_driver.setStreamPriority(bulk_b, 0);
    const pkt2 = (try pair.client_driver.pollTransmit(
        t0 + Recovery.ms(42),
        &wire,
        &sc,
    )).?;
    pair.server_driver.feed(t0 + Recovery.ms(43), TestPair.client_addr, wire[0..pkt2.len], &sc);
    try testing.expectEqual(@as(?Held, null), try pair.server_driver.acceptStream());
    try testing.expect((try pair.server_driver.peekStream(accepted_b)).len > 0);
}

test "Driver: onPathMtuExceeded handles probe EMSGSIZE and 0-RTT mid-connection PMTU shrink" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 125_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    // Configure jumbo 8952-byte promoted datagram size on client.
    const jumbo_dg: u32 = Defaults.jumbo_datagram;
    pair.client_driver.storage.max_datagram = jumbo_dg;
    pair.client_driver.pmtud = Pmtud.init(true, jumbo_dg);
    pair.client_driver.effective_max_datagram = 4096;
    pair.client_driver.congestion.setMaxDatagramSize(4096);
    pair.client_driver.pacer.setMaxDatagramSize(4096);

    // 1. EMSGSIZE on a probe larger than effective_max_datagram stops probing
    //    without reverting the validated 4096-byte size.
    pair.client_driver.onPathMtuExceeded(jumbo_dg);
    try testing.expectEqual(@as(u32, 4096), pair.client_driver.effective_max_datagram);
    try testing.expect(pair.client_driver.pmtud.done);

    // 2. Promote to 8952, emit one oversized 1-RTT STREAM packet that "fails"
    //    with EMSGSIZE, then verify 0-RTT revert to 1452 and immediate delivery
    //    without any PTO or congestion window cut.
    pair.client_driver.effective_max_datagram = jumbo_dg;
    pair.client_driver.congestion.setMaxDatagramSize(jumbo_dg);
    pair.client_driver.pacer.setMaxDatagramSize(jumbo_dg);
    // Simulate a grown congestion window (past initial window) so we can verify
    // `onPathMtuExceeded` does not treat EMSGSIZE as a congestion loss event.
    pair.client_driver.congestion.window = 65536;
    const cwnd_before = pair.client_driver.congestion.window;

    const ch = try pair.client_driver.tryOpenStream(.bidi);
    var payload: [3200]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i * 13 + 3);
    try testing.expectEqual(payload.len, try pair.client_driver.writeStream(ch, &payload));
    try pair.client_driver.finishSending(ch);

    // Poll one oversized (> 1452 B) packet and simulate EMSGSIZE (never delivered).
    var jumbo_buf: [Defaults.jumbo_datagram]u8 = undefined;
    var jumbo_scratch_buf: [Defaults.jumbo_datagram]u8 = undefined;
    var jumbo_plain_buf: [Defaults.jumbo_datagram]u8 = undefined;
    var jumbo_scratch = pair.scratch();
    jumbo_scratch.scratch = &jumbo_scratch_buf;
    jumbo_scratch.plaintext = &jumbo_plain_buf;

    const failed = (try pair.client_driver.pollTransmit(
        t0 + Recovery.ms(40),
        &jumbo_buf,
        &jumbo_scratch,
    )).?;
    try testing.expect(failed.len > Defaults.standard_datagram);

    pair.client_driver.onPathMtuExceeded(failed.len);
    try testing.expectEqual(Defaults.standard_datagram, pair.client_driver.effective_max_datagram);
    try testing.expectEqual(cwnd_before, pair.client_driver.congestion.window);
    try testing.expectEqual(math.maxInt(u64), pair.client_driver.congestion.ssthresh);
    try testing.expectEqual(@as(u64, 0), pair.client_driver.congestion.bytes_in_flight);

    // Immediately retransmit at <= 1452 B with zero extra time / zero PTOs.
    var collected: [3200]u8 = undefined;
    var got: usize = 0;
    var sh: ?Held = null;
    var wire: [Defaults.standard_datagram]u8 = undefined;
    var steps: usize = 0;
    while (steps < 16) : (steps += 1) {
        const pkt = (try pair.client_driver.pollTransmit(
            t0 + Recovery.ms(40),
            &jumbo_buf,
            &jumbo_scratch,
        )) orelse break;
        try testing.expect(pkt.len <= Defaults.standard_datagram);
        @memcpy(wire[0..pkt.len], jumbo_buf[0..pkt.len]);
        pair.server_driver.feed(
            t0 + Recovery.ms(41),
            TestPair.client_addr,
            wire[0..pkt.len],
            &jumbo_scratch,
        );
        if (sh == null) sh = try pair.server_driver.acceptStream();
        if (sh) |h| {
            while (true) {
                const slice = pair.server_driver.peekStream(h) catch |err| switch (err) {
                    error.WouldBlock => break,
                    else => return err,
                };
                if (slice.len == 0) break;
                @memcpy(collected[got..][0..slice.len], slice);
                got += slice.len;
                try pair.server_driver.advanceStream(h, slice.len);
            }
        }
    }
    try testing.expectEqual(payload.len, got);
    try testing.expectEqualSlices(u8, &payload, &collected);
    try testing.expectEqual(@as(usize, 0), (try pair.server_driver.peekStream(sh.?)).len);
}

test "Driver: resizeSendStream and resizeRecvStream grow and shrink live rings cleanly" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 130_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));
    // Give the server a non-zero smoothed RTT sample (TestPair.pump delivers
    // with 0 ns wire latency) so receive-window autotuning is active.
    pair.server_driver.recovery.shared.rtt.smoothed = Recovery.ms(10);

    const ch = try pair.client_driver.tryOpenStream(.bidi);
    try testing.expectEqual(@as(usize, 4096), try pair.client_driver.streamSendCap(ch));

    // Fill the 4 KiB send ring completely, verify WouldBlock, then grow to 16 KiB.
    var payload: [6000]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i * 17 + 9);
    try testing.expectEqual(@as(usize, 4096), try pair.client_driver.writeStream(ch, &payload));
    try testing.expectError(error.WouldBlock, pair.client_driver.writeStream(ch, "x"));

    var big_send: [16 * 1024]u8 = undefined;
    const old_send = try pair.client_driver.resizeSendStream(ch, &big_send);
    try testing.expectEqual(@as(usize, 4096), old_send.len);
    try testing.expectEqual(@as(usize, 16 * 1024), try pair.client_driver.streamSendCap(ch));
    try testing.expectEqual(
        payload.len - 4096,
        try pair.client_driver.writeStream(ch, payload[4096..]),
    );
    try pair.client_driver.finishSending(ch);

    // Pump first flight so server accepts stream and consumes a quarter window.
    var now = t0 + Recovery.ms(40);
    try pair.pump(now);
    const sh = (try pair.server_driver.acceptStream()).?;
    try testing.expectEqual(@as(usize, 4096), try pair.server_driver.streamRecvCap(sh));

    var collected: [6000]u8 = undefined;
    var got: usize = 0;
    var grew_recv = false;
    var big_recv: [16 * 1024]u8 = undefined;
    while (got < payload.len) {
        while (true) {
            const slice = pair.server_driver.peekStream(sh) catch |err| switch (err) {
                error.WouldBlock => break,
                else => return err,
            };
            if (slice.len == 0) break;
            @memcpy(collected[got..][0..slice.len], slice);
            got += slice.len;
            try pair.server_driver.advanceStream(sh, slice.len);
        }
        if (!grew_recv and try pair.server_driver.streamRecvAtCeiling(sh)) {
            const old_recv = try pair.server_driver.resizeRecvStream(sh, &big_recv);
            try testing.expectEqual(@as(usize, 4096), old_recv.len);
            try testing.expectEqual(@as(usize, 16 * 1024), try pair.server_driver.streamRecvCap(sh));
            try testing.expect(!(try pair.server_driver.streamRecvAtCeiling(sh)));
            grew_recv = true;
        }
        now += Recovery.ms(5);
        try pair.pump(now);
    }
    try testing.expect(grew_recv);
    try testing.expectEqual(payload.len, got);
    try testing.expectEqualSlices(u8, &payload, &collected);

    // Once all sent bytes are acknowledged, send ring shrinks back to 4 KiB.
    const old_big = try pair.client_driver.resizeSendStream(ch, old_send);
    try testing.expectEqual(@as(usize, 16 * 1024), old_big.len);
    try testing.expectEqual(@as(usize, 4096), try pair.client_driver.streamSendCap(ch));
}

test "Driver: zero connection credit with interactive data never wedges retransmits or FINs" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 135_000_000_000;
    try pair.init(60_000, 4, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    // Open a bulk stream (will have a lost hole), an interactive stream (new
    // data blocked on credit), and a FIN-only stream.
    const bulk = try pair.client_driver.tryOpenStream(.bidi);
    const small = try pair.client_driver.tryOpenStream(.bidi);
    const fin_only = try pair.client_driver.tryOpenStream(.bidi);

    const bulk_data: [2400]u8 = @splat('R');
    _ = try pair.client_driver.writeStream(bulk, &bulk_data);

    // Send one bulk packet, drop it, and mark it lost so bulk has a retransmit.
    var sc = pair.scratch();
    var wire: [TestPair.max_dg]u8 = undefined;
    const lost_pkt = (try pair.client_driver.pollTransmit(
        t0 + Recovery.ms(40),
        &wire,
        &sc,
    )).?;
    try testing.expect(lost_pkt.len > 0);
    const app_space = pair.client_driver.conn.app.?;
    const sent_copy = app_space.recovery.inFlight()[0];
    pair.client_driver.conn.onPacketsLost(.app, &.{sent_copy});

    // Exhaust connection flow-control credit to zero, then write small new data
    // on the interactive stream and queue a zero-length FIN on fin_only.
    pair.client_driver.conn.send_window.sent = pair.client_driver.conn.send_window.limit;
    _ = try pair.client_driver.writeStream(small, "SELECT 1");
    try pair.client_driver.finishSending(fin_only);

    // Must NOT wedge: first packet must retransmit the lost bulk segment,
    // second packet must deliver the zero-length FIN despite 0 credit.
    const p1 = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(41), &wire, &sc)).?;
    pair.server_driver.feed(t0 + Recovery.ms(42), TestPair.client_addr, wire[0..p1.len], &sc);
    const p2 = (try pair.client_driver.pollTransmit(t0 + Recovery.ms(43), &wire, &sc)).?;
    pair.server_driver.feed(t0 + Recovery.ms(44), TestPair.client_addr, wire[0..p2.len], &sc);

    // Verify both the bulk retransmit and the FIN arrived cleanly (never stuck).
    var saw_bulk = false;
    var saw_fin = false;
    while (try pair.server_driver.acceptStream()) |sh| {
        if (sh.id == bulk.id) {
            const slice = try pair.server_driver.peekStream(sh);
            try testing.expect(slice.len > 0);
            saw_bulk = true;
        } else if (sh.id == fin_only.id) {
            try testing.expectEqual(@as(usize, 0), (try pair.server_driver.peekStream(sh)).len);
            saw_fin = true;
        }
    }
    try testing.expect(saw_bulk);
    try testing.expect(saw_fin);
}

test "Driver: onPathMtu distinguishes probe EMSGSIZE from real shrink and keeps 1452 intact" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 140_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    const jumbo_dg: u32 = Defaults.jumbo_datagram;
    pair.client_driver.storage.max_datagram = jumbo_dg;
    pair.client_driver.pmtud = Pmtud.init(true, jumbo_dg);
    pair.client_driver.effective_max_datagram = Defaults.standard_datagram;
    pair.client_driver.pmtud.probe_pn = 99;
    pair.client_driver.pmtud.probe_size = 4096;

    // Connected-socket sk_err reports IP_MTU - 28 = 1472 (> 1452!) while probing
    // 4096: must keep 1452, cancel the 4096 probe, and set pmtud.done so we do
    // not enter a 4096-byte probe/ICMP storm.
    pair.client_driver.onPathMtu(1472);
    try testing.expectEqual(Defaults.standard_datagram, pair.client_driver.effective_max_datagram);
    try testing.expect(pair.client_driver.pmtud.probe_pn == null);
    try testing.expect(pair.client_driver.pmtud.done);
    try testing.expect(pair.client_driver.pmtud.raise_at != null);
    try testing.expect(pair.client_driver.pmtudNextProbeSize() == null);

    // Same for exact 1452 (e.g. IPv6 1500 - 48).
    pair.client_driver.pmtud.done = false;
    pair.client_driver.pmtud.probe_pn = 100;
    pair.client_driver.pmtud.probe_size = 4096;
    pair.client_driver.onPathMtu(Defaults.standard_datagram);
    try testing.expectEqual(Defaults.standard_datagram, pair.client_driver.effective_max_datagram);
    try testing.expect(pair.client_driver.pmtud.probe_pn == null);
    try testing.expect(pair.client_driver.pmtud.done);
    try testing.expect(pair.client_driver.pmtud.raise_at != null);

    // Promote to 8952, then report path MTU 1452 -> immediately shrinks to 1452.
    pair.client_driver.effective_max_datagram = jumbo_dg;
    pair.client_driver.onPathMtu(Defaults.standard_datagram);
    try testing.expectEqual(Defaults.standard_datagram, pair.client_driver.effective_max_datagram);

    // RFC 8899 raise timer re-arms probing after 600 s on a live connection.
    var sc = pair.scratch();
    const raise_at = pair.client_driver.pmtud.raise_at.?;
    pair.client_driver.received_at = raise_at;
    pair.client_driver.advance(raise_at, &sc);
    try testing.expect(!pair.client_driver.pmtud.done);
    try testing.expect(pair.client_driver.pmtud.raise_at == null);
}

fn pmtudPacket(packet_number: u64, time_sent: Duration, sent_bytes: u32) Recovery.SentPacket {
    return .{
        .packet_number = packet_number,
        .time_sent = time_sent,
        .ack_eliciting = true,
        .in_flight = true,
        .sent_bytes = sent_bytes,
    };
}

fn feedPmtudBatch(
    driver: *Driver,
    now: Duration,
    acked: []const Recovery.SentPacket,
    lost: []const Recovery.SentPacket,
) !void {
    var ack_storage: [8]Recovery.SentPacket = undefined;
    var lost_storage: [8]Recovery.SentPacket = undefined;
    try testing.expect(acked.len <= ack_storage.len);
    try testing.expect(lost.len <= lost_storage.len);
    @memcpy(ack_storage[0..acked.len], acked);
    @memcpy(lost_storage[0..lost.len], lost);
    var events: Recovery.Events = .init(&ack_storage, &lost_storage);
    events.acked_len = acked.len;
    events.lost_len = lost.len;
    if (lost.len > 0) events.largest_lost_sent_time = lost[0].time_sent;
    try driver.onAcked(.app, now, events.ackedPackets());
    driver.onLost(.app, now, &events);
}

test "Driver: DPLPMTUD newer oversized ACK suppresses older loss in the same batch" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 144_000_000_000;
    try pair.init(60_000, 2, t0);
    pair.client_driver.pmtud = Pmtud.init(true, Defaults.jumbo_datagram);
    pair.client_driver.effective_max_datagram = 4096;

    var acked = [_]Recovery.SentPacket{.{
        .packet_number = 2,
        .time_sent = t0 + Recovery.ms(2),
        .ack_eliciting = true,
        .in_flight = true,
        .sent_bytes = 4096,
    }};
    var lost = [_]Recovery.SentPacket{.{
        .packet_number = 1,
        .time_sent = t0 + Recovery.ms(1),
        .ack_eliciting = true,
        .in_flight = true,
        .sent_bytes = 4096,
    }};
    var events: Recovery.Events = .init(&acked, &lost);
    events.acked_len = 1;
    events.lost_len = 1;
    events.largest_lost_sent_time = lost[0].time_sent;
    const now = t0 + Recovery.ms(3);
    try pair.client_driver.onAcked(.app, now, events.ackedPackets());
    pair.client_driver.onLost(.app, now, &events);

    try testing.expectEqual(@as(u8, 0), pair.client_driver.pmtud.oversized_loss_epochs);
    try testing.expectEqual(@as(u32, 4096), pair.client_driver.effective_max_datagram);
}

test "Driver: DPLPMTUD reordered ACKs reset only newer matching loss evidence" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 144_100_000_000;
    try pair.init(60_000, 2, t0);
    pair.client_driver.pmtud = Pmtud.init(true, Defaults.jumbo_datagram);
    pair.client_driver.effective_max_datagram = Defaults.jumbo_datagram;

    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(6), &.{}, &.{pmtudPacket(20, t0 + Recovery.ms(5), 8952)});
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);
    // A smaller, older ACK cannot erase the larger loss epoch.
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(7), &.{pmtudPacket(19, t0 + Recovery.ms(4), 4096)}, &.{});
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);
    // A newer ACK at the loss size does erase it.
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(8), &.{pmtudPacket(21, t0 + Recovery.ms(7), 8952)}, &.{});
    try testing.expectEqual(@as(u8, 0), pair.client_driver.pmtud.oversized_loss_epochs);
    // Its delivery also suppresses an older, smaller loss.
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(9), &.{}, &.{pmtudPacket(18, t0 + Recovery.ms(6), 4096)});
    try testing.expectEqual(@as(u8, 0), pair.client_driver.pmtud.oversized_loss_epochs);
}

test "Driver: DPLPMTUD equal timestamps use packet order and the 8909-byte size" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 144_200_000_000;
    try pair.init(60_000, 2, t0);
    pair.client_driver.pmtud = Pmtud.init(true, Defaults.jumbo_datagram);
    pair.client_driver.effective_max_datagram = Defaults.jumbo_datagram;
    const sent_at = t0 + Recovery.ms(10);

    try feedPmtudBatch(
        &pair.client_driver,
        t0 + Recovery.ms(11),
        &.{pmtudPacket(11, sent_at, 8909)},
        &.{pmtudPacket(10, sent_at, 8909)},
    );
    try testing.expectEqual(@as(u8, 0), pair.client_driver.pmtud.oversized_loss_epochs);
    // The next packet number from the same send instant is newer evidence.
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(12), &.{}, &.{pmtudPacket(12, sent_at, 8909)});
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);
}

test "Driver: DPLPMTUD intermediate shrink keeps smaller ACKs below larger losses" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 144_300_000_000;
    try pair.init(60_000, 2, t0);
    pair.client_driver.pmtud = Pmtud.init(true, Defaults.jumbo_datagram);
    pair.client_driver.effective_max_datagram = Defaults.jumbo_datagram;
    pair.client_driver.revertPathMtu(4096, t0);

    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(1), &.{pmtudPacket(1, t0, 2048)}, &.{});
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(2), &.{}, &.{pmtudPacket(2, t0 + Recovery.ms(1), 4096)});
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(3), &.{pmtudPacket(3, t0 + Recovery.ms(2), 2048)}, &.{});
    // A 2048 ACK proves delivery above 1452, but not at the current 4096 MTU.
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(4), &.{}, &.{pmtudPacket(4, t0 + Recovery.ms(3), 4096)});
    try testing.expectEqual(@as(u8, 2), pair.client_driver.pmtud.oversized_loss_epochs);

    // Only a newer ACK at the loss size resets the epochs.
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(5), &.{pmtudPacket(5, t0 + Recovery.ms(4), 4096)}, &.{});
    try testing.expectEqual(@as(u8, 0), pair.client_driver.pmtud.oversized_loss_epochs);
    for (0..pmtud_blackhole_loss_epochs) |index| {
        const at = t0 + Recovery.ms(6 + index * 2);
        try feedPmtudBatch(&pair.client_driver, at, &.{}, &.{pmtudPacket(6 + index * 2, at, 4096)});
        const expected: u8 = if (index == pmtud_blackhole_loss_epochs - 1) 0 else @intCast(index + 1);
        try testing.expectEqual(expected, pair.client_driver.pmtud.oversized_loss_epochs);
        if (index == pmtud_blackhole_loss_epochs - 1) continue;
        try feedPmtudBatch(&pair.client_driver, at + Recovery.ms(1), &.{pmtudPacket(7 + index * 2, at, 2048)}, &.{});
        try testing.expectEqual(expected, pair.client_driver.pmtud.oversized_loss_epochs);
    }
    try testing.expectEqual(Defaults.standard_datagram, pair.client_driver.effective_max_datagram);
}

test "Driver: DPLPMTUD reset checks the largest loss, not only the latest" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 144_350_000_000;
    try pair.init(60_000, 2, t0);
    pair.client_driver.pmtud = Pmtud.init(true, Defaults.jumbo_datagram);
    pair.client_driver.effective_max_datagram = 4096;

    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(2), &.{}, &.{pmtudPacket(1, t0 + Recovery.ms(1), 4096)});
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(3), &.{}, &.{pmtudPacket(2, t0 + Recovery.ms(2), 2048)});
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(4), &.{pmtudPacket(3, t0 + Recovery.ms(3), 2048)}, &.{});
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(5), &.{pmtudPacket(4, t0 + Recovery.ms(4), 4096)}, &.{});
    try testing.expectEqual(@as(u8, 0), pair.client_driver.pmtud.oversized_loss_epochs);
}

test "Driver: DPLPMTUD newer small ACKs preserve large ACK evidence in one batch" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 144_375_000_000;
    try pair.init(60_000, 2, t0);
    pair.client_driver.pmtud = Pmtud.init(true, Defaults.jumbo_datagram);
    pair.client_driver.effective_max_datagram = Defaults.jumbo_datagram;

    for (0..pmtud_blackhole_loss_epochs) |index| {
        const at = t0 + Recovery.ms(index * 3);
        const acked = [_]Recovery.SentPacket{
            pmtudPacket(index * 3 + 2, at + Recovery.ms(1), 8909),
            pmtudPacket(index * 3 + 3, at + Recovery.ms(2), 2048),
        };
        const lost = [_]Recovery.SentPacket{pmtudPacket(index * 3 + 1, at, 8909)};
        try feedPmtudBatch(&pair.client_driver, at + Recovery.ms(3), &acked, &lost);
        try testing.expectEqual(@as(u8, 0), pair.client_driver.pmtud.oversized_loss_epochs);
        try testing.expectEqual(Defaults.jumbo_datagram, pair.client_driver.effective_max_datagram);
    }
}

test "Driver: DPLPMTUD delayed loss still finds the matching large ACK" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 144_390_000_000;
    try pair.init(60_000, 2, t0);
    pair.client_driver.pmtud = Pmtud.init(true, Defaults.jumbo_datagram);
    pair.client_driver.effective_max_datagram = Defaults.jumbo_datagram;
    const acked = [_]Recovery.SentPacket{
        pmtudPacket(2, t0 + Recovery.ms(1), 8909),
        pmtudPacket(3, t0 + Recovery.ms(2), 2048),
    };

    // PN2 clears PN1 even though PN3 arrived later with a smaller size.
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(1), &.{}, &.{pmtudPacket(1, t0, 8909)});
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(3), &acked, &.{});
    try testing.expectEqual(@as(u8, 0), pair.client_driver.pmtud.oversized_loss_epochs);
    // A delayed copy of PN1 stays suppressed by the retained PN2 evidence.
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(4), &.{}, &.{pmtudPacket(1, t0, 8909)});
    try testing.expectEqual(@as(u8, 0), pair.client_driver.pmtud.oversized_loss_epochs);
}

test "Driver: DPLPMTUD newer larger ACK prunes dominated evidence" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 144_392_000_000;
    try pair.init(60_000, 2, t0);
    pair.client_driver.pmtud = Pmtud.init(true, Defaults.jumbo_datagram);
    pair.client_driver.effective_max_datagram = Defaults.jumbo_datagram;
    const acked = [_]Recovery.SentPacket{
        pmtudPacket(1, t0 + Recovery.ms(1), 8909),
        pmtudPacket(2, t0 + Recovery.ms(2), 2048),
    };
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(2), &acked, &.{});
    try testing.expectEqual(@as(u8, 2), pair.client_driver.pmtud.acked_oversized_len);

    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(3), &.{pmtudPacket(3, t0 + Recovery.ms(3), 8952)}, &.{});
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.acked_oversized_len);
    try testing.expectEqual(@as(u64, 3), pair.client_driver.pmtud.acked_oversized[0].packet_number);
    try testing.expectEqual(@as(u32, 8952), pair.client_driver.pmtud.acked_oversized[0].sent_bytes);
    try testing.expectEqual(t0 + Recovery.ms(3), pair.client_driver.pmtud.acked_oversized[0].time_sent);
}

test "Driver: DPLPMTUD evidence saturation evicts oldest without merging records" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 144_395_000_000;
    try pair.init(60_000, 2, t0);
    pair.client_driver.pmtud = Pmtud.init(true, Defaults.jumbo_datagram);
    pair.client_driver.effective_max_datagram = Defaults.jumbo_datagram;
    const sizes = [_]u32{ 8952, 8000, 7000, 6000 };
    for (sizes, 0..) |size, index| {
        try feedPmtudBatch(
            &pair.client_driver,
            t0 + Recovery.ms(index + 1),
            &.{pmtudPacket(index + 1, t0 + Recovery.ms(index + 1), size)},
            &.{},
        );
    }
    // A newer, smaller ACK fills the table and evicts the oldest large ACK.
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(5), &.{pmtudPacket(5, t0 + Recovery.ms(5), 5000)}, &.{});
    try testing.expectEqual(@as(u8, pmtud_evidence_capacity), pair.client_driver.pmtud.acked_oversized_len);
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(6), &.{}, &.{pmtudPacket(1, t0 + Recovery.ms(1), 8952)});
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);

    pair.client_driver.pmtud.clearOversizedLosses();
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(7), &.{}, &.{pmtudPacket(2, t0 + Recovery.ms(2), 8000)});
    try testing.expectEqual(@as(u8, 0), pair.client_driver.pmtud.oversized_loss_epochs);

    // An older new size is the one dropped at capacity, not merged with PN5.
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(8), &.{pmtudPacket(6, t0, 9000)}, &.{});
    try testing.expectEqual(@as(u8, pmtud_evidence_capacity), pair.client_driver.pmtud.acked_oversized_len);
    pair.client_driver.pmtud.clearOversizedLosses();
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(9), &.{}, &.{pmtudPacket(6, t0, 9000)});
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);
}

test "Driver: DPLPMTUD paired losses clear independently in one batch" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 144_396_000_000;
    try pair.init(60_000, 2, t0);
    pair.client_driver.pmtud = Pmtud.init(true, Defaults.jumbo_datagram);
    pair.client_driver.effective_max_datagram = Defaults.jumbo_datagram;
    const acked = [_]Recovery.SentPacket{
        pmtudPacket(2, t0 + Recovery.ms(1), 8909),
        pmtudPacket(4, t0 + Recovery.ms(3), 2048),
    };
    const lost = [_]Recovery.SentPacket{
        pmtudPacket(1, t0, 8909),
        pmtudPacket(3, t0 + Recovery.ms(2), 2048),
    };
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(4), &acked, &lost);
    try testing.expectEqual(@as(u8, 0), pair.client_driver.pmtud.oversized_loss_epochs);
}

test "Driver: DPLPMTUD paired losses clear in separate ACK callbacks across epochs" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 144_397_000_000;
    try pair.init(60_000, 2, t0);
    pair.client_driver.pmtud = Pmtud.init(true, Defaults.jumbo_datagram);
    pair.client_driver.effective_max_datagram = Defaults.jumbo_datagram;

    for (0..pmtud_blackhole_loss_epochs) |index| {
        const at = t0 + Recovery.ms(index * 4);
        const lost = [_]Recovery.SentPacket{
            pmtudPacket(index * 4 + 1, at, 8909),
            pmtudPacket(index * 4 + 3, at + Recovery.ms(2), 2048),
        };
        try feedPmtudBatch(&pair.client_driver, at + Recovery.ms(2), &.{}, &lost);
        try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);
        try feedPmtudBatch(
            &pair.client_driver,
            at + Recovery.ms(2),
            &.{pmtudPacket(index * 4 + 2, at + Recovery.ms(1), 8909)},
            &.{},
        );
        try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);
        try feedPmtudBatch(
            &pair.client_driver,
            at + Recovery.ms(3),
            &.{pmtudPacket(index * 4 + 4, at + Recovery.ms(3), 2048)},
            &.{},
        );
        try testing.expectEqual(@as(u8, 0), pair.client_driver.pmtud.oversized_loss_epochs);
        try testing.expectEqual(Defaults.jumbo_datagram, pair.client_driver.effective_max_datagram);
    }
}

test "Driver: DPLPMTUD loss saturation survives distinct intermediate ACKs" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 144_398_000_000;
    try pair.init(60_000, 2, t0);
    pair.client_driver.pmtud = Pmtud.init(true, Defaults.jumbo_datagram);
    pair.client_driver.effective_max_datagram = Defaults.jumbo_datagram;
    const losses = [_]u32{ 8909, 8000, 7000, 6000 };
    for (losses, 0..) |size, index| {
        try feedPmtudBatch(
            &pair.client_driver,
            t0 + Recovery.ms(index + 1),
            &.{},
            &.{pmtudPacket(index + 1, t0 + Recovery.ms(index + 1), size)},
        );
        pair.client_driver.pmtud.oversized_loss_epochs = 0;
    }
    // Evict the only 8909 loss, then cover every retained intermediate loss.
    try feedPmtudBatch(
        &pair.client_driver,
        t0 + Recovery.ms(5),
        &.{},
        &.{pmtudPacket(5, t0 + Recovery.ms(5), 5000)},
    );
    pair.client_driver.pmtud.oversized_loss_epochs = 2;
    const successes = [_]u32{ 8000, 7000, 6000, 5000 };
    for (successes, 0..) |size, index| {
        try feedPmtudBatch(
            &pair.client_driver,
            t0 + Recovery.ms(index + 6),
            &.{pmtudPacket(index + 6, t0 + Recovery.ms(index + 6), size)},
            &.{},
        );
        try testing.expectEqual(@as(u8, 2), pair.client_driver.pmtud.oversized_loss_epochs);
    }

    // The evicted jumbo evidence was not erased by those smaller successes.
    try feedPmtudBatch(
        &pair.client_driver,
        t0 + Recovery.ms(10),
        &.{},
        &.{pmtudPacket(10, t0 + Recovery.ms(10), 8909)},
    );
    try testing.expectEqual(Defaults.standard_datagram, pair.client_driver.effective_max_datagram);
}

test "Driver: DPLPMTUD full success recovers evicted loss evidence across epochs" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 144_399_000_000;
    try pair.init(60_000, 2, t0);
    pair.client_driver.pmtud = Pmtud.init(true, Defaults.jumbo_datagram);
    pair.client_driver.effective_max_datagram = Defaults.jumbo_datagram;
    const sizes = [_]u32{ 8909, 8000, 7000, 6000, 5000 };

    for (0..pmtud_blackhole_loss_epochs) |epoch| {
        const at = t0 + Recovery.ms(epoch * 6);
        var lost: [sizes.len]Recovery.SentPacket = undefined;
        for (sizes, 0..) |size, index| {
            lost[index] = pmtudPacket(epoch * 6 + index + 1, at + Recovery.ms(index), size);
        }
        try feedPmtudBatch(&pair.client_driver, at + Recovery.ms(5), &.{}, &lost);
        try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);

        try feedPmtudBatch(
            &pair.client_driver,
            at + Recovery.ms(6),
            &.{pmtudPacket(epoch * 6 + 6, at + Recovery.ms(5), 8909)},
            &.{},
        );
        try testing.expectEqual(@as(u8, 0), pair.client_driver.pmtud.oversized_loss_epochs);
        try testing.expectEqual(Defaults.jumbo_datagram, pair.client_driver.effective_max_datagram);
    }
}

test "Driver: DPLPMTUD path reset forgets prior delivery evidence" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 144_400_000_000;
    try pair.init(60_000, 2, t0);
    pair.client_driver.pmtud = Pmtud.init(true, Defaults.jumbo_datagram);
    pair.client_driver.effective_max_datagram = Defaults.jumbo_datagram;
    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(1), &.{pmtudPacket(1, t0, 8909)}, &.{});
    pair.client_driver.onPeerAddressChange(.ip4(.{ 127, 0, 0, 9 }, 49999), 2, 1200, t0 + Recovery.ms(2));
    pair.client_driver.effective_max_datagram = Defaults.jumbo_datagram;

    try feedPmtudBatch(&pair.client_driver, t0 + Recovery.ms(3), &.{}, &.{pmtudPacket(1, t0, 8909)});
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);
}

test "Driver: DPLPMTUD mixed-traffic blackhole, solo probe batch, oversized ACK, and path migration" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 145_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    const jumbo_dg: u32 = Defaults.jumbo_datagram;
    pair.client_driver.storage.max_datagram = jumbo_dg;
    pair.client_driver.pmtud = Pmtud.init(true, jumbo_dg);
    pair.client_driver.effective_max_datagram = Defaults.standard_datagram;
    var stash_buf: [Defaults.jumbo_datagram]u8 = undefined;
    pair.client_driver.storage.stash = &stash_buf;

    // 1. M2: pollTransmitBatch must emit a DPLPMTUD probe solo, never coalesced
    //    with queued stream data.
    const ch = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(ch, "hello");
    var jumbo_out: [Defaults.jumbo_datagram * 2]u8 = undefined;
    var jumbo_sc_buf: [Defaults.jumbo_datagram]u8 = undefined;
    var jumbo_pl_buf: [Defaults.jumbo_datagram]u8 = undefined;
    var sc = pair.scratch();
    sc.scratch = &jumbo_sc_buf;
    sc.plaintext = &jumbo_pl_buf;

    const probe_batch = (try pair.client_driver.pollTransmitBatch(
        t0 + Recovery.ms(40),
        &jumbo_out,
        &sc,
        .{ .allow_gso = true, .max_segments = 16, .max_bytes = jumbo_out.len },
    )).?;
    try testing.expectEqual(@as(u16, 1), probe_batch.segments);
    try testing.expectEqual(@as(u32, 4096), probe_batch.len);

    // 2. M3: ACK of an earlier 4096 B probe promotes even if probe_pn moved on.
    pair.client_driver.pmtud.probe_pn = 9999;
    const acked_probe = [_]Recovery.SentPacket{.{
        .packet_number = 50,
        .time_sent = t0 + Recovery.ms(40),
        .ack_eliciting = true,
        .in_flight = false,
        .sent_bytes = 4096,
    }};
    try pair.client_driver.onAcked(.app, t0 + Recovery.ms(45), &acked_probe);
    try testing.expectEqual(@as(u32, 4096), pair.client_driver.effective_max_datagram);

    // 3. H3: a single GSO congestion burst losing 8 oversized packets counts as
    //    only 1 epoch (must NOT false-revert); small ACKs (<= 1452 B) do NOT
    //    reset epochs; 3 distinct loss epochs revert to 1452 even on mixed traffic.
    var small_ack = [_]Recovery.SentPacket{.{
        .packet_number = 51,
        .time_sent = t0 + Recovery.ms(46),
        .ack_eliciting = true,
        .in_flight = true,
        .sent_bytes = 200,
    }};
    var ev_acked: [8]Recovery.SentPacket = undefined;
    var ev_lost: [8]Recovery.SentPacket = undefined;
    var ev: Recovery.Events = .init(&ev_acked, &ev_lost);

    // Burst 1: 8 oversized packets sent in one RTT (t0+47 ms), lost across two
    // ACKs at t0+50 ms and t0+51 ms -> must count as 1 epoch, stay at 4096 B.
    for (0..8) |i| {
        ev_lost[i] = .{
            .packet_number = 60 + i,
            .time_sent = t0 + Recovery.ms(47),
            .ack_eliciting = true,
            .in_flight = true,
            .sent_bytes = 4096,
        };
    }
    ev.lost_len = 8;
    pair.client_driver.onLost(.app, t0 + Recovery.ms(50), &ev);
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);
    try testing.expectEqual(@as(u32, 4096), pair.client_driver.effective_max_datagram);
    // Same-epoch trailing loss from the same burst does not increment again.
    ev.lost_len = 1;
    pair.client_driver.onLost(.app, t0 + Recovery.ms(51), &ev);
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);

    // Intervening small ACK must NOT reset oversized_loss_epochs.
    try pair.client_driver.onAcked(.app, t0 + Recovery.ms(52), &small_ack);
    try testing.expectEqual(@as(u8, 1), pair.client_driver.pmtud.oversized_loss_epochs);

    // Epoch 2: packet sent after t0+50 ms (t0+53 ms), lost at t0+56 ms.
    ev_lost[0] = .{
        .packet_number = 70,
        .time_sent = t0 + Recovery.ms(53),
        .ack_eliciting = true,
        .in_flight = true,
        .sent_bytes = 4096,
    };
    ev.lost_len = 1;
    pair.client_driver.onLost(.app, t0 + Recovery.ms(56), &ev);
    try testing.expectEqual(@as(u8, 2), pair.client_driver.pmtud.oversized_loss_epochs);
    try testing.expectEqual(@as(u32, 4096), pair.client_driver.effective_max_datagram);

    // Epoch 3: packet sent after t0+56 ms (t0+57 ms), lost at t0+60 ms -> reverts!
    ev_lost[0] = .{
        .packet_number = 71,
        .time_sent = t0 + Recovery.ms(57),
        .ack_eliciting = true,
        .in_flight = true,
        .sent_bytes = 4096,
    };
    ev.lost_len = 1;
    pair.client_driver.onLost(.app, t0 + Recovery.ms(60), &ev);
    try testing.expectEqual(Defaults.standard_datagram, pair.client_driver.effective_max_datagram);

    // 4. H3: peer address change resets jumbo MTU back to 1452 and re-arms DPLPMTUD.
    pair.client_driver.effective_max_datagram = jumbo_dg;
    pair.client_driver.pmtud.done = true;
    pair.client_driver.onPeerAddressChange(
        .ip4(.{ 127, 0, 0, 9 }, 49999),
        100,
        1200,
        t0 + Recovery.ms(60),
    );
    try testing.expectEqual(Defaults.standard_datagram, pair.client_driver.effective_max_datagram);
    try testing.expect(!pair.client_driver.pmtud.done);
}

test "Driver: interactive preemption aging prevents 100% bulk starvation" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 150_000_000_000;
    try pair.init(60_000, 4, t0);
    try pair.pump(t0);
    try pair.pump(t0 + Recovery.ms(30));

    const bulk = try pair.client_driver.tryOpenStream(.bidi);
    const small = try pair.client_driver.tryOpenStream(.bidi);
    const bulk_data: [3000]u8 = @splat('B');
    _ = try pair.client_driver.writeStream(bulk, &bulk_data);

    var sc = pair.scratch();
    var wire: [TestPair.max_dg]u8 = undefined;
    var bulk_served = false;
    var now = t0 + Recovery.ms(40);
    for (0..interactive_aging_limit + 2) |_| {
        _ = try pair.client_driver.writeStream(small, "q");
        const pkt = (try pair.client_driver.pollTransmit(now, &wire, &sc)).?;
        pair.server_driver.feed(now + Recovery.ms(1), TestPair.client_addr, wire[0..pkt.len], &sc);
        while (try pair.server_driver.acceptStream()) |sh| {
            if (sh.id == bulk.id) bulk_served = true;
        }
        now += Recovery.ms(2);
    }
    try testing.expect(bulk_served);
}

test "Conn.refuseInitial rejects client Initial statelessly and closes client immediately" {
    const pair = &test_pair;
    pair.* = .{};
    const t0: Duration = 155_000_000_000;
    try pair.init(60_000, 2, t0);
    // Real client's first Initial puts original_destination_connection_id in DCID.
    pair.client_conn.destination_connection_id = &pair.orig_dcid;

    // Seal a real 1200-byte padded client Initial datagram.
    var sc = pair.scratch();
    var initial_payload: [1170]u8 = @splat(0);
    initial_payload[0] = 0x01; // PING + PADDING
    var wire: [TestPair.max_dg]u8 = undefined;
    const opening_len = try pair.client_conn.writeFrames(
        .initial,
        &initial_payload,
        &wire,
        .data(t0),
    );
    try testing.expect(opening_len >= Conn.min_initial_datagram);

    // Undersized datagrams and short headers return null (RFC 9000 §14.1).
    var reply: [128]u8 = undefined;
    try testing.expect((try Conn.refuseInitial(wire[0..100], 0x02, &reply)) == null);
    var short_buf: [Conn.min_initial_datagram]u8 = @splat(0x40);
    try testing.expect((try Conn.refuseInitial(&short_buf, 0x02, &reply)) == null);

    // Valid client Initial produces a compact (~50 B) Initial CONNECTION_CLOSE.
    const refused_len = (try Conn.refuseInitial(
        wire[0..opening_len],
        error_code.Transport.connection_refused.toInt(),
        &reply,
    )).?;
    try testing.expect(refused_len < 128);

    // Feeding the stateless refusal into the client closes it immediately.
    pair.client_driver.feed(t0 + Recovery.ms(1), TestPair.server_addr, reply[0..refused_len], &sc);
    try testing.expectEqual(Phase.closed, pair.client_driver.phase);
    try testing.expectEqual(error.ConnectionClosed, pair.client_driver.failure);
}

test "Driver: direct_recv accepts a peer stream without a readable event" {
    const Sink = struct {
        const Self = @This();

        bytes: [8]u8 = undefined,
        len: usize = 0,

        fn onData(ctx: ?*anyopaque, _: u64, data: []const u8) usize {
            const self: *Self = @ptrCast(@alignCast(ctx.?));
            @memcpy(self.bytes[self.len..][0..data.len], data);
            self.len += data.len;
            return data.len;
        }
    };
    const pair = &test_pair;
    pair.* = .{};
    var sink: Sink = .{};
    pair.server_direct_recv = .{ .ctx = &sink, .on_data = Sink.onData };
    const t0: Duration = 160_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);
    while (pair.server_driver.pollEvent()) |_| {}

    const ch = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(ch, "abc");
    try pair.pump(t0 + Recovery.ms(2));
    const sh = (try pair.server_driver.acceptStream()) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(ch.id, sh.id);
    try testing.expectEqualStrings("abc", sink.bytes[0..sink.len]);
    const entry = try pair.server_driver.heldStream(sh);
    try testing.expectEqual(@as(u64, 0), entry.recv.readable());

    var opened = false;
    var readable: usize = 0;
    while (pair.server_driver.pollEvent()) |event| switch (event) {
        .stream_opened => |id| opened = opened or id == sh.id,
        .stream_readable => |id| readable += @intFromBool(id == sh.id),
        else => {},
    };
    try testing.expect(opened);
    try testing.expectEqual(@as(usize, 0), readable);
}

test "Driver: direct_recv reset flag is applied by the caller after feed" {
    const Sink = struct {
        const Self = @This();

        calls: usize = 0,
        reset_requested: bool = false,

        fn onData(ctx: ?*anyopaque, _: u64, data: []const u8) usize {
            const self: *Self = @ptrCast(@alignCast(ctx.?));
            self.calls += 1;
            self.reset_requested = true;
            return data.len;
        }
    };
    const pair = &test_pair;
    pair.* = .{};
    var sink: Sink = .{};
    pair.client_direct_recv = .{ .ctx = &sink, .on_data = Sink.onData };
    const t0: Duration = 165_000_000_000;
    try pair.init(60_000, 2, t0);
    try pair.pump(t0);

    const ch = try pair.client_driver.tryOpenStream(.bidi);
    _ = try pair.client_driver.writeStream(ch, "request");
    try pair.pump(t0 + Recovery.ms(2));
    const sh = (try pair.server_driver.acceptStream()) orelse
        return error.TestUnexpectedResult;
    _ = try pair.server_driver.writeStream(sh, "abc");
    var sc = pair.scratch();
    var wire: [TestPair.max_dg]u8 = undefined;
    while (try pair.server_driver.pollTransmit(t0 + Recovery.ms(4), &wire, &sc)) |tx| {
        pair.client_driver.feed(t0 + Recovery.ms(4), TestPair.server_addr, wire[0..tx.len], &sc);
    }

    const entry = try pair.client_driver.heldStream(ch);
    try testing.expectEqual(@as(usize, 1), sink.calls);
    try testing.expect(sink.reset_requested);
    try testing.expectEqual(@as(?u64, null), entry.recv.stop_sending_code);
    try testing.expect(!pair.client_slots[ch.index].owe_stop);

    // The callback made no Driver or Conn call. The caller applies its flag
    // after feed returns, and the ordinary first-code rule owns the request.
    try pair.client_driver.stopReceiving(ch, 0x99);
    try pair.client_driver.stopReceiving(ch, 0x9a);
    try testing.expectEqual(@as(?u64, 0x99), entry.recv.stop_sending_code);
    try testing.expect(pair.client_slots[ch.index].owe_stop);

    while (pair.server_driver.pollEvent()) |_| {}
    try pair.pump(t0 + Recovery.ms(8));
    var stopped: usize = 0;
    while (pair.server_driver.pollEvent()) |event| switch (event) {
        .stream_stopped => |stop| stopped += @intFromBool(
            stop.stream_id == sh.id and stop.error_code == 0x99,
        ),
        else => {},
    };
    try testing.expectEqual(@as(usize, 1), stopped);
}
