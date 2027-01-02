//! The connection machine: three packet number spaces, the datagram they
//! arrive in, the streams over them, and the loss detection that decides when a
//! packet is gone.
//!
//! A caller hands over one datagram, and `Datagram` walks it: one datagram may
//! carry several packets end to end (RFC 9000 §12.2), and each packet belongs to
//! the space its form and type name (§12.3). A packet that will not open is
//! dropped and the walk continues (RFC 9001 §5.5).
//!
//! Initial keys come from the connection ID (§5.2 of RFC 9001), so they exist
//! from `init`; the Handshake and application spaces appear when a TLS driver
//! reports their traffic secrets through the `handshake` seam, and a packet for
//! an empty space is `error.NoKeys` for the caller to drop. There is no second
//! notion of "not ready": a space either has keys or it does not exist.
//!
//! Every buffer is the caller's, the clock is a value the caller passes, and
//! nothing allocates. The frames the machine cannot act on are described in
//! `Opened.frames`, because a packet that does not say what it carries cannot be
//! retransmitted by a caller that later learns it was lost.
//!
//! Loss recovery's state is the caller's too, and lives outside this type: the
//! `Recovery`, its three sent tables, the STREAM records beside the 1-RTT one,
//! and the three `Recovery.Space` values are all in caller storage, and `Conn`
//! keeps only pointers into them. `Conn.init` returns by value, so a `Recovery`
//! field here would be left behind by the caller's first assignment and every
//! space in the copy would point at the pre-move address. `Config.loss` lets a
//! `RecoveryDriver` outlive the connection. A `Conn` can move only before first
//! use. After `pin`, streams can hold pointers into the connection.
//!
//! What a lost packet carried is the machine's to send again (§13.3): STREAM
//! ranges from the caller's own send buffers, CRYPTO from `replayCrypto`, and
//! the control frames re-encoded from current state. The one thing the caller
//! hands over is a loss its own timer declared, through `onPacketsLost`.

const std = @import("std");
const assert = std.debug.assert;
const math = std.math;
const mem = std.mem;
const testing = std.testing;

const setup = @import("connection_setup.zig");
const CryptoStream = @import("CryptoStream.zig");
const Cursor = @import("Cursor.zig");
const error_code = @import("error_code.zig");
const FlowControl = @import("FlowControl.zig");
const frame = @import("frame.zig");
const seam = @import("handshake.zig");
const packet = @import("packet.zig");
const packet_number = @import("packet_number.zig");
const protection = @import("protection.zig");
const RangePool = @import("RangePool.zig");
const ReceiveStream = @import("ReceiveStream.zig");
const Recovery = @import("Recovery.zig");
/// The caller's side of the timer, which only the tests here exercise: a
/// connection owns no timer, so "when do I wake up" is asked of `RecoveryDriver`
/// over the spaces the machine owns.
const RecoveryDriver = @import("RecoveryDriver.zig");
const SendStream = @import("SendStream.zig");
const stream_id = @import("stream_id.zig");
const StreamTable = @import("StreamTable.zig");
const TransportParameters = @import("TransportParameters.zig");
const varint = @import("varint.zig");
const Writer = @import("Writer.zig");

/// Nanoseconds, from the module that measures them.
pub const Duration = Recovery.Duration;

const Conn = @This();

const Range = struct { smallest: u64, largest: u64 };

/// Whether the handshake driver has this endpoint's transport parameters.
/// Two states, and the transition happens once, before the driver may produce a
/// first message (§8.2).
pub const Parameters = enum { pending, handed };

/// RFC 9001 §6: 1-RTT key-update state retained beside `app`.
const AppKeyState = struct {
    /// True once 1-RTT secrets were retained by `installSpace(.app)`.
    has_secrets: bool,
    /// Current 1-RTT key phase bit carried in short headers.
    key_phase: bool,
    /// True after a locally initiated key update until the peer sends its
    /// first packet under the new phase; packets with the opposite phase bit
    /// still belong to `prev_receive_keys`.
    awaiting_peer_update: bool,
    /// True once a packet sent in the current key phase was acknowledged
    /// (RFC 9001 §6.2: required before initiating another key update).
    send_acked: bool,
    // The suite on each direction's keys sets the active length. The tail is zero.
    send_secret: [protection.max_secret_length]u8,
    receive_secret: [protection.max_secret_length]u8,
    /// Previous generation receive keys for reordered packets with
    /// `pn < receive_first_pn` (RFC 9001 §6.5) or in-flight packets during a
    /// locally initiated update.
    prev_receive_keys: ?protection.ReceiveKeys,
    /// Lowest packet number received under the current `key_phase`.
    receive_first_pn: ?u64,
    /// Lowest packet number sent under the current `key_phase`.
    send_first_pn: ?u64,

    const empty: AppKeyState = .{
        .has_secrets = false,
        .key_phase = false,
        .awaiting_peer_update = false,
        .send_acked = true,
        .send_secret = @splat(0),
        .receive_secret = @splat(0),
        .prev_receive_keys = null,
        .receive_first_pn = null,
        .send_first_pn = null,
    };

    fn clear(self: *AppKeyState) void {
        std.crypto.secureZero(u8, &self.send_secret);
        std.crypto.secureZero(u8, &self.receive_secret);
        if (self.prev_receive_keys) |*prev| prev.deinit();
        self.* = empty;
    }
};

const SpacesInstalled = packed struct(u8) {
    handshake: bool,
    app: bool,
    _pad: u6,

    const none: SpacesInstalled = .{ .handshake = false, .app = false, ._pad = 0 };
};

/// How many separate received ranges a space tracks. 256 covers heavy burst
/// reordering (such as 1 MiB flights under 2 ms jitter) without dropping
/// received packets from ACK frames; beyond it, the oldest range is forgotten,
/// which §13.2.4 allows.
pub const range_capacity = 256;

/// The widest encoding of one integer, from the codec that writes it.
const max_varint_len = varint.size(@intCast(varint.max));

/// The most a gap and its range length can take: two eight-byte varints. A full
/// table holds `range_capacity` ranges, so at most one fewer pair (§19.3.1).
const ack_range_scratch_len = range_capacity * 2 * max_varint_len;

/// The room one ACK frame's own fields need beside the range encode: the type
/// byte, and three varints for `largest`, the delay, and the first range.
const ack_payload_len = ack_range_scratch_len + 32;

pub const Role = enum { client, server };

/// What a connection may still do, once it is over (§10.2 of RFC 9000).
///
/// Three states, not two booleans: "sent a close" and "received one" answer
/// different questions. A closing endpoint may still put a close on the wire in
/// answer to a packet it arrives too late for; a draining endpoint sends nothing
/// at all.
pub const State = enum {
    /// Packets are processed and answered.
    open,
    /// §10.2.1: this endpoint sent a CONNECTION_CLOSE.
    closing,
    /// §10.2.2: the peer's CONNECTION_CLOSE arrived.
    draining,
};

/// The packet number spaces of §12.3. There are three, not four: 0-RTT and
/// 1-RTT packets share the application data space.
pub const SpaceId = enum { initial, handshake, app };

pub const Error = protection.Error ||
    packet.Error ||
    setup.Retry.Error ||
    frame.Error ||
    seam.Error ||
    Recovery.Error ||
    CryptoStream.Error ||
    StreamTable.Error ||
    SendStream.Error ||
    ReceiveStream.Error ||
    FlowControl.Error ||
    error{
        /// No traffic keys are installed for the space, or receiving with them is
        /// not yet legal. Handshake and application keys arrive from the TLS driver,
        /// and the space is absent until then. RFC 9001 §5.7 makes a server's early
        /// 1-RTT receive keys unavailable until the handshake completes.
        NoKeys,
        /// The bytes name a version this package does not implement, so the
        /// caller's answer is Version Negotiation, not a connection (§6).
        UnsupportedVersion,
        /// §17.2: the QUIC bit is clear and this endpoint never advertised
        /// `grease_quic_bit`, so RFC 9287 §3 did not license the peer to clear
        /// it. The packet is discarded, not closed on.
        FixedBitZero,
        /// §7.2: the packet that would start a connection is not an Initial.
        NotInitial,
        /// §7.2: a first Initial with no Destination Connection ID names no
        /// endpoint and seeds no Initial keys.
        InvalidConnectionId,
        /// An acknowledgment was asked of a space that has received nothing.
        NothingToAcknowledge,
        /// §4.6: the peer opened more streams than this endpoint advertised. It is
        /// peer-visible, not a dropped packet: the connection closes with
        /// STREAM_LIMIT_ERROR.
        StreamLimit,
        /// §12.4 Table 3: the frame is not permitted in this packet number
        /// space, which is PROTOCOL_VIOLATION.
        WrongFrameSpace,
        /// RFC 9001 §6.2: an illegal 1-RTT key update (before handshake
        /// confirmation or while a prior update is still unacknowledged).
        /// Closes with KEY_UPDATE_ERROR (0x0e).
        KeyUpdate,
        /// §2.1: the stream cannot carry data in this direction, or it is the
        /// other endpoint's to open.
        WrongDirection,
        /// §4.6: the peer has not granted credit for another stream of this
        /// kind. This is the caller's own open being refused, never a peer
        /// violation, so it is not a connection error.
        NoStreamCredit,
        /// §19.11 and §19.14: a MAX_STREAMS or STREAMS_BLOCKED count that
        /// permits a stream id this protocol cannot encode, which is
        /// FRAME_ENCODING_ERROR for the caller to close with.
        StreamCountTooLarge,
        /// §7.2: a long header names a different endpoint than the one this
        /// connection sends to. It is not this connection's packet, so the
        /// caller drops it rather than closing anything.
        WrongConnectionId,
        /// §13.1, §17.2, §17.3.1, §19.7, §19.16, and §19.20: the peer sent a
        /// frame, or named a packet or connection ID, that its role or state
        /// does not permit, or a packet whose reserved bits are set after
        /// protection is removed. The connection closes with PROTOCOL_VIOLATION.
        ProtocolViolation,
        /// §10.2.1 and §10.2.2: this connection has sent or received a
        /// CONNECTION_CLOSE, so it processes no more packets. Only the close
        /// itself may still be written.
        Closed,
        /// The call only means something to one end of the connection: a server
        /// has no handshake attempt to remember (§6.2).
        WrongRole,
        /// RFC 9368 §4: the peer's version_information does not describe the
        /// connection the two endpoints are on, so the negotiation was not
        /// genuine. The connection closes with VERSION_NEGOTIATION_ERROR
        /// (§10.2 of RFC 9368), which is the named 0x11.
        VersionNegotiation,
        /// §7.3 and §18.2: the peer's transport parameters are missing, will not
        /// decode, or contradict the connection IDs this endpoint saw. The
        /// connection closes with TRANSPORT_PARAMETER_ERROR (0x08).
        TransportParameter,
    };

/// §4.6: how many streams this endpoint lets the peer open, per direction.
///
/// Two pairs of numbers, not one: `allowed` is what the machine can now hold and
/// grows as slots come free, while `advertised` is what the peer has actually
/// been told. The difference between them is exactly the MAX_STREAMS frame that
/// is owed, which is why deciding is separate from raising here as it is for the
/// data windows.
pub const StreamLimits = struct {
    bidi: u64,
    uni: u64,

    /// No streams in either direction.
    pub const empty: StreamLimits = .{ .bidi = 0, .uni = 0 };
};

/// Where loss recovery's state lives: the caller's, outside the connection.
///
/// `Conn.init` returns by value, so the caller assigns a `Conn` into its own
/// storage and every field moves. `Recovery.Space` holds a `*Recovery`, so a
/// `Recovery` field inside `Conn` would leave every space pointed at the
/// pre-move address: a dangling pointer that surfaces much later as recovery
/// state changing on its own, with no path back to the cause. The sent tables
/// move for the same reason, because a space keeps a slice of one, and
/// `spaces` holds the values themselves so a `RecoveryDriver` built over them
/// needs no address inside the connection.
///
/// All three tables must be non-empty. The machine records every packet it sends
/// that is ack-eliciting or in flight (RFC 9002 §6.1), and a table that cannot
/// hold one is a packet whose fate nobody reports: `error.NoSpace` at the write,
/// never a silent gap.
///
/// `sent_streams` is the other half of a 1-RTT sent record: which STREAM ranges
/// a packet carried, so a loss can mark them unsent again (§13.3). Size it like
/// `sent_app`, one per packet; it is freed when the packet leaves `sent_app`, so
/// the same length can never run out first. A shorter one bounds the packets of
/// stream data in flight, and the next is `error.NoSpace` before anything is
/// sealed.
pub const Loss = struct {
    /// The connection-wide half of RFC 9002: the RTT estimator (§5) and the PTO
    /// backoff (§6.2.1). Both belong to the path, so an Initial key discard
    /// leaves them alone (A.2).
    shared: *Recovery,
    /// The per-space half, one slot per `SpaceId`, in the caller's storage. The
    /// machine keeps a pointer into these rather than a copy, so a
    /// `RecoveryDriver` built over them survives a `Conn` that moves: the
    /// connection holds no address the driver needs. `Conn.init` places all
    /// three, so a slot is readable before its keys exist and after they are
    /// discarded.
    spaces: *[3]Recovery.Space,
    sent_initial: []Recovery.SentPacket,
    sent_handshake: []Recovery.SentPacket,
    sent_app: []Recovery.SentPacket,
    sent_streams: []SentStreams,

    /// The sent table for one space.
    pub fn table(self: *const Loss, id: SpaceId) []Recovery.SentPacket {
        return switch (id) {
            .initial => self.sent_initial,
            .handshake => self.sent_handshake,
            .app => self.sent_app,
        };
    }
};

/// The most STREAM frames one packet carries, which is what keeps a sent record
/// a fixed size. `writeStreams` stops packing at this many and says where to
/// resume, the same answer it gives when the room runs out.
pub const stream_frames_per_packet = 4;

/// The STREAM ranges one sent 1-RTT packet carried, by packet number: 112 bytes
/// on a 64-bit target, in the caller's `Loss.sent_streams`.
///
/// Descriptors, never bytes. The bytes stay in the caller's send buffer, so a
/// loss marks the ranges unsent in their streams (`SendStream.onLost`) and the
/// next `writeStreams` sends them again at the same offsets (§13.3); an
/// acknowledgment hands the same ranges to `SendStream.onAck`. CRYPTO keeps its
/// own buffer (`replayCrypto`), and the control frames need no record at all:
/// see `Latest`.
pub const SentStreams = struct {
    packet_number: u64,
    /// How many of `frames` are this packet's. Zero is a free record: a packet
    /// with no STREAM frame never takes one.
    len: u8,
    frames: [stream_frames_per_packet]Written,

    /// A record no packet holds.
    pub const empty: SentStreams = .{ .packet_number = 0, .len = 0, .frames = undefined };

    pub fn written(self: *const SentStreams) []const Written {
        assert(self.len <= stream_frames_per_packet);
        return self.frames[0..self.len];
    }
};

/// Where the newest copy of one control frame is.
///
/// §13.3 resends MAX_DATA "if the packet containing the most recently sent
/// MAX_DATA frame is declared lost", and says the same of MAX_STREAM_DATA and
/// MAX_STREAMS; HANDSHAKE_DONE goes until it is acknowledged. So the packet
/// number of the newest copy is all the state a resend needs: a loss of that
/// packet makes the frame owed again, re-encoded from the current value, and a
/// loss of an older one changes nothing, because a newer value already left.
pub const Latest = union(enum) {
    /// Nothing outstanding: never sent, or the newest copy was acknowledged.
    idle,
    /// The newest copy went out in this 1-RTT packet.
    sent: u64,
    /// The packet carrying the newest copy was declared lost.
    lost,

    fn onSent(self: *Latest, number: u64) void {
        self.* = .{ .sent = number };
    }

    fn onAcked(self: *Latest, number: u64) void {
        if (self.isIn(number)) self.* = .idle;
    }

    fn onLost(self: *Latest, number: u64) void {
        if (self.isIn(number)) self.* = .lost;
    }

    fn isIn(self: Latest, number: u64) bool {
        return switch (self) {
            .sent => |sent| sent == number,
            .idle, .lost => false,
        };
    }
};

/// The peer's initial per-stream limits, named by the transport parameter each
/// one comes from (§18.2).
///
/// Three numbers, not one. §4.1 gives a bidirectional stream a different limit
/// depending on who opened it: `initial_max_stream_data_bidi_remote` is the
/// peer's credit for the streams this endpoint opens, and
/// `initial_max_stream_data_bidi_local` is its credit for the streams it opened
/// itself, which this endpoint joins to answer. A connection can hold both
/// kinds at once.
pub const PeerStreamLimits = struct {
    /// initial_max_stream_data_bidi_remote: a stream this endpoint opens.
    bidi_remote: u64,
    /// initial_max_stream_data_bidi_local: a stream the peer opened and this
    /// endpoint sends on.
    bidi_local: u64,
    /// initial_max_stream_data_uni: a one-way stream this endpoint opens.
    uni: u64,

    /// Nothing the peer opened may be sent on: every limit at zero.
    pub const empty: PeerStreamLimits = .{ .bidi_remote = 0, .bidi_local = 0, .uni = 0 };

    /// The limit for a stream this endpoint opens itself.
    fn forOpening(self: PeerStreamLimits, id: u64) u64 {
        return switch (stream_id.direction(id)) {
            .bidi => self.bidi_remote,
            .uni => self.uni,
        };
    }
};

/// An optional callback for in-order 1-RTT STREAM data that can bypass the
/// receive ring. The hook runs only when the stream has no unread or
/// out-of-order bytes and the frame starts at the application read offset.
///
/// `data` is borrowed until `on_data` returns. Return the number of leading
/// bytes consumed. Zero and short returns buffer the whole frame or the
/// unconsumed suffix, respectively. FIN frames always bypass the hook.
/// Do not retain `data`. Do not call any `Driver` or `Conn` method from the
/// callback. To request a receive-half reset, set a flag in `ctx`. Call
/// `Driver.stopReceiving` after `feed` returns.
pub const DirectRecvHook = struct {
    ctx: ?*anyopaque,
    on_data: *const fn (ctx: ?*anyopaque, stream_id: u64, data: []const u8) usize,
};

/// What the peer's transport parameters set (§18.2), with every default
/// applied, so a reader never has to know which parameters were absent.
///
/// The machine fills it from the handshake and only reads it afterwards: it is
/// the single source of the limits the peer imposes, and the one place a caller
/// looks to learn the idle timeout or the largest datagram the peer accepts.
/// Durations are nanoseconds, like the rest of this package; the wire carries
/// milliseconds.
// ast-grep-ignore: public-struct-field-default -- options bag: `Config.peer`, a caller's limits
pub const PeerParameters = struct {
    /// initial_max_data: the connection-wide send allowance (§4.1).
    max_data: u64 = 0,
    stream_data: PeerStreamLimits = PeerStreamLimits.empty,
    /// initial_max_streams_bidi and initial_max_streams_uni (§4.6).
    max_streams: StreamLimits = StreamLimits.empty,
    /// §5.3 of RFC 9002 bounds a reported ACK delay by this once the handshake
    /// is confirmed.
    max_ack_delay: Duration = 0,
    /// §19.3: scales the delay field of an ACK frame the peer sends.
    ack_delay_exponent: u8 = 3,
    /// Zero means the peer asked for no idle timeout (§10.1).
    max_idle_timeout: Duration = 0,
    max_udp_payload_size: u64 = 65527,
    active_connection_id_limit: u64 = 2,
    disable_active_migration: bool = false,
    /// Only a server sends one (§18.2).
    stateless_reset_token: ?[16]u8 = null,
    /// RFC 9287 §3.1: the peer will accept a cleared QUIC bit, so this endpoint
    /// may clear its own once it has this.
    grease_quic_bit: bool = false,

    /// What a peer that sent no parameters has granted: nothing to send with,
    /// and §18.2's defaults for the fields that describe the peer itself.
    pub const defaults: PeerParameters = fromDecoded(&TransportParameters.empty);

    /// Apply the defaults of §18.2 to what a peer sent.
    ///
    /// `decode` already refused an exponent above 20, so the narrowing cannot
    /// lose a bit. The two millisecond values are saturated rather than
    /// wrapped: a 2^62 idle timeout is "never", not a small number.
    pub fn fromDecoded(decoded: *const TransportParameters) PeerParameters {
        assert(decoded.ackDelayExponent() <= TransportParameters.max_ack_delay_exponent);
        return .{
            .max_data = decoded.initial_max_data orelse 0,
            .stream_data = .{
                .bidi_remote = decoded.initial_max_stream_data_bidi_remote orelse 0,
                .bidi_local = decoded.initial_max_stream_data_bidi_local orelse 0,
                .uni = decoded.initial_max_stream_data_uni orelse 0,
            },
            .max_streams = .{
                .bidi = decoded.initial_max_streams_bidi orelse 0,
                .uni = decoded.initial_max_streams_uni orelse 0,
            },
            .max_ack_delay = decoded.maxAckDelay() *| std.time.ns_per_ms,
            .ack_delay_exponent = @intCast(decoded.ackDelayExponent()),
            .max_idle_timeout = (decoded.max_idle_timeout orelse 0) *| std.time.ns_per_ms,
            .max_udp_payload_size = decoded.maxUdpPayloadSize(),
            .active_connection_id_limit = decoded.activeConnectionIdLimit(),
            .disable_active_migration = decoded.disable_active_migration,
            .stateless_reset_token = decoded.stateless_reset_token,
            .grease_quic_bit = decoded.grease_quic_bit,
        };
    }
};

/// RFC 9368 §§2.1 and 4: versions for two distinct connection attempts.
/// The client prefers `original` even after a packet suggests `fallback`.
pub const VersionPreference = struct {
    original: packet.Version,
    fallback: packet.Version,

    pub fn valid(self: VersionPreference) bool {
        if (self.original == self.fallback) return false;
        if (!packet.supportedVersion(self.original)) return false;
        return packet.supportedVersion(self.fallback);
    }
};

// ast-grep-ignore: public-struct-field-default -- options bag: a caller passes it to `Conn.init`
pub const Config = struct {
    role: Role,
    /// The version this connection speaks (RFC 9369). It selects the Initial
    /// salt and the HKDF labels of RFC 9001 §5.1 and §5.2, and the Retry key of
    /// §5.8, through `version.properties`; version 1 is the default so that a
    /// caller who never heard of version 2 gets the bytes they always did.
    /// `Opening.serverConfig` fills it from the client's first Initial.
    version: packet.Version = .v1,
    /// RFC 9368 §4: whether this client attempt follows a Version Negotiation
    /// packet. The fact turns two MAYs into MUSTs — a missing
    /// version_information and a server's available-versions list are both
    /// checked only when it is set — and no packet on the wire can tell the
    /// machine, so the caller states it. A server never sets it.
    version_negotiated: bool = false,
    /// The same policy on both client attempts. Null uses the client's
    /// `version_information` list for selection as well as compatibility.
    version_preference: ?VersionPreference = null,
    /// The client's Destination Connection ID: the Initial keys come from it,
    /// and both endpoints derive the same ones (§5.2 of RFC 9001).
    original_destination_connection_id: []const u8,
    /// What this endpoint writes into the packets it sends.
    destination_connection_id: []const u8,
    source_connection_id: []const u8,
    /// The caller's loss recovery state: the estimator and one sent-packet
    /// table per space. It stays outside `Conn`; see `Loss`.
    loss: Loss,
    /// This endpoint's `ack_delay_exponent` (§18.2): the one it advertises, and
    /// so the one the peer scales the delay of the ACKs it sends by. It is ours
    /// to advertise, not a way to read the peer's ACKs: those are decoded with
    /// `PeerParameters.ack_delay_exponent`. The default is the RFC's, and `init`
    /// asserts the bound §18.2 gives it.
    ack_delay_exponent: u8 = 3,
    /// RFC 9287 §3: whether this endpoint advertised `grease_quic_bit` in
    /// `transport_parameters`. Advertising it is the obligation to accept
    /// packets whose QUIC bit is clear (0x40 of byte 0), so this is the
    /// predicate `locate` applies and not a separate policy switch. It must
    /// agree with the encoded `transport_parameters` the caller passed; the
    /// only legal reason to set it is that they already did.
    grease_quic_bit: bool = false,
    /// RFC 9287 §3.1: whether this endpoint is willing to clear the QUIC bit on
    /// its own packets. The SHOULD is to do it unpredictably, and the machine
    /// holds no entropy, so the caller draws it — one coin per connection is
    /// enough, not one per packet.
    ///
    /// This is permission, not the decision. The bit is cleared only on packets
    /// sent after the peer's parameters arrive *and* say it advertised
    /// `grease_quic_bit`, which is the timing §3.1 requires: a server must not
    /// clear before processing the client's parameters, and a client may not
    /// clear its first flight at all without a NEW_TOKEN.
    ///
    /// It cannot be combined with a preseeded `peer`: those limits carry no
    /// provenance, so the machine cannot know the peer advertised toward *this*
    /// connection. `init` refuses the pair.
    grease_outbound: bool = false,
    /// §8.1: whether the peer's address is validated, which is what lifts the
    /// three-times sending budget. The machine cannot see a token, so a caller
    /// that validated one seeds this and reports it with
    /// `Conn.onPeerAddressValidated`. A server starts unvalidated
    /// (`serverConfig` sets it) and becomes validated when it processes the
    /// peer's first Handshake packet, which the machine sees for itself.
    ///
    /// §6.2.1 of RFC 9002 reads the same flag: a client that has not seen its
    /// peer validate its address keeps its PTO backoff across acknowledgments.
    peer_address_validated: bool = true,
    /// §17.2.2: the address validation token, empty unless a Retry or a
    /// NEW_TOKEN frame gave one. It goes in every Initial packet this endpoint
    /// sends (§8.1.2), and a Retry replaces it.
    token: []const u8 = "",
    /// Where a Retry's connection ID and token are copied to (§17.2.5.3). They
    /// arrive inside the datagram, which the caller reuses for the next one, so
    /// the machine cannot keep pointing at them. Size it for the largest
    /// connection ID plus token this client expects to be handed; a Retry that
    /// does not fit is `error.NoSpace` before any of it is adopted.
    retry_storage: []u8 = "",
    /// Where a client copies the name the server first gives it (§7.2): the
    /// Source Connection ID of the server's first Initial becomes the
    /// Destination Connection ID of everything this endpoint sends after it,
    /// and the datagram it arrived in is reused. Twenty bytes is the most a
    /// version 1 connection ID can be; a name that does not fit is
    /// `error.NoSpace`. A server never needs this: its destination came from
    /// the client's first packet, which `Opening` already copied.
    connection_id_storage: []u8 = "",
    /// The truncation width to use. §17.1 makes this a function of what the
    /// peer has acknowledged; until that lands, the caller picks, and four
    /// bytes is always legal.
    packet_number_len: u3 = 4,
    /// The TLS driver, when this endpoint runs a handshake. Without one the
    /// machine still parses, protects, and acknowledges Initial packets, which
    /// is what the interop tool does.
    tls: ?seam.Driver = null,
    /// This endpoint's transport parameters, already encoded, which the driver
    /// carries opaquely in the handshake (§8.2). Handed to the driver once,
    /// before its first message.
    transport_parameters: []const u8 = "",
    /// §3.5: optional application selection of the RESET_STREAM code that
    /// answers STOP_SENDING. Null copies the peer's code.
    stop_sending_mapper: ?SendStream.StopSendingMapper = null,
    /// Optional in-order STREAM callback that bypasses `ReceiveStream.store`.
    direct_recv: ?DirectRecvHook = null,
    /// Reassembly storage for the CRYPTO stream at each level (§19.6). The
    /// caller sizes it for the largest handshake it expects; a frame that would
    /// reach past what it holds is `error.NoSpace`.
    crypto: CryptoStorage = CryptoStorage.empty,
    /// Where the CRYPTO bytes this endpoint sends are kept, per level, so a lost
    /// handshake packet can be re-sent (§13.3) and a space can be replayed. The
    /// caller sets the capacity; a message that does not fit is `error.NoSpace`
    /// rather than a truncated flight, and §20.1 closes that connection with
    /// CRYPTO_BUFFER_EXCEEDED, which is the same answer a receiver gives when a
    /// peer's handshake outgrows its buffer. That failure is fatal by design:
    /// there is no retry to make, because the driver's message has already been
    /// taken.
    crypto_sent: CryptoStorage = CryptoStorage.empty,
    /// The streams this endpoint can hold: the table's slots and the storage
    /// behind them, in the same order. Their length is the stream limit the
    /// machine advertises, so a peer that opens one more is `error.StreamLimit`
    /// (§4.6) rather than a packet anyone drops.
    stream_slots: []StreamTable.Slot = &.{},
    streams: []Stream = &.{},
    /// §4.1: the connection-wide limit this endpoint advertises.
    receive_limit: u64 = 0,
    /// Upper bound for receive-window autotuning, as a connection limit. Zero
    /// keeps `receive_limit` fixed. The caller owns the receive capacity behind
    /// the stream rings; this bounds the connection-wide credit.
    receive_window_max: u64 = 0,
    /// §4.6: the initial MAX_STREAMS counts this endpoint advertised in its
    /// transport parameters, per direction. They are the peer's credit to open
    /// streams, so the machine has to know them to raise them later, and together
    /// they may not exceed the table the caller supplied: a peer that opens what
    /// it was allowed must never find `error.StreamLimit`.
    max_streams_bidi: u64 = 0,
    max_streams_uni: u64 = 0,
    /// The peer's limits for a machine with no driver. With a driver they come
    /// from the handshake and the machine adopts them itself (§7.4), so the two
    /// never coexist: `init` asserts it. Without either, the peer has granted
    /// nothing, which is what its transport parameters say until they arrive.
    peer: ?PeerParameters = null,
};

/// What a server learns from a client's first Initial, before it has a `Conn`.
///
/// §7.2: the Destination Connection ID of that packet names this endpoint.
/// §5.2 of RFC 9001 makes those same bytes the seed of the Initial keys, so
/// pairing them with the wrong datagram is a handshake that never opens.
///
/// Both slices borrow the caller's `storage`, never the datagram: the datagram
/// is a receive buffer, and `protection.openPacket` even rewrites it in place.
/// A connection keeps the client's Source Connection ID for its whole life, and
/// a Retry has to mint a name before the next packet overwrites the one it
/// answered.
pub const Opening = struct {
    /// The version the client's first Initial carries (RFC 9369). It selects
    /// the Initial salt and labels, so it is part of the identity `Opening`
    /// hands on: `serverConfig` puts it on the `Conn`.
    version: packet.Version,
    /// The client's Destination Connection ID: this endpoint as the client
    /// names it, the seed of both directions' Initial keys, and the value the
    /// original_destination_connection_id transport parameter must echo (§7.3).
    destination_connection_id: []const u8,
    /// The client's Source Connection ID: where this endpoint sends until the
    /// client adopts a different one.
    source_connection_id: []const u8,

    /// Read the identity out of a client's first datagram, copying both
    /// connection IDs into `storage`.
    ///
    /// Only an Initial starts a connection. A short header names one already
    /// open, a Handshake arrives after this endpoint has answered, and a
    /// Version Negotiation packet is never a client's first word (§17.2.1).
    /// A version this package does not implement is `error.UnsupportedVersion`,
    /// which is the caller's cue to answer with `connection_setup`.
    ///
    /// `error.NoSpace` means `storage` cannot hold the two connection IDs, and
    /// it is refused before anything is written.
    ///
    /// `grease_quic_bit` is whether this endpoint advertised RFC 9287 §3's
    /// parameter, and it is the whole of the fixed-bit policy: a peer may clear
    /// the QUIC bit only toward an endpoint that did, so this is the one place
    /// the judgment can be made for a packet that has no `Conn` yet. Passing it
    /// here rather than checking later is what keeps a phantom connection from
    /// being committed to a datagram §17.2 says to discard.
    pub fn fromDatagram(bytes: []const u8, storage: []u8, grease_quic_bit: bool) Error!Opening {
        const invariant = try packet.parseInvariant(bytes);

        // §17.2.1: a Version Negotiation packet carries neither a version nor a
        // packet type, so the version is read before the type bits mean
        // anything. Its Unused field, including 0x40, is arbitrary.
        if (invariant.version == .negotiation) return error.NotInitial;

        // §17.2: a packet with the QUIC bit clear is invalid in version 1, and
        // RFC 9287 §3 licenses it only toward an endpoint that advertised
        // `grease_quic_bit`. The bit sits above header protection (RFC 9001
        // §5.4.1 masks 0x0f or 0x1f of byte 0), so it reads here as it will
        // after unprotection.
        if (!grease_quic_bit and invariant.first & 0x40 == 0) return error.FixedBitZero;

        // A version this build does not speak is the caller's cue to answer
        // with version negotiation (`connection_setup`).
        if (!packet.supportedVersion(invariant.version)) return error.UnsupportedVersion;

        const kind = packet.kindFromWire(invariant.version, @intCast((invariant.first >> 4) & 0x03));
        if (kind != .initial) return error.NotInitial;

        // §7.2: a client MUST name at least eight bytes in its first Initial.
        // The floor is a server's MAY to enforce, but a zero-length name seeds
        // the keys from nothing and names no endpoint, so this refuses it.
        const destination_length = invariant.destination_connection_id.len;
        if (destination_length == 0) return error.InvalidConnectionId;

        const source_length = invariant.source_connection_id.len;
        if (storage.len < destination_length + source_length) return error.NoSpace;

        // §17.2: both are shortened before the copy, so the two cannot overlap
        // and neither can be moved after this point.
        const destination = storage[0..destination_length];
        @memcpy(destination, invariant.destination_connection_id);
        const source = storage[destination_length..][0..source_length];
        @memcpy(source, invariant.source_connection_id);

        return .{
            .version = invariant.version,
            .destination_connection_id = destination,
            .source_connection_id = source,
        };
    }

    /// Prove that `datagram`'s first packet opens under the Initial keys this
    /// opening names, before anything is built from it.
    ///
    /// §8.1: a server commits state for a first Initial only once the packet
    /// has shown it was made by someone who could read the Initial keys
    /// (§5.2 of RFC 9001), which a header that parses does not show. A header
    /// with a Length past the datagram, or ciphertext that fails its tag, is
    /// the caller's cue to drop the datagram and stay as it was.
    ///
    /// Nothing here touches `Conn`, and the datagram is not modified:
    /// `protection.openPacket` unprotects in place, so the packet is opened in
    /// `copy`, which must hold the whole packet (`error.NoSpace` otherwise),
    /// and the payload lands in `plaintext`, which nothing reads afterwards.
    /// `datagram` is the one `fromDatagram` read this opening from.
    pub fn authenticate(self: Opening, datagram: []const u8, copy: []u8, plaintext: []u8) Error!void {
        const long = try packet.parseLong(datagram);
        // Pairing the keys with another datagram is a packet that never opens.
        assert(long.kind == .initial);
        assert(long.version == self.version);
        assert(mem.eql(u8, long.destination_connection_id, self.destination_connection_id));

        const length = @as(usize, long.body_offset) + long.length;
        if (copy.len < length) return error.NoSpace;
        const first = copy[0..length];
        @memcpy(first, datagram[0..length]);

        // The same keys `init` gives a server to receive with.
        const secrets = protection.initialSecrets(self.version, self.destination_connection_id);
        var keys = protection.deriveReceiveKeys(&secrets.client, .aes_128_gcm, self.version) catch unreachable;
        defer keys.deinit();
        _ = try protection.openPacketWith(&keys, first, long.body_offset, null, plaintext);
    }

    /// The configuration a server starts from, with this endpoint's own
    /// connection ID.
    ///
    /// `connection_id` is the caller's: the machine holds no entropy, so it
    /// cannot generate one, and §5.1 wants connection IDs unpredictable. `loss`
    /// is the caller's too, and the only field of `Config` with no default. Fill
    /// in the rest — `tls`, the streams, the limits — before `Conn.init`; this
    /// removes only the way to seed the Initial keys and the reply's destination
    /// from the wrong connection ID.
    pub fn serverConfig(self: Opening, connection_id: []const u8, loss: Loss) Config {
        return .{
            .role = .server,
            .version = self.version,
            .loss = loss,
            .original_destination_connection_id = self.destination_connection_id,
            .destination_connection_id = self.source_connection_id,
            .source_connection_id = connection_id,
            // §8.1: a server that has heard from a client once has validated
            // nothing about where those bytes came from.
            .peer_address_validated = false,
        };
    }
};

/// A client's configuration: the name it invents for the server, its own, and
/// the loss state that has no default.
///
/// §7.2: a client names the server in its first Initial, and RFC 9001 §5.2 makes
/// those same bytes the seed of the Initial keys, so the two numbers cannot
/// differ. The destination starts as that name and changes only when the server
/// offers a connection ID of its own. Fill in the rest — `tls`, the streams, the
/// limits — before `Conn.init`.
pub fn clientConfig(
    destination_connection_id: []const u8,
    source_connection_id: []const u8,
    loss: Loss,
) Config {
    return .{
        .role = .client,
        .loss = loss,
        .original_destination_connection_id = destination_connection_id,
        .destination_connection_id = destination_connection_id,
        .source_connection_id = source_connection_id,
    };
}

/// One stream the machine can hold: the buffers and the per-stream limit, then
/// the two halves the machine builds when the stream opens.
///
/// `send_buffer` and `recv_buffer` are the caller's, and stay theirs: opening a
/// stream fills in `send` and `recv` and never moves a byte. No two of them may
/// share storage, not across two slots and not between the two halves of one
/// stream: a shared buffer is two byte budgets that overwrite each other while
/// neither knows, and `Conn.init` asserts it with `streamsOverlap`.
pub const Stream = struct {
    /// Where the send half's bytes live.
    send_buffer: []u8,
    /// The ring the receive half reassembles into. It must be at least as large
    /// as `limit`, which `Conn.init` asserts: a ring smaller than the window it
    /// advertises is a caller misconfiguration, and catching it there beats a
    /// peer's frame turning into `error.NoSpace` two layers away (§2.2, §4.1).
    recv_buffer: []u8,
    /// §4.1: the per-stream limit this endpoint advertises. A count of bytes,
    /// not the name it shares with `Config.receive_limit`, which is the
    /// connection's. `recv_buffer.len` is the largest window autotuning may
    /// grow to; a larger ring with a smaller initial limit enables tuning.
    recv_limit_bytes: u64,
    send: SendStream,
    recv: ReceiveStream,
    halves: Halves,
    /// §13.3: the packet carrying this stream's newest MAX_STREAM_DATA.
    max_stream_data: Latest,

    /// A slotted stream with its buffers and window, and neither half open.
    pub fn init(send_buffer: []u8, recv_buffer: []u8, recv_limit_bytes: u64) Stream {
        return .{
            .send_buffer = send_buffer,
            .recv_buffer = recv_buffer,
            .recv_limit_bytes = recv_limit_bytes,
            .send = undefined,
            .recv = undefined,
            .halves = .unused,
            .max_stream_data = .idle,
        };
    }

    /// A slot that holds no stream and points at no buffer.
    pub const empty: Stream = .{
        .send_buffer = "",
        .recv_buffer = "",
        .recv_limit_bytes = 0,
        .send = undefined,
        .recv = undefined,
        .halves = .unused,
        .max_stream_data = .idle,
    };

    /// Which halves a slot holds. Exhaustive on purpose: `send` is only valid
    /// when this says so, and a boolean pair could disagree with the slot the
    /// table points at.
    pub const Halves = enum { unused, recv_only, send_only, both };

    pub fn isOpen(self: *const Stream) bool {
        return self.halves != .unused;
    }

    pub fn canSend(self: *const Stream) bool {
        return switch (self.halves) {
            .send_only, .both => true,
            .unused, .recv_only => false,
        };
    }

    pub fn canRecv(self: *const Stream) bool {
        return switch (self.halves) {
            .recv_only, .both => true,
            .unused, .send_only => false,
        };
    }
};

/// Three per-level byte buffers, the caller's. `Config.crypto` is where a
/// level's received CRYPTO data is reassembled and `Config.crypto_sent` is where
/// the bytes this endpoint sent are kept for §13.3.
pub const CryptoStorage = struct {
    initial: []u8,
    handshake: []u8,
    app: []u8,

    /// No room at any level: a caller that keeps no CRYPTO bytes at all.
    pub const empty: CryptoStorage = .{ .initial = "", .handshake = "", .app = "" };
};

/// The CRYPTO bytes one encryption level has sent, in the caller's storage.
///
/// §13.3 of RFC 9000: "data is sent again in CRYPTO frames with the same
/// offsets" when it is lost, so what a replay needs is the bytes and the offset
/// they start at. Since the machine writes them in order from zero, `sent` is
/// both the count and the offset of the next byte to send.
pub const SentCrypto = struct {
    bytes: []u8,
    /// The bytes kept from the driver's messages, and the offset of the next
    /// byte to take from it. They are copied in whole before any of them is
    /// sent, so a message larger than one packet goes out over several.
    len: u32,
    /// Wire offset of the next byte to send. At most `len`, and behind it
    /// while a message is only partly sent; only bytes at or below it were on
    /// the wire, which is what a replay may re-send.
    sent: u32,

    /// Nothing kept: no buffer, and nothing of it sent.
    pub const empty: SentCrypto = .{ .bytes = "", .len = 0, .sent = 0 };
};

pub const Opened = struct {
    space: SpaceId,
    packet_number: u64,
    header_len: u32,
    packet_len: u32,
    /// §13.2.1: a packet is ack-eliciting unless every frame in it is ACK,
    /// PADDING, or CONNECTION_CLOSE. An ACK-only packet is never acknowledged,
    /// and two endpoints that acknowledge each other's acknowledgments keep
    /// each other's idle timers alive forever.
    ack_eliciting: bool,
    /// §9.1: true when the packet carried at least one non-probing frame (any
    /// frame other than PADDING, PATH_CHALLENGE, PATH_RESPONSE, or
    /// NEW_CONNECTION_ID).
    non_probing: bool,
    /// The frames the machine did not act on, in wire order, borrowed from
    /// `payload`. CRYPTO frames went to the driver, STREAM, RESET_STREAM, and
    /// STOP_SENDING frames to their stream, MAX_DATA, MAX_STREAM_DATA, and
    /// MAX_STREAMS to the allowances they raise, HANDSHAKE_DONE to the
    /// confirmation it reports, and ACK frames to loss recovery, so none of them
    /// appear here. This is what the caller has to handle itself, and it is the
    /// whole of it.
    frames: []frame.Frame,
    /// The streams this packet changed, one record per stream, in the order
    /// their first frame arrived. Borrowed from the caller's `stream_events`
    /// list and empty when no STREAM frame changed what the application can
    /// see.
    streams: []const StreamEvent,
    /// The decrypted payload, borrowed from the caller's plaintext buffer.
    payload: []u8,
};

/// One stream a packet changed.
///
/// The machine knows both facts at the frame that caused them, and a caller
/// otherwise re-derives them by walking the stream table after every packet
/// (§3.2, §4.5). A record appears only when one of the two became true in this
/// packet: a retransmitted frame, or one that fills a gap beyond the read
/// point, changes nothing the caller can act on yet.
pub const StreamEvent = struct {
    stream_id: u64,
    /// The contiguous run from the read point grew, so a read now returns bytes
    /// it would not have returned before.
    readable: bool,
    /// The peer's FIN is known and this packet supplied the last byte of it, so
    /// the stream is Data Recvd and a read runs to the final size.
    finished: bool,
    /// §3.2: the peer reset the stream, so the receive half is Reset Recvd and
    /// the application reads the code with `ReceiveStream.readReset`.
    reset: bool,
    /// §3.5: the peer asked this endpoint to stop sending, and the sending half
    /// is now Reset Sent. The caller owes a RESET_STREAM. This is the peer's
    /// code; `SendStream.reset_code` holds the selected response code.
    reset_owed: ?u64,

    /// Nothing changed that the application could see.
    pub const empty: StreamEvent = .{
        .stream_id = 0,
        .readable = false,
        .finished = false,
        .reset = false,
        .reset_owed = null,
    };
};

/// One sent 1-RTT packet carrying an ACK frame, tracked so its acknowledged
/// `largest_received` can prune older received ACK ranges (RFC 9000 §13.2.4).
const SentAck = struct {
    packet_number: u64,
    acked_largest: u64,
};

const sent_ack_capacity = 16;

/// One packet number space: its keys, its counters, and the ranges it has
/// received. The connection IDs a packet names belong to the connection, not to
/// a space, because a space can be discarded and the connection keeps going.
///
/// Every space is present from `init` or appears when a TLS driver reports its
/// traffic secrets, and any of them can be discarded. Absent is the only way
/// this type says "no keys"; there is no flag next to it.
pub const Space = struct {
    send_keys: protection.SendKeys,
    receive_keys: protection.ReceiveKeys,
    /// RFC 9002 §6.4: the loss state shares the keys' lifetime, so a packet sent
    /// under them is accounted for here and nowhere else. It lives in the
    /// caller's `Loss.spaces`, not in this value: a discard empties it where it
    /// stands, so the address a caller's `RecoveryDriver` holds stays valid even
    /// when the space itself is gone.
    recovery: *Recovery.Space,
    next_packet_number: u64,
    largest_received: ?u64,
    /// The largest packet number an ACK has been sent for, so a machine does
    /// not acknowledge the same thing twice.
    acked_through: ?u64,
    /// Received packet numbers, descending and merged, for the ACK frame.
    ranges: [range_capacity]Range,
    range_count: u16,
    /// `next_packet_number` when a non-leading range (`pn < ranges[0].smallest`)
    /// was last created or extended. Pruning through a peer-confirmed ACK at
    /// `confirmed_tx_pn` is deferred while `confirmed_tx_pn < last_gap_fill_tx_pn`
    /// so newly arrived late packets are never pruned before the peer confirms
    /// an ACK that actually carried them (RFC 9000 §13.2.4).
    last_gap_fill_tx_pn: u64,

    pub fn ackOwed(self: *const Space) bool {
        return self.range_count != 0 and self.acked_through != self.largest_received;
    }

    /// RFC 9001 §4.9: the keys go, and nothing encrypted under them is
    /// reachable afterwards.
    ///
    /// RFC 9002 §6.4 comes first: the sent packets and the loss timer go into
    /// the same grave as the keys, and a timer already armed for this space must
    /// find nothing to fire. The RTT estimate is not touched: it belongs to the
    /// path, not to the space (RFC 9002 A.2).
    pub fn discard(self: *Space) void {
        self.recovery.discard();
        self.send_keys.deinit();
        self.receive_keys.deinit();
        std.crypto.secureZero(u8, mem.asBytes(&self.send_keys));
        std.crypto.secureZero(u8, mem.asBytes(&self.receive_keys));
        self.next_packet_number = 0;
        self.largest_received = null;
        self.acked_through = null;
        self.range_count = 0;
        self.last_gap_fill_tx_pn = 0;
    }

    /// RFC 9000 §13.2.4: stop acknowledging already-reported packet numbers
    /// `<= threshold` once a sent packet carrying an ACK with Largest
    /// Acknowledged `>= threshold` has itself been acknowledged and no newer
    /// late packet has touched a non-leading gap since `confirmed_tx_pn`.
    /// Always retains `ranges[0]` so the newest range stays available for ACKs.
    fn pruneThrough(self: *Space, confirmed_tx_pn: u64, threshold: u64) void {
        if (confirmed_tx_pn < self.last_gap_fill_tx_pn) return;
        if (self.range_count <= 1) return;
        var index: usize = 1;
        while (index < self.range_count) : (index += 1) {
            if (self.ranges[index].largest <= threshold) {
                self.range_count = @intCast(index);
                return;
            }
            if (self.ranges[index].smallest <= threshold) {
                self.ranges[index].smallest = threshold + 1;
                self.range_count = @intCast(index + 1);
                return;
            }
        }
    }

    /// Note a packet number that arrived, merging it into the ranges an ACK
    /// frame is built from (§19.3.1).
    fn record(self: *Space, pn: u64) void {
        assert(self.range_count <= range_capacity);
        if (self.range_count == 0) {
            self.ranges[0] = .{ .smallest = pn, .largest = pn };
            self.range_count = 1;
            return;
        }
        // In-order arrival (the common case): extend the newest range in place
        // without copying or scanning the range table.
        if (pn == self.ranges[0].largest + 1) {
            self.ranges[0].largest = pn;
            return;
        }
        const below_leading = pn < self.ranges[0].smallest;

        // Binary search descending disjoint ranges for the first range with
        // `range.largest <= pn`.
        const n: usize = self.range_count;
        var lo: usize = 0;
        var hi: usize = n;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (self.ranges[mid].largest < pn) {
                hi = mid;
            } else if (self.ranges[mid].smallest > pn) {
                lo = mid + 1;
            } else {
                // Already inside `ranges[mid]`.
                return;
            }
        }

        // `lo` is the insertion index: all `ranges[0..lo]` have `smallest > pn`,
        // all `ranges[lo..n]` have `largest < pn`.
        const touches_prev = lo > 0 and self.ranges[lo - 1].smallest == pn + 1;
        const touches_next = lo < n and self.ranges[lo].largest + 1 == pn;

        if (below_leading) self.last_gap_fill_tx_pn = self.next_packet_number;

        if (touches_prev and touches_next) {
            self.ranges[lo - 1].smallest = self.ranges[lo].smallest;
            const tail = n - (lo + 1);
            if (tail > 0) @memmove(self.ranges[lo .. lo + tail], self.ranges[lo + 1 .. n]);
            self.range_count = @intCast(n - 1);
            return;
        }
        if (touches_prev) {
            self.ranges[lo - 1].smallest = pn;
            return;
        }
        if (touches_next) {
            self.ranges[lo].largest = pn;
            return;
        }

        // Disjoint new range at `lo`. If full, drop the oldest range (§13.2.4).
        if (lo == range_capacity) return;
        const kept = @min(n + 1, range_capacity);
        const shift = kept - 1 - lo;
        if (shift > 0) @memmove(self.ranges[lo + 1 .. kept], self.ranges[lo .. lo + shift]);
        self.ranges[lo] = .{ .smallest = pn, .largest = pn };
        self.range_count = @intCast(kept);
    }
};

role: Role,
/// The version this connection speaks: the one its long headers carry and the
/// one that selects the Initial salt, the HKDF labels, and the Retry key
/// (`version.properties`). One per connection. RFC 9368's compatible
/// negotiation, which changes versions inside one connection (§2.3), is not
/// implemented; the Version Negotiation packet path is §2.1's incompatible
/// negotiation, and §2.4 makes that a second connection.
version: packet.Version,
/// RFC 9368 §4: this attempt exists because of a Version Negotiation packet.
version_negotiated: bool,
version_preference: ?VersionPreference,
/// §10.2: where this connection is in its life. A packet that arrives after the
/// close is `error.Closed`, processed no further.
state: State,
/// Where this connection was first used, for the move assertion.
///
/// A caller builds a `RecoveryDriver` over `&conn.app.?.recovery` and the other
/// spaces, so a `Conn` that moves leaves the driver writing through pointers
/// into nobody's storage. `init` returns by value and cannot see the address the
/// caller assigns it to, so the first call that uses the connection records that
/// address and every call after asserts it. A move before the first call is
/// invisible, and harmless: nothing has handed out a pointer into the connection
/// yet.
home: ?*const Conn = null,
packet_number_len: u3,
/// What this endpoint writes into the packets it sends. The connection IDs
/// outlive every space: discarding a space's keys does not change what the peer
/// calls this endpoint.
destination_connection_id: []const u8,
source_connection_id: []const u8,
/// §17.2.2: the token this endpoint puts in its Initial packets. Empty until a
/// Retry (or a caller handing over a NEW_TOKEN value) gives it one.
token: []const u8,
/// The caller's storage that `token` and a Retry's connection ID live in once
/// they have been copied out of the datagram they arrived in.
retry_storage: []u8,
/// The caller's storage for the name the server first gives this endpoint
/// (§7.2), once it has been copied out of the datagram it arrived in.
connection_id_storage: []u8,
/// Whether a server has named this endpoint. §7.2: only the first Initial (or
/// a Retry) changes the client's destination, and a later long header with a
/// different Source Connection ID is discarded, not adopted.
named: bool,
/// §4.1.2 of RFC 9001: a client's handshake is confirmed when a HANDSHAKE_DONE
/// frame arrives, which is the machine's fact alone. A server's is confirmed
/// when its TLS handshake completes, which is the driver's.
handshake_done: bool,
/// §19.20: a server has sent its HANDSHAKE_DONE frame at least once.
confirmation_sent: bool,
/// §13.3: the packet carrying the newest HANDSHAKE_DONE. A loss of it makes the
/// frame owed again, until one copy is acknowledged.
confirmation: Latest,
/// §13.3: the packets carrying the newest MAX_DATA, and the newest MAX_STREAMS
/// of each direction.
max_data_latest: Latest,
max_streams_latest: struct { bidi: Latest, uni: Latest },
/// Number of open streams whose `max_stream_data` is currently `.sent`. Lets
/// `onPacketAcked` and `onPacketLost` skip scanning `stream_table` when zero.
inflight_max_stream_data: u16,
/// Number of occupied entries in `loss.sent_streams`, and how many of them
/// were placed outside their preferred `number % len` slot due to collision.
sent_stream_count: u16,
sent_stream_overflow: u16,
/// Recent 1-RTT packets that carried an ACK frame, for RFC 9000 §13.2.4 range pruning.
sent_acks: [sent_ack_capacity]SentAck,
sent_ack_len: u8,
/// §6.2 and §17.2.5.2: the client's memory of what the server has said, which
/// is what decides whether a Version Negotiation or a Retry still counts. Absent
/// on a server, which never has to remember either.
attempt: ?setup.Client,
/// The caller's loss recovery storage, kept as the handles it is: everything
/// here points outside this value, so a copy of a `Conn` does not copy any state
/// that matters. See `Loss`.
loss: Loss,
/// What the peer's transport parameters set, once they are adopted: from the
/// driver's handshake, or from `Config.peer` when there is none. Null until
/// then, and the 1-RTT space is not installed while it is (§8.2 of RFC 9001).
peer: ?PeerParameters = null,
/// §7.3: the Source Connection ID of the Retry this client accepted, copied into
/// `retry_storage`, which the server's `retry_source_connection_id` must echo.
/// Empty without a Retry, and `attempt` is what says whether there was one.
retry_source_connection_id: []const u8,
/// §4.1: the peer's initial per-stream limits, which every `SendStream` is born
/// with.
send_streams: PeerStreamLimits,
/// The peer's `max_ack_delay`, which bounds a reported delay once the handshake
/// is confirmed (§5.3 of RFC 9002).
max_ack_delay: Duration,
/// This endpoint's `ack_delay_exponent` (§18.2), used to encode the ACK Delay
/// field in outgoing 1-RTT ACK frames (§19.3).
own_ack_delay_exponent: u8,
/// Arrival time of the largest 1-RTT packet number received so far, for the
/// ACK Delay field of outgoing 1-RTT ACKs (§13.2.5).
app_largest_received_at: Duration,
/// §8.1: the bytes every datagram this endpoint has received added up to, and
/// the bytes it has sent. The pair is what the three-times budget is measured
/// from, so each is counted where the bytes cross the boundary: once per
/// datagram by `onDatagramReceived`, and per packet by `sealFrames`.
bytes_received: u64,
bytes_sent: u64,
/// §6.2.1 of RFC 9002: a client that has not seen its peer validate its address
/// keeps its PTO backoff across acknowledgments. The machine flips this when it
/// processes a Handshake packet (§8.1); the caller flips it for a token.
/// RFC 9000 §5.1.1: count of local connection ID sequence numbers issued so
/// far (`0..issued_cids - 1`). Starts at 1 for non-empty `source_connection_id`
/// (sequence 0 from the handshake), 0 for zero-length CIDs.
issued_cids: u64,
/// §8.1: whether this server has validated the client's address (always true
/// for a client). Gates the 3× anti-amplification budget.
peer_address_validated: bool,
/// RFC 9002 §6.2.2.1 / A.8: whether the peer has completed address validation
/// (always true for a server; becomes true for a client on receiving a
/// Handshake or 1-RTT ACK, or HANDSHAKE_DONE).
peer_completed_address_validation: bool,
/// Initial keys are derivable from the connection ID alone, so this space
/// exists from `init`, and goes when §17.2.2.1 says it is no longer needed.
initial: ?Space,
/// Handshake keys come from the TLS driver.
handshake: ?Space = null,
/// 1-RTT keys, same.
app: ?Space = null,
/// RFC 9001 §6: 1-RTT traffic secrets and key-phase tracking for key updates.
app_keys: AppKeyState,
/// Whether the driver's Handshake and 1-RTT secrets have been installed once.
/// Discarding a space sets the field back to null; these flags keep
/// `installSecrets` from re-deriving keys that were already discarded.
spaces_installed: SpacesInstalled,
/// The handshake driver, when there is one. The machine calls it; it never
/// implements TLS.
tls: ?seam.Driver,
/// Encoded transport parameters for the driver, set before its first message.
/// They are also the record of what this endpoint advertised, which the
/// RFC 9221 DATAGRAM rule reads back out of them.
transport_parameters: []const u8,
/// §3.5: the application's synchronous STOP_SENDING response-code mapper.
stop_sending_mapper: ?SendStream.StopSendingMapper,
/// Optional in-order STREAM callback that bypasses the receive ring.
direct_recv: ?DirectRecvHook,
/// RFC 9287 §3: this endpoint advertised `grease_quic_bit`, so the peer may
/// clear the QUIC bit and `locate` must accept it. Mirrors one field of the
/// parameters in `transport_parameters`, which are encoded bytes and cannot be
/// read here.
grease_quic_bit: bool,
/// RFC 9287 §3.1: this endpoint is willing to clear its own QUIC bit. Whether it
/// does is `clearsQuicBit`, because the peer has to have offered it first.
grease_outbound: bool,
/// Whether the driver has them. Two states, and the transition happens once:
/// they are handed over before the driver may produce a message (§8.2).
parameters: Parameters,
/// CRYPTO reassembly per level, over the caller's storage, indexed by
/// `SpaceId`.
crypto: [3]CryptoStream,
/// CRYPTO bytes sent per level, over the caller's storage, indexed the same way.
crypto_sent: [3]SentCrypto,
/// The open streams, and the storage behind each one.
stream_table: StreamTable,
streams: []Stream,
/// Where `freeStream` starts looking: just past the entry last opened, or the
/// entry last freed, so opening a stream does not rescan the occupied ones.
free_stream_hint: usize,
/// §4.1: the receive window across all streams, and the send allowance the peer
/// gave.
receive_window: FlowControl,
/// Bytes retired by streams that have already been closed and removed from
/// `stream_table`, kept so connection-level `consumedBytes` never moves
/// backward as streams close (§4.1, §4.2).
closed_consumed: u64,
/// Sum of the read offsets in the live table. Each receive half adds to this
/// counter for buffered reads, borrowed slices and direct delivery alike.
live_consumed: u64,
send_window: FlowControl.Sender,
/// §4.6: credit granted locally, and the cumulative limit sent to the peer.
/// Receive-side creation uses `streams_advertised`: a local grant has no wire
/// effect until `onFlowControlSent` raises that counter.
streams_allowed: StreamLimits,
streams_advertised: StreamLimits,
/// §2.1: how many streams this endpoint has opened, per direction, counting
/// ordinals. An id below it was created at some point; one at or above it never
/// was. `closeStream` frees a slot and the machine keeps no record of the id, so
/// this is the only memory of a local stream that is gone.
opened_local: StreamLimits,
/// §2.1: the peer's corresponding high-water marks. Every lower ID of the same
/// type was created, explicitly or implicitly, and an absent one is closed rather
/// than a gap to open again.
opened_peer: StreamLimits,
/// §4.6: how many streams the peer has permitted this endpoint to open, per
/// direction, counting closed ones. MAX_STREAMS raises it and nothing lowers it.
peer_max_streams: StreamLimits,
/// Shared per-connection overflow pool for out-of-order stream byte ranges.
range_pool: RangePool,

/// Whether the connection is still at the address it was first used from.
///
/// A pure predicate so the bad shape can be driven in a test: an assertion that
/// cannot be expected is a rule nobody can check.
fn atHome(home: ?*const Conn, self: *const Conn) bool {
    const recorded = home orelse return true;
    return recorded == self;
}

/// Record this connection's address on first use and refuse a later move.
fn pin(self: *Conn) void {
    assert(atHome(self.home, self));
    if (self.home == null) self.home = self;
}

pub fn init(config: Config) Conn {
    assert(config.packet_number_len >= 1);
    assert(config.packet_number_len <= 4);
    if (config.version_preference) |policy| {
        assert(config.role == .client);
        assert(policy.valid());
        const expected = if (config.version_negotiated) policy.fallback else policy.original;
        assert(config.version == expected);
    }
    // §18.2: an exponent above 20 describes a delay nobody can measure.
    assert(config.ack_delay_exponent <= 20);
    // §7.4: with a driver the peer's parameters come from the handshake, and a
    // second source for the same limits is the bug this refuses.
    assert(config.tls == null or config.peer == null);
    // RFC 9287 §3.1: greasing needs parameters the peer sent on this connection.
    assert(greaseConfigValid(config.peer, config.grease_outbound));

    assert(streamsValid(config.stream_slots, config.streams));
    assert(lossTablesValid(config.loss));
    // §4.6: credit the table cannot back turns a legal peer into a connection
    // error, so it is refused at construction.
    assert(config.max_streams_bidi + config.max_streams_uni <= config.streams.len);

    // §13.3's buffer length is a CRYPTO offset, and offsets are `u32` in this
    // package. A buffer that cannot be addressed is a configuration error.
    assert(config.crypto_sent.initial.len <= math.maxInt(u32));
    assert(config.crypto_sent.handshake.len <= math.maxInt(u32));
    assert(config.crypto_sent.app.len <= math.maxInt(u32));

    const secrets = protection.initialSecrets(config.version, config.original_destination_connection_id);
    const suite = protection.Suite.aes_128_gcm;
    const send_secret = if (config.role == .client) &secrets.client else &secrets.server;
    const recv_secret = if (config.role == .client) &secrets.server else &secrets.client;
    const send_keys = protection.deriveSendKeys(send_secret, suite, config.version) catch unreachable;
    const recv_keys = protection.deriveReceiveKeys(recv_secret, suite, config.version) catch unreachable;

    var conn: Conn = .{
        .role = config.role,
        .version = config.version,
        .version_negotiated = config.version_negotiated,
        .version_preference = config.version_preference,
        .state = .open,
        // §6.2: the attempt is built around the Destination Connection ID the
        // first Initial carried, because that is what a Retry's tag covers
        // (§5.8 of RFC 9001). A server never needs it.
        .attempt = if (config.role == .client)
            .init(config.original_destination_connection_id)
        else
            null,
        .packet_number_len = config.packet_number_len,
        .grease_quic_bit = config.grease_quic_bit,
        .grease_outbound = config.grease_outbound,
        .destination_connection_id = config.destination_connection_id,
        .source_connection_id = config.source_connection_id,
        .issued_cids = if (config.source_connection_id.len > 0) 1 else 0,
        .loss = config.loss,
        .token = config.token,
        .retry_storage = config.retry_storage,
        .connection_id_storage = config.connection_id_storage,
        .named = false,
        .handshake_done = false,
        .confirmation_sent = false,
        .confirmation = .idle,
        .max_data_latest = .idle,
        .max_streams_latest = .{ .bidi = .idle, .uni = .idle },
        .inflight_max_stream_data = 0,
        .sent_stream_count = 0,
        .sent_stream_overflow = 0,
        .sent_acks = undefined,
        .sent_ack_len = 0,
        .peer_address_validated = config.peer_address_validated,
        .peer_completed_address_validation = config.role == .server,
        .retry_source_connection_id = "",
        .send_streams = PeerStreamLimits.empty,
        .max_ack_delay = 0,
        .own_ack_delay_exponent = config.ack_delay_exponent,
        .app_largest_received_at = 0,
        .spaces_installed = SpacesInstalled.none,
        .app_keys = AppKeyState.empty,
        .bytes_received = 0,
        .bytes_sent = 0,
        .tls = config.tls,
        .transport_parameters = config.transport_parameters,
        .stop_sending_mapper = config.stop_sending_mapper,
        .direct_recv = config.direct_recv,
        .crypto = .{
            .init(config.crypto.initial),
            .init(config.crypto.handshake),
            .init(config.crypto.app),
        },
        .crypto_sent = .{
            .{ .bytes = config.crypto_sent.initial, .len = 0, .sent = 0 },
            .{ .bytes = config.crypto_sent.handshake, .len = 0, .sent = 0 },
            .{ .bytes = config.crypto_sent.app, .len = 0, .sent = 0 },
        },
        .stream_table = .init(config.stream_slots),
        .streams = config.streams,
        .free_stream_hint = 0,
        .range_pool = .init(),
        .receive_window = .initTuned(
            config.receive_limit,
            if (config.receive_window_max == 0)
                config.receive_limit
            else
                config.receive_window_max,
        ),
        .closed_consumed = 0,
        .live_consumed = 0,
        .send_window = .init(0),
        .streams_allowed = .{
            .bidi = config.max_streams_bidi,
            .uni = config.max_streams_uni,
        },
        .streams_advertised = .{
            .bidi = config.max_streams_bidi,
            .uni = config.max_streams_uni,
        },
        .parameters = .pending,
        .opened_local = StreamLimits.empty,
        .opened_peer = StreamLimits.empty,
        .peer_max_streams = StreamLimits.empty,
        .initial = .{
            .send_keys = send_keys,
            .receive_keys = recv_keys,
            // The handle points at the caller's `Recovery`, never at `Conn`, so
            // returning this value is safe. That is the whole reason `Loss`
            // exists.
            .recovery = placeAllRecovery(config.loss),
            .next_packet_number = 0,
            .largest_received = null,
            .acked_through = null,
            .ranges = undefined,
            .range_count = 0,
            .last_gap_fill_tx_pn = 0,
        },
    };
    if (config.peer) |peer| conn.adopt(peer);
    return conn;
}

/// Release all live packet-protection AEAD contexts and wipe cached 1-RTT
/// secrets. Safe to call on a connection whose spaces were already discarded.
pub fn deinit(self: *Conn) void {
    self.discardIfPresent(.initial);
    self.discardIfPresent(.handshake);
    self.discardIfPresent(.app);
    if (self.app_keys.prev_receive_keys) |*prev| {
        prev.deinit();
        self.app_keys.prev_receive_keys = null;
    }
    std.crypto.secureZero(u8, &self.app_keys.send_secret);
    std.crypto.secureZero(u8, &self.app_keys.receive_secret);
    self.app_keys.has_secrets = false;
    self.* = undefined;
}

/// The space for `id` with traffic keys installed, or `error.NoKeys` when there
/// is none to act on. A handshake or application space appears when its driver
/// does, and disappears when its keys are discarded; there is no third state.
pub fn spaceFor(self: *Conn, id: SpaceId) Error!*Space {
    self.pin();
    return self.spaceMaybe(id) orelse error.NoKeys;
}

/// The same, for a caller that already knows a missing space is not an error.
fn spaceMaybe(self: *Conn, id: SpaceId) ?*Space {
    self.pin();
    switch (id) {
        .initial => return if (self.initial) |*space| space else null,
        .handshake => return if (self.handshake) |*space| space else null,
        .app => return if (self.app) |*space| space else null,
    }
}

/// Drop a space and its keys: RFC 9001 §4.9 for the Handshake and 1-RTT keys,
/// RFC 9000 §17.2.2.1 for the Initial ones.
///
/// After this the space is absent, so a packet for it is `error.NoKeys` and the
/// datagram walk drops it, which is what a late Initial or a coalesced packet
/// for a level the peer has moved past needs (§12.2). The connection goes on:
/// the connection IDs, the packet number width, and the RTT estimate are the
/// connection's, not the space's.
pub fn discard(self: *Conn, id: SpaceId) Error!void {
    self.pin();
    const space = try self.spaceFor(id);
    space.discard();
    self.clear(id);
}

/// The two moments §17.2.2.1 names can arrive in either order, so discarding a
/// space that is already gone is not an error here.
fn discardIfPresent(self: *Conn, id: SpaceId) void {
    const space = self.spaceMaybe(id) orelse return;
    space.discard();
    self.clear(id);
}

/// Forget everything a space owned. The keys are already zeroed by
/// `Space.discard`; this is the rest.
///
/// §13.3's CRYPTO send buffer goes with them: there is nothing left to replay,
/// and a space that comes back — only a rebuilt Initial, after a Retry — starts
/// its CRYPTO stream at offset zero rather than at a stale one.
///
/// The 1-RTT space's sent records go too. §6.4 of RFC 9002 removes the packets
/// sent under discarded keys without declaring them lost, so whatever they
/// carried is not owed again (§17.2.2.1): nothing can carry it.
fn clear(self: *Conn, id: SpaceId) void {
    switch (id) {
        .initial => self.initial = null,
        .handshake => self.handshake = null,
        .app => {
            self.app = null;
            self.app_keys.clear();
            self.forgetSent();
        },
    }
    // The storage is the caller's; what goes is both cursors, so a level that
    // comes back — a rebuilt Initial after a Retry — starts at offset zero.
    self.crypto_sent[@backingInt(id)] = .{
        .bytes = self.crypto_sent[@backingInt(id)].bytes,
        .len = 0,
        .sent = 0,
    };
}

/// Drop every 1-RTT sent record: the STREAM ranges and the newest-copy stamps.
fn forgetSent(self: *Conn) void {
    for (self.loss.sent_streams) |*record| record.len = 0;
    self.sent_stream_count = 0;
    self.sent_stream_overflow = 0;
    self.sent_ack_len = 0;
    self.confirmation = .idle;
    self.max_data_latest = .idle;
    self.max_streams_latest = .{ .bidi = .idle, .uni = .idle };
    self.inflight_max_stream_data = 0;
    var tracked = self.stream_table.pending(.tracked, 0);
    while (tracked.next()) |slot| {
        streamOf(slot).max_stream_data = .idle;
        self.stream_table.trackMaxStreamData(slot, false);
    }
}

/// Take the first packet of a datagram and return its frames.
///
/// `plaintext` receives the payload. A packet that will not unprotect is an
/// error and leaves the machine untouched, which is what §5.5 requires of a
/// caller that then drops it.
///
/// `events` is the caller's report storage, and it describes this call alone: an
/// ACK frame is acted on here and reported in it, and the next call clears it.
/// `now` is when the datagram arrived, which is what the RTT sample and the loss
/// timer are measured from (RFC 9002 §5.1).
///
/// `error.NoSpace` from here is the caller's sizing, not the peer's: the report
/// has to hold one record per packet the space has in flight, because a call
/// that cannot describe every packet it clears refuses before it starts
/// (RFC 9002 A.7). Size `events` at least as long as that space's table.
///
/// `stream_events` is the caller's storage for which streams this packet
/// changed, one record per stream, returned in `Opened.streams`. It needs one
/// entry per distinct stream a single packet may name, so a table's length is
/// always enough.
pub fn feed(
    self: *Conn,
    datagram: []u8,
    plaintext: []u8,
    frames: []frame.Frame,
    stream_events: []StreamEvent,
    events: *Recovery.Events,
    now: Duration,
) Error!Opened {
    self.pin();
    // §10.2.1 and §10.2.2: a connection that has closed, either way, processes
    // no more frames. The caller decides whether to answer with its close again.
    if (self.state != .open) return error.Closed;
    self.onDatagramReceived(datagram.len);

    const raw = try self.open(try self.locate(datagram), plaintext);
    const result = try self.finish(raw, frames, stream_events, events, now);
    if (result.unbookable) return error.TooManyGaps;
    try self.commitPacket(raw.id, raw.packet_number, result.opened.ack_eliciting, now);
    return result.opened;
}

/// Record the packet, then act on what the driver learned while it was
/// processed.
///
/// Per packet, not per datagram: one datagram may carry the packet that yields
/// a level's keys and the packet that needs them. The server's first flight is
/// Initial plus Handshake in one datagram (RFC 9000 §12.2), and a client's
/// Finished can be coalesced with its first 1-RTT packet, which §4.1.1 of
/// RFC 9001 lets a server send as soon as its own Finished goes out.
///
/// After the packet is accounted for, not before: a server confirms its
/// handshake on the client's Finished, and §4.9.2 discards the Handshake space
/// there, so the space the walk was recording into has to be finished with
/// first.
fn commitPacket(self: *Conn, id: SpaceId, number: u64, ack_eliciting: bool, now: Duration) Error!void {
    // §8.1: "Once an endpoint has successfully processed a Handshake packet from
    // the peer, it can consider the peer address to have been validated." A
    // Handshake packet only opens if the peer received this endpoint's flight,
    // so the proof is in the space rather than in anything the caller can see.
    if (id == .handshake) self.peer_address_validated = true;
    // §13.2.1: record every valid packet number so non-ack-eliciting packets
    // (such as standalone ACKs) do not create gaps in ACK ranges, while never
    // owing a new acknowledgment for a packet that carried only ACK, PADDING,
    // or CONNECTION_CLOSE.
    self.commit(id, number, ack_eliciting, now);
    // The packet may have closed the connection, which is the one case where
    // there is nothing left to install and no error to report: the caller gets
    // the Opened it asked for.
    if (self.state != .open) return;
    try self.installSpaces();
}

/// One packet of a datagram, located and assigned to a space, before it is
/// unprotected.
const Located = struct {
    /// The space the packet belongs to, from its form and type (§12.3).
    id: SpaceId,
    /// Exactly this packet's bytes. A short header has no Length field, so it
    /// runs to the end of the datagram (§12.2).
    bytes: []u8,
    /// Where the packet number starts, counted from `bytes[0]`.
    pn_offset: u32,
    /// §7.2: the Source Connection ID a long header names, which is what the
    /// recipient puts in its own Destination Connection ID. Null for a short
    /// header, because it carries only the destination.
    source_connection_id: ?[]const u8,
};

fn locate(self: *const Conn, bytes: []u8) Error!Located {
    if (bytes.len == 0) return error.Truncated;

    // RFC 9287 §3: a peer may clear the QUIC bit (0x40) only if this endpoint
    // advertised `grease_quic_bit`, so the obligation lives on what we sent and
    // the codec cannot know it. The bit sits above both header protection masks
    // (0x0f for long headers, 0x1f for short), so it reads the same before and
    // after unprotection.
    if (!self.grease_quic_bit and bytes[0] & 0x40 == 0) return error.FixedBitZero;

    if (bytes[0] & 0x80 == 0) {
        // §17.3.1: a short header omits the destination connection ID length,
        // so reading one needs the connection and not only its bytes.
        const short = try packet.parseShort(bytes, self.localConnectionIdLen());
        return .{
            .id = .app,
            .bytes = bytes,
            .pn_offset = @intCast(1 + short.destination_connection_id.len),
            .source_connection_id = null,
        };
    }

    const long = try packet.parseLong(bytes);
    // A packet of another version is not this connection's, and answering it
    // is version negotiation's job, not the machine's (§6.3).
    if (long.version != self.version) return error.UnsupportedVersion;
    const id: SpaceId = switch (long.kind) {
        .initial => .initial,
        .handshake => .handshake,
        // §12.3 puts 0-RTT in the application space. This build has no 0-RTT
        // keys, so a 0-RTT packet is opened, at best, under 1-RTT keys and
        // fails to authenticate: that is the drop §12.2 asks for.
        .zero_rtt => .app,
        // `parseLong` refuses a Retry, which has no Length field.
        .retry => unreachable,
    };

    return .{
        .id = id,
        .bytes = bytes[0 .. @as(usize, long.body_offset) + long.length],
        .pn_offset = long.body_offset,
        .source_connection_id = long.source_connection_id,
    };
}

/// A packet that opened, before its frames are parsed: the part of `Opened`
/// that says which space and packet number the payload belongs to.
const Raw = struct {
    id: SpaceId,
    packet_number: u64,
    header_len: u32,
    packet_len: u32,
    payload: []u8,
};

/// Unprotect one packet and account for it: the packet number, the received
/// range, and the key discards §17.2.2.1 orders.
fn open(self: *Conn, at: Located, plaintext: []u8) Error!Raw {
    // RFC 9001 §5.7: a server can have 1-RTT read keys before it verifies the
    // client's Finished. Those keys are for sending only until then, so report
    // the receive side as unavailable without unprotecting or accounting for it.
    if (at.id == .app and self.role == .server and self.tls != null and
        !self.handshakeConfirmed()) return error.NoKeys;

    const space = try self.spaceFor(at.id);

    const opened = if (at.id == .app and (at.bytes[0] & 0x80) == 0)
        try self.openShortHeader(space, at.bytes, at.pn_offset, plaintext)
    else blk: {
        const dec = try protection.openPacketWith(
            &space.receive_keys,
            at.bytes,
            at.pn_offset,
            space.largest_received,
            plaintext,
        );
        // §17.2: check reserved bits after removing both header and packet
        // protection.
        if (packet.reservedBitsSet(at.bytes[0])) return error.ProtocolViolation;
        break :blk dec;
    };

    // §7.2: the long header's Source Connection ID is the name the peer uses,
    // and it is only trusted once the packet it arrived in decrypts.
    try self.nameFrom(at);

    // §6.2 and §17.2.5.2: once anything from the server has been processed, a
    // Version Negotiation is discarded and a Retry is too late. A packet that
    // decrypted is the server having spoken, whatever it said inside.
    if (self.attempt) |*attempt| attempt.onServerResponse();

    // §17.2.2.1: a server lets its Initial keys go when it first processes a
    // Handshake packet. A client's moment is the first Handshake packet it
    // sends, which `writeHandshake` covers.
    if (at.id == .handshake and self.role == .server) self.discardIfPresent(.initial);

    // A packet length is a `u32` everywhere else in this package, because a
    // datagram is at most 65527 bytes (§12.2), so the narrowing is total.
    assert(at.bytes.len <= math.maxInt(u32));
    return .{
        .id = at.id,
        .packet_number = opened.packet_number,
        .header_len = opened.header_len,
        .packet_len = @intCast(at.bytes.len),
        .payload = opened.payload,
    };
}

// RFC 9001 §6.1: advance a copy of the active secret. The receiver commits
// the copy only after the packet authenticates with the new keys.
fn nextKeys(
    keys: anytype,
    secret: *[protection.max_secret_length]u8,
    wire_version: packet.Version,
) @TypeOf(keys.*) {
    const update = switch (@TypeOf(keys.*)) {
        protection.SendKeys => protection.updateSendKeys,
        protection.ReceiveKeys => protection.updateReceiveKeys,
        else => unreachable,
    };
    switch (keys.suite) {
        inline else => |suite| {
            const len = comptime suite.secretLength();
            const active = secret[0..len];
            active.* = protection.updateSecret(active.*, wire_version);
            return update(active.*, keys.hp, suite, wire_version);
        },
    }
}

/// Unprotect a 1-RTT short-header packet, handling RFC 9001 §6 key-phase
/// rotation, reordered previous-phase packets (§6.5), and forged key-phase
/// flips (§6.3).
fn openShortHeader(
    self: *Conn,
    space: *Space,
    bytes: []u8,
    pn_offset: u32,
    plaintext: []u8,
) Error!protection.Opened {
    const hdr = try protection.unprotectHeaderWith(
        &space.receive_keys,
        bytes,
        pn_offset,
        space.largest_received,
    );

    if (hdr.key_phase == self.app_keys.key_phase) {
        const opened = try protection.decryptPayloadWith(&space.receive_keys, bytes, hdr, plaintext);
        if (packet.reservedBitsSet(bytes[0])) return error.ProtocolViolation;
        if (self.app_keys.awaiting_peer_update) {
            self.app_keys.receive_first_pn = hdr.packet_number;
            self.app_keys.awaiting_peer_update = false;
        }
        return opened;
    }

    // Opposite key phase: try previous keys first for reordered packets
    // (pn < receive_first_pn) or in-flight peer packets during a locally
    // initiated key update (RFC 9001 §6.5).
    const use_prev = self.app_keys.awaiting_peer_update or
        (self.app_keys.receive_first_pn != null and
            hdr.packet_number < self.app_keys.receive_first_pn.?);
    if (use_prev) {
        if (self.app_keys.prev_receive_keys) |*prev| {
            const opened = try protection.decryptPayloadWith(prev, bytes, hdr, plaintext);
            if (packet.reservedBitsSet(bytes[0])) return error.ProtocolViolation;
            return opened;
        }
        return error.AuthenticationFailed;
    }

    // Candidate peer-initiated key update (RFC 9001 §6.2 & §6.3): derive next
    // receive keys and authenticate before mutating any state, so a forged
    // key-phase bit is discarded with zero state change.
    if (!self.app_keys.has_secrets) return error.AuthenticationFailed;
    var next_recv_secret = self.app_keys.receive_secret;
    defer std.crypto.secureZero(u8, &next_recv_secret);
    var next_recv_keys = nextKeys(&space.receive_keys, &next_recv_secret, self.version);
    errdefer next_recv_keys.deinit();

    const opened = try protection.decryptPayloadWith(&next_recv_keys, bytes, hdr, plaintext);
    // RFC 9001 §6.2: an endpoint MUST NOT initiate a key update prior to
    // handshake confirmation. Checked after AEAD succeeds so an unauthenticated
    // bit flip cannot close the connection.
    if (!self.handshakeConfirmed()) return error.KeyUpdate;
    if (packet.reservedBitsSet(bytes[0])) return error.ProtocolViolation;

    // Commit receive key rotation and retain the previous generation for
    // reordered packets.
    if (self.app_keys.prev_receive_keys) |*old_prev| {
        old_prev.deinit();
    }
    self.app_keys.prev_receive_keys = space.receive_keys;
    space.receive_keys = next_recv_keys;
    self.app_keys.receive_secret = next_recv_secret;
    self.app_keys.receive_first_pn = hdr.packet_number;
    self.app_keys.key_phase = hdr.key_phase;

    // RFC 9001 §6.2: respond to a peer-initiated key update by rotating send
    // keys immediately so all subsequent outgoing 1-RTT packets use the new
    // key phase.
    var next_send_secret = self.app_keys.send_secret;
    defer std.crypto.secureZero(u8, &next_send_secret);
    const next_send_keys = nextKeys(&space.send_keys, &next_send_secret, self.version);
    space.send_keys.deinit();
    space.send_keys = next_send_keys;
    self.app_keys.send_secret = next_send_secret;
    self.app_keys.send_first_pn = null;
    self.app_keys.send_acked = false;

    return opened;
}

/// RFC 9001 §6.2: initiate a 1-RTT key update locally.
///
/// Requires the handshake to be confirmed and at least one packet sent in the
/// current key phase to have been acknowledged. Rotates both send and receive
/// keys while retaining the previous receive keys for in-flight peer packets
/// until the peer responds under the new key phase.
pub fn initiateKeyUpdate(self: *Conn) Error!void {
    self.pin();
    if (self.state != .open) return error.Closed;
    const space = try self.spaceFor(.app);
    if (!self.app_keys.has_secrets or !self.handshakeConfirmed() or !self.app_keys.send_acked) {
        return error.KeyUpdate;
    }

    var next_send_secret = self.app_keys.send_secret;
    defer std.crypto.secureZero(u8, &next_send_secret);
    const next_send_keys = nextKeys(&space.send_keys, &next_send_secret, self.version);

    var next_recv_secret = self.app_keys.receive_secret;
    defer std.crypto.secureZero(u8, &next_recv_secret);
    const next_recv_keys = nextKeys(&space.receive_keys, &next_recv_secret, self.version);

    space.send_keys.deinit();
    space.send_keys = next_send_keys;
    self.app_keys.send_secret = next_send_secret;
    self.app_keys.send_first_pn = null;
    self.app_keys.send_acked = false;

    if (self.app_keys.prev_receive_keys) |*old_prev| {
        old_prev.deinit();
    }
    self.app_keys.prev_receive_keys = space.receive_keys;
    space.receive_keys = next_recv_keys;
    self.app_keys.receive_secret = next_recv_secret;
    self.app_keys.receive_first_pn = null;
    self.app_keys.awaiting_peer_update = true;
    self.app_keys.key_phase = !self.app_keys.key_phase;
}

/// §7.2: learn the name this endpoint sends to, and discard a long header that
/// names somebody else.
///
/// The first Initial (or a Retry before it) sets a client's Destination
/// Connection ID; after that a long header with a different Source Connection ID
/// is not this connection's and is dropped. A server's destination came from the
/// client's first packet, so for it the check is only ever a check. The name is
/// copied out of the receive buffer, which the caller reuses.
fn nameFrom(self: *Conn, at: Located) Error!void {
    const supplied = at.source_connection_id orelse return;
    const same = mem.eql(u8, supplied, self.destination_connection_id);

    // A packet that already names this destination confirms the name and needs
    // nothing copied, whatever form it has.
    if (same) {
        self.named = true;
        return;
    }

    if (self.role == .server or self.named) return error.WrongConnectionId;

    // §7.2 names only the first Initial or Retry. A Handshake packet cannot
    // name an endpoint, and its keys cannot exist before the Initial that
    // carried them, so anything else arriving first is not this connection's.
    if (at.id != .initial) return error.WrongConnectionId;

    if (self.connection_id_storage.len < supplied.len) return error.NoSpace;
    const copy = self.connection_id_storage[0..supplied.len];
    @memcpy(copy, supplied);
    self.destination_connection_id = copy;
    self.named = true;
}

/// Parse the payload's frames and act on the ones the machine owns.
///
/// A CRYPTO frame is reassembled per level and handed to the driver (§19.6), a
/// STREAM, RESET_STREAM, or STOP_SENDING frame goes to its stream (§2.1, §3.2,
/// §3.5), MAX_DATA, MAX_STREAM_DATA, and MAX_STREAMS raise the credit they name
/// (§19.9 to §19.11), HANDSHAKE_DONE confirms the handshake (§19.20), an ACK is
/// the loss detector's (§6.1 of RFC 9002), and PADDING has no meaning to hand
/// anyone (§19.1). Everything else is written to the caller's array in wire
/// order, because the machine has no home for it yet.
///
/// A frame that will not parse is a connection error (§12.4), not a dropped
/// packet: the datagram walk drops undecryptable packets and nothing else.
const FinishResult = struct {
    opened: Opened,
    unbookable: bool,
};

fn finish(
    self: *Conn,
    raw: Raw,
    frames: []frame.Frame,
    stream_events: []StreamEvent,
    events: *Recovery.Events,
    now: Duration,
) Error!FinishResult {
    // A report describes one packet. The loss detector clears it again when it
    // fills it; this is what keeps a packet with no ACK in it from leaving the
    // previous call's records behind for the caller to read twice.
    events.clear();

    // §12.4: "An endpoint MUST treat receipt of a packet containing no frames
    // as a connection error of type PROTOCOL_VIOLATION." A payload of PADDING
    // is a frame and stays legal, so this tests the empty payload itself and
    // not whether anything ack-eliciting was found.
    if (raw.payload.len == 0) return error.ProtocolViolation;

    var cursor: Cursor = .init(raw.payload);
    var count: usize = 0;
    var stream_count: usize = 0;
    var ack_eliciting = false;
    var non_probing = false;
    var unbookable = false;
    while (!cursor.atEnd()) {
        const start = cursor.pos;
        const parsed_frame = try frame.read(&cursor);
        // §3 of RFC 9221 measures a DATAGRAM frame by its whole encoding, so
        // the wire size comes from the walk that just read it.
        const frame_size = cursor.pos - start;
        switch (parsed_frame) {
            .padding, .ack, .connection_close => {},
            else => ack_eliciting = true,
        }
        switch (parsed_frame) {
            .padding, .path_challenge, .path_response, .new_connection_id => {},
            else => non_probing = true,
        }
        switch (parsed_frame) {
            // §12.4 Table 3: these frames are application-space only. The
            // machine has no other use for them, so the space check is all it
            // owes before handing them to the caller.
            .data_blocked,
            .new_connection_id,
            .path_challenge,
            .path_response,
            => if (raw.id != .app) return error.WrongFrameSpace,
            .stream_data_blocked => |blocked| try self.onStreamDataBlocked(raw.id, blocked.stream_id),
            .streams_blocked => |blocked| try self.onStreamsBlocked(raw.id, blocked),
            .retire_connection_id => |sequence| try self.onRetireConnectionId(raw.id, sequence),
            .new_token => try self.onNewToken(raw.id),
            .datagram => try self.onDatagram(raw.id, frame_size),
            else => {},
        }
        switch (parsed_frame) {
            .crypto => |crypto| try self.feedCrypto(raw.id, crypto.offset, crypto.data),
            .stream => |frame_stream| self.onStreamFrame(
                raw.id,
                frame_stream,
                stream_events,
                &stream_count,
                now,
            ) catch |err| switch (err) {
                error.TooManyGaps => if (raw.id == .app) {
                    unbookable = true;
                    continue;
                } else return err,
                else => return err,
            },
            .reset_stream => |reset| try self.onResetStream(
                raw.id,
                reset,
                stream_events,
                &stream_count,
            ),
            .stop_sending => |stop| try self.onStopSending(
                raw.id,
                stop,
                stream_events,
                &stream_count,
            ),
            .ack => |ack| try self.onAck(raw.id, ack, events, now),
            .max_data => |maximum| try self.onMaxDataFrame(raw.id, maximum),
            .max_stream_data => |data| try self.onStreamCredit(
                raw.id,
                data.stream_id,
                data.maximum,
            ),
            .max_streams => |streams| try self.onMaxStreams(raw.id, streams),
            .handshake_done => try self.onHandshakeDone(raw.id),
            .padding => {},
            .connection_close => |value| {
                // §10.2.2: the peer closed, so this endpoint enters the
                // draining state and sends nothing else. The frame still comes
                // back to the caller, which is the only place the code it was
                // given can be reported.
                self.state = .draining;
                if (count == frames.len) return error.NoSpace;
                frames[count] = .{ .connection_close = value };
                count += 1;
            },
            else => |parsed| {
                if (count == frames.len) return error.NoSpace;
                frames[count] = parsed;
                count += 1;
            },
        }
    }

    return .{
        .opened = .{
            .space = raw.id,
            .packet_number = raw.packet_number,
            .header_len = raw.header_len,
            .packet_len = raw.packet_len,
            .frames = frames[0..count],
            .streams = stream_events[0..stream_count],
            .payload = raw.payload,
            .ack_eliciting = ack_eliciting,
            .non_probing = non_probing,
        },
        .unbookable = unbookable,
    };
}

/// Act on an acknowledgment: the RTT sample, the packets it clears, and the ones
/// it declares lost (RFC 9002 §5, §6.1).
///
/// An ACK acknowledges the space it arrives in (§13.2.1), which is the space the
/// packet that carried it opened in.
fn onAck(
    self: *Conn,
    id: SpaceId,
    ack: frame.Ack,
    events: *Recovery.Events,
    now: Duration,
) Error!void {
    const space = try self.spaceFor(id);

    // §13.1: an acknowledgment of a packet this endpoint never sent is a
    // PROTOCOL_VIOLATION, not malformed wire. `next_packet_number` is the
    // first number not yet sent, so everything below it exists; zero means
    // nothing has been sent in this space at all.
    if (ack.largest >= space.next_packet_number) return error.ProtocolViolation;

    // RFC 9002 §6.2.2.1 / A.8: a client learns the server validated its address
    // upon receiving a Handshake or 1-RTT ACK (or HANDSHAKE_DONE).
    if (self.role == .client and (id == .handshake or id == .app)) {
        self.peer_completed_address_validation = true;
    }

    var scaled = ack;
    scaled.delay = self.ackDelay(ack.delay);
    try space.recovery.onAckReceived(&scaled, now, self.recoveryOptions(), events);

    // §13.3: what the acknowledged packets carried is delivered, and what the
    // lost ones carried is owed again. Only 1-RTT packets have sent records;
    // a handshake space's CRYPTO bytes are `replayCrypto`'s.
    if (id != .app) return;
    if (self.sent_ack_len > 0) self.pruneAckedAppRanges(space, &ack);
    for (events.ackedPackets()) |sent| try self.onPacketAcked(sent.packet_number);
    self.onPacketsLost(.app, events.lostPackets());
}

fn recordSentAck(self: *Conn, number: u64, acked_largest: u64) void {
    if (self.sent_ack_len == sent_ack_capacity) {
        @memmove(self.sent_acks[0 .. sent_ack_capacity - 1], self.sent_acks[1..sent_ack_capacity]);
        self.sent_ack_len = sent_ack_capacity - 1;
    }
    self.sent_acks[self.sent_ack_len] = .{
        .packet_number = number,
        .acked_largest = acked_largest,
    };
    self.sent_ack_len += 1;
}

fn ackFrameContains(ack: *const frame.Ack, pn: u64) bool {
    if (pn > ack.largest) return false;
    const first_smallest = ack.largest - ack.first_range;
    if (pn >= first_smallest) return true;
    if (ack.range_count == 0) return false;

    var smallest = first_smallest;
    var iter = ack.ranges();
    while (iter.next() catch null) |range| {
        if (smallest < range.gap + 2) return false;
        const range_largest = smallest - range.gap - 2;
        const range_smallest = range_largest - range.length;
        if (pn >= range_smallest and pn <= range_largest) return true;
        smallest = range_smallest;
    }
    return false;
}

fn pruneAckedAppRanges(self: *Conn, space: *Space, ack: *const frame.Ack) void {
    var highest_acked_pn: ?u64 = null;
    var max_acked_largest: ?u64 = null;
    for (self.sent_acks[0..self.sent_ack_len]) |entry| {
        if (ackFrameContains(ack, entry.packet_number)) {
            highest_acked_pn = if (highest_acked_pn) |prev|
                @max(prev, entry.packet_number)
            else
                entry.packet_number;
            max_acked_largest = if (max_acked_largest) |prev|
                @max(prev, entry.acked_largest)
            else
                entry.acked_largest;
        }
    }
    const cutoff = highest_acked_pn orelse return;
    space.pruneThrough(cutoff, max_acked_largest.?);

    var write: usize = 0;
    for (self.sent_acks[0..self.sent_ack_len]) |entry| {
        if (entry.packet_number <= cutoff) continue;
        self.sent_acks[write] = entry;
        write += 1;
    }
    self.sent_ack_len = @intCast(write);
}

/// §13.3: a 1-RTT packet was acknowledged, so its STREAM ranges are delivered
/// and any control frame whose newest copy it carried is no longer owed.
fn onPacketAcked(self: *Conn, number: u64) Error!void {
    if (self.app_keys.send_first_pn) |first_pn| {
        if (number >= first_pn) self.app_keys.send_acked = true;
    }
    self.confirmation.onAcked(number);
    self.max_data_latest.onAcked(number);
    self.max_streams_latest.bidi.onAcked(number);
    self.max_streams_latest.uni.onAcked(number);
    if (self.inflight_max_stream_data > 0) {
        var tracked = self.stream_table.pending(.tracked, 0);
        while (tracked.next()) |slot| {
            const entry = streamOf(slot);
            if (entry.max_stream_data.isIn(number)) {
                entry.max_stream_data.onAcked(number);
                self.stream_table.trackMaxStreamData(slot, false);
                self.inflight_max_stream_data -= 1;
                if (self.inflight_max_stream_data == 0) break;
            }
        }
    }

    const record = self.sentRecord(number) orelse return;
    defer self.releaseSentRecord(record);
    for (record.written()) |written| {
        // A closed stream was terminal, so everything on it was delivered.
        const entry = self.stream(written.stream_id) orelse continue;
        if (!entry.canSend()) continue;
        try entry.send.onAck(written.offset, written.length, written.fin);
    }
}

/// §13.3: the 1-RTT packets in `packets` were declared lost, so what they
/// carried is owed again: their STREAM ranges are unsent in their streams, and
/// a HANDSHAKE_DONE, MAX_DATA, MAX_STREAM_DATA, or MAX_STREAMS whose newest
/// copy was in one of them is owed with the current value.
///
/// The machine calls this itself for the losses an acknowledgment declares,
/// inside `feed`. A loss timer is the caller's (`RecoveryDriver.poll`), so the
/// caller hands those packets over here; that is the one call a resend needs
/// from it. Calling twice for the same packets is harmless: the first call
/// consumes the records.
///
/// Nothing is owed again for the other spaces, by design. Their CRYPTO bytes are
/// in `replayCrypto`, an ACK is never retransmitted (§13.3), and PING and
/// PADDING carry no information to repair. A space whose keys are gone owes
/// nothing at all (§17.2.2.1): its records went with the keys.
pub fn onPacketsLost(self: *Conn, id: SpaceId, packets: []const Recovery.SentPacket) void {
    self.pin();
    if (id != .app) return;
    if (self.app == null) return;
    for (packets) |sent| self.onPacketLost(sent.packet_number);
}

fn onPacketLost(self: *Conn, number: u64) void {
    self.confirmation.onLost(number);
    self.max_data_latest.onLost(number);
    self.max_streams_latest.bidi.onLost(number);
    self.max_streams_latest.uni.onLost(number);
    if (self.inflight_max_stream_data > 0) {
        var tracked = self.stream_table.pending(.tracked, 0);
        while (tracked.next()) |slot| {
            const entry = streamOf(slot);
            if (entry.max_stream_data.isIn(number)) {
                entry.max_stream_data.onLost(number);
                self.inflight_max_stream_data -= 1;
                if (self.inflight_max_stream_data == 0) break;
            }
        }
    }

    const record = self.sentRecord(number) orelse return;
    defer self.releaseSentRecord(record);
    for (record.written()) |written| {
        const entry = self.stream(written.stream_id) orelse continue;
        if (!entry.canSend()) continue;
        entry.send.onLost(written.offset, written.length, written.fin);
    }
}

/// The STREAM record of 1-RTT packet `number`, or null when it carried none.
fn sentRecord(self: *Conn, number: u64) ?*SentStreams {
    if (self.sent_stream_count == 0) return null;
    const records = self.loss.sent_streams;
    if (records.len == 0) return null;
    const preferred: usize = @intCast(number % records.len);
    if (records[preferred].len != 0 and records[preferred].packet_number == number) {
        return &records[preferred];
    }
    if (self.sent_stream_overflow == 0) return null;
    for (records, 0..) |*record, index| {
        if (index == preferred) continue;
        if (record.len != 0 and record.packet_number == number) return record;
    }
    return null;
}

/// A free STREAM record, or null when every one holds a packet in flight.
fn freeRecord(self: *Conn, number: u64) ?*SentStreams {
    const records = self.loss.sent_streams;
    if (records.len == 0) return null;
    const preferred: usize = @intCast(number % records.len);
    if (records[preferred].len == 0) return &records[preferred];
    for (records, 0..) |*record, index| {
        if (index == preferred) continue;
        if (record.len == 0) return record;
    }
    return null;
}

fn claimSentRecord(self: *Conn, record: *SentStreams, number: u64, frames: []const Written) void {
    record.* = .{ .packet_number = number, .len = @intCast(frames.len), .frames = undefined };
    @memcpy(record.frames[0..frames.len], frames);
    self.sent_stream_count += 1;
    const index = (@intFromPtr(record) - @intFromPtr(self.loss.sent_streams.ptr)) / @sizeOf(SentStreams);
    const preferred: usize = @intCast(number % self.loss.sent_streams.len);
    if (index != preferred) self.sent_stream_overflow += 1;
}

fn releaseSentRecord(self: *Conn, record: *SentStreams) void {
    const number = record.packet_number;
    record.len = 0;
    assert(self.sent_stream_count > 0);
    self.sent_stream_count -= 1;
    const index = (@intFromPtr(record) - @intFromPtr(self.loss.sent_streams.ptr)) / @sizeOf(SentStreams);
    const preferred: usize = @intCast(number % self.loss.sent_streams.len);
    if (index != preferred) {
        assert(self.sent_stream_overflow > 0);
        self.sent_stream_overflow -= 1;
    }
}

/// §19.3: the wire's ACK Delay is microseconds scaled down by the sender's
/// exponent, and `Recovery` measures nanoseconds. The sender is the peer, so its
/// exponent decodes the field, never ours. Before the peer's parameters arrive
/// the default of §18.2 applies, which is what `PeerParameters` carries.
///
/// Both multiplications saturate: a peer that sends 2^62 microseconds is asking
/// for a delay that never fits, and a saturated delay is one that is never
/// subtracted from the sample (§5.3).
fn ackDelay(self: *const Conn, delay: u64) Duration {
    const exponent = (self.peer orelse PeerParameters.defaults).ack_delay_exponent;
    const factor = @as(u64, 1) << @intCast(exponent);
    const microseconds = delay *| factor;
    return microseconds *| std.time.ns_per_us;
}

/// The options the loss detector is called with, from the caller's configuration
/// and the one thing only the handshake driver knows.
/// The recovery options this connection's spaces are driven with.
///
/// `RecoveryDriver` takes them on every call, and three of the four facts are
/// the machine's to keep: the peer's `max_ack_delay`, whether its address is
/// validated, and whether the TLS driver has confirmed the handshake. A caller
/// that owns the driver asks here instead of reconstructing them.
/// Whether the handshake is confirmed (§4.1.2 of RFC 9001).
///
/// The two roles learn it differently. A server is confirmed when its TLS
/// handshake completes, which is what the driver reports. A client is confirmed
/// when HANDSHAKE_DONE arrives, which no TLS driver can see, so the driver's
/// word does not make it so; a client MAY also count an acknowledged 1-RTT
/// packet, and this does not.
pub fn handshakeConfirmed(self: *const Conn) bool {
    if (self.handshake_done) return true;
    if (self.role == .client) return false;
    if (self.tls) |tls| return tls.confirmed();
    return false;
}

/// RFC 9002 Appendix A.8 `PeerCompletedAddressValidation()`: servers assume
/// clients validate the server's address implicitly; clients learn it from a
/// Handshake or 1-RTT ACK or HANDSHAKE_DONE.
pub fn peerCompletedAddressValidation(self: *const Conn) bool {
    if (self.role == .server) return true;
    return self.peer_completed_address_validation or self.handshake_done;
}

pub fn recoveryOptions(self: *const Conn) Recovery.Options {
    return .{
        .max_ack_delay = self.max_ack_delay,
        // §5.3: `max_ack_delay` bounds a reported delay only once the handshake
        // is confirmed, and §4.1.2 of RFC 9001 is where both roles learn that.
        .handshake_confirmed = self.handshakeConfirmed(),
        .peer_address_validated = self.peerCompletedAddressValidation(),
        .has_handshake_keys = self.handshake != null,
    };
}

/// Account for a packet whose payload parsed: its number and the range it fills.
///
/// Deliberately after `finish`, not inside `open`. An acknowledgment is for a
/// packet the machine processed (§13.2), and a packet whose frames did not parse
/// is not one: if parsing fails the connection is closing and the ACK is
/// worthless, but recording it first would also make a caller that retried the
/// parse believe the number had already been seen.
fn commit(self: *Conn, id: SpaceId, number: u64, ack_eliciting: bool, now: Duration) void {
    const space = self.spaceMaybe(id) orelse {
        // The packet opened in this space and nothing between then and here
        // discards it: a client's Initial keys go on a Handshake send, a
        // server's on a Handshake packet, and both leave this space alone.
        assert(false);
        return;
    };
    const was_owed = space.ackOwed();
    const is_new_largest = space.largest_received == null or number > space.largest_received.?;
    if (is_new_largest) {
        space.largest_received = number;
        if (id == .app) self.app_largest_received_at = now;
    }
    space.record(number);
    if (!ack_eliciting) {
        if (!was_owed) space.acked_through = space.largest_received;
    } else if (!is_new_largest and !was_owed) {
        // An out-of-order ack-eliciting packet below `largest_received` still
        // owes an ACK (§13.2.1).
        space.acked_through = null;
    }
}

/// Give CRYPTO bytes to the driver in order, whatever order they arrived in.
///
/// Without a driver the bytes are consumed and go nowhere, which keeps a
/// driver-less machine usable for packet-level work.
fn feedCrypto(self: *Conn, id: SpaceId, offset: u64, data: []const u8) Error!void {
    const tls = self.tls orelse return;

    const delivery = try self.crypto[@backingInt(id)].onData(offset, data);
    const level: seam.Level = switch (id) {
        .initial => .initial,
        .handshake => .handshake,
        .app => .app,
    };
    if (delivery.first.len != 0) try tls.feed(level, delivery.first);
    if (delivery.second.len != 0) try tls.feed(level, delivery.second);
}

/// A datagram, walked one packet at a time.
///
/// §12.2 shapes this in three ways. Long header packets delimit themselves with
/// their Length field, so the next one starts where this one ended; a short
/// header has no Length field, so it runs to the end of the datagram and must
/// be the last packet in it. And a packet that cannot be processed is dropped
/// rather than fatal, which RFC 9001 §5.5 repeats for one that will not
/// unprotect: an attacker corrupting a datagram cannot kill the connection, so
/// the walk goes on to the next packet.
///
/// Every `next` hands out the frames of one packet in the caller's `plaintext`
/// buffer, which is why the caller pulls rather than receives a list: the frames
/// of two packets cannot share one buffer.
pub const Datagram = struct {
    /// The caller's receive buffer, as it arrived. `next` unprotects in place,
    /// because that is what removing header protection is: an XOR over these
    /// bytes.
    bytes: []u8,
    /// The read position, through the one read walker in this package.
    cursor: Cursor,
    /// Packets that the datagram delimited and that did not open: a bad tag, a
    /// space with no keys yet, or bytes with no readable end. Bounded by the
    /// datagram: the smallest packet is over twenty bytes (§17.2), so a 65527
    /// byte datagram cannot reach the `u16` limit, and `next` asserts it.
    dropped: u16,

    pub fn init(bytes: []u8) Datagram {
        return .{ .bytes = bytes, .cursor = .init(bytes), .dropped = 0 };
    }

    /// The next packet that opened, or null when there is nothing left to
    /// process. The frames are valid until the next call.
    pub fn next(
        self: *Datagram,
        conn: *Conn,
        plaintext: []u8,
        frames: []frame.Frame,
        stream_events: []StreamEvent,
        events: *Recovery.Events,
        now: Duration,
    ) Error!?Opened {
        conn.pin();
        // The same rule as `feed`: a closed connection walks nothing.
        if (conn.state != .open) return error.Closed;

        // §8.1: the first packet of a walk is the first packet of a datagram, so
        // this is where the whole thing is counted, opening or not.
        if (self.cursor.pos == 0) conn.onDatagramReceived(self.bytes.len);

        while (self.cursor.remaining() > 0) {
            const rest = self.bytes[self.cursor.pos..];
            const at = conn.locate(rest) catch {
                // The packet has no readable end, so there is no boundary to
                // find the next one at. The rest of the datagram goes with it.
                assert(self.dropped < math.maxInt(u16));
                assert(self.dropped < math.maxInt(u16));
                self.dropped += 1;
                self.cursor.pos = @intCast(self.bytes.len);
                return null;
            };
            _ = self.cursor.skip(@intCast(at.bytes.len));

            const raw = conn.open(at, plaintext) catch |err| switch (err) {
                // The plaintext buffer is the caller's to size, and running out
                // of it is not the peer's doing: report it, do not drop it.
                error.NoSpace => return err,
                // §17.2 and §17.3.1: a reserved bit in an authenticated header
                // is the peer's own bytes saying something invalid. Dropping it
                // would hide a protocol violation, so the walk stops as it does
                // for a frame that will not parse.
                error.ProtocolViolation, error.KeyUpdate => return err,
                else => {
                    assert(self.dropped < math.maxInt(u16));
                    self.dropped += 1;
                    continue;
                },
            };
            // Once the packet opened, a bad frame is a connection error, not a
            // packet to skip: the peer's own bytes arrived intact and say
            // something invalid (§12.4). The one local-resource exception is
            // `error.TooManyGaps` in 1-RTT space when `RangePool` fills under
            // heavy burst reordering or loss: discard the unbookable packet
            // without acknowledging it so the sender retransmits once earlier
            // gaps close, rather than tearing down a multiplexed connection.
            const result = try conn.finish(raw, frames, stream_events, events, now);
            if (result.unbookable) {
                assert(self.dropped < math.maxInt(u16));
                self.dropped += 1;
                // Skip `commitPacket` so the packet is never ACKed and the
                // sender retransmits the unbookable STREAM frame, while still
                // surfacing any ACK, loss, stream, or control events already
                // applied from other frames in this packet.
                if (result.opened.frames.len == 0 and
                    result.opened.streams.len == 0 and
                    events.ackedPackets().len == 0 and
                    events.lostPackets().len == 0)
                {
                    continue;
                }
                return result.opened;
            }
            try conn.commitPacket(raw.id, raw.packet_number, result.opened.ack_eliciting, now);
            return result.opened;
        }
        return null;
    }
};

/// Install the packet number spaces the driver has reported traffic secrets
/// for, and act on the handshake's confirmation.
///
/// This is not writing a packet. A server whose driver has nothing to say calls
/// this after it has read the handshake's bytes, because that is what makes its
/// application space exist; the alternative was calling `writeHandshake` and
/// getting null back, which made a key installation look like a send.
///
/// It hands the driver this endpoint's transport parameters once (§8.2), builds
/// whichever of Handshake and 1-RTT is missing and reported (§7.1 of RFC 9001),
/// and discards the Handshake keys once the handshake is confirmed (§4.9.2): a
/// server learns that here, from its TLS driver, and a client learns it where a
/// HANDSHAKE_DONE frame lands. A driver that has already reported everything
/// makes it a no-op, so a caller may call it after every packet. Without a
/// driver it does nothing.
pub fn installSpaces(self: *Conn) Error!void {
    self.pin();
    if (self.state != .open) return error.Closed;
    if (self.handshake_done and self.handshake == null and self.spaces_installed.app and
        self.peer != null and self.parameters == .handed) return;
    const tls = self.tls orelse return;

    switch (self.parameters) {
        // §8.2: ours go out in the first message, so the driver takes them
        // before it is asked for one.
        .pending => {
            assert(ownParametersAgree(self));
            try tls.setTransportParameters(self.transport_parameters);
            self.parameters = .handed;
        },
        .handed => {},
    }
    if (self.peer == null) try self.adoptPeer(tls);
    try self.installSecrets(tls);

    // §4.9.2: the Handshake keys go with confirmation, whichever way this
    // endpoint learned it. `installSpaces` runs on the handshake's own call, so
    // a server's completion is noticed here; a client's HANDSHAKE_DONE is
    // noticed where the frame lands.
    if (self.handshakeConfirmed()) {
        self.handshake_done = true;
        self.discardIfPresent(.handshake);
    }
}

/// Adopt the peer's transport parameters the moment the driver has them.
///
/// Null from the driver means they have not arrived (a client before the
/// server's EncryptedExtensions), and the call is a no-op until they do. Once
/// they have, they are decoded, checked against what this endpoint saw on the
/// wire (§7.3), and become the limits every stream is born with. Anything wrong
/// with them is `error.TransportParameter`, whatever the decoder called it:
/// the caller's answer is one close code, TRANSPORT_PARAMETER_ERROR (§20.1).
///
/// §7.4 puts the adoption before the first stream: the limits are read when a
/// stream opens, so the assertions state that nothing opened or sent before them.
fn adoptPeer(self: *Conn, tls: seam.Driver) Error!void {
    assert(self.peer == null);
    const bytes = (try tls.peerTransportParameters()) orelse return;

    // The decoder's role is the endpoint reading: a server refuses the four
    // parameters only a server may send (§18.2).
    const reader: TransportParameters.Role = switch (self.role) {
        .client => .client,
        .server => .server,
    };
    var decoded: TransportParameters = .empty;
    TransportParameters.decode(bytes, reader, &decoded) catch return error.TransportParameter;
    try self.checkIdentity(&decoded);
    try self.checkVersionInformation(&decoded);

    // §7.4: the limits are read at the first stream and the first byte, so
    // nothing may have used the old zeros.
    assert(self.send_window.sent == 0);
    assert(self.opened_local.bidi == 0);
    assert(self.opened_local.uni == 0);
    self.adopt(.fromDecoded(&decoded));
}

/// §7.3: the connection IDs in the peer's parameters must be the ones this
/// endpoint saw in the packets, or an on-path attacker rewrote them.
///
/// Both roles check `initial_source_connection_id`, which must name the peer as
/// this endpoint addresses it. A client also checks the two a server alone
/// sends: `original_destination_connection_id` must be the name the client's
/// first Initial carried, and `retry_source_connection_id` must be the Retry's
/// Source Connection ID when there was a Retry and absent when there was none.
/// A server never receives those two, because the decoder refuses them.
fn checkIdentity(self: *const Conn, decoded: *const TransportParameters) Error!void {
    const initial_source = decoded.initial_source_connection_id orelse
        return error.TransportParameter;
    if (!mem.eql(u8, initial_source, self.destination_connection_id)) {
        return error.TransportParameter;
    }
    if (self.role == .server) return;

    const attempt = self.attempt.?;
    const original = decoded.original_destination_connection_id orelse
        return error.TransportParameter;
    if (!mem.eql(u8, original, attempt.original_destination_connection_id)) {
        return error.TransportParameter;
    }

    // A Retry's Source Connection ID can be zero-length, so "was there one" is
    // the attempt's memory and not the length of the copy.
    const retry_source = decoded.retry_source_connection_id;
    if (!attempt.retried) {
        if (retry_source != null) return error.TransportParameter;
        return;
    }
    const echoed = retry_source orelse return error.TransportParameter;
    if (!mem.eql(u8, echoed, self.retry_source_connection_id)) {
        return error.TransportParameter;
    }
}

/// RFC 9368 §4: the peer's version_information has to describe the connection
/// the two endpoints are on, or the negotiation was not genuine and the
/// connection closes with VERSION_NEGOTIATION_ERROR (§10.2).
///
/// A server checks the client's Chosen Version against the version it parsed the
/// first flight as. A client checks the server's answer against the version in
/// the long header, the list it sent, and — when this attempt followed a Version
/// Negotiation packet — the selection it would have made knowing the server's
/// list. `connection_setup` owns the rules; this is where the machine applies
/// them, because only the machine knows the version in use.
fn checkVersionInformation(self: *const Conn, decoded: *const TransportParameters) Error!void {
    switch (self.role) {
        .server => if (decoded.version_information) |info| {
            // §4: a server MAY complete the handshake without the parameter,
            // because a version 1 client that predates this document cannot
            // send one.
            try setup.VersionNegotiation.serverAccepts(info, self.version);
        },
        .client => {
            try setup.VersionNegotiation.clientAccepts(
                decoded.version_information,
                self.version,
                self.ownVersionInformation(),
                self.version_negotiated,
            );
            if (!self.version_negotiated) return;
            const preference = self.version_preference orelse return;
            // §4: the second ClientHello can list only the fallback. Repeat
            // the original choice, not just the choice for this flight. The
            // §8 exception above synthesizes v1 alone, never the original.
            const server = decoded.version_information orelse return;
            if (server.contains(preference.original)) return error.VersionNegotiation;
        },
    }
}

/// RFC 9368 §3: the version_information this endpoint put in its own transport
/// parameters, read back out of the bytes it sent. Null when it sent none, and
/// null for bytes that do not decode: a peer would have refused those as
/// TRANSPORT_PARAMETER_ERROR, so there is no negotiation to police.
fn ownVersionInformation(self: *const Conn) ?TransportParameters.VersionInformation {
    const reader: TransportParameters.Role = switch (self.role) {
        .client => .server,
        .server => .client,
    };
    var decoded: TransportParameters = .empty;
    TransportParameters.decode(self.transport_parameters, reader, &decoded) catch return null;
    return decoded.version_information;
}

/// Make the peer's parameters the limits this connection works under (§4.1,
/// §4.6, §5.3 of RFC 9002). Called once, before any stream or data.
fn adopt(self: *Conn, peer: PeerParameters) void {
    assert(self.peer == null);
    self.peer = peer;
    self.send_window = .init(peer.max_data);
    self.send_streams = peer.stream_data;
    self.peer_max_streams = peer.max_streams;
    self.max_ack_delay = peer.max_ack_delay;
}

/// Whether the parameters this endpoint hands the driver say what its
/// configuration does: the receive window, the stream counts, and its own
/// connection ID. A peer enforces what the bytes say and this machine enforces
/// what the configuration says, so a mismatch is a connection that closes a
/// legal peer.
///
/// Total, like `streamsValid`: bytes that do not decode do not agree, and no
/// input is an error. The bytes are decoded as the peer would read them, which
/// is the opposite role's reading.
fn ownParametersAgree(self: *const Conn) bool {
    const reader: TransportParameters.Role = switch (self.role) {
        .client => .server,
        .server => .client,
    };
    var decoded: TransportParameters = .empty;
    TransportParameters.decode(self.transport_parameters, reader, &decoded) catch return false;

    // RFC 9287 §3: advertising `grease_quic_bit` and accepting a clear QUIC bit
    // are one obligation, and a machine that does one without the other closes
    // a peer that did nothing wrong.
    if (decoded.grease_quic_bit != self.grease_quic_bit) return false;
    if ((decoded.initial_max_data orelse 0) != self.receive_window.window) return false;
    if ((decoded.initial_max_streams_bidi orelse 0) != self.streams_advertised.bidi) return false;
    if ((decoded.initial_max_streams_uni orelse 0) != self.streams_advertised.uni) return false;
    // RFC 9368 §4: the Chosen Version we advertise is the version we parse the
    // connection as. A mismatch here would close every peer with a wrong answer
    // about a version this endpoint never used.
    if (decoded.version_information) |info| {
        if (info.chosen != self.version) return false;
    }
    const source = decoded.initial_source_connection_id orelse return false;
    return mem.eql(u8, source, self.source_connection_id);
}

/// §3 of RFC 9221: the `max_datagram_frame_size` this endpoint sent, read back
/// out of the parameter bytes it handed the driver.
///
/// The bytes are the record of what went on the wire, so they are what the
/// receive rule is checked against, and they are decoded the way the peer reads
/// them. Re-reading them per arriving DATAGRAM keeps one copy of what was
/// advertised; the walk is bounded and allocates nothing. Bytes that do not
/// decode advertise nothing: a peer would have refused them as
/// TRANSPORT_PARAMETER_ERROR, so there is no connection to police.
fn maxDatagramFrameSize(self: *const Conn) u64 {
    const reader: TransportParameters.Role = switch (self.role) {
        .client => .server,
        .server => .client,
    };
    var decoded: TransportParameters = .empty;
    TransportParameters.decode(self.transport_parameters, reader, &decoded) catch return 0;
    return decoded.maxDatagramFrameSize();
}

/// §14.1 of RFC 9000: the smallest datagram size a server accepts. A datagram
/// that carries an Initial is expanded to this many bytes, because a server
/// that receives a smaller one drops it without a word.
pub const min_initial_datagram: u32 = 1200;

/// The payload length that brings an Initial datagram to `min_initial_datagram`
/// with these frames already written.
///
/// The Length field is a varint, so the header grows when the payload crosses
/// 63, 16383, or 2^30 - 1: the size is found by correction rather than in one
/// step. Grow to the target, then give back whatever a wider field cost, which
/// settles in two passes. A payload that overshoots is legal under §14.1 — the
/// rule is a floor — so a loop that never settles leaves the overshoot alone.
pub fn paddedInitialPayload(self: *Conn, written: u32) Error!u32 {
    const pn_len = self.packet_number_len;
    var payload = written;
    var attempt: u8 = 0;
    while (attempt < 4) : (attempt += 1) {
        const body_len = @as(u32, pn_len) + payload + protection.tag_length;
        const header: packet.LongToWrite = .{
            .kind = .initial,
            .destination_connection_id = self.destination_connection_id,
            .source_connection_id = self.source_connection_id,
            .token = self.token,
            .packet_number_len = pn_len,
            .body_len = body_len,
        };
        const total = packet.longHeaderLen(header) + body_len;
        if (total == min_initial_datagram) return payload;
        if (total > min_initial_datagram) {
            const excess = total - min_initial_datagram;
            if (excess > payload - written) return payload;
            payload -= excess;
            continue;
        }
        payload += min_initial_datagram - total;
    }
    assert(payload <= math.maxInt(u32));
    return payload;
}

/// Write one packet's worth of the handshake bytes this endpoint owes, or null
/// when there are none it may send.
///
/// The machine's half of the TLS seam's sending side: it installs the spaces
/// the driver has reported secrets for (`installSpaces`), takes the next
/// message the driver has, and writes a CRYPTO chunk of it at the level the
/// driver chose. The caller drains until this returns null, one packet per
/// call.
///
/// `frames` is the caller's scratch for the CRYPTO frame and `out` the
/// datagram, because the machine owns no buffer of its own. `max_payload` is
/// the most payload bytes the packet may carry, which is the caller's to
/// decide: its congestion window, its MTU, or §8.1's anti-amplification budget.
/// A chunk the cap cannot hold is not sent, and null is that answer: the bytes
/// stay due and nothing is consumed. Null also means the driver has nothing to
/// send, which is how a caller learns the handshake has no more bytes after the
/// spaces were installed.
///
/// A message is copied into `Config.crypto_sent` whole, when it is taken, and
/// each packet carries the next chunk of it. The cursor advances only after a
/// packet is sealed, so a refusal anywhere leaves the same chunk due, and a
/// message larger than a packet goes out over several without the driver being
/// asked twice (§19.6's offsets are the endpoint's to assign).
///
/// `now` dates the packet: handshake bytes are ack-eliciting and in flight like
/// any other (§6.1 of RFC 9002).
pub fn writeHandshake(
    self: *Conn,
    frames: []u8,
    out: []u8,
    max_payload: u32,
    now: Duration,
) Error!?u32 {
    // Before the driver is asked: a message taken from it cannot be given back.
    try self.installSpaces();
    const tls = self.tls orelse return null;

    // §13.3: a message that was taken and not entirely sent is the next chunk's
    // source. Asking the driver again would interleave two messages' bytes.
    const id = self.pendingCrypto() orelse blk: {
        const message = (try tls.next()) orelse return null;
        const level: SpaceId = switch (message.level) {
            .initial => .initial,
            .handshake => .handshake,
            .app => .app,
        };
        _ = try self.spaceFor(level);

        // The capacity is the caller's, and a message that does not fit is
        // refused by name here, before any of it goes on the wire: the buffer is
        // what a replay and a Retry re-send, so a message kept only in part is a
        // flight nothing could finish. The driver's message is consumed by the
        // `next` above, so this is the caller's CRYPTO_BUFFER_EXCEEDED
        // (§20.1), not a call to retry.
        const sent = &self.crypto_sent[@backingInt(level)];
        if (message.bytes.len > sent.bytes.len - @as(usize, sent.len)) return error.NoSpace;
        assert(message.bytes.len <= math.maxInt(u32));
        @memcpy(sent.bytes[sent.len..][0..message.bytes.len], message.bytes);
        sent.len += @intCast(message.bytes.len);
        break :blk level;
    };

    return self.writeCryptoChunk(id, frames, out, max_payload, now);
}

/// §13.3: the level whose CRYPTO bytes are kept but not all sent. The machine
/// takes one driver message at a time, so at most one level is pending.
fn pendingCrypto(self: *const Conn) ?SpaceId {
    for (std.enums.values(SpaceId)) |id| {
        const sent = self.crypto_sent[@backingInt(id)];
        if (sent.sent < sent.len) return id;
    }
    return null;
}

/// Send one packet's worth of `id`'s pending CRYPTO bytes, from the cursor,
/// and advance it only once the packet is sealed.
fn writeCryptoChunk(
    self: *Conn,
    id: SpaceId,
    frames: []u8,
    out: []u8,
    max_payload: u32,
    now: Duration,
) Error!?u32 {
    const sent = &self.crypto_sent[@backingInt(id)];
    const bytes = sent.bytes[sent.sent..sent.len];
    assert(bytes.len > 0);

    // The frame's own fields count against the cap — its type byte, its offset,
    // and a length varint at its widest, so the length need not be known first.
    // The cap is one of three bounds: the frame is built in frames and sealed
    // into out, which are different buffers, and a caller that passes no cap is
    // bounded by those alone. Taking the narrowest is what keeps a message
    // larger than one datagram chunked instead of refused.
    const overhead: usize = 1 + varint.size(sent.sent) + max_varint_len;
    const packet_room: usize = payloadRoom(self, id, out);
    const room: usize = @min(@as(usize, max_payload), @min(frames.len, packet_room));
    if (overhead >= room) return null;
    const take: usize = @min(bytes.len, room - overhead);

    var writer: Writer = .init(frames);
    try frame.write(&writer, .{ .crypto = .{ .offset = sent.sent, .data = bytes[0..take] } });

    // §14.1: a datagram carrying an Initial reaches 1200 bytes, and a server
    // drops one that does not. PADDING frames are single zero bytes (§19.1), so
    // the expansion is the tail of the caller's scratch buffer, and a scratch
    // too small for it is `error.NoSpace` like any other short buffer. A cap
    // that cannot pay for the floor sends nothing rather than a packet the peer
    // throws away.
    var payload = writer.written();
    if (id == .initial) {
        const padded = try self.paddedInitialPayload(@intCast(payload.len));
        if (padded > max_payload) return null;
        // The floor is a packet, not a payload: a buffer that cannot hold the
        // padded packet after its framing sends nothing, because a short Initial
        // is one the peer drops (§14.1).
        if (padded > packet_room) return null;
        if (padded > payload.len) {
            if (padded > frames.len) return error.NoSpace;
            @memset(frames[payload.len..padded], 0);
            payload = frames[0..padded];
        }
    }

    const total = try self.writeFrames(id, payload, out, .data(now));

    // After the seal: a chunk that never left must not be replayed as though it
    // had, or the peer would see the same offset twice with the bytes after it
    // missing the first time.
    sent.sent += @intCast(take);

    // §17.2.2.1: the client's Initial keys go when its first Handshake packet
    // is sent. The packet is sealed; nothing needs them again.
    if (id == .handshake and self.role == .client) self.discardIfPresent(.initial);

    return total;
}

/// What a loss in `id`'s space needs to be re-sent: the CRYPTO bytes this
/// endpoint has sent there, from offset zero (§13.3).
///
/// The machine does not know which of them were acknowledged — an ACK names
/// packet numbers, and the per-packet records in `Loss.sent_streams` describe
/// STREAM ranges only — so a replay is the whole flight, and the peer discards
/// the parts it already has by offset (§19.6). For a handshake that is cheap,
/// and it is what a rebuilt space after a Retry needs anyway.
///
/// Idempotent on purpose: the answer is what has been sent in the space, so a
/// caller that calls twice gets the same bytes and does not have to remember
/// whether it already replayed. Empty for a space with no keys, so a discarded
/// space never hands back stale handshake bytes.
///
/// A message that is only partly sent is not a replay's business: the cursor is
/// the boundary, so the bytes past it are not returned here and go out through
/// `writeHandshake` instead.
pub fn replayCrypto(self: *const Conn, id: SpaceId) []const u8 {
    const sent = self.crypto_sent[@backingInt(id)];
    return sent.bytes[0..sent.sent];
}

/// Install every space the driver can give secrets for, once each. A driver may
/// report a level on every call; the machine asks only while a space has never
/// been installed.
fn installSecrets(self: *Conn, tls: seam.Driver) Error!void {
    if (self.spaces_installed.handshake and self.spaces_installed.app) return;

    // The suite is asked for only where a secret exists to protect with it, and
    // never defaulted: a machine that picked a suite would protect packets the
    // peer cannot read. Asked before any secret, the driver's answer is a
    // placeholder — a TLS client does not know the suite until ServerHello
    // (RFC 8446 §4.1.3) — so acting on it would refuse a connection over a
    // suite nobody chose. Each level asks for itself, because the application
    // secrets arrive after the handshake and the answer is final by then.
    if (!self.spaces_installed.handshake and self.handshake == null) {
        if (try tls.secrets(.handshake)) |secrets| {
            try self.installSpace(.handshake, secrets, try tls.suite().protectionSuite());
        }
    }
    if (!self.spaces_installed.app and self.app == null) {
        if (try tls.secrets(.app)) |secrets| {
            // RFC 9001 §8.2: never 1-RTT on guessed limits. The peer's
            // parameters are adopted first, and a driver that reports the
            // application secrets without them has skipped the extension.
            if (self.peer == null) return error.TransportParameter;
            try self.installSpace(.app, secrets, try tls.suite().protectionSuite());
        }
    }
}

/// Build a space from the secrets a driver reported, with the suite it
/// negotiated.
fn installSpace(
    self: *Conn,
    id: SpaceId,
    secrets: seam.Secrets,
    suite: protection.Suite,
) Error!void {
    assert(id != .initial);
    const send_secret = if (self.role == .client) secrets.client else secrets.server;
    const recv_secret = if (self.role == .client) secrets.server else secrets.client;
    var send_keys = try protection.deriveSendKeys(send_secret, suite, self.version);
    errdefer send_keys.deinit();
    const recv_keys = try protection.deriveReceiveKeys(recv_secret, suite, self.version);
    const space: Space = .{
        .send_keys = send_keys,
        .receive_keys = recv_keys,
        .recovery = placeRecovery(self.loss, id),
        .next_packet_number = 0,
        .largest_received = null,
        .acked_through = null,
        .ranges = undefined,
        .range_count = 0,
        .last_gap_fill_tx_pn = 0,
    };
    switch (id) {
        // Initial keys are derived from the connection ID in `init`, and a
        // driver never has them (§5.2).
        .initial => unreachable,
        .handshake => {
            if (self.handshake) |*old| old.discard();
            self.handshake = space;
            self.spaces_installed.handshake = true;
        },
        .app => {
            if (self.app) |*old| old.discard();
            if (self.app_keys.prev_receive_keys) |*old_prev| old_prev.deinit();
            self.app = space;
            self.spaces_installed.app = true;
            self.app_keys = AppKeyState.empty;
            @memcpy(self.app_keys.send_secret[0..send_secret.len], send_secret);
            @memcpy(self.app_keys.receive_secret[0..recv_secret.len], recv_secret);
            self.app_keys.has_secrets = true;
        },
    }
}

/// RFC 9287 §3.1: whether this configuration can grease at all.
///
/// A preseeded `Config.peer` is a set of limits a caller handed over before the
/// handshake — the driverless machine's way of describing a peer. It carries no
/// provenance, so it cannot say that the peer advertised `grease_quic_bit` on
/// *this* connection, and clearing the QUIC bit toward it would be a client
/// greasing its first flight without the NEW_TOKEN §3.1 requires. Greasing is
/// therefore refused outright for that configuration rather than made to guess;
/// an embedder that wants it runs a driver and lets the handshake answer.
fn greaseConfigValid(peer: ?PeerParameters, grease_outbound: bool) bool {
    return peer == null or !grease_outbound;
}

/// Whether the stream configuration can honour the limits it advertises.
///
/// Three invariants, all of them the caller's numbers rather than a peer's
/// frames. §4.1: a stream may not advertise a window it cannot hold, so a ring
/// shorter than its limit would turn a legal frame into backpressure. And a
/// limit with no ring behind it describes a stream that claims to receive and
/// cannot. The table needs one slot per stream it may hold, or `open` fails at
/// runtime with a table that was never going to fit.
///
/// The third is identity: no two byte budgets may share storage. Two slots over
/// one ring, or a send buffer that is also the receive ring, is one stream's
/// bytes landing where another's already are, and neither half can detect it.
/// It is the same bug class as two loss tables over one buffer, which
/// `lossTablesValid` refuses for the same reason.
///
/// Kept as a predicate rather than an inline loop so a test can drive every bad
/// shape directly: the assertion at `init` is a programmer-error check, and
/// there is no way to expect a panic in this Zig version.
fn streamsValid(slots: []const StreamTable.Slot, streams: []const Stream) bool {
    if (slots.len != streams.len) return false;
    for (streams, 0..) |*entry, index| {
        if (entry.recv_buffer.len == 0) {
            if (entry.recv_limit_bytes != 0) return false;
        } else {
            if (entry.recv_buffer.len < entry.recv_limit_bytes) return false;
        }

        // A stream's own two halves first, then every slot after this one; the
        // pair before it was compared when it was this one. Comparing a stream
        // with itself would report its send buffer against itself, so the two
        // halves are asked separately.
        if (buffersOverlap(entry.send_buffer, entry.recv_buffer)) return false;
        for (streams[index + 1 ..]) |*other| {
            if (streamsOverlap(entry, other)) return false;
        }
    }
    return true;
}

/// Whether any of two streams' byte budgets share storage.
fn streamsOverlap(a: *const Stream, b: *const Stream) bool {
    if (buffersOverlap(a.send_buffer, b.send_buffer)) return true;
    if (buffersOverlap(a.send_buffer, b.recv_buffer)) return true;
    if (buffersOverlap(a.recv_buffer, b.send_buffer)) return true;
    if (buffersOverlap(a.recv_buffer, b.recv_buffer)) return true;
    return false;
}

/// Whether two caller byte buffers share any storage.
///
/// An empty buffer holds nothing, so it overlaps nothing, whichever address it
/// was sliced from.
fn buffersOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0) return false;
    if (b.len == 0) return false;

    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return a_start < b_start + b.len and b_start < a_start + a.len;
}

/// Whether every space has a sent table to record into.
///
/// `Recovery.space` refuses an empty slice, because a space with no table would
/// report no lost packets and the caller would never learn to resend them. That
/// is a configuration error, so it is asserted once at `init` rather than
/// surfacing as a write that cannot proceed. A predicate, like `streamsValid`,
/// so the shapes can be tested without expecting a panic.
fn lossTablesValid(loss: Loss) bool {
    if (loss.sent_initial.len == 0) return false;
    if (loss.sent_handshake.len == 0) return false;
    if (loss.sent_app.len == 0) return false;
    if (loss.sent_streams.len == 0) return false;

    // Two spaces over one table would overwrite each other's records, and a
    // record holds the packet number its own space uses: a caller that handed
    // the same buffer to, say, Initial and Handshake would see the two space's
    // losses reported as each other's. A buffer per space is the configuration
    // this type asks for, so overlapping ones are refused here.
    if (tablesOverlap(loss.sent_initial, loss.sent_handshake)) return false;
    if (tablesOverlap(loss.sent_initial, loss.sent_app)) return false;
    if (tablesOverlap(loss.sent_handshake, loss.sent_app)) return false;
    return true;
}

/// Build one space's loss state into the caller's storage and point at it.
///
/// Every creation of a `Conn.Space` goes through here, so there is exactly one
/// place that knows where the state lives and no space can hold a copy.
fn placeRecovery(loss: Loss, id: SpaceId) *Recovery.Space {
    const place = &loss.spaces[@backingInt(id)];
    place.* = loss.shared.space(loss.table(id));
    place.space_tag = @backingInt(id);
    if (id == .handshake or id == .app) place.adapt_reordering = true;
    return place;
}

/// Place all three spaces, free every STREAM record, and return the Initial
/// space.
///
/// `init` is the first caller, and it places Handshake and 1-RTT too even
/// though their keys do not exist yet: a `RecoveryDriver` is built over the
/// whole array, and a slot that was never written is an uninitialized read
/// waiting for the first timer query. Keys arriving later replace the loss
/// state where it stands. The records are the same: a stale one would name a
/// packet this connection never sent.
fn placeAllRecovery(loss: Loss) *Recovery.Space {
    for (loss.sent_streams) |*record| record.len = 0;
    var initial: *Recovery.Space = undefined;
    for (std.enums.values(SpaceId)) |id| {
        const placed = placeRecovery(loss, id);
        if (id == .initial) initial = placed;
    }
    return initial;
}

/// Whether two caller tables share any storage.
fn tablesOverlap(a: []const Recovery.SentPacket, b: []const Recovery.SentPacket) bool {
    const size = @sizeOf(Recovery.SentPacket);
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    const a_end = a_start + a.len * size;
    const b_end = b_start + b.len * size;
    return a_start < b_end and b_start < a_end;
}

/// The stream with `id`, or null when it is not open.
pub fn stream(self: *Conn, id: u64) ?*Stream {
    self.pin();
    const slot = self.stream_table.get(id) orelse return null;
    return streamOf(slot);
}

fn streamOf(slot: *StreamTable.Slot) *Stream {
    if (slot.recv) |recv| return @fieldParentPtr("recv", recv);
    return @fieldParentPtr("send", slot.send.?);
}

/// The lowest unused entry index in `streams`, or null when every entry is open.
/// `free_stream_hint` is maintained as a strict lower bound: every entry at an
/// index below it is open, so scanning upward from it always returns the exact
/// lowest free index — matching `Driver.arm(count)`'s lowest-index buffer
/// placement invariant.
fn freeStream(self: *Conn) ?usize {
    for (self.streams[self.free_stream_hint..], self.free_stream_hint..) |*entry, index| {
        if (!entry.isOpen()) return index;
    }
    return null;
}

/// Every entry below `index` was open when `freeStream` returned `index`, and
/// `index` is now open too, so `index + 1` is the new strict lower bound.
fn noteStreamTaken(self: *Conn, index: usize) void {
    self.free_stream_hint = index + 1;
}

/// Open a stream this endpoint initiates (§2.1), with a send half and, for a
/// bidirectional stream, a receive half too.
///
/// The sender's initial limit is the peer's, from
/// `PeerParameters.stream_data`'s `bidi_remote` or `uni` depending on the stream's kind;
/// MAX_STREAM_DATA raises it through `Stream.send.onMaxStreamData`. An id the
/// peer initiates is `error.WrongDirection`: that stream already exists on the
/// receive side, and `joinStream` is how its sending half comes into being.
pub fn openStream(self: *Conn, id: u64) Error!*Stream {
    self.pin();
    if (self.stream_table.get(id) != null) return error.AlreadyOpen;

    const initiator: stream_id.Initiator = switch (self.role) {
        .client => .client,
        .server => .server,
    };
    // §2.1: the two low bits say who opens a stream, and this endpoint may only
    // open its own.
    if (stream_id.initiator(id) != initiator) return error.WrongDirection;

    // §4.6: "An endpoint MUST NOT open more streams than permitted by the
    // current stream limit set by its peer." The count includes closed streams,
    // so it is the ordinal of the id that has to fit, not how many are open.
    const credit = switch (stream_id.direction(id)) {
        .bidi => self.peer_max_streams.bidi,
        .uni => self.peer_max_streams.uni,
    };
    if (stream_id.index(id) >= credit) return error.NoStreamCredit;

    const index = self.freeStream() orelse return error.StreamLimit;
    const entry = &self.streams[index];
    self.noteStreamTaken(index);
    entry.send = SendStream.init(id, entry.send_buffer, self.send_streams.forOpening(id));
    entry.send.attachPool(&self.range_pool);
    entry.halves = .send_only;

    if (stream_id.direction(id) == .bidi) {
        entry.recv = ReceiveStream.init(id, entry.recv_buffer, entry.recv_limit_bytes);
        entry.recv.attachPool(&self.range_pool);
        entry.max_stream_data = .idle;
        entry.halves = .both;
    }
    const slot = try self.stream_table.open(id, &entry.send, if (entry.canRecv()) &entry.recv else null);
    self.stream_table.track(slot, &self.live_consumed, false);
    self.noteOpened(id);
    return entry;
}

/// Record that a locally initiated stream existed, so a frame for it can be told
/// from a frame for a stream that never did.
fn noteOpened(self: *Conn, id: u64) void {
    const ordinal = stream_id.index(id);
    switch (stream_id.direction(id)) {
        .bidi => self.opened_local.bidi = @max(self.opened_local.bidi, ordinal + 1),
        .uni => self.opened_local.uni = @max(self.opened_local.uni, ordinal + 1),
    }
}

/// Whether this endpoint ever opened the locally initiated stream `id`.
///
/// A slot can be freed by `closeStream`, and §3.3 lets a delayed frame for the
/// old stream arrive after that. The high-water mark is what separates "never
/// created", which §19.5 and §19.8 make a connection error, from "created,
/// closed, and forgotten", which is a frame to ignore.
fn everOpened(self: *const Conn, id: u64) bool {
    const ordinal = stream_id.index(id);
    return switch (stream_id.direction(id)) {
        .bidi => ordinal < self.opened_local.bidi,
        .uni => ordinal < self.opened_local.uni,
    };
}

/// Take up the sending half of a stream the peer opened, so this endpoint can
/// answer on the same stream (§2.1).
///
/// Not the same act as `openStream`: nothing is created, the slot the peer's
/// frames already opened is reused, and the limit is the peer's
/// `initial_max_stream_data_bidi_local`, which the machine adopted into
/// `peer.stream_data` rather than being handed again. A one-way stream the
/// peer opened is `error.WrongDirection`, because §2.1 gives its only direction
/// to the peer.
pub fn joinStream(self: *Conn, id: u64) Error!*Stream {
    self.pin();
    const slot = self.stream_table.get(id) orelse return error.NotOpen;
    if (slot.send != null) return error.AlreadyOpen;
    if (stream_id.direction(id) != .bidi) return error.WrongDirection;

    const existing = streamOf(slot);
    assert(existing.halves == .recv_only);
    existing.send = .init(id, existing.send_buffer, self.send_streams.bidi_local);
    existing.send.attachPool(&self.range_pool);
    existing.halves = .both;
    slot.send = &existing.send;
    self.stream_table.track(slot, &self.live_consumed, existing.max_stream_data != .idle);
    return existing;
}

/// The stream for an incoming frame, creating it and every lower-numbered
/// peer stream of the same type that §2.1 says must exist first.
///
/// An absent ID below the high-water mark is a reclaimed stream, so a delayed
/// frame returns null rather than reopening it. Advertised credit and free slots
/// are checked for the whole new range before any stream changes, which also
/// bounds the creation loop by the caller's storage rather than by the wire ID.
fn streamFor(self: *Conn, id: u64) Error!?*Stream {
    if (self.stream_table.get(id)) |slot| return streamOf(slot);
    if (locallyInitiated(self, id)) return error.StreamState;

    const direction = stream_id.direction(id);
    const opened = switch (direction) {
        .bidi => self.opened_peer.bidi,
        .uni => self.opened_peer.uni,
    };
    const ordinal = stream_id.index(id);
    if (ordinal < opened) return null;

    const advertised = switch (direction) {
        .bidi => self.streams_advertised.bidi,
        .uni => self.streams_advertised.uni,
    };
    if (ordinal >= advertised) return error.StreamLimit;
    const needed = ordinal + 1 - opened;
    const free: u64 = @intCast(self.stream_table.capacity() - self.stream_table.count());
    if (needed > free) return error.StreamLimit;

    const kind = stream_id.kind(id);
    var next = opened;
    while (next <= ordinal) : (next += 1) {
        _ = self.openPeerStream(kind.at(next) catch unreachable);
    }
    switch (direction) {
        .bidi => self.opened_peer.bidi = ordinal + 1,
        .uni => self.opened_peer.uni = ordinal + 1,
    }
    return self.stream(id);
}

/// Place one receive-only peer stream. `streamFor` has already proved the ID
/// absent and a slot available, so this step cannot fail after the gap starts.
fn openPeerStream(self: *Conn, id: u64) *Stream {
    const index = self.freeStream() orelse unreachable;
    const entry = &self.streams[index];
    self.noteStreamTaken(index);
    entry.recv = ReceiveStream.init(id, entry.recv_buffer, entry.recv_limit_bytes);
    entry.recv.attachPool(&self.range_pool);
    entry.max_stream_data = .idle;
    entry.halves = .recv_only;
    const slot = self.stream_table.open(id, null, &entry.recv) catch unreachable;
    self.stream_table.track(slot, &self.live_consumed, false);
    return entry;
}

/// The receive half an incoming STREAM, STREAM_DATA_BLOCKED, or RESET_STREAM
/// names. A delayed frame for a reclaimed local or peer stream has no home and
/// is ignored; a locally initiated stream that never existed is a state error.
fn streamForReceive(self: *Conn, id: u64) Error!?*Stream {
    if (sendOnly(self, id)) return error.StreamState;
    if (self.stream(id)) |known| {
        if (!known.canRecv()) return error.StreamState;
        return known;
    }
    if (locallyInitiated(self, id)) {
        if (!everOpened(self, id)) return error.StreamState;
        return null;
    }
    return self.streamFor(id);
}

/// §4.6: free a stream's slot once both halves are finished, so the credit it
/// spent can be offered to the peer again.
///
/// The caller decides this, because it is the only one that knows the
/// application is finished with the stream: the machine can see that every byte
/// arrived and every acknowledgment came back, but not that nobody wants the
/// bytes any more. A stream that is not finished is refused rather than dropped,
/// because freeing its slot early would let the peer's next frame on that stream
/// open it again over the same buffers.
pub fn closeStream(self: *Conn, id: u64) Error!void {
    self.pin();
    const slot = self.stream_table.get(id) orelse return error.NotOpen;
    const index = self.stream_table.indexOf(slot);
    const entry = streamOf(slot);
    if (!streamFinished(entry)) return error.StreamState;

    // Preserve bytes this stream contributed to `receive_window.used` so
    // connection-level `consumedBytes` stays monotonic after the slot is freed.
    if (entry.canRecv()) {
        // A reset can retire unread bytes. Replace the live read offset with
        // the full contribution, not a second copy of the bytes already read.
        assert(entry.recv.read_offset <= entry.recv.highest);
        assert(entry.recv.read_offset <= self.live_consumed);
        self.live_consumed -= entry.recv.read_offset;
        self.closed_consumed += entry.recv.highest;
        entry.recv.releasePool();
    }
    if (entry.max_stream_data == .sent) {
        assert(self.inflight_max_stream_data > 0);
        self.inflight_max_stream_data -= 1;
    }
    entry.max_stream_data = .idle;
    if (entry.canSend()) {
        entry.send.releasePool();
    }

    try self.stream_table.close(id);
    // A non-tail close moved the last slot here. The stream halves stayed
    // put, so their next write or read must now touch the replacement bit.
    if (index < self.stream_table.count()) {
        const moved = &self.stream_table.iterator()[index];
        self.stream_table.track(moved, &self.live_consumed, streamOf(moved).max_stream_data != .idle);
    }
    // The buffers are the caller's and stay; pull the lower bound down so the
    // next `freeStream` still returns the exact lowest unused index.
    const freed = (@intFromPtr(entry) - @intFromPtr(self.streams.ptr)) / @sizeOf(Stream);
    assert(freed < self.streams.len);
    self.free_stream_hint = @min(self.free_stream_hint, freed);
    entry.halves = .unused;
    entry.send = undefined;
    entry.recv = undefined;

    // §4.6: a stream the peer opened spent its credit, and freeing the slot is
    // what lets that credit come back. A stream this endpoint opened frees a slot
    // and grants nothing, because no credit was spent on it.
    const local: stream_id.Initiator = switch (self.role) {
        .client => .client,
        .server => .server,
    };
    if (stream_id.isLocal(id, local)) return;
    switch (stream_id.direction(id)) {
        .bidi => self.streams_allowed.bidi += 1,
        .uni => self.streams_allowed.uni += 1,
    }
}

/// §4.6: let the peer open `count` more streams of `direction`, beyond the
/// credit `closeStream` returns. The raise is owed as MAX_STREAMS from here,
/// and a loss of the packet carrying it makes it owed again (§13.3), exactly as
/// for the credit a closed stream gives back.
///
/// The caller's rule, which the machine cannot check: credit the peer holds is
/// a stream it may open at any moment, and its first frame takes the lowest
/// free slot in `Config.streams` and writes into that slot's buffers. So grant
/// only what free slots with buffers already back.
///
/// A count past what §19.11 lets MAX_STREAMS carry is
/// `error.StreamCountTooLarge`, and nothing is granted.
pub fn allowStreams(self: *Conn, direction: stream_id.Direction, count: u16) Error!void {
    self.pin();
    const allowed = switch (direction) {
        .bidi => &self.streams_allowed.bidi,
        .uni => &self.streams_allowed.uni,
    };
    if (allowed.* + count > max_streams) return error.StreamCountTooLarge;
    allowed.* += count;
}

/// Whether both halves of a stream are in a terminal state (§3.1, §3.2): the
/// send side has nothing left to acknowledge, and the receive side has nothing
/// left to read.
fn streamFinished(entry: *const Stream) bool {
    const send_done = switch (entry.halves) {
        .send_only, .both => switch (entry.send.state) {
            .data_recvd, .reset_recvd => true,
            .ready, .send, .data_sent, .reset_sent => false,
        },
        .unused, .recv_only => true,
    };
    if (!send_done) return false;
    return switch (entry.halves) {
        .recv_only, .both => switch (entry.recv.state) {
            .data_read, .reset_read => true,
            .recv, .size_known, .data_recvd, .reset_recvd => false,
        },
        .unused, .send_only => true,
    };
}

fn onStreamFrame(
    self: *Conn,
    space: SpaceId,
    frame_stream: frame.Stream,
    stream_events: []StreamEvent,
    stream_count: *usize,
    now: Duration,
) Error!void {
    // §12.4: Initial and Handshake packets carry no STREAM frames.
    if (space != .app) return error.WrongFrameSpace;

    const entry = (try self.streamForReceive(frame_stream.id)) orelse return;
    const before = entry.recv.highest;
    // Only Recv can increase the charge. Check both limits before a direct
    // callback, a ring write or a FIN changes any stream state.
    if (entry.recv.state == .recv and (frame_stream.fin or frame_stream.data.len > 0)) {
        const end = math.add(u64, frame_stream.offset, frame_stream.data.len) catch return error.FlowControl;
        if (end > entry.recv.limit) return error.FlowControl;
        if (end -| before > self.receive_window.limit - self.receive_window.used) return error.FlowControl;
    }
    // Direct consumption moves the read point, so event accounting compares
    // unread bytes rather than the contiguous end alone.
    const readable_before = entry.recv.readable();
    const done_before = entry.recv.state == .data_recvd;
    const direct = self.directReceive(entry, frame_stream);
    const offset = frame_stream.offset + @as(u64, @intCast(direct));
    const data = frame_stream.data[direct..];
    switch (try entry.recv.onData(offset, data, frame_stream.fin)) {
        .accepted => {},
        // The ring is smaller than the window this stream advertised. The
        // caller sized both, and the machine cannot honour a limit it cannot
        // hold; §4.1 makes that the caller's number to get right, not a silent
        // truncation here.
        .backpressure => return error.NoSpace,
    }
    // The stream cannot lose credit or spend more than the check above permits.
    assert(entry.recv.highest >= before);
    self.receive_window.onStreamProgress(entry.recv.highest - before) catch unreachable;
    // A reset or an empty FIN can spend credit before the first data arrives.
    if (frame_stream.data.len > 0 and !entry.recv.isTerminal() and entry.recv.state != .reset_recvd) {
        entry.recv.noteDataReceived(now);
        self.receive_window.noteDataReceived(now);
    }

    const news: StreamEvent = .{
        .stream_id = frame_stream.id,
        .readable = entry.recv.readable() > readable_before,
        .finished = entry.recv.state == .data_recvd and !done_before,
        .reset = false,
        .reset_owed = null,
    };
    // A frame that only filled a gap beyond the read point, or repeated bytes,
    // changes no answer the application can see yet.
    if (!news.readable and !news.finished) return;
    try noteStreamEvent(stream_events, stream_count, news);
}

/// Deliver the eligible prefix synchronously. The whole frame's new highest
/// offset is checked before the callback has an externally visible side effect.
fn directReceive(self: *Conn, entry: *Stream, value: frame.Stream) usize {
    const hook = self.direct_recv orelse return 0;
    const ready = switch (self.role) {
        .server => self.handshakeConfirmed(),
        .client => self.app != null and self.peer != null,
    };
    if (!ready or value.fin or value.data.len == 0) return 0;
    const recv = &entry.recv;
    if (recv.state != .recv) return 0;
    if (recv.readable() != 0 or recv.pending_len != 0) return 0;
    if (value.offset != recv.read_offset) return 0;

    const consumed = hook.on_data(hook.ctx, value.id, value.data);
    assert(consumed <= value.data.len);
    if (consumed > 0) recv.advanceInOrderDirect(consumed);
    return consumed;
}

/// §19.4: the peer gave up on the sending half of a stream it opened.
///
/// The receive half ends in Reset Recvd and the application reads the code
/// with `ReceiveStream.readReset`. The final size counts against both limits
/// even if no STREAM frame arrived (§4.5).
fn onResetStream(
    self: *Conn,
    space: SpaceId,
    reset: frame.ResetStream,
    stream_events: []StreamEvent,
    stream_count: *usize,
) Error!void {
    // §12.4: RESET_STREAM belongs to the application space.
    if (space != .app) return error.WrongFrameSpace;

    const entry = (try self.streamForReceive(reset.stream_id)) orelse return;
    const delta = (try entry.recv.resetDelta(reset.final_size)) orelse return;
    // Reserve the credit and event before the reset makes unread bytes
    // inaccessible. Neither counter changes if either reservation fails.
    var window = self.receive_window;
    try window.onStreamProgress(delta);
    try noteStreamEvent(stream_events, stream_count, .{
        .stream_id = reset.stream_id,
        .readable = false,
        .finished = false,
        .reset = true,
        .reset_owed = null,
    });
    entry.recv.onReset(reset.error_code, reset.final_size) catch unreachable;
    self.receive_window = window;
}

/// The stream a §3.2 flow-control frame names, opening or joining it if the
/// frame is allowed to.
///
/// §3.2: MAX_STREAM_DATA and STOP_SENDING both open a bidirectional stream the
/// peer initiated, and either can arrive before any STREAM frame does. A frame
/// for a locally initiated stream that was never created is STREAM_STATE_ERROR;
/// one for a stream this endpoint opened and has since closed is a delayed frame
/// to ignore (§3.3), which `null` is.
fn streamForCredit(self: *Conn, id: u64) Error!?*Stream {
    if (self.stream(id)) |entry| {
        if (entry.canSend()) return entry;
        // §2.1: a bidirectional stream the peer opened is ours to send on too,
        // and joining it is what creates that half.
        const joined = try self.joinStream(id);
        return joined;
    }

    if (locallyInitiated(self, id)) {
        if (!everOpened(self, id)) return error.StreamState;
        return null;
    }

    _ = (try self.streamFor(id)) orelse return null;
    const joined = try self.joinStream(id);
    return joined;
}

/// §19.13: a blocked sender also creates the receive part of its stream.
/// The frame remains caller-visible for flow-control tuning after the machine
/// applies the §2.1 and §3.2 creation rules.
fn onStreamDataBlocked(self: *Conn, space: SpaceId, id: u64) Error!void {
    if (space != .app) return error.WrongFrameSpace;
    _ = try self.streamForReceive(id);
}

/// §19.9: the peer raised the connection-wide allowance.
fn onMaxDataFrame(self: *Conn, space: SpaceId, maximum: u64) Error!void {
    // §12.4: the flow-control frames belong to the application space.
    if (space != .app) return error.WrongFrameSpace;
    self.onMaxData(maximum);
}

/// §19.10: the peer raised a stream's allowance, which is credit to send.
///
/// Same rules as STOP_SENDING about which stream can exist: a receive-only
/// stream is STREAM_STATE_ERROR, a locally initiated one that was never created
/// is too, and a peer-initiated bidirectional stream is opened by the frame.
fn onStreamCredit(
    self: *Conn,
    space: SpaceId,
    id: u64,
    maximum: u64,
) Error!void {
    // §12.4: the flow-control frames belong to the application space.
    if (space != .app) return error.WrongFrameSpace;
    if (receiveOnly(self, id)) return error.StreamState;

    const entry = (try self.streamForCredit(id)) orelse return;
    entry.send.onMaxStreamData(maximum);
}

/// §19.20: the server has confirmed the handshake, and §4.9.2 of RFC 9001 says
/// the Handshake keys go with that.
///
/// Only a client receives this frame. A server that sees one has a peer
/// pretending to be this endpoint, which is PROTOCOL_VIOLATION.
fn onHandshakeDone(self: *Conn, space: SpaceId) Error!void {
    // §12.4: HANDSHAKE_DONE is a 1-RTT frame.
    if (space != .app) return error.WrongFrameSpace;
    if (self.role == .server) return error.ProtocolViolation;

    self.handshake_done = true;
    self.discardIfPresent(.handshake);
}

/// §19.11: the peer raised how many streams this endpoint may open.
///
/// The count is cumulative over the connection's life and includes the streams
/// already closed, so it is a high-water mark and never a concurrent count. A
/// frame that does not raise it is ignored (§4.6); one that permits a stream id
/// §17.1 cannot encode is FRAME_ENCODING_ERROR.
fn onMaxStreams(self: *Conn, space: SpaceId, value: frame.MaxStreams) Error!void {
    // §12.4: MAX_STREAMS belongs to the application space.
    if (space != .app) return error.WrongFrameSpace;
    // §19.11: "This value cannot exceed 2^60", because a stream id is four
    // times the ordinal and has to fit in 62 bits.
    if (value.maximum > max_streams) return error.StreamCountTooLarge;

    switch (value.direction) {
        .bidi => self.peer_max_streams.bidi = @max(self.peer_max_streams.bidi, value.maximum),
        .uni => self.peer_max_streams.uni = @max(self.peer_max_streams.uni, value.maximum),
    }
}

/// §19.14: a STREAMS_BLOCKED frame that names a stream this endpoint may
/// open. The frame is a signal to the application, not a request the machine
/// answers, so an in-range value goes to the caller and an out-of-range one
/// closes the connection (§19.11 and §19.14 share the 2^60 bound).
fn onStreamsBlocked(_: *Conn, space: SpaceId, value: frame.MaxStreams) Error!void {
    // §12.4: STREAMS_BLOCKED belongs to the application space.
    if (space != .app) return error.WrongFrameSpace;
    if (value.maximum > max_streams) return error.StreamCountTooLarge;
}

/// Record that this endpoint has issued a local connection ID with `sequence`
/// via `NEW_CONNECTION_ID` (§5.1.1), allowing the peer to retire it later.
pub fn noteIssuedConnectionId(self: *Conn, sequence: u64) void {
    assert(self.source_connection_id.len > 0);
    if (sequence >= self.issued_cids) self.issued_cids = sequence + 1;
}

/// §19.16: a RETIRE_CONNECTION_ID must name a sequence number this endpoint
/// sent the peer. Any sequence >= `issued_cids` was never issued and is
/// PROTOCOL_VIOLATION.
///
/// An endpoint that provided a zero-length connection ID to its peer cannot
/// have that ID retired at all, which the same section makes a connection
/// error.
fn onRetireConnectionId(self: *Conn, space: SpaceId, sequence: u64) Error!void {
    // §12.4: RETIRE_CONNECTION_ID belongs to the application space.
    if (space != .app) return error.WrongFrameSpace;
    if (self.source_connection_id.len == 0) return error.ProtocolViolation;
    if (sequence >= self.issued_cids) return error.ProtocolViolation;
}

/// §19.7: a client receives NEW_TOKEN to use on a later connection, so it is
/// a caller frame. A client MUST NOT send one, and a server that receives one
/// closes with PROTOCOL_VIOLATION. That is the rule the client role exercises:
/// the server is the one that may put this frame on the wire.
fn onNewToken(self: *Conn, space: SpaceId) Error!void {
    if (self.role == .server) return error.ProtocolViolation;
    // §12.4: NEW_TOKEN is a 1-RTT frame, so a client receiving one anywhere
    // else has the wrong space rather than an expected frame.
    if (space != .app) return error.WrongFrameSpace;
}

/// §3 of RFC 9221: a DATAGRAM frame is welcome only when this endpoint said it
/// would receive one, and only up to the size it named.
///
/// The parameter's default is zero, so "never sent it" and "sent a zero" are
/// one rule: every DATAGRAM frame is at least its type byte, so a limit of zero
/// refuses all of them. The limit counts the whole frame — type byte, Length
/// field, and payload — which is why `size` is the bytes the walk consumed and
/// not `data.len`.
fn onDatagram(self: *const Conn, space: SpaceId, size: u32) Error!void {
    // §5: DATAGRAM frames carry application data and MUST be protected with
    // 0-RTT or 1-RTT keys. This build has no 0-RTT space, so 1-RTT is the only
    // space they belong to.
    if (space != .app) return error.WrongFrameSpace;
    if (size > self.maxDatagramFrameSize()) return error.ProtocolViolation;
}

/// §19.11: the largest MAX_STREAMS count that can describe a stream id. The
/// same bound applies to initial_max_streams_bidi and initial_max_streams_uni,
/// which is why `TransportParameters` holds it.
const max_streams: u64 = TransportParameters.max_stream_count;

/// §19.5: the peer will not read this stream any more.
///
/// The sending half is reset in place (`SendStream.onStopSendingMapped`), and
/// the caller owes the RESET_STREAM that says so. The report carries the peer's
/// code; the stream holds the application's mapped response code for the wire.
fn onStopSending(
    self: *Conn,
    space: SpaceId,
    stop: frame.StopSending,
    stream_events: []StreamEvent,
    stream_count: *usize,
) Error!void {
    // §12.4: STOP_SENDING belongs to the application space.
    if (space != .app) return error.WrongFrameSpace;

    // §19.5: a receive-only stream is one this endpoint can never send on, and
    // a locally initiated stream that was never opened has no sending half to
    // stop. Both are STREAM_STATE_ERROR.
    if (receiveOnly(self, stop.stream_id)) return error.StreamState;

    const entry = (try self.streamForCredit(stop.stream_id)) orelse return;
    const owed = try entry.send.onStopSendingMapped(stop.error_code, self.stop_sending_mapper);
    // One that is already reset or terminal owes nothing and never calls the mapper.
    if (!owed) return;
    try noteStreamEvent(stream_events, stream_count, .{
        .stream_id = stop.stream_id,
        .readable = false,
        .finished = false,
        .reset = false,
        .reset_owed = stop.error_code,
    });
}

/// Whether this endpoint may never receive on `id`: a unidirectional stream it
/// opened itself.
fn sendOnly(self: *const Conn, id: u64) bool {
    if (stream_id.direction(id) != .uni) return false;
    return locallyInitiated(self, id);
}

/// Whether this endpoint may never send on `id`: a unidirectional stream the
/// peer opened.
fn receiveOnly(self: *const Conn, id: u64) bool {
    if (stream_id.direction(id) != .uni) return false;
    return !locallyInitiated(self, id);
}

fn locallyInitiated(self: *const Conn, id: u64) bool {
    const local: stream_id.Initiator = switch (self.role) {
        .client => .client,
        .server => .server,
    };
    return stream_id.initiator(id) == local;
}

/// Record one stream's change in the caller's list.
///
/// One record per stream: a packet may carry several frames for one stream, and
/// the flags are facts about the packet rather than about the frame. A list too
/// small to name a stream the packet changed is `error.NoSpace`, never a
/// silently missing record.
fn noteStreamEvent(events: []StreamEvent, count: *usize, event: StreamEvent) Error!void {
    for (events[0..count.*]) |*existing| {
        if (existing.stream_id != event.stream_id) continue;
        existing.readable = existing.readable or event.readable;
        existing.finished = existing.finished or event.finished;
        existing.reset = existing.reset or event.reset;
        if (event.reset_owed) |code| existing.reset_owed = code;
        return;
    }

    if (count.* == events.len) return error.NoSpace;
    events[count.*] = event;
    count.* += 1;
}

/// One stream's share of a packet: how much of it the caller wants written, in
/// the caller's order.
pub const Offer = struct {
    stream_id: u64,
    /// The most bytes of this stream to put in this packet.
    length: u32,
};

/// One STREAM frame a packed packet carried (§19.8).
pub const Written = struct {
    stream_id: u64,
    /// The wire offset of the first byte, which is the stream's own cursor and
    /// not the caller's offer.
    offset: u64,
    /// How many bytes went. Zero for the frame that carries only the FIN.
    length: u32,
    fin: bool,
};

/// How much of an offer list one packet used.
///
/// The shape is the contract: a caller that has five streams to fill and room
/// for three is told exactly where to resume, so a packet is never wasted on a
/// refusal when part of it would have gone.
pub const Consumed = struct {
    /// Offers the machine is finished with: everything sendable went in. A
    /// stream with nothing to send is finished with too, so it cannot block the
    /// list behind it. The caller resumes at this index.
    taken: u32,
    /// Bytes of `offers[taken]` that went in, when the machine stopped inside
    /// that offer rather than finishing it. Zero when the next offer was not
    /// touched at all, so the caller re-offers it unchanged.
    partial: u32,
};

/// What one packed packet carried, and the number the peer will call it by.
pub const Packet = struct {
    /// How many bytes of `out` are the packet.
    length: u32,
    /// The packet number these frames went out under. The machine keeps the
    /// pairing itself, in `Loss.sent_streams`, and acts on it when the packet
    /// is acknowledged or declared lost; the caller has it for its own books.
    number: u64,
    /// One record per STREAM frame, in wire order, borrowed from the caller's
    /// storage.
    frames: []const Written,
    /// How much of the caller's list this packet used.
    consumed: Consumed,
    /// Payload room this packet was given and did not use, when its offer list
    /// ran out before the room did. Zero when the packet stopped on an offer
    /// that would not fit: it was then full for the list it was given, and the
    /// bytes reserved for that offer's header are not room a caller could use.
    /// A caller reads this to know whether the congestion window it granted
    /// bought everything the application had.
    remaining: u32,
};

/// What a packing call is given.
pub const Packing = struct {
    /// The streams to fill from, in the caller's order. This is scheduling, and
    /// the machine does not do it: which stream deserves the next byte is the
    /// caller's policy, like congestion control. Within one offer, the
    /// stream's lost ranges go before its new bytes (§13.3).
    offers: []const Offer,
    /// The caller's scratch for the encoded frames, as in `writeHandshake`.
    frames: []u8,
    /// Where the packet is sealed.
    out: []u8,
    /// One record per STREAM frame. A packet carries at most this many, and
    /// never more than `stream_frames_per_packet`; an offer with lost runs
    /// waiting takes one frame per run.
    written: []Written,
    /// The payload bytes the caller will allow here: its congestion window, its
    /// MTU decision, or §8.1's anti-amplification budget, none of which the
    /// machine owns. The packet is also bounded by what `out` can carry and by
    /// the peer's connection-wide allowance (§4.1).
    max_payload: u32,
    /// When the packet leaves.
    now: Duration,
};

/// Seal one packet carrying the caller's offers, in order, as STREAM frames.
///
/// The machine packs; it does not schedule. The caller says which streams and
/// how much of each, the machine writes what fits and reports exactly what it
/// consumed, and the caller re-offers from there. Two answers, not one: `null`
/// means nothing fit at all — the window had no room — while a returned packet
/// means the window had room and it was used, even if only part of one offer
/// went in.
///
/// Every refusal is decided before a stream's cursor moves, because a segment
/// that was taken and not written is data the peer will never be sent.
///
/// Retransmission is part of packing, not a second path. A stream whose packet
/// was declared lost has those ranges unsent again, and its offer sends them
/// first, at their own offsets (§13.3); the packet's STREAM ranges are recorded
/// in `Loss.sent_streams` so its own loss or acknowledgment reaches them.
///
/// `Packet.remaining` is the other half of that report: how much of the payload
/// room this packet was given it did not use. The budget comes from the caller's
/// congestion controller, which the machine does not own, so a caller writing
/// several packets asks the controller again and uses `remaining` to learn
/// whether the last packet was worth the window it spent.
pub fn writeStreams(self: *Conn, packing: Packing) Error!?Packet {
    if (self.state != .open) return error.Closed;
    // The packet this writes is a 1-RTT one, and the sent table has to have room
    // for it: §6.1 of RFC 9002 records every packet that asks for an
    // acknowledgment.
    const space = try self.spaceFor(.app);
    if (packing.offers.len == 0) return null;
    assert(packing.written.len > 0);

    // Every offer is checked before any segment is taken, so an error cannot
    // leave one stream's cursor ahead of a packet that never left.
    var first_entry: *Stream = undefined;
    for (packing.offers, 0..) |offer, i| {
        const entry = self.stream(offer.stream_id) orelse return error.NotOpen;
        if (!entry.canSend()) return error.NotOpen;
        if (i == 0) first_entry = entry;
    }

    // Two numbers bound the packet as a whole: the caller's budget and what the
    // output buffer can carry after the header, the packet number, and the tag.
    // The peer's connection-wide credit (§4.1) bounds only new bytes, in
    // `Packer.bound`, because a retransmission spent its credit the first time.
    const out_room = payloadRoom(self, .app, packing.out);
    const raw_room: u32 = @intCast(@min(@as(u64, packing.max_payload), out_room));
    // Align full 1-RTT STREAM payloads to a 16-byte AES-GCM block boundary
    // (dropping 1..15 bytes out of >=512) so neither sender nor receiver pays
    // an extra 10-round AES block + GHASH multiply for a dangling partial block.
    const room: u32 = if (raw_room >= 512) raw_room & ~@as(u32, 15) else raw_room;
    if (room == 0) return null;
    // Both tables before any cursor moves (RFC 9002 A.5 records every packet
    // sent): a packet whose STREAM ranges cannot be recorded is one whose loss
    // could never be repaired.
    if (!space.recovery.hasRoom()) return error.NoSpace;
    const number = space.next_packet_number;
    const record = self.freeRecord(number) orelse return error.NoSpace;
    const header_len = 1 + self.destination_connection_id.len + @as(usize, self.packet_number_len);

    // Zero-copy fast path: when no 1-RTT ACK is owed and the first offer's
    // contiguous segment either fills the packet or is the sole complete offer,
    // seal the STREAM header + direct ring slice via two-slice AEAD without
    // copying the payload into `out`.
    if (!space.ackOwed()) {
        const first_offer = packing.offers[0];
        if (first_entry.send.peekSegment(first_offer.length)) |offered| {
            const credit = self.send_window.available();
            const fixed = streamFrameFixedOverhead(first_offer.stream_id, offered.offset);
            if (room > fixed) {
                const room_cap = streamPayloadCapacity(room - fixed);
                const cap: u64 = if (offered.retransmit)
                    room_cap
                else
                    @min(room_cap, credit);
                const fills_packet = cap > 0 and offered.data.len >= cap and
                    (offered.retransmit or cap == room_cap or packing.offers.len == 1);
                const sole_complete = cap > 0 and packing.offers.len == 1 and
                    offered.data.len > 0 and offered.data.len == first_offer.length;
                if (fills_packet or sole_complete) {
                    const length: u32 = @intCast(@min(@as(u64, offered.data.len), cap));
                    const segment = first_entry.send.nextSegment(length) orelse unreachable;
                    assert(segment.retransmit == offered.retransmit);
                    var hdr_buf: [24]u8 = undefined;
                    var hdr_writer: Writer = .init(&hdr_buf);
                    frame.writeStreamHeader(
                        &hdr_writer,
                        first_offer.stream_id,
                        segment.offset,
                        segment.data.len,
                        segment.fin,
                        true,
                    ) catch unreachable;
                    if (!segment.retransmit) {
                        try self.send_window.onSent(segment.data.len);
                    }
                    const hdr_bytes = hdr_writer.written();
                    const pkt_len = try self.sealAppFrames2(
                        hdr_bytes,
                        segment.data,
                        packing.out,
                        .data(packing.now),
                    );
                    packing.written[0] = .{
                        .stream_id = first_offer.stream_id,
                        .offset = segment.offset,
                        .length = @intCast(segment.data.len),
                        .fin = segment.fin,
                    };
                    const frames = packing.written[0..1];
                    self.claimSentRecord(record, number, frames);
                    const done_offer = segment.data.len == first_offer.length;
                    const stopped = !done_offer or (fills_packet and packing.offers.len > 1);
                    const credit_after = if (segment.retransmit) credit else credit - segment.data.len;
                    const remaining: u32 = if (stopped)
                        0
                    else
                        @intCast(@min(@as(u64, room -| (hdr_bytes.len + segment.data.len)), credit_after));
                    return .{
                        .length = pkt_len,
                        .number = number,
                        .frames = frames,
                        .consumed = .{
                            .taken = if (done_offer) 1 else 0,
                            .partial = if (done_offer) 0 else @intCast(segment.data.len),
                        },
                        .remaining = remaining,
                    };
                }
            }
        }
    }

    const payload_dst = packing.out[header_len..][0..room];
    var packer: Packer = .{
        .writer = .init(payload_dst),
        .room = room,
        .credit = self.send_window.available(),
        .frames_max = @min(stream_frames_per_packet, packing.written.len),
    };
    for (packing.offers, 0..) |offer, i| {
        const entry = if (i == 0) first_entry else (self.stream(offer.stream_id) orelse unreachable);
        try self.packOffer(&packer, entry, offer, packing.written);
        if (packer.stopped) break;
    }

    // Nothing went in: no packet, no packet number, and no stream moved.
    if (packer.count == 0) return null;

    // §13.2: piggyback an owed 1-RTT ACK when it fits beside the STREAM frames,
    // avoiding a standalone ACK packet on request/response traffic.
    const piggybacked_ack = self.appendAppAck(space, &packer.writer, room, packing.now);

    const length = try self.writeFrames(.app, packer.writer.written(), packing.out, .data(packing.now));
    if (piggybacked_ack) {
        space.acked_through = space.largest_received;
        self.recordSentAck(number, space.ranges[0].largest);
    }
    const frames = packing.written[0..packer.count];
    self.claimSentRecord(record, number, frames);
    return .{
        .length = length,
        .number = number,
        .frames = frames,
        .consumed = .{ .taken = packer.taken, .partial = packer.partial },
        // §19.8 frames reserve their widest header before the data is measured,
        // so a packet that stopped on an offer has bytes in hand that no next
        // frame could use. That is a full packet, not room for the caller.
        .remaining = if (packer.stopped)
            0
        else
            @intCast(@min(@as(u64, packer.room -| packer.writer.pos), packer.credit)),
    };
}

/// RFC 9002 §6.2.4: seal one 1-RTT PTO probe carrying unacknowledged in-flight
/// STREAM data from an open send stream (retransmitting across a ring wrap when
/// room allows) without advancing `sent` or consuming connection flow-control
/// credit. Returns `null` when no stream has unacknowledged data or when the
/// sent-stream tracking table has no free slot (caller falls back to PING).
pub fn writeStreamProbe(
    self: *Conn,
    frames: []u8,
    out: []u8,
    max_payload: u32,
    now: Duration,
) Error!?u32 {
    self.pin();
    const space = try self.spaceFor(.app);
    const room: u32 = @intCast(@min(
        @as(u64, max_payload),
        @min(@as(u64, frames.len), payloadRoom(self, .app, out)),
    ));
    if (room == 0) return null;
    if (!space.recovery.hasRoom()) return null;
    const number = space.next_packet_number;
    const record = self.freeRecord(number) orelse return null;

    var writer: Writer = .init(frames);
    var written: [2]Written = undefined;
    var count: usize = 0;

    for (self.stream_table.iterator()) |slot| {
        const send = slot.send orelse continue;
        var cursor = send.acked;
        while (count < written.len) {
            const probe_peek = send.peekUnackedFrom(cursor, room) orelse break;
            const overhead = streamFrameOverhead(slot.id, probe_peek.offset);
            if (room <= writer.pos + overhead) break;
            const capacity: u32 = @intCast(room - writer.pos - overhead);
            const seg = send.peekUnackedFrom(cursor, capacity) orelse break;
            if (seg.data.len == 0 and !seg.fin) break;
            frame.write(&writer, .{ .stream = .{
                .id = slot.id,
                .offset = seg.offset,
                .data = seg.data,
                .fin = seg.fin,
                .length_present = true,
            } }) catch unreachable;
            written[count] = .{
                .stream_id = slot.id,
                .offset = seg.offset,
                .length = @intCast(seg.data.len),
                .fin = seg.fin,
            };
            count += 1;
            if (seg.fin or seg.data.len == 0) break;
            cursor = seg.offset + seg.data.len;
            // Pack a second slice only if the first did not fill its share:
            // it stopped at a ring wrap, a pending ACK gap, or the sent end.
            if (seg.data.len == capacity) break;
        }
        if (count > 0) break;
    }

    if (count == 0) return null;

    const piggybacked_ack = self.appendAppAck(space, &writer, room, now);
    const length = try self.writeFrames(.app, writer.written(), out, .data(now));
    if (piggybacked_ack) {
        space.acked_through = space.largest_received;
        self.recordSentAck(number, space.ranges[0].largest);
    }
    self.claimSentRecord(record, number, written[0..count]);
    return length;
}

/// One packing call in progress: the frames written so far, and how far into
/// the caller's list it got.
const Packer = struct {
    writer: Writer,
    /// The payload room the budget and the output buffer allow.
    room: u32,
    /// §4.1: the peer's connection-wide credit when the packet started.
    credit: u64,
    /// The fewer of `stream_frames_per_packet` and the caller's `written`.
    frames_max: usize,
    /// Retransmitted bytes in this packet, which spend no credit.
    resent: u64 = 0,
    count: usize = 0,
    taken: u32 = 0,
    partial: u32 = 0,
    /// The packet stopped inside the list, at `offers[taken]`.
    stopped: bool = false,

    fn stop(self: *Packer, given: u32) void {
        self.stopped = true;
        self.partial = given;
    }
};

/// Pack as much of one offer as fits: its lost runs first, then new bytes
/// (§13.3), as one STREAM frame each, up to `offer.length` bytes in all.
fn packOffer(self: *Conn, packer: *Packer, entry: *Stream, offer: Offer, written: []Written) Error!void {
    var given: u32 = 0;
    while (given < offer.length) {
        // Nothing sendable is finished with too, so an idle stream cannot hold
        // up the list behind it.
        const offered = entry.send.peekSegment(offer.length - given) orelse break;
        if (packer.count == packer.frames_max) return packer.stop(given);

        const fixed = streamFrameFixedOverhead(offer.stream_id, offered.offset);
        if (packer.room <= packer.writer.pos + fixed) return packer.stop(given);
        const room_rem = packer.room - packer.writer.pos - fixed;
        const room_cap = streamPayloadCapacity(room_rem);

        // RFC 9000 §4.1: connection flow control applies only to new stream
        // payload bytes, never to frame headers, zero-length FINs, or
        // retransmissions. A credit-blocked new-data offer breaks instead of
        // stopping the whole packet so retransmissions and FINs behind it pack.
        if (offered.data.len == 0 and offered.fin) {
            if (room_rem < 1) return packer.stop(given);
        } else if (!offered.retransmit and packer.credit == 0) {
            break;
        } else if (room_cap == 0) {
            return packer.stop(given);
        }

        const max_data: u64 = if (offered.retransmit)
            room_cap
        else
            @min(room_cap, packer.credit);
        const length: u32 = @intCast(@min(@as(u64, offered.data.len), max_data));

        // §19.8: FIN rides only the frame that reaches the final size, which is
        // why trimming an offer can drop the flag and `nextSegment` decides.
        const segment = entry.send.nextSegment(length) orelse unreachable;
        assert(segment.retransmit == offered.retransmit);
        frame.write(&packer.writer, .{ .stream = .{
            .id = offer.stream_id,
            .offset = segment.offset,
            .data = segment.data,
            .fin = segment.fin,
            .length_present = true,
        } }) catch unreachable;
        if (segment.retransmit) {
            packer.resent += segment.data.len;
        } else if (segment.data.len > 0) {
            assert(segment.data.len <= packer.credit);
            packer.credit -= segment.data.len;
            try self.send_window.onSent(segment.data.len);
        }

        written[packer.count] = .{
            .stream_id = offer.stream_id,
            .offset = segment.offset,
            .length = @intCast(segment.data.len),
            .fin = segment.fin,
        };
        packer.count += 1;
        given += @intCast(segment.data.len);
        if (segment.data.len == 0) break;
        if (segment.data.len != offered.data.len) {
            if (!segment.retransmit and packer.credit == 0) break;
            return packer.stop(given);
        }
    }
    packer.taken += 1;
}

/// STREAM frame header bytes before the Length varint: type byte, stream ID,
/// and offset (omitted when zero per RFC 9000 §19.8).
fn streamFrameFixedOverhead(stream_id_value: u64, offset: u64) u32 {
    const off_len: usize = if (offset == 0) 0 else varint.size(@intCast(offset));
    return @intCast(1 + varint.size(@intCast(stream_id_value)) + off_len);
}

/// Largest STREAM payload length `L` such that `varint.size(L) + L <= rem`.
fn streamPayloadCapacity(rem: u64) u64 {
    if (rem >= 16384 + 4) return rem - 4;
    if (rem >= 64 + 2) return @min(rem - 2, 16383);
    if (rem >= 1) return @min(rem - 1, 63);
    return 0;
}

/// The most a STREAM frame for `id` at `offset` costs before its data: the type
/// byte, the stream ID, the offset, and a length varint at its widest (§19.8).
fn streamFrameOverhead(stream_id_value: u64, offset: u64) u32 {
    const size = 1 + varint.size(@intCast(stream_id_value)) +
        varint.size(@intCast(offset)) + max_varint_len;
    return @intCast(size);
}

/// The largest body a four-byte Length field can count (§16): the widest such
/// field a packet whose payload fits a buffer can need, so `payloadRoom` never
/// undercuts the packet `sealFrames` builds.
const max_four_byte_body: u32 = (1 << 30) - 1;

/// How many payload bytes a packet in `id`'s space can carry in `out`: the buffer,
/// less the header, the packet number, and the tag.
///
/// A caller with no §8.1 budget is bounded by this and nothing else, so this is
/// also what makes a message larger than one datagram go out in chunks rather
/// than into a buffer it cannot fit.
pub fn payloadRoom(self: *const Conn, id: SpaceId, out: []u8) u32 {
    const overhead: usize = switch (id) {
        .initial, .handshake => @as(usize, packet.longHeaderLen(.{
            .kind = if (id == .initial) .initial else .handshake,
            .destination_connection_id = self.destination_connection_id,
            .source_connection_id = self.source_connection_id,
            // §17.2.2: only an Initial carries one.
            .token = if (id == .initial) self.token else "",
            .packet_number_len = self.packet_number_len,
            .body_len = max_four_byte_body,
        })) + @as(usize, self.packet_number_len) + protection.tag_length,
        // §17.3.1: the first byte, the destination connection ID, the number,
        // and the tag.
        .app => 1 + self.destination_connection_id.len +
            @as(usize, self.packet_number_len) + protection.tag_length,
    };
    if (out.len <= overhead) return 0;
    return @intCast(@min(out.len - overhead, math.maxInt(u32)));
}

/// §4.2: apply a MAX_DATA the peer sent, raising the connection-wide allowance.
pub fn onMaxData(self: *Conn, limit: u64) void {
    self.pin();
    self.send_window.onMaxData(limit);
}

/// Whether any flow-control frame (MAX_DATA, MAX_STREAM_DATA, or MAX_STREAMS)
/// is currently owed.
pub fn hasFlowControlOwed(self: *Conn) bool {
    if (self.state != .open) return false;
    if (self.max_data_latest == .lost) return true;
    var pending = self.stream_table.pending(.flow, 0);
    while (pending.next()) |slot| {
        if (maxStreamDataOwed(streamOf(slot)) != null) return true;
    }
    if (self.receive_window.nextLimit(self.consumedBytes()) != null) return true;
    if (self.maxStreamsOwed(.bidi) != null) return true;
    if (self.maxStreamsOwed(.uni) != null) return true;
    return false;
}

/// §4.2: the MAX_DATA, every MAX_STREAM_DATA, and the MAX_STREAMS that are due,
/// in that order, written into `out` and returned as a prefix of it.
///
/// Two things make one due. Reading a receive ring is the caller's act, so
/// consumption is what opens a window, and this is where the machine notices
/// it. And §13.3: when the packet carrying the newest copy of one of these
/// frames is declared lost, it is due again with the current value, because a
/// limit the peer never heard is credit it does not have.
///
/// No limit moves here: a frame that never leaves is a window the peer does not
/// have, so `writeFlowControl` records the raises once the packet is sealed.
/// Until then the same frames come back, which is what makes a caller that ran
/// out of packet room simply try again. The autotune target is chosen from
/// `now` and the smoothed RTT, and becomes the window only when the sealed
/// frame is committed.
pub fn flowControlOwed(self: *Conn, out: []frame.Frame, now: Duration) []frame.Frame {
    self.pin();
    if (out.len == 0) return out[0..0];
    const rtt = self.loss.shared.rtt.smoothed;

    // Reserve index 0 for MAX_DATA. Even a stream beyond the output limit
    // can raise the floor for the connection window.
    const consumed = self.consumedBytes();
    var stream_count: usize = 0;
    var min_conn_window: u64 = 0;
    const reserve_data = out.len > 1;
    const stream_start: usize = if (reserve_data) 1 else 0;
    var pending = self.stream_table.pending(.flow, 0);
    while (pending.next()) |slot| {
        const entry = streamOf(slot);
        const limit = maxStreamDataOwedTuned(entry, now, rtt) orelse continue;
        const next_win = @min(limit - entry.recv.read_offset, entry.recv.max_window);
        if (next_win > entry.recv.window_size) {
            min_conn_window = @max(min_conn_window, next_win + next_win / 2);
        }
        if (stream_start + stream_count < out.len) {
            out[stream_start + stream_count] = .{
                .max_stream_data = .{ .stream_id = entry.recv.id, .maximum = limit },
            };
            stream_count += 1;
        }
    }

    const data_limit = self.maxDataOwedTunedFor(consumed, now, rtt, min_conn_window);
    var count: usize = 0;
    if (data_limit) |limit| {
        out[0] = .{ .max_data = limit };
        count = 1 + if (reserve_data) stream_count else 0;
    } else if (stream_count > 0) {
        if (reserve_data) {
            @memmove(out[0..stream_count], out[1 .. 1 + stream_count]);
        }
        count = stream_count;
    }

    // §4.6: freed streams are credit the peer may have again. The two
    // directions are separate counters, so one frame per direction at most.
    for ([_]frame.Direction{ .bidi, .uni }) |direction| {
        const maximum = self.maxStreamsOwed(direction) orelse continue;
        if (count == out.len) return out[0..count];
        out[count] = .{ .max_streams = .{ .direction = direction, .maximum = maximum } };
        count += 1;
    }
    return out[0..count];
}

/// The same with the RTT autotune applied at `now`. A lost frame is repeated
/// with the current limit and does not move the autotune clock.
fn maxDataOwedTunedFor(
    self: *const Conn,
    consumed: u64,
    now: Duration,
    rtt: Duration,
    min_window: u64,
) ?u64 {
    if (self.receive_window.nextLimitTunedWithFloor(consumed, now, rtt, min_window)) |limit| {
        return limit;
    }
    if (self.max_data_latest == .lost) return self.receive_window.limit;
    return null;
}

/// The same for one stream's MAX_STREAM_DATA. A lost one is said again only
/// while the peer can still use it: §13.3 stops at Size Known, and so does
/// `nextMaxStreamData`.
fn maxStreamDataOwed(entry: *const Stream) ?u64 {
    assert(entry.canRecv());
    if (entry.recv.nextMaxStreamData()) |limit| return limit;
    if (entry.max_stream_data == .lost and entry.recv.state == .recv) return entry.recv.limit;
    return null;
}

fn maxStreamDataOwedTuned(entry: *const Stream, now: Duration, rtt: Duration) ?u64 {
    assert(entry.canRecv());
    if (entry.recv.nextMaxStreamDataTuned(now, rtt)) |limit| return limit;
    if (entry.max_stream_data == .lost and entry.recv.state == .recv) return entry.recv.limit;
    return null;
}

/// The same for MAX_STREAMS in one direction: what freed slots allow, or what
/// was last advertised, again, when that frame was lost.
fn maxStreamsOwed(self: *const Conn, direction: frame.Direction) ?u64 {
    const allowed, const advertised, const latest = switch (direction) {
        .bidi => .{ self.streams_allowed.bidi, self.streams_advertised.bidi, self.max_streams_latest.bidi },
        .uni => .{ self.streams_allowed.uni, self.streams_advertised.uni, self.max_streams_latest.uni },
    };
    if (allowed > advertised) return allowed;
    if (latest == .lost) return advertised;
    return null;
}

/// Seal one 1-RTT packet carrying every flow-control frame `flowControlOwed`
/// reports, or null when none is.
///
/// `control` is the caller's list storage for those frames (one MAX_DATA, one
/// MAX_STREAM_DATA per stream, two MAX_STREAMS covers everything), `frames` its
/// scratch for their encoding, and `out` the datagram. Only once the packet is
/// sealed do the limits rise (§4.2), and the packet number is kept against each
/// frame, so a loss of this packet makes them owed again (§13.3).
///
/// `max_payload` is the most payload bytes the packet may carry, and the frames
/// go together: a cap that cannot hold them all sends none, and every one stays
/// owed, because raising half of a window is a limit the peer cannot use.
pub fn writeFlowControl(
    self: *Conn,
    control: []frame.Frame,
    frames: []u8,
    out: []u8,
    max_payload: u32,
    now: Duration,
) Error!?u32 {
    if (self.state != .open) return error.Closed;
    const space = try self.spaceFor(.app);
    const owed = self.flowControlOwed(control, now);
    if (owed.len == 0) return null;

    var writer: Writer = .init(frames);
    for (owed) |value| try frame.write(&writer, value);
    // A cap that cannot hold every owed frame sends none of them: the limits
    // rise only after the seal, so the whole set stays owed and the next call
    // offers it again.
    if (writer.written().len > max_payload) return null;
    const room: u32 = @intCast(@min(
        @as(u64, max_payload),
        @min(@as(u64, frames.len), payloadRoom(self, .app, out)),
    ));
    const piggybacked_ack = self.appendAppAck(space, &writer, room, now);
    const number = space.next_packet_number;
    const length = try self.writeFrames(.app, writer.written(), out, .data(now));
    if (piggybacked_ack) {
        space.acked_through = space.largest_received;
        self.recordSentAck(number, space.ranges[0].largest);
    }
    self.onFlowControlSent(number, owed, now);
    return length;
}

/// §4.2: `frames` went out in 1-RTT packet `number`, so their limits apply and
/// the packet is the newest copy of each (§13.3). A limit only ever rises here,
/// the same rule a receiver applies to a MAX frame it reads.
fn onFlowControlSent(self: *Conn, number: u64, frames: []const frame.Frame, now: Duration) void {
    const consumed = self.consumedBytes();
    const rtt = self.loss.shared.rtt.smoothed;
    for (frames) |value| {
        switch (value) {
            .max_data => |limit| {
                self.receive_window.commitLimit(limit, consumed, now);
                self.max_data_latest.onSent(number);
            },
            .max_stream_data => |data| {
                const slot = self.stream_table.get(data.stream_id) orelse continue;
                const entry = streamOf(slot);
                const before = entry.recv.window_size;
                const prev_update = entry.recv.last_update;
                entry.recv.commitMaxStreamData(data.maximum, now);
                if (entry.recv.window_size >= entry.recv.max_window and
                    FlowControl.tuned(
                        before,
                        entry.recv.max_window *| 2,
                        prev_update,
                        now,
                        rtt,
                    ) > entry.recv.max_window)
                {
                    entry.recv.window_capped = true;
                }
                if (entry.recv.window_size > before) {
                    self.receive_window.ensureWindowLowerBound(
                        entry.recv.window_size + entry.recv.window_size / 2,
                    );
                }
                if (entry.max_stream_data != .sent) {
                    self.inflight_max_stream_data += 1;
                }
                entry.max_stream_data.onSent(number);
                self.stream_table.trackMaxStreamData(slot, true);
            },
            // The same rule as MAX_DATA: a limit only ever rises, so a repeated
            // or reordered frame cannot walk the credit back.
            .max_streams => |limits| switch (limits.direction) {
                .bidi => {
                    self.streams_advertised.bidi = @max(self.streams_advertised.bidi, limits.maximum);
                    self.max_streams_latest.bidi.onSent(number);
                },
                .uni => {
                    self.streams_advertised.uni = @max(self.streams_advertised.uni, limits.maximum);
                    self.max_streams_latest.uni.onSent(number);
                },
            },
            else => unreachable,
        }
    }
}

/// RFC 9368 §2.1: what a client does with a Version Negotiation packet.
///
/// The packet is not part of a connection — a server sends it before it has one
/// — so it never reaches `feed`. The caller parses it and asks; the machine
/// remembers whether the server has said anything else first, which is the rule
/// that makes the answer `.ignore`.
///
/// `.negotiate` names the version of a new attempt, not a switch inside this
/// one: this is §2.1's incompatible negotiation, which §2.4 treats as two
/// connections, and `Conn` speaks one version. A compatible switch (§2.3) is
/// not implemented. A caller that takes it builds a fresh `Conn` with that
/// `Config.version` and `Config.version_negotiated` set. Both connections
/// use the same `Config.version_preference` for the downgrade check (§4).
pub fn onVersionNegotiation(
    self: *Conn,
    response: *const packet.VersionNegotiation,
) Error!setup.VersionNegotiation.Action {
    self.pin();
    const attempt = if (self.attempt) |*attempt| attempt else return error.WrongRole;

    // RFC 9368 §§2.1 and 4: both echoed IDs must match. A second
    // attempt ignores even a correctly addressed negotiation packet.
    if (self.version_negotiated) return .ignore;
    if (!mem.eql(u8, response.destination_connection_id, self.source_connection_id)) return .ignore;
    if (!mem.eql(u8, response.source_connection_id, attempt.original_destination_connection_id)) return .ignore;
    if (self.version_preference) |policy| {
        return attempt.onVersionNegotiation(response, self.version, &.{ policy.original, policy.fallback });
    }

    // Without a separate policy, preserve the caller's advertised order.
    if (self.ownVersionInformation()) |offered| {
        var supported: [max_offered_versions]packet.Version = undefined;
        const count = @min(offered.count(), @as(u32, supported.len));
        var index: u32 = 0;
        while (index < count) : (index += 1) {
            supported[index] = offered.at(index);
        }
        return attempt.onVersionNegotiation(response, self.version, supported[0..count]);
    }
    const only = [_]packet.Version{self.version};
    return attempt.onVersionNegotiation(response, self.version, &only);
}

/// The most versions one connection's version_information can list before the
/// search above stops reading: 32 four-byte entries.
pub const max_offered_versions = 32;

/// §17.2.5.2: what a client does with a Retry packet.
///
/// `retry` is the parsed packet and `raw` the bytes it came from, because the
/// integrity tag covers the bytes (§5.8 of RFC 9001). `.ignored` means the Retry
/// arrived after the server had already spoken, or after a 1-RTT packet, or is a
/// second one; `.accepted` means the connection has been rekeyed and its
/// handshake bytes are waiting in `replayCrypto(.initial)`.
///
/// The rekey does not go through `Conn.discard`: that forgets the level's CRYPTO
/// bytes, and the ClientHello this Retry exists to re-send lives in exactly that
/// buffer.
pub fn onRetry(self: *Conn, retry: *const packet.Retry, raw: []const u8) Error!setup.Client.Outcome {
    self.pin();
    const attempt = if (self.attempt) |*attempt| attempt else return error.WrongRole;

    // RFC 9369 §4.1: "The client ignores Retry packets using other versions."
    // The tag is computed under the Retry's version, so a Retry of another
    // version is one this connection cannot even authenticate.
    if (retry.version != self.version) return .ignored;

    // §17.2.5.2: a Retry that does not name this endpoint's own connection ID is
    // discarded. Checked before the integrity tag, like the state checks in
    // `Client.onRetry`, because it costs nothing and settles the question.
    if (!mem.eql(u8, retry.destination_connection_id, self.source_connection_id)) return .ignored;

    // §17.2.5.1: "A client MUST discard a Retry packet that contains a Source
    // Connection ID field that is identical to the Destination Connection ID
    // field of its Initial packet." That is the one value a server is forbidden
    // to choose, so a Retry carrying it did not come from the server this
    // endpoint is talking to.
    if (mem.eql(u8, retry.source_connection_id, attempt.original_destination_connection_id)) {
        return .ignored;
    }

    // §17.2.5: a Retry header's fixed bit is set. RFC 9287 §3.1 lets a server
    // clear it only toward a client that advertised `grease_quic_bit`, and this
    // path never reaches `locate`, so the judgment is here. `.ignored` rather
    // than an error: a packet this endpoint must discard is not a connection
    // error, and that is this function's vocabulary for one.
    if (!self.grease_quic_bit and raw.len > 0 and raw[0] & 0x40 == 0) return .ignored;

    // The connection ID and token point into the datagram, which the caller will
    // reuse. Refused before anything is adopted, so a configuration too small for
    // them cannot half-accept a Retry.
    const adopted = retry.source_connection_id.len + retry.token.len;
    if (adopted > self.retry_storage.len) return error.NoSpace;

    const outcome = try attempt.onRetry(retry, raw);
    if (outcome == .ignored) return outcome;

    // §17.2.5.3: the client copies the Retry's Source Connection ID into the
    // Destination it uses from then on, and the token into every Initial it
    // sends. Both are copied out of the datagram first, because nothing here may
    // keep a pointer into it.
    const connection_id = retry.source_connection_id;
    @memcpy(self.retry_storage[0..connection_id.len], connection_id);
    @memcpy(self.retry_storage[connection_id.len..][0..retry.token.len], retry.token);
    self.destination_connection_id = self.retry_storage[0..connection_id.len];
    self.retry_source_connection_id = self.destination_connection_id;
    self.token = self.retry_storage[connection_id.len..][0..retry.token.len];

    self.rekeyInitial(self.destination_connection_id);
    return outcome;
}

/// RFC 9001 §5.2 with §17.2.5.3: the Initial keys come from the Destination
/// Connection ID, so a Retry means new keys, and the packet number does not
/// restart.
fn rekeyInitial(self: *Conn, destination_connection_id: []const u8) void {
    const secrets = protection.initialSecrets(self.version, destination_connection_id);
    const suite = protection.Suite.aes_128_gcm;
    const send_secret = if (self.role == .client) &secrets.client else &secrets.server;
    const recv_secret = if (self.role == .client) &secrets.server else &secrets.client;
    const send_keys = protection.deriveSendKeys(send_secret, suite, self.version) catch unreachable;
    const recv_keys = protection.deriveReceiveKeys(recv_secret, suite, self.version) catch unreachable;

    // §17.2.5.2 lets a client accept a Retry only before anything arrived from
    // the server, and its Initial keys only go once it has sent a Handshake
    // packet, which needs that flight first. So the space is always here, and the
    // assert says so rather than letting a rejected Retry resurrect dead keys.
    assert(self.initial != null);

    // §17.2.5.3: "A client MUST NOT reset the packet number for any packet
    // number space after processing a Retry packet." The counter is the one
    // thing the old space keeps.
    const next_packet_number = self.initial.?.next_packet_number;
    self.initial.?.discard();

    // A live space over the caller's table again: the packets sent under the old
    // keys were never seen by the server, so they are dropped rather than
    // declared lost, and a fresh `Recovery.Space` says exactly that. The RTT
    // estimate is the path's and is not touched (RFC 9002 A.2). The received
    // ranges are empty because a Retry is only accepted before anything arrived
    // (§17.2.5.2).
    self.initial = .{
        .send_keys = send_keys,
        .receive_keys = recv_keys,
        .recovery = placeRecovery(self.loss, .initial),
        .next_packet_number = next_packet_number,
        .largest_received = null,
        .acked_through = null,
        .ranges = undefined,
        .range_count = 0,
        .last_gap_fill_tx_pn = 0,
    };
}

/// §6.2.1 of RFC 9002: the peer has validated this endpoint's address, so an
/// acknowledgment may reset the PTO backoff again.
///
/// Only the caller can see this happen: it is the handshake, or a token the
/// caller's own anti-amplification policy accepts, and this machine owns
/// neither.
pub fn onPeerAddressValidated(self: *Conn) void {
    self.pin();
    self.peer_address_validated = true;
}

/// §8.1: how many more bytes this endpoint may send before the peer's address is
/// validated, or null when the limit does not apply.
///
/// It does not apply to a client: §21.1.1.1 exempts a client establishing a
/// connection, and a client's first Initial is what starts the exchange. It
/// stops applying to a server once the peer has proved it can receive.
///
/// The machine reports this rather than refusing a packet, because a refusal
/// would land after the caller had already taken a driver message or advanced a
/// stream cursor, and neither can be given back. Enforcing "when may I send" is
/// the caller's job here for the same reason congestion control is: the caller
/// owns the socket and the clock.
pub fn amplificationBudget(self: *const Conn) ?u64 {
    if (self.role == .client) return null;
    if (self.peer_address_validated) return null;
    const allowed = self.bytes_received *| 3;
    return allowed -| self.bytes_sent;
}

/// §8.1: one datagram arrived, so the budget grows by its whole length.
///
/// "Servers MUST count all of the payload bytes received in datagrams that are
/// uniquely attributed to a single connection. This includes datagrams that
/// contain packets that are successfully processed and datagrams that contain
/// packets that are all discarded." So this is per datagram and not per packet,
/// and a datagram that opens nothing still counts. Called once for each, by
/// `feed` and by the first `Datagram.next` of a walk.
pub fn onDatagramReceived(self: *Conn, bytes: u64) void {
    self.pin();
    self.bytes_received +|= bytes;
}

/// Count live reads and the final sizes of retired streams (§§4.2 and 4.5).
/// A reset can retire bytes the application never read.
fn consumedBytes(self: *const Conn) u64 {
    return self.closed_consumed + self.live_consumed;
}

/// The length of this endpoint's own connection ID: what the peer echoes as the
/// destination of the packets it sends, and what a short header leaves off the
/// wire (§17.3.1). Connection IDs do not change in this build, so the one the
/// connection was configured with is the one every packet from the peer names.
fn localConnectionIdLen(self: *const Conn) u32 {
    return @intCast(self.source_connection_id.len);
}

/// What a writer knows about a packet that is about to leave, and the machine
/// cannot: when it goes, whether it asks the peer for an acknowledgment, and
/// whether congestion control counts it. The machine never parses what it just
/// sealed, so these are the caller's answers.
///
/// Two flags in one struct rather than two positional arguments, because a caller
/// that swapped them would produce packets that are acknowledged but never counted
/// as in flight, or the reverse, and nothing on the wire would say so.
pub const Write = struct {
    /// When the packet leaves (§5.1 of RFC 9002 dates every sent packet).
    now: Duration,
    /// §13.2.1: the packet carries a frame that provokes an acknowledgment.
    ack_eliciting: bool,
    /// §7.1: the packet's bytes count against the congestion window.
    in_flight: bool,

    /// A packet carrying data: it asks for an acknowledgment and congestion
    /// control counts it. Every frame this machine writes except an ACK has that
    /// shape.
    pub fn data(now: Duration) Write {
        return .{ .now = now, .ack_eliciting = true, .in_flight = true };
    }
};

/// Seal a packet in `id`'s space carrying `frames`, which the caller already
/// encoded.
///
/// Initial and Handshake packets get a long header; an application packet gets
/// a short one, because §17.3 allows no other form for 1-RTT.
///
/// A packet that is ack-eliciting or in flight is recorded in `id`'s sent table
/// with its send time and size, which is what an incoming acknowledgment and the
/// loss timer later work on (§6.1 of RFC 9002). A full table is `error.NoSpace`
/// before anything is sealed, so the machine is left as it was found and the
/// caller's buffer holds no half packet.
///
/// The machine does not parse what it seals, so frames written here are the
/// caller's to send again if the packet is lost. What the machine writes itself
/// — `writeStreams`, `writeConfirmation`, `writeFlowControl`, `writeHandshake` —
/// it resends itself.
///
/// A DATAGRAM frame (§4 of RFC 9221) is the exception to that first sentence,
/// and the caller owes three rules the machine cannot check without parsing
/// every outgoing frame. It goes in the application space only (§5 assigns it
/// 0-RTT or 1-RTT keys). It is sent only after the peer's
/// `max_datagram_frame_size` arrived non-zero, and the frame — type byte,
/// Length field, and payload — is no larger than that value (§3). And it is
/// never sent again after loss (§5.2): a datagram is unreliable by definition,
/// which is the whole reason to use one over a stream.
pub fn writeFrames(self: *Conn, id: SpaceId, frames: []const u8, out: []u8, write: Write) Error!u32 {
    self.pin();
    // §10.2.1: a closing endpoint sends nothing but CONNECTION_CLOSE, and this
    // is where every other frame this machine writes goes out.
    if (self.state != .open) return error.Closed;
    return self.sealFrames(id, frames, out, write);
}

/// RFC 9287 §3.1: whether the next packet this endpoint writes clears the QUIC
/// bit. Both halves are required: this endpoint has to be willing, and the peer
/// has to have said it accepts one. Before the peer's parameters are adopted the
/// second is false, which is what keeps a first flight's bit set.
fn clearsQuicBit(self: *const Conn) bool {
    if (!self.grease_outbound) return false;
    // A driver is what makes the peer's parameters inbound. `init` refuses a
    // driver together with a preseeded `peer`, so with a driver every peer limit
    // here came off this connection's handshake. Without one they are the
    // caller's numbers, which cannot say what the peer advertised, and §3.1
    // makes that the difference between a licensed clear and an illegal one.
    // Checked here as well as in `init` because `grease_outbound` is a public
    // field a caller can still set after construction.
    if (self.tls == null) return false;
    const peer = self.peer orelse return false;
    return peer.grease_quic_bit;
}

/// The body of `writeFrames`, without the closing check: the close itself has to
/// go out while the connection is already closing (§10.2.1 lets a closing
/// endpoint answer a late packet, and the answer is another CONNECTION_CLOSE).
fn sealFrames(self: *Conn, id: SpaceId, frames: []const u8, out: []u8, write: Write) Error!u32 {
    const space = try self.spaceFor(id);
    const pn = space.next_packet_number;
    const pn_len = self.packet_number_len;

    assert(frames.len <= math.maxInt(u32));
    const tracked = write.ack_eliciting or write.in_flight;

    var writer: Writer = .init(out);
    const pn_offset = switch (id) {
        .initial, .handshake => (try packet.writeLong(&writer, .{
            .kind = if (id == .initial) .initial else .handshake,
            .version = self.version,
            .destination_connection_id = self.destination_connection_id,
            .source_connection_id = self.source_connection_id,
            .packet_number_len = pn_len,
            .body_len = @as(u32, pn_len) + @as(u32, @intCast(frames.len)) + protection.tag_length,
            // §17.2.2: only an Initial carries one, which `writeLong` enforces
            // too.
            .token = if (id == .initial) self.token else "",
            .clear_quic_bit = self.clearsQuicBit(),
        })).packet_number,
        .app => (try packet.writeShort(&writer, .{
            .destination_connection_id = self.destination_connection_id,
            .packet_number_len = pn_len,
            .key_phase = self.app_keys.key_phase,
            .clear_quic_bit = self.clearsQuicBit(),
        })).packet_number,
    };
    try packet_number.write(&writer, pn, pn_len);

    const total: u32 = pn_offset + @as(u32, pn_len) + @as(u32, @intCast(frames.len)) + protection.tag_length;

    // Both refusals come before anything is sealed or recorded: a buffer too
    // small for the packet is the caller's number to fix, and a full table is a
    // packet whose frames nobody could ever be told to resend. Neither may leave
    // the sent table holding a record of a packet that never left.
    if (out.len < total) return error.NoSpace;
    if (tracked and !space.recovery.hasRoom()) return error.NoSpace;

    const sealed = try protection.sealPacketWith(&space.send_keys, pn, pn_offset, pn_len, frames, out);
    assert(sealed == total);
    self.bytes_sent += total;

    if (tracked) try space.recovery.onPacketSent(
        pn,
        write.now,
        write.ack_eliciting,
        write.in_flight,
        total,
    );

    space.next_packet_number += 1;

    // §17.2.5.2: a Retry that arrives after this endpoint has sent a 1-RTT
    // packet is discarded, because the handshake has plainly moved on.
    if (id == .app) {
        if (self.app_keys.send_first_pn == null) self.app_keys.send_first_pn = pn;
        if (self.attempt) |*attempt| attempt.onOneRttSent();
    }

    return sealed;
}

/// Two-slice zero-copy equivalent of `sealFrames` for 1-RTT packets (`head ++ body`).
fn sealAppFrames2(
    self: *Conn,
    head: []const u8,
    body: []const u8,
    out: []u8,
    write: Write,
) Error!u32 {
    const space = try self.spaceFor(.app);
    const pn = space.next_packet_number;
    const pn_len = self.packet_number_len;
    const payload_len = head.len + body.len;
    assert(payload_len <= math.maxInt(u32));
    const tracked = write.ack_eliciting or write.in_flight;

    var writer: Writer = .init(out);
    const pn_offset = (try packet.writeShort(&writer, .{
        .destination_connection_id = self.destination_connection_id,
        .packet_number_len = pn_len,
        .key_phase = self.app_keys.key_phase,
        .clear_quic_bit = self.clearsQuicBit(),
    })).packet_number;
    try packet_number.write(&writer, pn, pn_len);

    const total: u32 = pn_offset + @as(u32, pn_len) + @as(u32, @intCast(payload_len)) +
        protection.tag_length;
    if (out.len < total) return error.NoSpace;
    if (tracked and !space.recovery.hasRoom()) return error.NoSpace;

    const sealed = try protection.sealPacket2With(
        &space.send_keys,
        pn,
        pn_offset,
        pn_len,
        head,
        body,
        out,
    );
    assert(sealed == total);
    self.bytes_sent += total;

    if (tracked) try space.recovery.onPacketSent(
        pn,
        write.now,
        write.ack_eliciting,
        write.in_flight,
        total,
    );

    space.next_packet_number += 1;
    if (self.app_keys.send_first_pn == null) self.app_keys.send_first_pn = pn;
    if (self.attempt) |*attempt| attempt.onOneRttSent();
    return sealed;
}

/// Whether an acknowledgment is owed in `id`'s space: something has been
/// received there since the last one was sent. A space with no keys owes
/// nothing, because nothing in it can have arrived.
pub fn ackOwed(self: *Conn, id: SpaceId) bool {
    // §10.2.2: a draining endpoint sends nothing, so nothing is owed.
    if (self.state != .open) return false;
    const space = self.spaceMaybe(id) orelse return false;
    return space.ackOwed();
}

/// Every space that owes an acknowledgment right now, in the order to send them:
/// Initial, Handshake, then 1-RTT (§13.2.1), written into the caller's array.
///
/// The summary `flowControlOwed` is for the window frames, so a caller draining
/// datagrams does not have to know the three-space enum to ask each one in turn.
/// A space with no keys, or whose newest packet was already acknowledged, does
/// not appear, and a closed connection owes nothing. A caller whose array is
/// shorter than the list gets a prefix, and the rest is still owed the next time
/// it asks: the answer is recomputed, not consumed.
pub fn acksOwed(self: *Conn, out: []SpaceId) []const SpaceId {
    var count: usize = 0;
    for (std.enums.values(SpaceId)) |id| {
        if (count == out.len) break;
        if (!self.ackOwed(id)) continue;
        out[count] = id;
        count += 1;
    }
    return out[0..count];
}

/// Seal a packet carrying one ACK frame for everything received in `id`'s
/// space. An ACK is sent in the space it acknowledges (§13.2.1).
///
/// `max_payload` is the most payload bytes the packet may carry, which is the
/// caller's to decide (a congestion window, an MTU, §8.1's budget); an ACK the
/// cap cannot hold is not sent and stays owed, because nothing retransmits one.
/// `now` goes with it because every packet is sent at a time, even one no loss
/// detector will ever ask about.
pub fn writeAck(self: *Conn, id: SpaceId, out: []u8, max_payload: u32, now: Duration) Error!?u32 {
    if (self.state != .open) return error.Closed;
    const space = try self.spaceFor(id);

    var payload: [ack_payload_len]u8 = undefined;
    const bytes = try ackPayloadWithDelayLimit(
        space,
        self.encodedAckDelay(id, now),
        &payload,
        max_payload,
    );

    // An ACK is never retransmitted, so a cap that cannot hold even the first
    // range sends nothing: the ranges are recomputed by the next call, and
    // `acked_through` moves only after a packet is sealed.
    if (bytes.len > max_payload) return null;

    // §13.2.1 and §7.1 of RFC 9002: an acknowledgment on its own is neither
    // ack-eliciting nor in flight, so nothing will ever report it lost.
    const number = space.next_packet_number;
    const total = try self.writeFrames(id, bytes, out, .{ .now = now, .ack_eliciting = false, .in_flight = false });
    space.acked_through = space.largest_received;
    if (id == .app) self.recordSentAck(number, space.ranges[0].largest);
    return total;
}

/// Seal the packet that tells the client its handshake is confirmed: one
/// 1-RTT packet carrying HANDSHAKE_DONE (§19.20), or null when none is owed.
///
/// §4.1.2 of RFC 9001 has the server send it as soon as its handshake is
/// confirmed, and §13.3 of RFC 9000 has the client wait for it, so a client
/// never learns otherwise. It is owed once: to a server, in the 1-RTT space,
/// after `handshakeConfirmed`, and not yet sent. A client never sends it, and
/// neither does a closing or draining endpoint (§10.2).
///
/// §13.3: "The HANDSHAKE_DONE frame MUST be retransmitted until it is
/// acknowledged." The machine keeps the number of the packet carrying the
/// newest copy, so a loss of that packet makes this return a packet once more,
/// and a loss of an older copy, or a second report of the same loss, does not.
///
/// The packet is ack-eliciting and in flight, so loss recovery times it and
/// the peer acknowledges it. The frame stops being owed only after the seal
/// succeeds, so a full sent table, a short buffer, or a `max_payload` that cannot
/// hold its one byte leaves it owed.
pub fn writeConfirmation(self: *Conn, out: []u8, max_payload: u32, now: Duration) Error!?u32 {
    if (self.state != .open) return null;
    if (self.role != .server) return null;
    if (self.confirmation_sent and self.confirmation != .lost) return null;
    const space = self.spaceMaybe(.app) orelse return null;
    if (!self.handshakeConfirmed()) return null;

    // HANDSHAKE_DONE is one byte (§19.20), and a cap that cannot hold it means
    // the caller may not spend a packet now: the frame stays owed.
    if (max_payload == 0) return null;

    var payload: [1]u8 = undefined;
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .handshake_done = {} });

    const number = space.next_packet_number;
    const total = try self.writeFrames(.app, writer.written(), out, .data(now));
    self.confirmation_sent = true;
    self.confirmation.onSent(number);
    return total;
}

/// Encode the elapsed delay since `app_largest_received_at` in units of
/// `2^own_ack_delay_exponent` microseconds (§19.3). Initial and Handshake ACKs
/// carry zero (§13.2.5).
fn encodedAckDelay(self: *const Conn, id: SpaceId, now: Duration) u64 {
    if (id != .app) return 0;
    assert(self.own_ack_delay_exponent <= TransportParameters.max_ack_delay_exponent);
    const elapsed_us = (now -| self.app_largest_received_at) / std.time.ns_per_us;
    const scaled = elapsed_us >> @intCast(self.own_ack_delay_exponent);
    return @min(scaled, varint.max);
}

/// Append an owed 1-RTT ACK frame to `writer` when it fits within `room`.
fn appendAppAck(self: *const Conn, space: *const Space, writer: *Writer, room: u32, now: Duration) bool {
    if (!space.ackOwed()) return false;
    if (writer.pos >= room) return false;
    const budget: u32 = room - @as(u32, @intCast(writer.pos));
    var payload: [ack_payload_len]u8 = undefined;
    const bytes = ackPayloadWithDelayLimit(
        space,
        self.encodedAckDelay(.app, now),
        &payload,
        budget,
    ) catch return false;
    if (bytes.len > budget) return false;
    writer.put(bytes) catch unreachable;
    return true;
}

/// The payload of one ACK frame describing everything `space` has received.
///
/// Split from `writeAck` so that the widest frame a full range table can produce
/// can be read back by a test without a peer: the scratch is sized from
/// `range_capacity`, and this is where the two are held in step.
fn ackPayload(space: *const Space, payload: []u8) Error![]const u8 {
    return ackPayloadWithDelayLimit(space, 0, payload, @intCast(payload.len));
}

fn ackPayloadWithDelayLimit(
    space: *const Space,
    delay: u64,
    payload: []u8,
    max_bytes: u32,
) Error![]const u8 {
    if (space.range_count == 0) return error.NothingToAcknowledge;

    var scratch: [ack_range_scratch_len]u8 = undefined;
    var scratch_writer: Writer = .init(&scratch);
    const first = space.ranges[0];
    const first_range = first.largest - first.smallest;
    const fixed_header: usize = 1 +
        varint.size(@intCast(first.largest)) +
        varint.size(@intCast(delay)) +
        varint.size(@intCast(first_range));
    const limit = @min(@as(usize, max_bytes), payload.len);

    var previous_smallest = first.smallest;
    var emitted_ranges: u64 = 0;
    var index: usize = 1;
    while (index < space.range_count) : (index += 1) {
        const range = space.ranges[index];
        assert(previous_smallest >= range.largest + 2);
        const gap = previous_smallest - range.largest - 2;
        const len = range.largest - range.smallest;
        const next_count = emitted_ranges + 1;
        const pair_bytes = varint.size(@intCast(gap)) + varint.size(@intCast(len));
        const total_len = fixed_header + varint.size(@intCast(next_count)) + scratch_writer.pos + pair_bytes;
        if (total_len > limit) break;
        varint.write(&scratch_writer, gap) catch unreachable;
        varint.write(&scratch_writer, len) catch unreachable;
        previous_smallest = range.smallest;
        emitted_ranges = next_count;
    }

    const ack: frame.Ack = .{
        .largest = first.largest,
        .delay = delay,
        .first_range = first_range,
        .range_count = emitted_ranges,
        .bytes = scratch_writer.written(),
        .ecn = null,
    };

    var writer: Writer = .init(payload);
    try frame.write(&writer, .{ .ack = ack });
    return writer.written();
}

/// What to tell the peer when the connection stops (§19.19 of RFC 9000).
pub const Close = struct {
    /// The transport error code of §20.1, or the application's own code when
    /// `application` is set.
    error_code: u64,
    /// §19.19's two frame types: 0x1d is the application's, and it has no frame
    /// type field because an application error cannot name a transport frame.
    application: bool,
    /// §19.19: the frame type that triggered a transport close, or 0 when the
    /// caller cannot say which one it was.
    frame_type: u64,
    /// Diagnostic text for the peer's log. This machine never reads it back.
    reason: []const u8,
};

/// Seal a packet carrying one CONNECTION_CLOSE frame, and put the connection in
/// the closing state (§10.2.1).
///
/// The space is the highest-numbered one that has keys, because the peer may
/// already have discarded the lower ones (§4.9.2 of RFC 9001). `frames` is the
/// caller's scratch for the encoded frame, as in `writeStream`.
///
/// `max_payload` is the most payload bytes the packet may carry. A cap that
/// cannot hold the frame sends nothing and leaves the connection open, which is
/// what §8.1 asks of an unvalidated server: no packet may exceed the budget, not
/// even this one. A client Initial close is padded to §14.1's datagram floor,
/// so its cap and buffers must hold that padded payload too.
///
/// Build a stateless Initial `CONNECTION_CLOSE` packet (RFC 9000 §10.2.2)
/// rejecting an unaccepted client Initial datagram (for example when a server
/// is draining or at its connection cap).
///
/// Validates `datagram.len >= min_initial_datagram` (RFC 9000 §14.1, keeping
/// the ~50-byte reply well under §8.1's 3x anti-amplification limit), parses a
/// supported-version Initial header with at least an 8-byte DCID (§7.2),
/// derives server Initial keys on the stack, and seals one Initial packet
/// carrying a transport `CONNECTION_CLOSE` frame with `code` (typically
/// `error_code.Transport.connection_refused.toInt()`, `0x02`) into `out`.
///
/// Returns the sealed packet length in `out`, or `null` when `datagram` is not
/// a valid supported-version Initial datagram of at least 1,200 bytes. Returns
/// `error.NoSpace` when `out` cannot hold the reply.
pub fn refuseInitial(
    datagram: []const u8,
    code: u64,
    out: []u8,
) error{NoSpace}!?u32 {
    if (datagram.len < min_initial_datagram) return null;
    const long = packet.parseLong(datagram) catch return null;
    if (!packet.supportedVersion(long.version)) return null;
    if (long.kind != .initial) return null;
    if (long.destination_connection_id.len < 8) return null;

    var frame_buf: [16]u8 = undefined;
    var fw: Writer = .init(&frame_buf);
    frame.write(&fw, .{ .connection_close = .{
        .application = false,
        .error_code = code,
        .frame_type = 0,
        .reason = "",
    } }) catch return null;
    const payload = fw.written();

    const pn_len: u3 = 1;
    const body_len: u32 = @as(u32, pn_len) + @as(u32, @intCast(payload.len)) + protection.tag_length;
    var writer: Writer = .init(out);
    const offsets = packet.writeLong(&writer, .{
        .kind = .initial,
        .version = long.version,
        .destination_connection_id = long.source_connection_id,
        .source_connection_id = long.destination_connection_id,
        .token = "",
        .packet_number_len = pn_len,
        .body_len = body_len,
    }) catch |err| switch (err) {
        error.NoSpace => return error.NoSpace,
        else => return null,
    };
    packet_number.write(&writer, 0, pn_len) catch return error.NoSpace;
    const total: u32 = offsets.packet_number + body_len;
    if (out.len < total) return error.NoSpace;

    const secrets = protection.initialSecrets(long.version, long.destination_connection_id);
    var send_keys = protection.deriveSendKeys(&secrets.server, .aes_128_gcm, long.version) catch unreachable;
    defer send_keys.deinit();

    const sealed = protection.sealPacketWith(
        &send_keys,
        0,
        offsets.packet_number,
        pn_len,
        payload,
        out,
    ) catch return error.NoSpace;
    assert(sealed == total);
    return sealed;
}

/// A call while already closing is not an error: §10.2.1 lets a closing endpoint
/// answer a packet that arrives too late, and this is the answer. It is not
/// required; a caller that would rather resend the packet it already has is
/// allowed to as well (§12.3 carves that out explicitly).
pub fn close(
    self: *Conn,
    args: Close,
    frames: []u8,
    out: []u8,
    max_payload: u32,
    now: Duration,
) Error!?u32 {
    self.pin();
    const id: SpaceId = if (self.app != null)
        .app
    else if (self.handshake != null)
        .handshake
    else
        .initial;
    // §10.2.2: a draining endpoint sends no packets at all, not even this one.
    if (self.state == .draining) return error.Closed;
    // Refused by name before anything is sealed when no space has keys yet.
    if (self.spaceMaybe(id) == null) return error.NoKeys;

    // §10.2.3: before the application space exists, an application error is a
    // transport APPLICATION_ERROR with no triggering frame type or reason. The
    // application's code and diagnostic text must not escape in a 0x1d frame.
    const application = args.application and id == .app;
    const convert_application = args.application and id != .app;
    var writer: Writer = .init(frames);
    try frame.write(&writer, .{ .connection_close = .{
        .application = application,
        .error_code = if (convert_application)
            error_code.Transport.application_error.toInt()
        else
            args.error_code,
        .frame_type = if (application) null else if (convert_application) 0 else args.frame_type,
        .reason = if (convert_application) "" else args.reason,
    } });

    // §13.2.1 and §7.1 of RFC 9002: acknowledgments, PADDING, and
    // CONNECTION_CLOSE alone are neither ack-eliciting nor in flight, so the
    // packet is not recorded and nothing will ever call it lost.
    // §8.1 has no exception for CONNECTION_CLOSE: a cap that cannot hold the
    // frame means the packet is not sent at all, and the connection stays open
    // for the caller to end either way. A peer that cannot be reached is not
    // made reachable by one more packet, and its idle timeout is what ends the
    // connection.
    var payload = writer.written();
    if (payload.len > max_payload) return null;

    // §14.1: a datagram carrying a client Initial reaches 1200 bytes, including
    // one whose only meaningful frame is CONNECTION_CLOSE. Servers have no such
    // padding obligation, and Handshake packets are not Initials.
    if (id == .initial and self.role == .client) {
        const padded = try self.paddedInitialPayload(@intCast(payload.len));
        if (padded > max_payload or padded > self.payloadRoom(id, out)) return null;
        if (padded > payload.len) {
            if (padded > frames.len) return error.NoSpace;
            @memset(frames[payload.len..padded], 0);
            payload = frames[0..padded];
        }
    }

    const total = try self.sealFrames(id, payload, out, .{
        .now = now,
        .ack_eliciting = false,
        .in_flight = false,
    });
    self.state = .closing;
    return total;
}

/// A payload of `n` PING frames (§19.2): one byte, no fields, and nothing for
/// the machine to act on, which makes it the cheapest valid thing a test can
/// seal into a packet.
fn pings(comptime n: usize) [n]u8 {
    return @splat(0x01);
}
test "RFC 9000 §6.2, a version negotiation counts only before the server has spoken" {
    const dcid = [_]u8{0x91};
    var first_loss: LossTables = .{};
    var fresh: Conn = .init(.{
        .role = .client,
        .loss = first_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x92},
    });
    var second_loss: LossTables = .{};
    var answered: Conn = .init(.{
        .role = .client,
        .loss = second_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x92},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x92},
        .source_connection_id = &dcid,
    });

    // The versions a server might offer: one this package cannot speak, and the
    // one it does.
    const other = [_]u8{ 0xfa, 0x0a, 0x0a, 0x0a };
    const offers: packet.VersionNegotiation = .{
        .destination_connection_id = &.{0x92},
        .source_connection_id = &dcid,
        .versions = &other,
    };
    const ours = [_]u8{ 0x00, 0x00, 0x00, 0x01 };
    const lists_v1: packet.VersionNegotiation = .{
        .destination_connection_id = &.{0x92},
        .source_connection_id = &dcid,
        .versions = &ours,
    };

    // §6.2: the packet never reaches `feed`, so the caller parses it and asks.
    // A client that supports only the version it tried abandons the attempt;
    // there is no other action in the type.
    try testing.expectEqual(
        setup.VersionNegotiation.Action.abandon,
        try fresh.onVersionNegotiation(&offers),
    );

    // The version the client selected may not appear in the list at all, so a
    // packet that lists it is invalid and discarded before anything else.
    try testing.expectEqual(
        setup.VersionNegotiation.Action.ignore,
        try fresh.onVersionNegotiation(&lists_v1),
    );

    // Once anything at all has arrived from the server, the negotiation is too
    // late, whichever version it names.
    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    var datagram: [256]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    const sent = try server.writeFrames(.initial, &pings(1), &datagram, .data(0));
    _ = try answered.feed(datagram[0..sent], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(
        setup.VersionNegotiation.Action.ignore,
        try answered.onVersionNegotiation(&offers),
    );

    // A server has no attempt to remember, and says so instead of pretending.
    try testing.expectError(error.WrongRole, server.onVersionNegotiation(&offers));
}

test "RFC 9000 §17.2.5.2, a 1-RTT packet ends the window for a Retry" {
    const dcid = [_]u8{0x93};
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x94},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x94},
        .source_connection_id = &dcid,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x51);
    const server_secret: [protection.secret_length]u8 = @splat(0x52);
    installApp(&client, &server, client_secret, server_secret);

    var datagram: [256]u8 = undefined;
    try testing.expect(!client.attempt.?.one_rtt_sent);
    // A packet in the application space is 1-RTT, and from then on a Retry is
    // discarded however well it validates.
    _ = try client.writeFrames(.app, &pings(1), &datagram, .data(0));
    try testing.expect(client.attempt.?.one_rtt_sent);
}

test "RFC 9000 §13.3, sent CRYPTO bytes are kept and the replay is idempotent" {
    const dcid = [_]u8{ 0x95, 0x96 };
    const hello = "ClientHello bytes";
    const finished = "Finished bytes";
    const client_secret: [protection.secret_length]u8 = @splat(0x61);
    const server_secret: [protection.secret_length]u8 = @splat(0x62);
    var stub: seam.Stub = .{
        .outbox = &.{
            .{ .level = .initial, .bytes = hello },
            .{ .level = .handshake, .bytes = finished },
        },
        .handshake_secrets = .{ .client = &client_secret, .server = &server_secret },
    };
    var sent_initial: [64]u8 = undefined;
    var sent_handshake: [64]u8 = undefined;
    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x97},
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &.{0x97}),
        .crypto_sent = .{ .initial = &sent_initial, .handshake = &sent_handshake, .app = "" },
    });

    var frames: [1400]u8 = undefined;
    var datagram: [1400]u8 = undefined;
    _ = (try client.writeHandshake(
        &frames,
        &datagram,
        @intCast(datagram.len),
        0,
    )) orelse return error.TestUnexpectedResult;

    // §13.3: the bytes are kept where they went out, from offset zero, because
    // the driver will not offer them a second time.
    try testing.expectEqualStrings(hello, client.replayCrypto(.initial));
    // The same call twice is the same answer: a caller does not have to remember
    // whether it already replayed, and the flight is not consumed by asking.
    try testing.expectEqualStrings(hello, client.replayCrypto(.initial));
    // A level with nothing sent has nothing to replay.
    try testing.expectEqual(@as(usize, 0), client.replayCrypto(.handshake).len);

    // The second message is Handshake-level, and sending it takes the client's
    // Initial keys (§17.2.2.1). The Initial bytes go with them: a discarded
    // space hands back nothing rather than a flight nobody can read.
    _ = (try client.writeHandshake(
        &frames,
        &datagram,
        @intCast(datagram.len),
        0,
    )) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings(finished, client.replayCrypto(.handshake));
    try testing.expect(client.initial == null);
    try testing.expectEqual(@as(usize, 0), client.replayCrypto(.initial).len);
}

test "RFC 9000 §8.1, the sending budget is a server's until the peer proves it can receive" {
    const dcid = [_]u8{ 0xe1, 0xe2 };
    const peer_cid = [_]u8{0xe3};
    const secret: [protection.secret_length]u8 = @splat(0x29);
    const send_keys = protection.deriveSendKeys(&secret, .aes_128_gcm, .v1) catch unreachable;
    const recv_keys = protection.deriveReceiveKeys(&secret, .aes_128_gcm, .v1) catch unreachable;

    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &peer_cid,
        .source_connection_id = &dcid,
        // What `serverConfig` gives a server: §8.1 has validated nothing yet.
        .peer_address_validated = false,
    });
    plantSpace(&server, .handshake, send_keys, recv_keys);

    // Nothing received, nothing may be sent. This is the reflection case the
    // budget exists to close.
    try testing.expectEqual(@as(?u64, 0), server.amplificationBudget());

    // A 1200-byte client Initial buys 3600 bytes, and what leaves is charged.
    server.bytes_received = 1200;
    try testing.expectEqual(@as(?u64, 3600), server.amplificationBudget());

    var datagram: [1400]u8 = undefined;
    var payload: [16]u8 = undefined;
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .ping = {} });
    const untracked: Write = .{ .now = 0, .ack_eliciting = false, .in_flight = false };
    const sent = try server.writeFrames(.handshake, writer.written(), &datagram, untracked);
    try testing.expectEqual(@as(u64, sent), server.bytes_sent);
    try testing.expectEqual(@as(?u64, 3600 - sent), server.amplificationBudget());

    // §8.1: "Once an endpoint has successfully processed a Handshake packet from
    // the peer, it can consider the peer address to have been validated." The
    // machine sees that for itself, so a budget ends and does not have to be
    // lifted by the caller.
    try server.commitPacket(.handshake, 1, false, 0);
    try testing.expect(server.amplificationBudget() == null);

    // §21.1.1.1: a client establishing a connection is never limited this way,
    // which matters because its first Initial is what starts the exchange and a
    // caller may have set the flag for the RFC 9002 PTO rule.
    var client_loss: LossTables = .{};
    const client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &peer_cid,
        .peer_address_validated = false,
    });
    try testing.expect(client.amplificationBudget() == null);
}

test "RFC 9000 §8.1, a datagram that opens nothing still buys budget" {
    const dcid = [_]u8{ 0xe4, 0xe5 };
    var loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0xe6},
        .source_connection_id = &dcid,
        .peer_address_validated = false,
    });

    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [8]StreamEvent = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;

    // "This includes ... datagrams that contain packets that are all
    // discarded." This one has a short header and no keys behind it, so it opens
    // nothing at all — and the client still paid for every byte of it.
    var junk: [64]u8 = @splat(0xaa);
    junk[0] = 0x40;
    try testing.expectError(error.NoKeys, server.feed(
        &junk,
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));
    try testing.expectEqual(@as(u64, junk.len), server.bytes_received);
    try testing.expectEqual(@as(?u64, junk.len * 3), server.amplificationBudget());

    // A datagram the locator refuses outright counts too, because it arrived.
    var short: [8]u8 = @splat(0);
    try testing.expectError(error.FixedBitZero, server.feed(
        &short,
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));
    try testing.expectEqual(@as(u64, junk.len + short.len), server.bytes_received);
}

test "RFC 9000 §13.3, a handshake message is sent in chunks the cap allows" {
    const dcid = [_]u8{ 0xa5, 0xa6 };
    var message: [2500]u8 = undefined;
    for (&message, 0..) |*byte, index| byte.* = @intCast(index % 251);
    const client_secret: [protection.secret_length]u8 = @splat(0x73);
    const server_secret: [protection.secret_length]u8 = @splat(0x74);
    var stub: seam.Stub = .{
        .outbox = &.{
            .{ .level = .handshake, .bytes = &message },
            .{ .level = .handshake, .bytes = "after" },
        },
        .handshake_secrets = .{ .client = &client_secret, .server = &server_secret },
    };
    var sent: [4096]u8 = undefined;
    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xa7},
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &.{0xa7}),
        .crypto_sent = .{ .initial = "", .handshake = &sent, .app = "" },
    });

    var frames: [1400]u8 = undefined;
    var datagram: [1400]u8 = undefined;
    var plain: [1400]u8 = undefined;
    const keys = protection.deriveKeys(&client_secret, .aes_128_gcm, .v1) catch unreachable;
    const cap: u32 = 300;

    // One message at a time: the driver is not asked again while any of the
    // one before it is unsent.
    var offset: usize = 0;
    var packets: usize = 0;
    while (offset < message.len) {
        const length = (try client.writeHandshake(&frames, &datagram, cap, 0)) orelse
            return error.TestUnexpectedResult;
        packets += 1;
        try testing.expectEqual(@as(usize, 1), stub.outbox_at);

        // What went on the wire: a CRYPTO frame whose offset is where the last
        // packet stopped, and whose bytes are the next ones of the message.
        const long = try packet.parseLong(datagram[0..length]);
        const opened = try protection.openPacket(&keys, datagram[0..length], long.body_offset, null, &plain);
        try testing.expect(opened.payload.len <= cap);
        try testing.expectEqual(@as(u8, 0x06), opened.payload[0]);
        var cursor: Cursor = .init(opened.payload[1..]);
        const at = try varint.decode(&cursor);
        const count = try varint.decode(&cursor);
        try testing.expectEqual(@as(u64, offset), at);
        try testing.expectEqualSlices(
            u8,
            message[offset..][0..@intCast(count)],
            opened.payload[1 + cursor.pos ..][0..@intCast(count)],
        );

        offset += @intCast(count);
        // The cursor follows the seal and nothing else.
        try testing.expectEqual(@as(u32, @intCast(offset)), client.crypto_sent[@backingInt(SpaceId.handshake)].sent);
    }

    // §13.3: the buffer holds the whole message, the replay covers exactly what
    // was sent, and the packet count is more than one.
    try testing.expect(packets > 1);
    const kept = client.crypto_sent[@backingInt(SpaceId.handshake)];
    try testing.expectEqual(@as(u32, message.len), kept.len);
    try testing.expectEqual(@as(u32, message.len), kept.sent);
    try testing.expectEqualSlices(u8, &message, client.replayCrypto(.handshake));

    // The message after it waits its turn: only now is the driver asked again.
    _ = (try client.writeHandshake(&frames, &datagram, cap, 0)) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 2), stub.outbox_at);
}

test "RFC 9000 §13.3, an uncapped message larger than a datagram goes out in packets that fit" {
    // "No cap from me" is math.maxInt, which every client passes: §8.1 does not
    // limit one. A 2 KiB handshake message still has to fit the datagram it is
    // sealed into, and the frame is built in a buffer that is not the one the
    // packet goes into. When the cap was the only bound, the whole message was
    // framed at once, the seal refused it, and the flush turned that into a dead
    // connection.
    const dcid = [_]u8{ 0xba, 0xbb };
    var message: [2048]u8 = undefined;
    for (&message, 0..) |*byte, index| byte.* = @intCast(index % 251);
    const client_secret: [protection.secret_length]u8 = @splat(0x77);
    const server_secret: [protection.secret_length]u8 = @splat(0x78);
    var stub: seam.Stub = .{
        .outbox = &.{.{ .level = .handshake, .bytes = &message }},
        .handshake_secrets = .{ .client = &client_secret, .server = &server_secret },
    };
    var sent: [4096]u8 = undefined;
    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{ 0xbc, 0xbd },
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &.{ 0xbc, 0xbd }),
        .crypto_sent = .{ .initial = "", .handshake = &sent, .app = "" },
    });

    var frames: [1500]u8 = undefined;
    var datagram: [1500]u8 = undefined;
    var plain: [1500]u8 = undefined;
    const keys = protection.deriveKeys(&client_secret, .aes_128_gcm, .v1) catch unreachable;

    var offset: usize = 0;
    var packets: usize = 0;
    while (offset < message.len) {
        const length = (try client.writeHandshake(&frames, &datagram, math.maxInt(u32), 0)) orelse
            return error.TestUnexpectedResult;
        packets += 1;

        // Every packet fits the buffer it was sealed into, and carries the next
        // bytes of the message at their own offset.
        try testing.expect(length <= datagram.len);
        const long = try packet.parseLong(datagram[0..length]);
        const opened = try protection.openPacket(&keys, datagram[0..length], long.body_offset, null, &plain);
        try testing.expectEqual(@as(u8, 0x06), opened.payload[0]);
        var cursor: Cursor = .init(opened.payload[1..]);
        const at = try varint.decode(&cursor);
        const count = try varint.decode(&cursor);
        try testing.expectEqual(@as(u64, offset), at);
        try testing.expect(count > 0);
        try testing.expectEqualSlices(
            u8,
            message[offset..][0..@intCast(count)],
            opened.payload[1 + cursor.pos ..][0..@intCast(count)],
        );
        offset += @intCast(count);
    }

    // The whole message went out, over more than one packet.
    try testing.expect(packets > 1);
    try testing.expectEqual(@as(u32, message.len), client.crypto_sent[@backingInt(SpaceId.handshake)].sent);
}

test "RFC 9000 §13.3, a chunk that cannot be built leaves the cursor where it was" {
    const dcid = [_]u8{ 0xb5, 0xb6 };
    var message: [600]u8 = @splat(0x5a);
    const client_secret: [protection.secret_length]u8 = @splat(0x75);
    const server_secret: [protection.secret_length]u8 = @splat(0x76);
    var stub: seam.Stub = .{
        .outbox = &.{.{ .level = .handshake, .bytes = &message }},
        .handshake_secrets = .{ .client = &client_secret, .server = &server_secret },
    };
    var sent: [1024]u8 = undefined;
    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xb7},
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &.{0xb7}),
        .crypto_sent = .{ .initial = "", .handshake = &sent, .app = "" },
    });

    var frames: [1400]u8 = undefined;
    var datagram: [1400]u8 = undefined;
    var tiny: [40]u8 = undefined;

    // The cap is generous and the datagram is not: the packet's own framing
    // leaves no room for a CRYPTO frame, so nothing is built and nothing is
    // owed. Null rather than NoSpace: a buffer this small is a caller that
    // needs a larger one, not a packet that failed to seal.
    try testing.expectEqual(@as(?u32, null), try client.writeHandshake(&frames, &tiny, 1000, 0));
    try testing.expectEqual(@as(u32, 0), client.crypto_sent[@backingInt(SpaceId.handshake)].sent);
    try testing.expectEqual(@as(usize, 0), client.replayCrypto(.handshake).len);

    // Nothing was lost: the same message goes from offset zero.
    const first = (try client.writeHandshake(&frames, &datagram, 1000, 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expect(first > 0);
    try testing.expectEqual(@as(u32, message.len), client.crypto_sent[@backingInt(SpaceId.handshake)].sent);
}

test "RFC 9000 §14.1, a cap that cannot pay for an Initial sends nothing" {
    const dcid = [_]u8{ 0xc5, 0xc6 };
    var stub: seam.Stub = .{
        .outbox = &.{.{ .level = .initial, .bytes = "ClientHello" }},
    };
    var sent: [64]u8 = undefined;
    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xc7},
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &.{0xc7}),
        .crypto_sent = .{ .initial = &sent, .handshake = "", .app = "" },
    });

    var frames: [1400]u8 = undefined;
    var datagram: [1400]u8 = undefined;

    // A datagram under 1200 bytes is one a server drops (§14.1), so a cap that
    // cannot pay for the floor sends nothing at all rather than a packet nobody
    // reads.
    try testing.expectEqual(
        @as(?u32, null),
        try client.writeHandshake(&frames, &datagram, Conn.min_initial_datagram - 100, 0),
    );
    try testing.expectEqual(@as(u32, 0), client.crypto_sent[@backingInt(SpaceId.initial)].sent);

    // The bytes are still due, and go the moment the cap can afford them.
    const length = (try client.writeHandshake(&frames, &datagram, @intCast(datagram.len), 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(Conn.min_initial_datagram, length);
}

test "RFC 9000 §8.1, a cap that cannot hold a packet's frames leaves them owed" {
    const dcid = [_]u8{ 0xd5, 0xd6 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xd7},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0xd7},
        .source_connection_id = &dcid,
    });
    installApp(&client, &server, @splat(0x7d), @splat(0x7e));

    var datagram: [512]u8 = undefined;
    var plaintext: [512]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;
    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var close_frames: [64]u8 = undefined;

    // A PING leaves the server owing an acknowledgment.
    const ping = try client.writeFrames(.app, &pings(1), &datagram, .data(0));
    _ = try server.feed(datagram[0..ping], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expect(server.ackOwed(.app));

    // A cap of one byte cannot hold an ACK, and an ACK is never retransmitted:
    // not sending it has to leave it owed, not drop it.
    try testing.expectEqual(@as(?u32, null), try server.writeAck(.app, &datagram, 1, 0));
    try testing.expect(server.ackOwed(.app));
    try testing.expect((try server.writeAck(.app, &datagram, @intCast(datagram.len), 0)) != null);
    try testing.expect(!server.ackOwed(.app));

    // §8.1 has no exception for CONNECTION_CLOSE: a cap that cannot hold it
    // sends nothing and leaves the connection open, which is the caller's to
    // end either way.
    try testing.expectEqual(
        @as(?u32, null),
        try client.close(
            .{ .error_code = 0, .application = false, .frame_type = 0, .reason = "" },
            &close_frames,
            &datagram,
            1,
            0,
        ),
    );
    try testing.expectEqual(State.open, client.state);
    try testing.expect((try client.close(
        .{ .error_code = 0, .application = false, .frame_type = 0, .reason = "" },
        &close_frames,
        &datagram,
        @intCast(datagram.len),
        0,
    )) != null);
    try testing.expectEqual(State.closing, client.state);
}

test "RFC 9000 §14.1, an Initial datagram is expanded to 1200 bytes" {
    const dcid = [_]u8{ 0x95, 0x96 };
    const hello = "ClientHello bytes";
    const client_secret: [protection.secret_length]u8 = @splat(0x71);
    const server_secret: [protection.secret_length]u8 = @splat(0x72);
    var stub: seam.Stub = .{
        .outbox = &.{
            .{ .level = .initial, .bytes = hello },
            .{ .level = .handshake, .bytes = "Finished" },
        },
        .handshake_secrets = .{ .client = &client_secret, .server = &server_secret },
    };
    var sent_initial: [64]u8 = undefined;
    var sent_handshake: [64]u8 = undefined;
    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x97},
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &.{0x97}),
        .crypto_sent = .{ .initial = &sent_initial, .handshake = &sent_handshake, .app = "" },
    });

    var frames: [1400]u8 = undefined;
    var datagram: [1400]u8 = undefined;
    const initial = (try client.writeHandshake(&frames, &datagram, @intCast(datagram.len), 0)) orelse
        return error.TestUnexpectedResult;
    // A server drops an Initial datagram smaller than this without answering,
    // so the size is the packet's, not the message's.
    try testing.expectEqual(min_initial_datagram, initial);

    // A Handshake packet is not padded: §14.1 names the Initial alone.
    const handshake = (try client.writeHandshake(&frames, &datagram, @intCast(datagram.len), 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expect(handshake < min_initial_datagram);
}

test "RFC 9000 §14.1, a scratch buffer too small for the padding is NoSpace" {
    const dcid = [_]u8{0x99};
    const client_secret: [protection.secret_length]u8 = @splat(0x73);
    const server_secret: [protection.secret_length]u8 = @splat(0x74);
    var stub: seam.Stub = .{
        .outbox = &.{.{ .level = .initial, .bytes = "ClientHello" }},
        .handshake_secrets = .{ .client = &client_secret, .server = &server_secret },
    };
    var sent_initial: [64]u8 = undefined;
    var sent_handshake: [64]u8 = undefined;
    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x9a},
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &.{0x9a}),
        .crypto_sent = .{ .initial = &sent_initial, .handshake = &sent_handshake, .app = "" },
    });

    // The padding lives in the frames scratch, so a scratch sized for the
    // frames alone is short by the whole expansion.
    var frames: [64]u8 = undefined;
    var datagram: [1400]u8 = undefined;
    try testing.expectError(error.NoSpace, client.writeHandshake(&frames, &datagram, @intCast(datagram.len), 0));
}

test "RFC 9000 §20.1, a CRYPTO send buffer too small refuses the message" {
    const dcid = [_]u8{0x98};
    const hello = "ClientHello bytes that do not fit";
    const client_secret: [protection.secret_length]u8 = @splat(0x63);
    const server_secret: [protection.secret_length]u8 = @splat(0x64);
    var stub: seam.Stub = .{
        .outbox = &.{.{ .level = .initial, .bytes = hello }},
        .handshake_secrets = .{ .client = &client_secret, .server = &server_secret },
    };
    var sent_initial: [8]u8 = undefined;
    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x99},
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &.{0x99}),
        .crypto_sent = .{ .initial = &sent_initial, .handshake = "", .app = "" },
    });

    var frames: [128]u8 = undefined;
    var datagram: [512]u8 = undefined;
    const before = client.initial.?.next_packet_number;

    // The capacity is the caller's and the machine respects it: a message that
    // does not fit is refused before any of it is framed, because half a
    // ClientHello fails at the far end and says nothing useful there. §20.1 gives
    // the caller CRYPTO_BUFFER_EXCEEDED to close with.
    try testing.expectError(error.NoSpace, client.writeHandshake(&frames, &datagram, @intCast(datagram.len), 0));
    // Nothing left: the packet number did not move and there is nothing to
    // replay. A truncated frame here would look like a sent flight.
    try testing.expectEqual(before, client.initial.?.next_packet_number);
    try testing.expectEqual(@as(usize, 0), client.replayCrypto(.initial).len);
}

test "RFC 9000 §8.1.2, every Initial a client sends carries the token" {
    const dcid = [_]u8{ 0xa1, 0xa2 };
    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xa3},
        .token = "address-validation",
    });

    var datagram: [256]u8 = undefined;
    const sent = try client.writeFrames(.initial, &pings(1), &datagram, .data(0));
    const long = try packet.parseLong(datagram[0..sent]);
    // §8.1.2: "The client MUST include the token in all Initial packets it
    // sends, unless a Retry replaces the token with a newer one."
    try testing.expectEqualStrings("address-validation", long.token);
    // §17.2.2: no other packet type has a token field, and `writeLong` refuses
    // one, so a machine that ever set this for another space would fail loudly.
    const secret: [protection.secret_length]u8 = @splat(0x55);
    const send_keys = protection.deriveSendKeys(&secret, .aes_128_gcm, .v1) catch unreachable;
    const recv_keys = protection.deriveReceiveKeys(&secret, .aes_128_gcm, .v1) catch unreachable;
    plantSpace(&client, .handshake, send_keys, recv_keys);
    var other: [256]u8 = undefined;
    const handshake = try client.writeFrames(.handshake, &pings(1), &other, .data(0));
    try testing.expectEqualStrings("", (try packet.parseLong(other[0..handshake])).token);
}

test "RFC 9000 §17.2.5.3, a Retry rekeys the Initial space and keeps its packet number" {
    const dcid = [_]u8{ 0xb1, 0xb2 };
    const client_scid = [_]u8{ 0xb3, 0xb4 };
    const retry_scid = [_]u8{ 0xb5, 0xb6, 0xb7 };
    const hello = "ClientHello bytes";
    const client_secret: [protection.secret_length]u8 = @splat(0x71);
    const server_secret: [protection.secret_length]u8 = @splat(0x72);
    var stub: seam.Stub = .{
        .outbox = &.{.{ .level = .initial, .bytes = hello }},
        .handshake_secrets = .{ .client = &client_secret, .server = &server_secret },
    };
    var sent_initial: [64]u8 = undefined;
    var retry_storage: [64]u8 = undefined;
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_scid,
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &client_scid),
        .crypto_sent = .{ .initial = &sent_initial, .handshake = "", .app = "" },
        .retry_storage = &retry_storage,
    });

    var frames: [1400]u8 = undefined;
    var datagram: [1400]u8 = undefined;
    _ = (try client.writeHandshake(
        &frames,
        &datagram,
        @intCast(datagram.len),
        0,
    )) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 1), client.initial.?.next_packet_number);

    // The server challenges (§17.2.5), naming its own connection ID and a token.
    var retry_bytes: [256]u8 = undefined;
    const retry_length = try setup.Retry.write(&retry_bytes, &dcid, .{
        .destination_connection_id = &client_scid,
        .source_connection_id = &retry_scid,
        .token = "retry-token",
    });
    const retry = try packet.parseRetry(try packet.parseInvariant(retry_bytes[0..retry_length]));

    // §17.2.5.2: the tag validates against the client's first Destination
    // Connection ID, which is why the machine kept it as the "original" one.
    try testing.expectEqual(
        setup.Client.Outcome.accepted,
        try client.onRetry(&retry, retry_bytes[0..retry_length]),
    );
    try testing.expectEqualSlices(u8, &retry_scid, client.destination_connection_id);
    try testing.expectEqualStrings("retry-token", client.token);
    // §17.2.5.3: the packet number is not reset, and it did not restart here.
    try testing.expectEqual(@as(u64, 1), client.initial.?.next_packet_number);
    // §13.3: the ClientHello survives the rekey, because it is the thing the
    // Retry exists to make the client send again.
    try testing.expectEqualStrings(hello, client.replayCrypto(.initial));

    // The connection ID and token were borrowed from the datagram, and the caller
    // reuses that buffer for the next packet. The machine copied them, so
    // overwriting the bytes it read changes nothing about what it sends.
    @memset(retry_bytes[0..retry_length], 0xee);

    // The keys are the ones the server derives from its own Source Connection ID
    // (§5.2 of RFC 9001), which is what makes the retried Initial readable at
    // all. The client re-sends its flight at offset zero under the new keys, and
    // the server opens it and sees packet number 1: continued, not restarted.
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &retry_scid,
        .destination_connection_id = &client_scid,
        .source_connection_id = &retry_scid,
    });
    var payload: [128]u8 = undefined;
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .crypto = .{
        .offset = 0,
        .data = client.replayCrypto(.initial),
    } });
    const resent = try client.writeFrames(.initial, writer.written(), &datagram, .data(0));

    const long = try packet.parseLong(datagram[0..resent]);
    try testing.expectEqualStrings("retry-token", long.token);
    try testing.expectEqualSlices(u8, &retry_scid, long.destination_connection_id);

    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames_in: [8]frame.Frame = undefined;
    const opened = try server.feed(datagram[0..resent], &plaintext, &frames_in, &stream_events, &report, 0);
    try testing.expectEqual(.initial, opened.space);
    try testing.expectEqual(@as(u64, 1), opened.packet_number);
}

test "RFC 9287 §3, a clear QUIC bit on a Retry is ignored unless we advertised" {
    const dcid = [_]u8{ 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8 };
    const client_scid = [_]u8{ 0xa1, 0xa2 };
    const retry_scid = [_]u8{ 0xb1, 0xb2, 0xb3, 0xb4 };

    var retry_bytes: [256]u8 = undefined;
    const retry_length = try setup.Retry.write(&retry_bytes, &dcid, .{
        .destination_connection_id = &client_scid,
        .source_connection_id = &retry_scid,
        .token = "retry-token",
    });

    // §17.2.5 draws a Retry header with the fixed bit set, and RFC 9287 §3.1
    // lets a server clear it only toward a client that advertised. Clearing the
    // bit after the tag was computed would fail authentication rather than test
    // the policy, so the tag is recomputed over the modified header: this is a
    // well-formed, correctly tagged Retry whose only fault is the QUIC bit.
    retry_bytes[0] &= ~@as(u8, 0x40);
    const tag = setup.Retry.integrityTag(.v1, &dcid, retry_bytes[0 .. retry_length - protection.tag_length]);
    @memcpy(retry_bytes[retry_length - protection.tag_length ..][0..protection.tag_length], &tag);
    const retry = try packet.parseRetry(try packet.parseInvariant(retry_bytes[0..retry_length]));

    var initial_storage: [128]u8 = undefined;
    var quiet_storage: [64]u8 = undefined;
    var quiet_loss: LossTables = .{};
    var quiet: Conn = .init(.{
        .role = .client,
        .loss = quiet_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_scid,
        .crypto_sent = .{ .initial = &initial_storage, .handshake = "", .app = "" },
        .retry_storage = &quiet_storage,
    });
    try testing.expectEqual(
        setup.Client.Outcome.ignored,
        try quiet.onRetry(&retry, retry_bytes[0..retry_length]),
    );
    // Nothing was adopted, so the client still answers to the name it chose.
    try testing.expectEqualSlices(u8, &dcid, quiet.destination_connection_id);
    try testing.expectEqualStrings("", quiet.token);

    // The same Retry, from a client that did advertise the parameter: accepted,
    // and the new name and token are adopted (§17.2.5.3).
    var greasing_storage: [64]u8 = undefined;
    var greasing_loss: LossTables = .{};
    var greasing: Conn = .init(.{
        .role = .client,
        .loss = greasing_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_scid,
        .crypto_sent = .{ .initial = &initial_storage, .handshake = "", .app = "" },
        .retry_storage = &greasing_storage,
        .grease_quic_bit = true,
    });
    try testing.expectEqual(
        setup.Client.Outcome.accepted,
        try greasing.onRetry(&retry, retry_bytes[0..retry_length]),
    );
    try testing.expectEqualSlices(u8, &retry_scid, greasing.destination_connection_id);
    try testing.expectEqualStrings("retry-token", greasing.token);
}

test "RFC 9000 §17.2.5.2, a Retry that is not ours, or is late, is ignored" {
    const dcid = [_]u8{0xb8};
    const client_scid = [_]u8{ 0xb9, 0xba };
    const retry_scid = [_]u8{ 0xbb, 0xbc };
    var retry_storage: [64]u8 = undefined;
    var client_loss: LossTables = .{};
    var adopted_cid: [20]u8 = undefined;
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_scid,
        .connection_id_storage = &adopted_cid,
        .retry_storage = &retry_storage,
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &client_scid,
        .source_connection_id = &retry_scid,
    });

    var retry_bytes: [256]u8 = undefined;
    var datagram: [256]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;

    // A Retry that names some other connection: discarded before its tag is even
    // checked, and the connection is untouched.
    const elsewhere = [_]u8{ 0xcc, 0xcd };
    const wrong_length = try setup.Retry.write(&retry_bytes, &dcid, .{
        .destination_connection_id = &elsewhere,
        .source_connection_id = &retry_scid,
        .token = "retry-token",
    });
    const wrong = try packet.parseRetry(try packet.parseInvariant(retry_bytes[0..wrong_length]));
    try testing.expectEqual(setup.Client.Outcome.ignored, try client.onRetry(&wrong, retry_bytes[0..wrong_length]));
    try testing.expectEqualSlices(u8, &dcid, client.destination_connection_id);
    try testing.expectEqualStrings("", client.token);

    // The same Retry, correctly addressed, after anything at all has arrived
    // from the server: too late (§17.2.5.2).
    const sent = try server.writeFrames(.initial, &pings(1), &datagram, .data(0));
    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    _ = try client.feed(datagram[0..sent], &plaintext, &frames, &stream_events, &report, 0);
    // §7.2: that Initial named the server, so the destination is its Source
    // Connection ID now.
    try testing.expectEqualSlices(u8, &retry_scid, client.destination_connection_id);

    const length = try setup.Retry.write(&retry_bytes, &dcid, .{
        .destination_connection_id = &client_scid,
        .source_connection_id = &retry_scid,
        .token = "retry-token",
    });
    const late = try packet.parseRetry(try packet.parseInvariant(retry_bytes[0..length]));
    try testing.expectEqual(setup.Client.Outcome.ignored, try client.onRetry(&late, retry_bytes[0..length]));
    // The late Retry changed nothing: the name the server gave still stands.
    try testing.expectEqualSlices(u8, &retry_scid, client.destination_connection_id);

    // A server has no attempt, and says so rather than pretending it ignored a
    // packet it was never meant to see.
    try testing.expectError(error.WrongRole, server.onRetry(&late, retry_bytes[0..length]));
}

test "RFC 9000 §4.6, a finished stream returns its credit as MAX_STREAMS" {
    const dcid = [_]u8{0xc1};
    var ring: [64]u8 = undefined;
    var slots: [2]StreamTable.Slot = undefined;
    var streams: [2]Conn.Stream = .{ Conn.Stream.init("", &ring, 64), Conn.Stream.empty };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xc2},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0xc2},
        .source_connection_id = &dcid,
        .stream_slots = &slots,
        .streams = &streams,
        .receive_limit = 1024,
        .max_streams_bidi = 1,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x31);
    const server_secret: [protection.secret_length]u8 = @splat(0x32);
    installApp(&client, &server, client_secret, server_secret);

    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var payload: [64]u8 = undefined;
    var owed: [4]frame.Frame = undefined;

    // Nothing has closed, so nothing is owed.
    try testing.expectEqual(@as(usize, 0), server.flowControlOwed(&owed, 0).len);

    // The peer opens stream 0 and finishes it.
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 0,
        .offset = 0,
        .data = "done",
        .fin = true,
        .length_present = true,
    } });
    const sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    _ = try server.feed(datagram[0..sent], &plaintext, &frames, &stream_events, &report, 0);

    // The receive half has every byte but the application has not read it, so
    // the stream is not finished and freeing its slot is refused: a peer's next
    // frame would open it again on the same buffers.
    try testing.expectError(error.StreamState, server.closeStream(0));

    const entry = server.stream(0) orelse return error.TestUnexpectedResult;
    var read_buffer: [16]u8 = undefined;
    const read = try entry.recv.readInto(&read_buffer);
    try testing.expectEqualStrings("done", read_buffer[0..read]);

    try server.closeStream(0);
    try testing.expect(server.stream(0) == null);

    // §4.6: the credit comes back as a raise the caller can send, and only once.
    const due = server.flowControlOwed(&owed, 0);
    try testing.expectEqual(@as(usize, 1), due.len);
    try testing.expectEqual(frame.Direction.bidi, due[0].max_streams.direction);
    try testing.expectEqual(@as(u64, 2), due[0].max_streams.maximum);
    // Deciding is not raising: until the frame leaves, it is still owed.
    try testing.expectEqual(@as(usize, 1), server.flowControlOwed(&owed, 0).len);
    try testing.expectEqual(@as(u64, 1), server.streams_advertised.bidi);

    var control_bytes: [64]u8 = undefined;
    _ = (try server.writeFlowControl(&owed, &control_bytes, &datagram, @intCast(datagram.len), 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 2), server.streams_advertised.bidi);
    try testing.expectEqual(@as(usize, 0), server.flowControlOwed(&owed, 0).len);

    // A frame that names a lower count cannot walk the credit back.
    server.onFlowControlSent(1, &.{.{ .max_streams = .{ .direction = .bidi, .maximum = 1 } }}, 0);
    try testing.expectEqual(@as(u64, 2), server.streams_advertised.bidi);
}

test "RFC 9000 §4.6, closing a stream this endpoint opened grants no credit" {
    const dcid = [_]u8{0xc3};
    var send_buffer: [64]u8 = undefined;
    var ring: [64]u8 = undefined;
    var slots: [2]StreamTable.Slot = undefined;
    var streams: [2]Conn.Stream = .{
        Conn.Stream.init(&send_buffer, &ring, 64),
        Conn.Stream.empty,
    };
    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xc4},
        .stream_slots = &slots,
        .streams = &streams,
        .peer = .{
            .max_data = 64,

            .stream_data = .{ .bidi_remote = 0, .bidi_local = 0, .uni = 64 },

            .max_streams = .{ .bidi = 8, .uni = 8 },
        },
        .max_streams_bidi = 1,
    });

    var owed: [4]frame.Frame = undefined;

    // A locally opened unidirectional stream — the client's first is 2 — written
    // and acknowledged to its final size, so its only half is terminal.
    const entry = try client.openStream(2);
    try entry.send.write("bytes");
    try entry.send.finish();
    var sent: u64 = 0;
    while (entry.send.nextSegment(64)) |next| {
        sent += next.data.len;
        try entry.send.onAck(next.offset, @intCast(next.data.len), next.fin);
    }
    try testing.expectEqual(@as(u64, 5), sent);
    try testing.expectEqual(SendStream.State.data_recvd, entry.send.state);

    try client.closeStream(2);
    try testing.expect(client.stream(2) == null);
    // §4.6: the slot is free again, but the peer never spent credit on this
    // stream, so no MAX_STREAMS is owed and none may be invented.
    try testing.expectEqual(@as(usize, 0), client.flowControlOwed(&owed, 0).len);
    try testing.expectEqual(@as(u64, 1), client.streams_allowed.bidi);
    try testing.expectEqual(@as(u64, 0), client.streams_allowed.uni);
}

test "RFC 9000 §19.3.1, received numbers become the ACK ranges the wire wants" {
    const dcid = [_]u8{ 1, 2, 3 };
    var loss: LossTables = .{};
    var conn: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{4},
    });

    // 10, 11, 12 arrive together: one range, no pairs.
    conn.initial.?.record(10);
    conn.initial.?.record(11);
    conn.initial.?.record(12);
    try testing.expectEqual(@as(u8, 1), conn.initial.?.range_count);
    try testing.expectEqual(@as(u64, 12), conn.initial.?.ranges[0].largest);
    try testing.expectEqual(@as(u64, 10), conn.initial.?.ranges[0].smallest);

    var scratch: [ack_payload_len]u8 = undefined;
    var cursor: Cursor = .init(try ackPayload(&conn.initial.?, &scratch));
    var ack = (try frame.read(&cursor)).ack;
    try testing.expectEqual(@as(u64, 12), ack.largest);
    try testing.expectEqual(@as(u64, 2), ack.first_range);
    try testing.expectEqual(@as(u64, 0), ack.range_count);

    // A gap at 13 through 19 and a later range at 20..21.
    conn.initial.?.record(20);
    conn.initial.?.record(21);
    try testing.expectEqual(@as(u8, 2), conn.initial.?.range_count);
    try testing.expectEqual(@as(u64, 21), conn.initial.?.ranges[0].largest);
    try testing.expectEqual(@as(u64, 12), conn.initial.?.ranges[1].largest);

    var second: [ack_payload_len]u8 = undefined;
    cursor = .init(try ackPayload(&conn.initial.?, &second));
    ack = (try frame.read(&cursor)).ack;
    try testing.expectEqual(@as(u64, 21), ack.largest);
    try testing.expectEqual(@as(u64, 1), ack.first_range);
    try testing.expectEqual(@as(u64, 1), ack.range_count);

    // The seven unacknowledged numbers between the ranges are encoded as a gap
    // of six (§19.3.1).
    var ranges = ack.ranges();
    const range = (try ranges.next()).?;
    try testing.expectEqual(@as(u64, 6), range.gap);
    try testing.expectEqual(@as(u64, 2), range.length);
}

test "RFC 9000 §19.3.1, a number that bridges two ranges merges them" {
    const dcid = [_]u8{5};
    var loss: LossTables = .{};
    var conn: Conn = .init(.{
        .role = .server,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{6},
    });

    conn.initial.?.record(10);
    conn.initial.?.record(8);
    try testing.expectEqual(@as(u8, 2), conn.initial.?.range_count);

    // 9 closes the gap: one range, 8 through 10.
    conn.initial.?.record(9);
    try testing.expectEqual(@as(u8, 1), conn.initial.?.range_count);
    try testing.expectEqual(@as(u64, 10), conn.initial.?.ranges[0].largest);
    try testing.expectEqual(@as(u64, 8), conn.initial.?.ranges[0].smallest);

    // A duplicate changes nothing.
    conn.initial.?.record(9);
    try testing.expectEqual(@as(u8, 1), conn.initial.?.range_count);
}

test "a full range table forgets the oldest range and only that" {
    const dcid = [_]u8{7};
    var loss: LossTables = .{};
    var conn: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{8},
    });

    // Two more isolated ranges than the table holds, one per ten numbers.
    var index: u64 = 0;
    while (index < range_capacity + 2) : (index += 1) conn.initial.?.record(index * 10);

    try testing.expectEqual(@as(u16, range_capacity), conn.initial.?.range_count);
    // §13.2.4 allows forgetting: the newest is kept and the oldest two are gone.
    try testing.expectEqual(@as(u64, (range_capacity + 1) * 10), conn.initial.?.ranges[0].largest);
    try testing.expectEqual(@as(u64, 20), conn.initial.?.ranges[range_capacity - 1].largest);

    var scratch: [ack_payload_len]u8 = undefined;
    var cursor: Cursor = .init(try ackPayload(&conn.initial.?, &scratch));
    const ack = (try frame.read(&cursor)).ack;
    try testing.expectEqual(@as(u64, range_capacity - 1), ack.range_count);
}

test "fuzz the datagram walk" {
    // The parser an attacker reaches: any bytes, any length, with keys they did
    // not choose. Nothing here may panic, and a packet that opens is either
    // acted on or dropped by name.
    try testing.fuzz({}, struct {
        fn run(_: void, smith: *testing.Smith) anyerror!void {
            const dcid = [_]u8{ 0x4f, 0x50, 0x51 };
            var loss: LossTables = .{};
            var conn: Conn = .init(.{
                .role = .server,
                .loss = loss.value(),
                .original_destination_connection_id = &dcid,
                .destination_connection_id = &.{ 0x52, 0x53 },
                .source_connection_id = &dcid,
            });

            var bytes: [1500]u8 = undefined;
            const input = bytes[0..smith.slice(&bytes)];

            var acked: [16]Recovery.SentPacket = undefined;
            var lost: [16]Recovery.SentPacket = undefined;
            var report: Recovery.Events = .init(&acked, &lost);
            var stream_events: [16]StreamEvent = undefined;
            var plaintext: [1500]u8 = undefined;
            var frames: [16]frame.Frame = undefined;

            var walk: Datagram = .init(input);
            while (true) {
                const opened = walk.next(
                    &conn,
                    &plaintext,
                    &frames,
                    &stream_events,
                    &report,
                    0,
                ) catch |err| switch (err) {
                    // §12.4: a frame inside a packet that opened is a connection
                    // error, which is a value here, not a crash.
                    error.NoSpace => return,
                    else => return,
                };
                // The frames borrow the plaintext buffer, so the next call
                // invalidates them; the walk only needs to reach the end.
                if (opened == null) return;
            }
        }
    }.run, .{});
}

test "RFC 9287 §3, a clear QUIC bit is refused unless we advertised the parameter" {
    // §17.2 says a packet with the QUIC bit clear is invalid in version 1, and
    // §3 of RFC 9287 makes the exception exact: a peer may clear it only toward
    // an endpoint that sent `grease_quic_bit`. The codec reports the bit, so the
    // refusal is the machine's and follows what this endpoint advertised.
    //
    // `Datagram.next` swallows a `locate` failure into `dropped`, which is the
    // right answer on the wire and no answer in a test, so this asks `locate`.
    const dcid = [_]u8{ 0x4f, 0x50 };
    var bytes: [64]u8 = @splat(0xaa);
    bytes[0] = 0x00;

    var quiet_loss: LossTables = .{};
    const quiet: Conn = .init(.{
        .role = .server,
        .loss = quiet_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &dcid,
    });
    try testing.expectError(error.FixedBitZero, quiet.locate(&bytes));

    // The same bytes, from an endpoint that did advertise: the first byte is no
    // longer the reason to refuse, and the packet is located in the 1-RTT space.
    var greasing_loss: LossTables = .{};
    const greasing: Conn = .init(.{
        .role = .server,
        .loss = greasing_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &dcid,
        .grease_quic_bit = true,
    });
    const located = try greasing.locate(&bytes);
    try testing.expectEqual(SpaceId.app, located.id);

    // A long header is the same question on the other path, and the bit is above
    // the header protection mask there too. 0x83 is a version 1 Initial with the
    // QUIC bit clear: form 0x80, type 0b00, four-byte packet number.
    var initial: [17]u8 = .{
        0x83,
        0x00,
        0x00,
        0x00,
        0x01,
        0x02,
        0x4f,
        0x50,
        0x02,
        0x4f,
        0x50,
        0x00,
        0x04,
        0xaa,
        0xaa,
        0xaa,
        0xaa,
    };
    try testing.expectError(error.FixedBitZero, quiet.locate(&initial));
    const long_located = try greasing.locate(&initial);
    try testing.expectEqual(SpaceId.initial, long_located.id);
}

test "RFC 9000 §19.8, a packed packet reports its number and the frames it carried" {
    const dcid = [_]u8{ 0xd1, 0xd2 };
    var client_send_a: [64]u8 = undefined;
    var client_send_b: [64]u8 = undefined;
    var client_ring: [64]u8 = undefined;
    var client_ring_b: [64]u8 = undefined;
    var client_slots: [2]StreamTable.Slot = undefined;
    var client_streams: [2]Conn.Stream = .{
        Conn.Stream.init(&client_send_a, &client_ring, 64),
        Conn.Stream.init(&client_send_b, &client_ring_b, 64),
    };
    var server_ring: [64]u8 = undefined;
    var server_ring_b: [64]u8 = undefined;
    var server_slots: [2]StreamTable.Slot = undefined;
    var server_streams: [2]Conn.Stream = .{
        Conn.Stream.init("", &server_ring, 64),
        Conn.Stream.init("", &server_ring_b, 64),
    };

    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xd3},
        .stream_slots = &client_slots,
        .streams = &client_streams,
        .peer = .{
            .max_data = 64,
            .stream_data = .{ .bidi_remote = 64, .bidi_local = 64, .uni = 0 },
            .max_streams = .{ .bidi = 8, .uni = 8 },
        },
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0xd3},
        .source_connection_id = &dcid,
        .stream_slots = &server_slots,
        .streams = &server_streams,
        .receive_limit = 1024,
        .max_streams_bidi = 2,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x41);
    const server_secret: [protection.secret_length]u8 = @splat(0x42);
    installApp(&client, &server, client_secret, server_secret);

    const first = try client.openStream(0);
    try first.send.write("alpha");
    const second = try client.openStream(4);
    try second.send.write("beta");

    var offers = [_]Offer{
        .{ .stream_id = 0, .length = 64 },
        .{ .stream_id = 4, .length = 64 },
    };
    var written: [2]Written = undefined;
    var frame_bytes: [256]u8 = undefined;
    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var parsed: [8]frame.Frame = undefined;
    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;

    const flight = (try client.writeStreams(.{
        .offers = &offers,
        .frames = &frame_bytes,
        .out = &datagram,
        .written = &written,
        .max_payload = 512,
        .now = 0,
    })) orelse return error.TestUnexpectedResult;

    // The caller's order is the wire order, and each record says where in the
    // stream the bytes came from and how many went.
    try testing.expectEqual(@as(u64, 0), flight.number);
    try testing.expectEqual(@as(usize, 2), flight.frames.len);
    try testing.expectEqual(@as(u64, 0), flight.frames[0].stream_id);
    try testing.expectEqual(@as(u64, 0), flight.frames[0].offset);
    try testing.expectEqual(@as(u32, 5), flight.frames[0].length);
    try testing.expectEqual(@as(u64, 4), flight.frames[1].stream_id);
    try testing.expectEqual(@as(u32, 4), flight.frames[1].length);
    try testing.expectEqual(Consumed{ .taken = 2, .partial = 0 }, flight.consumed);

    // The peer reads both streams out of that one packet.
    _ = try server.feed(datagram[0..flight.length], &plaintext, &parsed, &stream_events, &report, 0);
    const received = server.stream(4) orelse return error.TestUnexpectedResult;
    var read: [16]u8 = undefined;
    const count = try received.recv.readInto(&read);
    try testing.expectEqualStrings("beta", read[0..count]);

    // And the number the machine reported is the number the acknowledgment
    // names, which is the whole point: the caller's record of packet 0 can now
    // be dropped, or that record can be resent if packet 0 is declared lost.
    const ack = (try server.writeAck(.app, &datagram, @intCast(datagram.len), 0)).?;
    _ = try client.feed(datagram[0..ack], &plaintext, &parsed, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 1), report.ackedPackets().len);
    try testing.expectEqual(flight.number, report.ackedPackets()[0].packet_number);
}

test "RFC 9000 §13.2.1, an ACK-only packet owes no acknowledgment" {
    const dcid = [_]u8{0xd6};
    var client_send: [64]u8 = undefined;
    var client_ring: [64]u8 = undefined;
    var client_slots: [1]StreamTable.Slot = undefined;
    var client_streams: [1]Conn.Stream = .{
        Conn.Stream.init(&client_send, &client_ring, 64),
    };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0xd6},
        .source_connection_id = &dcid,
        .stream_slots = &client_slots,
        .streams = &client_streams,
        .receive_limit = 1024,
        .peer = .{
            .max_data = 64,
            .stream_data = .{ .bidi_remote = 64, .bidi_local = 64, .uni = 0 },
            .max_streams = .{ .bidi = 8, .uni = 8 },
        },
    });
    var server_ring: [64]u8 = undefined;
    var server_slots: [1]StreamTable.Slot = undefined;
    var server_streams: [1]Conn.Stream = .{
        Conn.Stream.init("", &server_ring, 64),
    };
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0xd6},
        .source_connection_id = &dcid,
        .stream_slots = &server_slots,
        .streams = &server_streams,
        .receive_limit = 1024,
        .max_streams_bidi = 1,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x61);
    const server_secret: [protection.secret_length]u8 = @splat(0x62);
    installApp(&client, &server, client_secret, server_secret);

    // One ack-eliciting packet from the client: the server owes an ACK for it.
    const first = try client.openStream(0);
    try first.send.write("x");
    var offers = [_]Offer{.{ .stream_id = 0, .length = 64 }};
    var written: [1]Written = undefined;
    var frame_bytes: [256]u8 = undefined;
    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var parsed: [8]frame.Frame = undefined;
    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;

    const flight = (try client.writeStreams(.{
        .offers = &offers,
        .frames = &frame_bytes,
        .out = &datagram,
        .written = &written,
        .max_payload = 512,
        .now = 0,
    })) orelse return error.TestUnexpectedResult;
    _ = try server.feed(datagram[0..flight.length], &plaintext, &parsed, &stream_events, &report, 0);
    try testing.expect(server.ackOwed(.app));

    // The server's acknowledgment is ACK-only, so the client owes nothing back.
    // Without that rule the two acknowledge each other forever and no idle
    // timer ever expires.
    const ack = (try server.writeAck(.app, &datagram, @intCast(datagram.len), 0)).?;
    const opened = try client.feed(datagram[0..ack], &plaintext, &parsed, &stream_events, &report, 0);
    try testing.expect(!opened.ack_eliciting);
    try testing.expect(!client.ackOwed(.app));
}

test "RFC 9000 §4.1, a packet that fits part of an offer says where to resume" {
    const dcid = [_]u8{0xd4};
    var send_buffer: [64]u8 = undefined;
    var ring: [64]u8 = undefined;
    var slots: [2]StreamTable.Slot = undefined;
    var streams: [2]Conn.Stream = .{
        Conn.Stream.init(&send_buffer, &ring, 64),
        Conn.Stream.empty,
    };
    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xd5},
        .stream_slots = &slots,
        .streams = &streams,
        .peer = .{
            .max_data = 64,
            .stream_data = .{ .bidi_remote = 64, .bidi_local = 64, .uni = 0 },
            .max_streams = .{ .bidi = 8, .uni = 8 },
        },
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x43);
    installApp(&client, &client, client_secret, client_secret);

    const entry = try client.openStream(0);
    try entry.send.write("0123456789abcdefghij");

    var written: [1]Written = undefined;
    var frame_bytes: [256]u8 = undefined;
    var datagram: [512]u8 = undefined;

    // A budget of 20 payload bytes: the frame's own header takes 11 at its
    // One-byte type, one-byte stream id, zero-byte offset (offset 0), and
    // one-byte length leave 17 bytes of data in a 20-byte payload budget.
    var offers = [_]Offer{.{ .stream_id = 0, .length = 20 }};
    const first = (try client.writeStreams(.{
        .offers = &offers,
        .frames = &frame_bytes,
        .out = &datagram,
        .written = &written,
        .max_payload = 20,
        .now = 0,
    })) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u32, 17), first.frames[0].length);
    // The offer was not finished, and the answer says exactly how much of it
    // went: the caller re-offers the last three bytes rather than all twenty.
    try testing.expectEqual(Consumed{ .taken = 0, .partial = 17 }, first.consumed);
    // The budget was spent to the byte, so the packet was not cut short by a
    // lack of data: the caller's congestion window bought something.
    try testing.expectEqual(@as(u32, 0), first.remaining);

    // The re-offer, from where the machine said to resume.
    offers[0].length = 20 - first.consumed.partial;
    const second = (try client.writeStreams(.{
        .offers = offers[first.consumed.taken..],
        .frames = &frame_bytes,
        .out = &datagram,
        .written = &written,
        .max_payload = 512,
        .now = 0,
    })) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 1), second.number);
    try testing.expectEqual(@as(u32, 3), second.frames[0].length);
    // §19.8: the offset is the stream's, not the caller's, so the peer sees the
    // second half exactly where the first ended.
    try testing.expectEqual(@as(u64, 17), second.frames[0].offset);
    try testing.expectEqual(Consumed{ .taken = 1, .partial = 0 }, second.consumed);
    // Every byte the stream had went in and the offer list ended. The peer's
    // 64-byte connection window has 44 bytes left after 17 + 3 stream bytes
    // (RFC 9000 §4.1 charges only stream payload bytes, not frame headers).
    try testing.expectEqual(@as(u32, 44), second.remaining);
}

test "RFC 9000 §4.1, a window with no room is a different answer from a used one" {
    const dcid = [_]u8{0xd6};
    var send_buffer: [64]u8 = undefined;
    var ring: [64]u8 = undefined;
    var slots: [2]StreamTable.Slot = undefined;
    var streams: [2]Conn.Stream = .{
        Conn.Stream.init(&send_buffer, &ring, 64),
        Conn.Stream.empty,
    };
    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xd7},
        .stream_slots = &slots,
        .streams = &streams,
        .peer = .{
            .max_data = 64,
            .stream_data = .{ .bidi_remote = 64, .bidi_local = 64, .uni = 0 },
            .max_streams = .{ .bidi = 8, .uni = 8 },
        },
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x44);
    installApp(&client, &client, client_secret, client_secret);

    const entry = try client.openStream(0);
    _ = try entry.send.write("bytes");

    var written: [1]Written = undefined;
    var frame_bytes: [256]u8 = undefined;
    var datagram: [512]u8 = undefined;
    const packing: Packing = .{
        .offers = &.{.{ .stream_id = 0, .length = 64 }},
        .frames = &frame_bytes,
        .out = &datagram,
        .written = &written,
        .max_payload = 0,
        .now = 0,
    };

    // Null, because nothing fit at all — not a partial packet with no frames.
    try testing.expect((try client.writeStreams(packing)) == null);
    // And nothing moved: no bytes were marked sent and no packet number was
    // spent on a packet that did not leave.
    try testing.expectEqual(@as(u64, 0), entry.send.sent);
    try testing.expectEqual(@as(u64, 0), client.app.?.next_packet_number);

    // With room, the same call is a packet.
    var roomy = packing;
    roomy.max_payload = 512;
    try testing.expect((try client.writeStreams(roomy)) != null);
    try testing.expectEqual(@as(u64, 5), entry.send.sent);
}

/// One endpoint's loss state, where a caller keeps it: outside `Conn`.
///
/// A test never reads these tables; `report` is what it reads. They exist so that
/// every `Conn` in this file is built the way a caller must build one, including
/// the three tables `Recovery.Space` records into.
const LossTables = struct {
    shared: Recovery = .init,
    spaces: [3]Recovery.Space = undefined,
    sent_initial: [16]Recovery.SentPacket = undefined,
    sent_handshake: [16]Recovery.SentPacket = undefined,
    sent_app: [16]Recovery.SentPacket = undefined,
    sent_streams: [16]SentStreams = @splat(SentStreams.empty),

    /// The handles for `Conn.Config.loss`, pointing at this local's storage.
    fn value(self: *LossTables) Conn.Loss {
        return .{
            .shared = &self.shared,
            .spaces = &self.spaces,
            .sent_initial = &self.sent_initial,
            .sent_handshake = &self.sent_handshake,
            .sent_app = &self.sent_app,
            .sent_streams = &self.sent_streams,
        };
    }
};

test "RFC 9001 §5.2, two machines exchange an Initial and one acknowledges" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    var client_loss: LossTables = .{};
    var adopted_cid: [20]u8 = undefined;
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{ 0xc1, 0xc2 },
        .connection_id_storage = &adopted_cid,
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{ 0xc1, 0xc2 },
        .source_connection_id = &.{ 0x5e, 0x5e },
    });

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;

    // Nothing has arrived yet, so there is nothing to acknowledge.
    try testing.expectError(
        error.NothingToAcknowledge,
        server.writeAck(.initial, &datagram, @intCast(datagram.len), 0),
    );

    const payload = pings(4);
    var frames: [8]frame.Frame = undefined;

    const sent = try client.writeFrames(.initial, &payload, &datagram, .data(0));
    const at_server = try server.feed(datagram[0..sent], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(.initial, at_server.space);
    try testing.expectEqual(@as(u64, 0), at_server.packet_number);
    // §19.1 and §19.2: padding and PING have nothing for the machine to do, so
    // they are the frames the machine hands to the caller.
    try testing.expectEqual(@as(usize, 4), at_server.frames.len);
    try testing.expect(at_server.frames[0] == .ping);

    // §13.2.1: the one question a caller asks is which spaces owe an
    // acknowledgment, and the answer is the list of spaces rather than three
    // calls it has to remember to make. Only Initial has anything here, and the
    // Handshake space has no keys, so it cannot appear.
    var due: [3]SpaceId = undefined;
    try testing.expectEqualSlices(SpaceId, &.{.initial}, server.acksOwed(&due));

    // The server answers with an ACK for packet 0.
    const ack_len = (try server.writeAck(.initial, &datagram, @intCast(datagram.len), 0)).?;
    try testing.expect(!server.ackOwed(.initial));
    try testing.expectEqual(@as(usize, 0), server.acksOwed(&due).len);

    // §13.2: the acknowledgment is the machine's to act on, so it leaves the
    // packet as a sent-packet record rather than as an event for the caller.
    const at_client = try client.feed(datagram[0..ack_len], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 0), at_client.frames.len);
    try testing.expectEqual(@as(usize, 1), report.ackedPackets().len);
    try testing.expectEqual(@as(u64, 0), report.ackedPackets()[0].packet_number);
    try testing.expectEqual(@as(usize, 0), client.initial.?.recovery.inFlight().len);
}

test "RFC 9000 §8.1, an opening is proven by opening its packet, and the datagram is left as it came" {
    const named_server = [_]u8{ 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(clientConfig(&named_server, &.{ 0xc1, 0xc2 }, client_loss.value()));
    const payload = pings(4);
    var datagram: [512]u8 = undefined;
    const sent = try client.writeFrames(.initial, &payload, &datagram, .data(0));

    var id_storage: [40]u8 = undefined;
    const opening: Opening = try .fromDatagram(datagram[0..sent], &id_storage, false);
    var copy: [512]u8 = undefined;
    var plaintext: [512]u8 = undefined;
    const before = datagram;
    try opening.authenticate(datagram[0..sent], &copy, &plaintext);
    try testing.expectEqualSlices(u8, &before, &datagram);

    // A packet that does not fit the copy is refused, not truncated.
    try testing.expectError(error.NoSpace, opening.authenticate(datagram[0..sent], copy[0 .. sent - 1], &plaintext));

    // One flipped bit in the tag, and a Length field that reaches past the
    // datagram: neither opens, and neither is the machine's to see.
    var forged = datagram;
    forged[sent - 1] ^= 0x01;
    try testing.expectError(error.AuthenticationFailed, opening.authenticate(forged[0..sent], &copy, &plaintext));
    try testing.expectError(error.LengthPastEnd, opening.authenticate(datagram[0 .. sent - 1], &copy, &plaintext));
}

test "RFC 9000 §7.2, a server is built from the datagram that called it" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;

    // The client invents a name for the server, which is also the seed of the
    // Initial keys (RFC 9001 §5.2). Eight bytes because §7.2 asks for at least
    // that many in a first Initial.
    const named_server = [_]u8{ 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &named_server,
        .destination_connection_id = &named_server,
        .source_connection_id = &.{ 0xc1, 0xc2 },
    });

    const payload = pings(4);
    var datagram: [512]u8 = undefined;
    const sent = try client.writeFrames(.initial, &payload, &datagram, .data(0));

    // The server reads the identity out of those bytes, and calls itself
    // something the client has never seen.
    var id_storage: [40]u8 = undefined;
    const opening: Opening = try .fromDatagram(datagram[0..sent], &id_storage, false);
    try testing.expectEqualSlices(u8, &named_server, opening.destination_connection_id);
    try testing.expectEqualSlices(u8, &.{ 0xc1, 0xc2 }, opening.source_connection_id);

    const own_name = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    var server_loss: LossTables = .{};
    var server: Conn = .init(opening.serverConfig(&own_name, server_loss.value()));
    try testing.expectEqualSlices(u8, &.{ 0xc1, 0xc2 }, server.destination_connection_id);
    try testing.expectEqualSlices(u8, &own_name, server.source_connection_id);

    // The proof that the pairing is right: the Initial opens under the keys the
    // client's name seeded. Any other connection ID here is a packet that will
    // not decrypt.
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    const at_server = try server.feed(
        datagram[0..sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(.initial, at_server.space);
    try testing.expectEqual(@as(u64, 0), at_server.packet_number);

    // RFC 9287 §3: a peer may clear the QUIC bit only toward an endpoint that
    // advertised `grease_quic_bit`. Hand-clearing the bit on a sealed datagram
    // keeps this test on `fromDatagram` alone: the tag cannot verify afterwards,
    // and the judgment is on the header, before any AEAD. A machine configured
    // to grease would produce the same bytes through `writeFrames`, but the
    // subject here is the reader.
    var cleared: [512]u8 = undefined;
    @memcpy(cleared[0..sent], datagram[0..sent]);
    cleared[0] &= ~@as(u8, 0x40);
    try testing.expectError(
        error.FixedBitZero,
        Opening.fromDatagram(cleared[0..sent], &id_storage, false),
    );
    // The same bytes from an endpoint that did advertise are read, not refused:
    // the policy is the advertisement, not the bit.
    _ = try Opening.fromDatagram(cleared[0..sent], &id_storage, true);

    // A short header names a connection that is already open, so there is no
    // identity to read out of it.
    var short: [24]u8 = @splat(0);
    short[0] = 0x40;
    try testing.expectError(error.NotLongHeader, Opening.fromDatagram(&short, &id_storage, false));

    // A Handshake arrives after this endpoint has answered, and a Retry is this
    // endpoint's own packet.
    const handshake = [_]u8{ 0xe0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0 };
    try testing.expectError(error.NotInitial, Opening.fromDatagram(&handshake, &id_storage, false));
    const retry = [_]u8{ 0xf0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0 };
    try testing.expectError(error.NotInitial, Opening.fromDatagram(&retry, &id_storage, false));

    // §17.2.1: a Version Negotiation packet has no version and no type, and a
    // version this package does not implement is the caller's cue to answer with
    // Version Negotiation (§6).
    const negotiation = [_]u8{ 0xc0, 0, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0 };
    try testing.expectError(error.NotInitial, Opening.fromDatagram(&negotiation, &id_storage, false));
    const unknown = [_]u8{ 0xc0, 0x0a, 0x0a, 0x0a, 0x0a, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0 };
    try testing.expectError(error.UnsupportedVersion, Opening.fromDatagram(&unknown, &id_storage, false));

    // §7.2: with no Destination Connection ID the first Initial names nobody
    // and seeds nothing.
    const unnamed = [_]u8{ 0xc0, 0, 0, 0, 1, 0, 0 };
    try testing.expectError(error.InvalidConnectionId, Opening.fromDatagram(&unnamed, &id_storage, false));

    // The two names have to fit the caller's storage together, and a refusal
    // writes nothing.
    var tight: [9]u8 = @splat(0xff);
    try testing.expectError(error.NoSpace, Opening.fromDatagram(datagram[0..sent], &tight, false));
    const untouched: [9]u8 = @splat(0xff);
    try testing.expectEqualSlices(u8, &untouched, &tight);
}

test "RFC 9369 §3, a version 2 connection writes and opens version 2 Initials" {
    // The same first flight as the test above, under the other version: the
    // header carries 0x6b3343cf, the type bits are version 2's, and the keys
    // come from the version 2 salt and labels.
    const named_server = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .version = .v2,
        .loss = client_loss.value(),
        .original_destination_connection_id = &named_server,
        .destination_connection_id = &named_server,
        .source_connection_id = &.{ 0x41, 0x42 },
    });

    const payload = pings(4);
    var datagram: [512]u8 = undefined;
    const sent = try client.writeFrames(.initial, &payload, &datagram, .data(0));

    // The version is in the bytes, and the type bits are 0b01 rather than
    // version 1's 0b00.
    try testing.expectEqualSlices(u8, &.{ 0x6b, 0x33, 0x43, 0xcf }, datagram[1..5]);
    try testing.expectEqual(@as(u8, 0x01), (datagram[0] >> 4) & 0x03);

    var id_storage: [40]u8 = undefined;
    const opening: Opening = try .fromDatagram(datagram[0..sent], &id_storage, false);
    try testing.expectEqual(packet.Version.v2, opening.version);

    const own_name = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    var server_loss: LossTables = .{};
    var server: Conn = .init(opening.serverConfig(&own_name, server_loss.value()));
    try testing.expectEqual(packet.Version.v2, server.version);

    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;
    var acked: [4]Recovery.SentPacket = undefined;
    var lost: [4]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    const at_server = try server.feed(
        datagram[0..sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(.initial, at_server.space);

    // A version 2 machine refuses a version 1 packet, because answering it is
    // version negotiation's job and not a second set of Initial keys.
    var version_1: Conn = .init(opening.serverConfig(&own_name, server_loss.value()));
    version_1.version = .v1;
    try testing.expectError(
        error.UnsupportedVersion,
        version_1.feed(datagram[0..sent], &plaintext, &frames, &stream_events, &report, 0),
    );
}

// RFC 9368 §§2.1 and 4, RFC 9000 §6.2: only a valid response counts.
test "Version Negotiation checks both IDs and ignores a second negotiation" {
    var loss: LossTables = .{};
    var config = clientConfig("original", "client", loss.value());
    var client: Conn = .init(config);
    defer client.deinit();
    const valid: packet.VersionNegotiation = .{
        .destination_connection_id = "client",
        .source_connection_id = "original",
        .versions = &.{ 0x6b, 0x33, 0x43, 0xcf },
    };
    var wrong = valid;
    wrong.destination_connection_id = "other";
    try testing.expect(try client.onVersionNegotiation(&wrong) == .ignore);
    wrong = valid;
    wrong.source_connection_id = "other";
    try testing.expect(try client.onVersionNegotiation(&wrong) == .ignore);
    wrong = valid;
    wrong.versions = &.{ 0x6b, 0x33, 0x43, 0xcf, 0, 0, 0, 1 };
    try testing.expect(try client.onVersionNegotiation(&wrong) == .ignore);
    try testing.expect(try client.onVersionNegotiation(&valid) == .abandon);

    var second_loss: LossTables = .{};
    config.loss = second_loss.value();
    config.version_negotiated = true;
    var second: Conn = .init(config);
    defer second.deinit();
    try testing.expect(try second.onVersionNegotiation(&valid) == .ignore);
    try testing.expect(!second.attempt.?.responded);
}

// RFC 9368 §§2.1 and 4: the authenticated list must justify the original
// preference even if each ClientHello advertises only its own version.
test "Version Negotiation separates a fresh attempt from flight compatibility" {
    const policy: VersionPreference = .{ .original = .v2, .fallback = .v1 };
    try testing.expect(policy.valid());
    try testing.expect(!(VersionPreference{ .original = .v2, .fallback = .v2 }).valid());
    try testing.expect(!(VersionPreference{ .original = .v1, .fallback = .negotiation }).valid());
    const versions = [_]u8{ 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf };
    var params: TransportParameters = .empty;
    params.version_information = .{ .chosen = .v2, .available = versions[4..] };
    var bytes: [64]u8 = undefined;
    var writer: Writer = .init(&bytes);
    try TransportParameters.encode(&writer, params, .client);
    var first_loss: LossTables = .{};
    var first_config = clientConfig("original", "client", first_loss.value());
    first_config.version = .v2;
    first_config.version_preference = policy;
    first_config.transport_parameters = writer.written();
    var first: Conn = .init(first_config);
    defer first.deinit();
    const offer: packet.VersionNegotiation = .{
        .destination_connection_id = "client",
        .source_connection_id = "original",
        .versions = versions[0..4],
    };
    const action = try first.onVersionNegotiation(&offer);
    try testing.expectEqual(packet.Version.v1, action.negotiate);
    try testing.expect(try first.onVersionNegotiation(&offer) == .ignore);

    params.version_information = .{ .chosen = .v1, .available = versions[0..4] };
    var next_bytes: [64]u8 = undefined;
    var next_writer: Writer = .init(&next_bytes);
    try TransportParameters.encode(&next_writer, params, .client);
    var next_loss: LossTables = .{};
    var next_config = clientConfig("fresh-id", "new", next_loss.value());
    next_config.version = action.negotiate;
    next_config.version_preference = policy;
    next_config.version_negotiated = true;
    next_config.transport_parameters = next_writer.written();
    var second: Conn = .init(next_config);
    defer second.deinit();
    try second.checkVersionInformation(&TransportParameters.empty); // RFC 9368 §8: v1 only.
    try second.checkVersionInformation(&params);
    params.version_information.?.available = &versions;
    try testing.expectError(error.VersionNegotiation, second.checkVersionInformation(&params));
    params.version_information.?.available = &.{};
    try testing.expectError(error.VersionNegotiation, second.checkVersionInformation(&params));
}

test "RFC 9368 §2.1, a Conn names the version a Version Negotiation packet offers" {
    const dcid = [_]u8{ 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78 };
    // This client's first flight is version 1, and its parameters say version 2
    // is a version that flight is compatible with.
    const available = [_]u8{
        0x6b, 0x33, 0x43, 0xcf,
        0x00, 0x00, 0x00, 0x01,
    };
    const parameters: TransportParameters = .{
        .version_information = .{ .chosen = .v1, .available = &available },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    var parameter_bytes: [64]u8 = undefined;
    var parameter_writer: Writer = .init(&parameter_bytes);
    try TransportParameters.encode(&parameter_writer, parameters, .client);

    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xc1},
        .transport_parameters = parameter_writer.written(),
    });

    // A Version Negotiation packet listing version 2, and nothing else.
    const response: packet.VersionNegotiation = .{
        .destination_connection_id = client.source_connection_id,
        .source_connection_id = &dcid,
        .versions = available[0..4],
    };

    // The answer is the version of a new attempt, not a switch in this one.
    const action = try client.onVersionNegotiation(&response);
    try testing.expectEqual(packet.Version.v2, action.negotiate);
}

test "RFC 9368 §4, a peer's version_information has to describe this connection" {
    const dcid = [_]u8{ 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78 };
    const available = [_]u8{
        0x6b, 0x33, 0x43, 0xcf,
        0x00, 0x00, 0x00, 0x01,
    };
    const own: TransportParameters = .{
        .version_information = .{ .chosen = .v1, .available = &available },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    var own_bytes: [64]u8 = undefined;
    var own_writer: Writer = .init(&own_bytes);
    try TransportParameters.encode(&own_writer, own, .client);

    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xc1},
        .transport_parameters = own_writer.written(),
    });

    // The server's answer names the version in the long header, which this
    // client offered.
    var answer: TransportParameters = .{
        .version_information = .{ .chosen = .v1, .available = &available },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    try client.checkVersionInformation(&answer);

    // A server that names another version than the long header carried is
    // rewriting the negotiation, and §4 closes the connection.
    var wrong: TransportParameters = .{
        .version_information = .{ .chosen = .v2, .available = &available },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    try testing.expectError(
        error.VersionNegotiation,
        client.checkVersionInformation(&wrong),
    );

    // Missing is a MAY for a client that did not react to a Version
    // Negotiation packet.
    var missing: TransportParameters = .empty;
    try client.checkVersionInformation(&missing);

    // A server checks the client's Chosen Version against the version it parsed
    // the first flight as, whichever role is doing the asking.
    var server: Conn = .init(.{
        .role = .server,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0xc2},
        .source_connection_id = &.{0xc3},
    });
    try server.checkVersionInformation(&answer);
    try testing.expectError(
        error.VersionNegotiation,
        server.checkVersionInformation(&wrong),
    );
}

test "RFC 9368 §4, Config.version_negotiated turns the two MAYs into MUSTs" {
    const dcid = [_]u8{ 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78 };
    // The client's own list, in its preference order: version 2 first while
    // version 1 is the one on the wire (§2.5).
    const available = [_]u8{
        0x6b, 0x33, 0x43, 0xcf,
        0x00, 0x00, 0x00, 0x01,
    };
    const own: TransportParameters = .{
        .version_information = .{ .chosen = .v1, .available = &available },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    var own_bytes: [64]u8 = undefined;
    var own_writer: Writer = .init(&own_bytes);
    try TransportParameters.encode(&own_writer, own, .client);

    var loss: LossTables = .{};
    const base: Config = .{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xc1},
        .transport_parameters = own_writer.written(),
    };
    var missing: TransportParameters = .empty;

    // §4: a server MAY finish a handshake with no version_information at all,
    // and a client that did not react to a Version Negotiation packet takes
    // that MAY.
    var quiet: Conn = .init(base);
    try quiet.checkVersionInformation(&missing);

    // The same client, marked as an attempt that followed a Version
    // Negotiation packet. §8's exception still covers a version 1 client,
    // because such a server predates RFC 9368 and cannot send the parameter.
    var reacted: Conn = .init(.{
        .role = base.role,
        .version_negotiated = true,
        .loss = loss.value(),
        .original_destination_connection_id = base.original_destination_connection_id,
        .destination_connection_id = base.destination_connection_id,
        .source_connection_id = base.source_connection_id,
        .transport_parameters = base.transport_parameters,
    });
    try reacted.checkVersionInformation(&missing);

    // A version 2 attempt has no exception: the MUST is the error.
    var reacted_v2: Conn = .init(.{
        .role = base.role,
        .version = .v2,
        .version_negotiated = true,
        .loss = loss.value(),
        .original_destination_connection_id = base.original_destination_connection_id,
        .destination_connection_id = base.destination_connection_id,
        .source_connection_id = base.source_connection_id,
        .transport_parameters = base.transport_parameters,
    });
    try testing.expectError(
        error.VersionNegotiation,
        reacted_v2.checkVersionInformation(&missing),
    );

    // §4's other MUST for a client that reacted: the server's Available
    // Versions are replayed through the client's own choice. This client
    // prefers version 2, so a server that lists version 2 as deployed while
    // answering at version 1 is not the server it would have chosen.
    const deployed = [_]u8{
        0x00, 0x00, 0x00, 0x01,
        0x6b, 0x33, 0x43, 0xcf,
    };
    var rewritten: TransportParameters = .{
        .version_information = .{ .chosen = .v1, .available = &deployed },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    try testing.expectError(
        error.VersionNegotiation,
        reacted.checkVersionInformation(&rewritten),
    );

    // A list that stops at version 1 is the one it would have chosen from.
    var honest: TransportParameters = .{
        .version_information = .{ .chosen = .v1, .available = deployed[0..4] },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    try reacted.checkVersionInformation(&honest);
}

test "RFC 9000 §13.2.1, the acknowledgment summary lists the spaces in order" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x71, 0x72 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{ 0x73, 0x74 },
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{ 0x73, 0x74 },
        .source_connection_id = &.{ 0x75, 0x76 },
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x77);
    const server_secret: [protection.secret_length]u8 = @splat(0x78);
    installApp(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var close_frames: [64]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;

    // One Initial and one 1-RTT packet arrive, each with a PING.
    const payload = pings(1);
    const initial_len = try client.writeFrames(.initial, &payload, &datagram, .data(0));
    _ = try server.feed(datagram[0..initial_len], &plaintext, &frames, &stream_events, &report, 0);
    const app_len = try client.writeFrames(.app, &payload, &datagram, .data(0));
    _ = try server.feed(datagram[0..app_len], &plaintext, &frames, &stream_events, &report, 0);

    // §13.2.1: an acknowledgment goes in the space it acknowledges, so the
    // summary names both spaces, lowest first.
    var due: [3]SpaceId = undefined;
    try testing.expectEqualSlices(SpaceId, &.{ .initial, .app }, server.acksOwed(&due));

    // A list that cannot hold them all is a prefix, and nothing is consumed: the
    // rest is still owed the next time the caller asks.
    var one: [1]SpaceId = undefined;
    try testing.expectEqualSlices(SpaceId, &.{.initial}, server.acksOwed(&one));

    // Answering the first space leaves only the second.
    _ = try server.writeAck(.initial, &datagram, @intCast(datagram.len), 0);
    try testing.expectEqualSlices(SpaceId, &.{.app}, server.acksOwed(&due));

    // §10.2.2: a connection that has closed owes nothing at all.
    _ = try server.close(
        .{ .error_code = 0, .application = false, .frame_type = 0, .reason = "done" },
        &close_frames,
        &datagram,
        @intCast(datagram.len),
        0,
    );
    try testing.expectEqual(@as(usize, 0), server.acksOwed(&due).len);
    try testing.expect(!server.ackOwed(.app));
}

test "RFC 9000 §7.2, a client adopts the name the server's first Initial gives" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;

    // The client invents an eight-byte name for the server, as §7.2 asks. The
    // server calls itself four bytes, which is the length a short header has to
    // know without a Length field (§17.3.1).
    const invented = [_]u8{ 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1 };
    const server_name = [_]u8{ 0x11, 0x12, 0x13, 0x14 };
    const client_name = [_]u8{ 0xc1, 0xc2 };

    var adopted: [20]u8 = undefined;
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &invented,
        .destination_connection_id = &invented,
        .source_connection_id = &client_name,
        .connection_id_storage = &adopted,
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &invented,
        .destination_connection_id = &client_name,
        .source_connection_id = &server_name,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x21);
    const server_secret: [protection.secret_length]u8 = @splat(0x22);
    installApp(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    const payload = pings(1);

    // The server's first Initial names it, and the client sends to that name
    // from then on.
    const flight = try server.writeFrames(.initial, &payload, &datagram, .data(0));
    _ = try client.feed(datagram[0..flight], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqualSlices(u8, &server_name, client.destination_connection_id);

    // The buffer the name arrived in is about to be reused. The adoption copied
    // it, so a short header now carries the server's four bytes and the server,
    // which reads the length from its own name, parses it.
    const app_len = try client.writeFrames(.app, &payload, &datagram, .data(0));
    const at_server = try server.feed(datagram[0..app_len], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(.app, at_server.space);

    // §7.2: a later long header with a different Source Connection ID is
    // discarded, not adopted, and the datagram walk counts it as a drop.
    var imposter_loss: LossTables = .{};
    var imposter: Conn = .init(.{
        .role = .server,
        .loss = imposter_loss.value(),
        .original_destination_connection_id = &invented,
        .destination_connection_id = &client_name,
        .source_connection_id = &.{ 0x31, 0x32, 0x33, 0x34 },
    });
    const imposter_flight = try imposter.writeFrames(.initial, &payload, &datagram, .data(0));
    var walk: Datagram = .init(datagram[0..imposter_flight]);
    try testing.expect((try walk.next(&client, &plaintext, &frames, &stream_events, &report, 0)) == null);
    try testing.expectEqual(@as(u16, 1), walk.dropped);
    try testing.expectEqualSlices(u8, &server_name, client.destination_connection_id);

    // A caller that did not size the copy cannot adopt, and the failure is its
    // own sizing rather than a packet to drop.
    var tight: [3]u8 = undefined;
    var fresh_loss: LossTables = .{};
    var fresh: Conn = .init(.{
        .role = .client,
        .loss = fresh_loss.value(),
        .original_destination_connection_id = &invented,
        .destination_connection_id = &invented,
        .source_connection_id = &client_name,
        .connection_id_storage = &tight,
    });
    const again = try server.writeFrames(.initial, &payload, &datagram, .data(0));
    try testing.expectError(error.NoSpace, fresh.feed(
        datagram[0..again],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));
}

test "RFC 9000 §12.3, a Handshake packet opens in the handshake space" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 3, 1, 4, 1, 5 };
    var client_loss: LossTables = .{};
    var adopted_cid: [20]u8 = undefined;
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{ 0xa1, 0xa2 },
        .connection_id_storage = &adopted_cid,
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{ 0xa1, 0xa2 },
        .source_connection_id = &dcid,
    });

    // What the TLS driver will do: both sides get the Handshake keys from the
    // handshake secrets, client and server halves crossed.
    const client_secret: [protection.secret_length]u8 = @splat(0x11);
    const server_secret: [protection.secret_length]u8 = @splat(0x22);
    installHandshake(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;

    const payload = pings(3);
    var frames: [8]frame.Frame = undefined;

    const sent = try client.writeFrames(.handshake, &payload, &datagram, .data(0));
    const opened = try server.feed(datagram[0..sent], &plaintext, &frames, &stream_events, &report, 0);

    try testing.expectEqual(.handshake, opened.space);
    try testing.expectEqual(@as(usize, 3), opened.frames.len);
    try testing.expectEqual(@as(u64, 0), opened.packet_number);
    try testing.expectEqual(@as(?u64, 0), server.handshake.?.largest_received);
    // Not the Initial space: a server that has processed a Handshake packet has
    // let those keys go (§17.2.2.1).
    try testing.expect(server.initial == null);
    try testing.expect(server.ackOwed(.handshake));
    try testing.expect(!server.ackOwed(.initial));

    // And the acknowledgment is a Handshake packet, which is the only space the
    // client can read it in (§13.2.1). It clears the client's own Handshake
    // record and leaves the Initial space alone, which is what makes the
    // acknowledgment land in the right space's loss state.
    const ack_len = (try server.writeAck(.handshake, &datagram, @intCast(datagram.len), 0)).?;
    const at_client = try client.feed(datagram[0..ack_len], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 0), at_client.frames.len);
    try testing.expectEqual(@as(usize, 1), report.ackedPackets().len);
    try testing.expectEqual(@as(usize, 0), client.handshake.?.recovery.inFlight().len);
    try testing.expectEqual(@as(?u64, null), client.initial.?.largest_received);
}

test "RFC 9000 §17.2, a long header with a reserved bit set is PROTOCOL_VIOLATION" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x31, 0x31, 0x30, 0x30 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{ 0xb1, 0xb2 },
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{ 0xb1, 0xb2 },
        .source_connection_id = &dcid,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0xc1);
    const server_secret: [protection.secret_length]u8 = @splat(0xc2);
    installHandshake(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;

    // §17.2.2 and §17.2.4 name the same two bits, so one of each covers every
    // long header that carries a packet number. Initial comes first: a Handshake
    // packet makes a server discard its Initial keys (§17.2.2.1).
    for ([_]SpaceId{ .initial, .handshake }) |id| {
        const payload = pings(4);
        const sent = try sealWithReservedBit(&client, id, &payload, &datagram);
        // Unprotection is an XOR over the caller's bytes, so the second reader
        // of this packet gets a copy of the bytes as they came off the wire.
        var again: [512]u8 = undefined;
        @memcpy(again[0..sent], datagram[0..sent]);

        // Through the walk a server on a socket uses: the error is the
        // connection's, so the packet is not counted as dropped.
        var walk: Conn.Datagram = .init(datagram[0..sent]);
        try testing.expectError(
            error.ProtocolViolation,
            walk.next(&server, &plaintext, &frames, &stream_events, &report, 0),
        );
        try testing.expectEqual(@as(u16, 0), walk.dropped);

        // And through `feed`, the one-packet entry point.
        try testing.expectError(
            error.ProtocolViolation,
            server.feed(again[0..sent], &plaintext, &frames, &stream_events, &report, 0),
        );
    }

    // A refused packet was never received: nothing is owed an acknowledgment,
    // no packet number was consumed, and nothing was handed to a stream.
    try testing.expect(!server.ackOwed(.initial));
    try testing.expect(!server.ackOwed(.handshake));
    try testing.expectEqual(@as(?u64, null), server.initial.?.largest_received);
    try testing.expectEqual(@as(?u64, null), server.handshake.?.largest_received);
    try testing.expectEqual(@as(u64, 0), server.initial.?.next_packet_number);
    try testing.expectEqual(@as(u64, 0), server.handshake.?.next_packet_number);
}

test "RFC 9000 §17.3.1, a 1-RTT packet with a reserved bit set is PROTOCOL_VIOLATION" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x32, 0x32, 0x30, 0x30 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{ 0xb3, 0xb4 },
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{ 0xb3, 0xb4 },
        .source_connection_id = &dcid,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0xc3);
    const server_secret: [protection.secret_length]u8 = @splat(0xc4);
    installApp(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    const payload = pings(4);
    const sent = try sealWithReservedBit(&client, .app, &payload, &datagram);

    // §17.3.1's reserved mask is 0x18, which is beside the spin bit and the key
    // phase rather than above them, so a check that used the long-header mask
    // would read a packet with these bits set as valid.
    var walk: Conn.Datagram = .init(datagram[0..sent]);
    try testing.expectError(
        error.ProtocolViolation,
        walk.next(&server, &plaintext, &frames, &stream_events, &report, 0),
    );
    try testing.expectEqual(@as(u16, 0), walk.dropped);
    try testing.expectEqual(@as(?u64, null), server.app.?.largest_received);
    try testing.expect(!server.ackOwed(.app));
}

test "RFC 9000 §12.3, a space with no keys is an error and not a second kind of empty" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 2, 7, 1, 8 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x01},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x01},
        .source_connection_id = &.{0x02},
    });

    // The client learns the Handshake secrets and the server does not, which is
    // the window between the driver reporting them and nothing.
    const client_secret: [protection.secret_length]u8 = @splat(0x33);
    const server_secret: [protection.secret_length]u8 = @splat(0x44);
    installHandshake(&client, &client, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    const payload = pings(3);
    var frames: [8]frame.Frame = undefined;
    const sent = try client.writeFrames(.handshake, &payload, &datagram, .data(0));

    try testing.expectError(error.NoKeys, server.feed(
        datagram[0..sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));
    try testing.expectError(error.NoKeys, server.writeFrames(.handshake, "\x01", &datagram, .data(0)));
    try testing.expectError(error.NoKeys, server.writeAck(.app, &datagram, @intCast(datagram.len), 0));
    // Nothing was recorded, so nothing is owed.
    try testing.expect(!server.ackOwed(.handshake));
    try testing.expect(!server.ackOwed(.app));
}

test "RFC 9001 §4.9, a discarded space keeps no keys and no counters" {
    const dcid = [_]u8{ 0xd1, 0xd2 };
    var conn_loss: LossTables = .{};
    const conn: Conn = .init(.{
        .role = .server,
        .loss = conn_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xd3},
    });

    // A space that has been used: counters, a received range, and an
    // acknowledgment already sent.
    var space = conn.initial.?;
    space.next_packet_number = 9;
    space.largest_received = 7;
    space.record(7);
    space.acked_through = 7;
    try testing.expect(!space.ackOwed());

    space.discard();

    const zeros: [32]u8 = @splat(0);
    try testing.expectEqualSlices(u8, &zeros, &space.send_keys.key);
    try testing.expectEqualSlices(u8, &zeros, &space.receive_keys.key);
    try testing.expectEqualSlices(u8, &zeros, &space.send_keys.hp);
    try testing.expectEqualSlices(u8, &zeros, &space.receive_keys.hp);
    try testing.expectEqual(@as(u64, 0), space.next_packet_number);
    try testing.expectEqual(@as(?u64, null), space.largest_received);
    try testing.expectEqual(@as(?u64, null), space.acked_through);
    try testing.expectEqual(@as(u8, 0), space.range_count);
}

test "RFC 9000 §17.2.2.1, a packet for a discarded space is dropped and the connection goes on" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0xe1, 0xe2 };
    var client_loss: LossTables = .{};
    var adopted_cid: [20]u8 = undefined;
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xea},
        .connection_id_storage = &adopted_cid,
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0xea},
        .source_connection_id = &dcid,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0xdd);
    const server_secret: [protection.secret_length]u8 = @splat(0xee);
    installHandshake(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    const payload = pings(3);

    // The server has read an Initial, and §17.2.2.1 says it can let the keys go
    // once it processes a Handshake packet. It does, and then the late Initial
    // that arrives next is dropped rather than decrypted under a dead key.
    const stale = try client.writeFrames(.initial, &payload, &datagram, .data(0));
    _ = try server.feed(datagram[0..stale], &plaintext, &frames, &stream_events, &report, 0);
    try server.discard(.initial);
    try testing.expectError(error.NoKeys, server.spaceFor(.initial));
    try testing.expect(!server.ackOwed(.initial));
    try testing.expectError(error.NoKeys, server.writeFrames(.initial, "\x01", &datagram, .data(0)));

    const late = try client.writeFrames(.initial, &payload, &datagram, .data(0));
    var walk: Datagram = .init(datagram[0..late]);
    try testing.expect((try walk.next(&server, &plaintext, &frames, &stream_events, &report, 0)) == null);
    try testing.expectEqual(@as(u16, 1), walk.dropped);

    // The rest of the connection is untouched: the Handshake space opens what
    // the client sends there, because the connection IDs are the connection's.
    const handshake = try client.writeFrames(.handshake, &payload, &datagram, .data(0));
    const opened = try server.feed(datagram[0..handshake], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 3), opened.frames.len);
    try testing.expectEqual(@as(?u64, 0), server.handshake.?.largest_received);

    // And the server can still write: discarding a space does not take the
    // connection's identity or its packet number width with it.
    const ack = (try server.writeAck(.handshake, &datagram, @intCast(datagram.len), 0)).?;
    const at_client = try client.feed(datagram[0..ack], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 0), at_client.frames.len);
    try testing.expectEqual(@as(usize, 1), report.ackedPackets().len);
    try testing.expectEqual(@as(usize, 0), client.handshake.?.recovery.inFlight().len);
}

test "RFC 9001 §4.9.2, the Handshake keys can go while the application keys stay" {
    const dcid = [_]u8{ 0xf1, 0xf2 };
    var conn_loss: LossTables = .{};
    var conn: Conn = .init(.{
        .role = .client,
        .loss = conn_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xfa},
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x01);
    const server_secret: [protection.secret_length]u8 = @splat(0x02);
    installHandshake(&conn, &conn, client_secret, server_secret);
    installApp(&conn, &conn, client_secret, server_secret);

    try conn.discard(.handshake);
    try testing.expectError(error.NoKeys, conn.spaceFor(.handshake));
    try testing.expectError(error.NoKeys, conn.discard(.handshake));
    // 1-RTT traffic is the point of discarding the Handshake keys, so it is
    // still there.
    try testing.expect(conn.app != null);
    try testing.expect(conn.initial != null);
}

test "RFC 9000 §17.3.1, the application space writes a short header and opens one" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    // A short header omits the connection ID length, so the two ends have to
    // agree on it: the client names the server's ID and the server names the
    // client's.
    const server_id = [_]u8{ 0x51, 0x52, 0x53 };
    const client_id = [_]u8{ 0x61, 0x62 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &server_id,
        .destination_connection_id = &server_id,
        .source_connection_id = &client_id,
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &server_id,
        .destination_connection_id = &client_id,
        .source_connection_id = &server_id,
    });

    const client_secret: [protection.secret_length]u8 = @splat(0x55);
    const server_secret: [protection.secret_length]u8 = @splat(0x66);
    installApp(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var events: [8]frame.Frame = undefined;
    const payload = pings(2);

    const sent = try client.writeFrames(.app, &payload, &datagram, .data(0));
    // §17.3.1: the form bit is clear, and the destination connection ID has no
    // length on the wire.
    try testing.expectEqual(@as(u8, 0x00), datagram[0] & 0x80);
    try testing.expectEqualSlices(u8, &server_id, datagram[1..][0..server_id.len]);

    const opened = try server.feed(datagram[0..sent], &plaintext, &events, &stream_events, &report, 0);
    try testing.expectEqual(.app, opened.space);
    try testing.expectEqual(@as(usize, 2), opened.frames.len);
    try testing.expectEqual(@as(?u64, 0), server.app.?.largest_received);
    try testing.expectEqual(@as(?u64, null), server.initial.?.largest_received);
    // The whole rest of the datagram is the packet: a short header has no
    // Length field (§12.2).
    try testing.expectEqual(@as(u32, @intCast(sent)), opened.packet_len);
}

test "RFC 9000 §19.3, eight received ranges do not overflow the ACK path" {
    const dcid = [_]u8{ 0xaa, 0xbb };
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xcc},
    });

    // Ranges wide enough that both the gap to the next one and the run length
    // need eight-byte varints: the widest ACK a full range table can produce.
    const run: u64 = 1 << 50;
    const spacing: u64 = 2 * run + 8;
    var index: usize = 0;
    while (index < range_capacity) : (index += 1) {
        const smallest: u64 = 4 + (range_capacity - 1 - index) * spacing;
        server.initial.?.ranges[index] = .{ .smallest = smallest, .largest = smallest + run };
        server.initial.?.range_count += 1;
    }
    server.initial.?.largest_received = server.initial.?.ranges[0].largest;

    // The frame reads back into exactly the ranges it was built from. The
    // reader is the one a peer uses, and it refuses a range whose gap or length
    // does not fit, so this is what says the scratch held every pair at the
    // widest encoding a full table can produce.
    var payload: [ack_payload_len]u8 = undefined;
    const bytes = try ackPayload(&server.initial.?, &payload);
    var cursor: Cursor = .init(bytes);
    const ack = (try frame.read(&cursor)).ack;
    try testing.expectEqual(@as(u64, range_capacity - 1), ack.range_count);
    try testing.expectEqual(server.initial.?.ranges[0].largest, ack.largest);
    try testing.expectEqual(run, ack.first_range);
    try testing.expect(cursor.atEnd());

    var smallest = ack.largest - ack.first_range;
    try testing.expectEqual(server.initial.?.ranges[0].smallest, smallest);
    var ranges = ack.ranges();
    var walked: usize = 0;
    while (try ranges.next()) |range| : (walked += 1) {
        const range_largest = smallest - range.gap - 2;
        smallest = range_largest - range.length;
        try testing.expectEqual(server.initial.?.ranges[walked + 1].largest, range_largest);
        try testing.expectEqual(server.initial.?.ranges[walked + 1].smallest, smallest);
    }
    try testing.expectEqual(@as(usize, range_capacity - 1), walked);

    // And the same ACK still seals into a packet.
    var out: [ack_payload_len + 128]u8 = undefined;
    try testing.expect((try server.writeAck(.initial, &out, @intCast(out.len), 0)).? > 0);

    // Under a tight max_payload cap, writeAck drops the oldest ACK ranges
    // (§13.2.4) and still emits a valid ACK covering the newest ranges.
    server.initial.?.acked_through = null;
    var small_payload: [ack_payload_len]u8 = undefined;
    const bounded = try ackPayloadWithDelayLimit(&server.initial.?, 0, &small_payload, 64);
    try testing.expect(bounded.len <= 64);
    var small_cursor: Cursor = .init(bounded);
    const small_ack = (try frame.read(&small_cursor)).ack;
    try testing.expectEqual(server.initial.?.ranges[0].largest, small_ack.largest);
    try testing.expect(small_ack.range_count < range_capacity - 1);
}

test "RFC 9001 §4.9.2, a stub driver takes a client from Initial to 1-RTT" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x71, 0x72 };
    const client_secret: [protection.secret_length]u8 = @splat(0x5a);
    const server_secret: [protection.secret_length]u8 = @splat(0x5b);
    const app_client_secret: [protection.secret_length]u8 = @splat(0x5c);
    const app_server_secret: [protection.secret_length]u8 = @splat(0x5d);

    const hello = "ClientHello bytes in one CRYPTO frame";
    const finished = "Finished bytes";

    // Both ends stand in for baskingspot/tls: the same secrets on each, the
    // client with two messages to send, and each recording what it is fed.
    var client_stub: seam.Stub = .{
        .outbox = &.{
            .{ .level = .initial, .bytes = hello },
            .{ .level = .handshake, .bytes = finished },
        },
        .handshake_secrets = .{ .client = &client_secret, .server = &server_secret },
        .app_secrets = .{ .client = &app_client_secret, .server = &app_server_secret },
        .alpn_protocol = "h3",
        .peer_parameters = identityParameters(.server, &dcid, &dcid),
    };
    var server_stub: seam.Stub = .{
        .handshake_secrets = .{ .client = &client_secret, .server = &server_secret },
        .app_secrets = .{ .client = &app_client_secret, .server = &app_server_secret },
        .confirm_after_feed = true,
        .peer_parameters = identityParameters(.client, &dcid, &.{0x7a}),
    };

    // CRYPTO reassembly storage, which the caller owns (§19.6), and the buffer
    // its own handshake bytes are kept in so a loss can be replayed (§13.3).
    var initial_crypto: [128]u8 = undefined;
    var handshake_crypto: [128]u8 = undefined;
    var client_sent_initial: [128]u8 = undefined;
    var client_sent_handshake: [128]u8 = undefined;

    var client_loss: LossTables = .{};

    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x7a},
        .tls = client_stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &.{0x7a}),
        .crypto_sent = .{ .initial = &client_sent_initial, .handshake = &client_sent_handshake, .app = "" },
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x7a},
        // The same bytes the client puts in a destination: a short header
        // carries no length, so the two ends have to agree on one (§17.3.1).
        .source_connection_id = &dcid,
        .tls = server_stub.driver(),
        .transport_parameters = identityParameters(.server, &dcid, &dcid),
        .crypto = .{ .initial = &initial_crypto, .handshake = &handshake_crypto, .app = "" },
    });

    var datagram: [1400]u8 = undefined;
    var payload: [1400]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var events: [8]frame.Frame = undefined;

    // The ClientHello leaves in an Initial packet, and the driver had this
    // endpoint's transport parameters before it produced that message (§8.2).
    const first = (try client.writeHandshake(&payload, &datagram, @intCast(datagram.len), 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expect(client_stub.parameters_set);
    try testing.expectEqualSlices(
        u8,
        client.transport_parameters,
        client_stub.parameters[0..client_stub.parameters_len],
    );
    // The stub reported both levels up front, so the machine installed them
    // before it needed them; the Initial keys are still here, because no
    // Handshake packet has gone out yet.
    try testing.expect(client.initial != null);

    // The server unprotects it, reassembles the CRYPTO frame, and hands the
    // bytes to its driver at the level the packet belonged to.
    const at_server = try server.feed(datagram[0..first], &plaintext, &events, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 0), at_server.frames.len);
    try testing.expectEqual(seam.Level.initial, server_stub.fed_level.?);
    try testing.expectEqualStrings(hello, server_stub.fed[0..server_stub.fed_len]);

    // The server's own driver has nothing to send, and installing the spaces it
    // reported is a separate call from writing a packet: that is how its
    // Handshake and 1-RTT keys arrive.
    try server.installSpaces();
    try testing.expect(server.handshake != null);
    try testing.expect(server.app != null);
    try testing.expect(!server.handshakeConfirmed());

    // The Finished bytes go out in a Handshake packet, in a space the machine
    // built from the driver's secrets. §17.2.2.1 then takes the client's
    // Initial keys, because its first Handshake packet has been sent.
    const second = (try client.writeHandshake(&payload, &datagram, @intCast(datagram.len), 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expect(client.handshake != null);
    try testing.expect(client.initial == null);

    const at_server_handshake = try server.feed(datagram[0..second], &plaintext, &events, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 0), at_server_handshake.frames.len);
    try testing.expectEqual(seam.Level.handshake, server_stub.fed_level.?);
    // A new level starts its CRYPTO stream at zero again (§19.6).
    try testing.expectEqualStrings(finished, server_stub.fed[hello.len..server_stub.fed_len]);
    try testing.expect(server.handshakeConfirmed());
    // And the server's Initial keys went when it processed that packet.
    try testing.expect(server.initial == null);

    // The driver has nothing left to send, and 1-RTT traffic flows both ways.
    try testing.expect((try client.writeHandshake(&payload, &datagram, @intCast(datagram.len), 0)) == null);
    try testing.expectEqualStrings("h3", client.tls.?.alpn().?);

    const app_payload = pings(2);
    const app_packet = try client.writeFrames(.app, &app_payload, &datagram, .data(0));
    const opened_app = try server.feed(datagram[0..app_packet], &plaintext, &events, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 2), opened_app.frames.len);

    // §4.1.2 of RFC 9001: a client's handshake is confirmed by HANDSHAKE_DONE,
    // and the TLS driver's completion is the server's confirmation, not the
    // client's. A stub that claims confirmed moves nothing here.
    client_stub.confirmed = true;
    try client.installSpaces();
    try testing.expect(client.handshake != null);
    try testing.expect(!client.handshakeConfirmed());

    // §4.9.2: the frame is what takes the Handshake keys, and 1-RTT carries on.
    var done_payload: [16]u8 = undefined;
    var done_writer: Writer = .init(&done_payload);
    try frame.write(&done_writer, .{ .handshake_done = {} });
    const done = try server.writeFrames(.app, done_writer.written(), &datagram, .data(0));
    const at_done = try client.feed(datagram[0..done], &plaintext, &events, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 0), at_done.frames.len);
    try testing.expect(client.handshakeConfirmed());
    try testing.expect(client.handshake == null);
    try testing.expect(client.app != null);
    try testing.expectError(error.NoKeys, client.writeFrames(.handshake, "\x01", &datagram, .data(0)));
    _ = try client.writeFrames(.app, &app_payload, &datagram, .data(0));
}

/// A client over a stub driver that has both levels' secrets and whatever the
/// peer's parameters say, for the tests of what the machine adopts. Streams are
/// two slots of 64 bytes, enough to open one and write to it.
const AdoptionFixture = struct {
    const dcid = [_]u8{ 0xc1, 0xc2 };
    const client_cid = [_]u8{0xc3};
    const handshake_secret: [protection.secret_length]u8 = @splat(0xc4);
    const app_secret: [protection.secret_length]u8 = @splat(0xc5);

    stub: seam.Stub,
    loss: LossTables = .{},
    send_bytes: [2][64]u8 = undefined,
    recv_bytes: [2][64]u8 = undefined,
    slots: [2]StreamTable.Slot = undefined,
    streams: [2]Conn.Stream = undefined,
    retry_storage: [64]u8 = undefined,

    fn init(peer: ?[]const u8) AdoptionFixture {
        return .{ .stub = .{
            .handshake_secrets = .{ .client = &handshake_secret, .server = &handshake_secret },
            .app_secrets = .{ .client = &app_secret, .server = &app_secret },
            .peer_parameters = peer,
        } };
    }

    /// The client, over this fixture's storage. The fixture must not move after.
    fn client(self: *AdoptionFixture) Conn {
        for (&self.streams, 0..) |*entry, index| {
            entry.* = Conn.Stream.init(&self.send_bytes[index], &self.recv_bytes[index], 64);
        }
        return .init(.{
            .role = .client,
            .loss = self.loss.value(),
            .original_destination_connection_id = &dcid,
            .destination_connection_id = &dcid,
            .source_connection_id = &client_cid,
            .tls = self.stub.driver(),
            .transport_parameters = identityParameters(.client, &dcid, &client_cid),
            .stream_slots = &self.slots,
            .streams = &self.streams,
            .retry_storage = &self.retry_storage,
        });
    }

    /// The server's parameters as it would send them, echoing this client's
    /// first Destination Connection ID unless `parameters` says otherwise.
    fn serverParameters(buffer: []u8, parameters: TransportParameters) []const u8 {
        var full = parameters;
        if (full.initial_source_connection_id == null) full.initial_source_connection_id = &dcid;
        if (full.original_destination_connection_id == null) {
            full.original_destination_connection_id = &dcid;
        }
        return encodeParameters(buffer, .server, full);
    }
};

test "RFC 9000 §7.4, the server's initial_max_data bounds the client's first STREAM frame" {
    var buffer: [128]u8 = undefined;
    var fixture: AdoptionFixture = .init(AdoptionFixture.serverParameters(&buffer, .{
        .initial_max_data = 20,
        .initial_max_stream_data_bidi_remote = 64,
        .initial_max_streams_bidi = 1,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    }));
    var client = fixture.client();

    // Nothing is known until the driver's parameters are adopted, and then they
    // are the limits, with the defaults of §18.2 for what the server left out.
    try testing.expect(client.peer == null);
    try client.installSpaces();
    try testing.expectEqual(@as(u64, 20), client.peer.?.max_data);
    try testing.expectEqual(@as(u64, 20), client.send_window.limit);
    try testing.expectEqual(Recovery.ms(25), client.max_ack_delay);

    const opened = try client.openStream(0);
    try opened.send.write("thirty-two bytes of stream data..");
    var offers = [_]Conn.Offer{.{ .stream_id = 0, .length = 33 }};
    var written: [1]Written = undefined;
    var frame_bytes: [128]u8 = undefined;
    var out: [256]u8 = undefined;
    const packet_out = (try client.writeStreams(.{
        .offers = &offers,
        .frames = &frame_bytes,
        .out = &out,
        .written = &written,
        .max_payload = 128,
        .now = 0,
    })) orelse return error.TestUnexpectedResult;

    // The offer was 33 bytes and the server allowed 20 in all, so the frame is
    // cut short to 20 stream bytes (RFC 9000 §4.1 charges only stream payload
    // bytes against connection flow control, not the STREAM frame header).
    try testing.expect(packet_out.length > 0);
    try testing.expectEqual(@as(u32, 20), written[0].length);
    try testing.expectEqual(@as(u64, 20), client.send_window.sent);
}

test "RFC 9000 §4.6, initial_max_streams_bidi of zero refuses openStream" {
    var buffer: [128]u8 = undefined;
    var fixture: AdoptionFixture = .init(AdoptionFixture.serverParameters(&buffer, .{
        .initial_max_data = 64,
        .initial_max_stream_data_uni = 64,
        .initial_max_streams_bidi = 0,
        .initial_max_streams_uni = 1,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    }));
    var client = fixture.client();
    try client.installSpaces();

    // The credit is per direction: no bidirectional stream may open, and the
    // one-way credit the server did grant is still there.
    try testing.expectError(error.NoStreamCredit, client.openStream(0));
    _ = try client.openStream(2);
    try testing.expectError(error.NoStreamCredit, client.openStream(6));
}

test "RFC 9000 §7.3, a client refuses an original_destination_connection_id that does not echo" {
    var buffer: [128]u8 = undefined;
    var fixture: AdoptionFixture = .init(AdoptionFixture.serverParameters(&buffer, .{
        .original_destination_connection_id = &.{ 0xc1, 0xff },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    }));
    var client = fixture.client();

    // TRANSPORT_PARAMETER_ERROR, and nothing from the parameters was adopted.
    try testing.expectError(error.TransportParameter, client.installSpaces());
    try testing.expect(client.peer == null);
    try testing.expect(client.app == null);

    // The same bytes with the right name are accepted, so the refusal was the
    // name and not the parameters around it.
    fixture.stub.peer_parameters = AdoptionFixture.serverParameters(&buffer, .{
        .disable_active_migration = false,
        .grease_quic_bit = false,
    });
    try client.installSpaces();
    try testing.expect(client.peer != null);
    try testing.expect(client.app != null);
}

test "RFC 9000 §7.3, initial_source_connection_id is required and must name the peer" {
    var buffer: [128]u8 = undefined;
    var fixture: AdoptionFixture = .init(AdoptionFixture.serverParameters(&buffer, .{
        .initial_source_connection_id = &.{ 0xc1, 0xff },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    }));
    var client = fixture.client();
    try testing.expectError(error.TransportParameter, client.installSpaces());

    // Absent is as wrong as different: the parameter is mandatory (§7.3).
    fixture.stub.peer_parameters = encodeParameters(&buffer, .server, .{
        .original_destination_connection_id = &AdoptionFixture.dcid,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    });
    try testing.expectError(error.TransportParameter, client.installSpaces());
    try testing.expect(client.peer == null);

    // A server checks the same parameter on a client's, against the Source
    // Connection ID it addresses.
    const server_dcid = [_]u8{0xc6};
    var server_stub: seam.Stub = .{
        .peer_parameters = encodeParameters(&buffer, .client, .{
            .initial_source_connection_id = &.{0xc7},
            .disable_active_migration = false,
            .grease_quic_bit = false,
        }),
    };
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &server_dcid,
        .destination_connection_id = &.{0xc8},
        .source_connection_id = &server_dcid,
        .tls = server_stub.driver(),
        .transport_parameters = identityParameters(.server, &server_dcid, &server_dcid),
    });
    try testing.expectError(error.TransportParameter, server.installSpaces());
    try testing.expect(server.peer == null);
}

test "RFC 9000 §7.3, retry_source_connection_id without a Retry is TRANSPORT_PARAMETER_ERROR" {
    var buffer: [128]u8 = undefined;
    var fixture: AdoptionFixture = .init(AdoptionFixture.serverParameters(&buffer, .{
        .retry_source_connection_id = &.{0xc9},
        .disable_active_migration = false,
        .grease_quic_bit = false,
    }));
    var client = fixture.client();
    try testing.expectError(error.TransportParameter, client.installSpaces());
    try testing.expect(client.peer == null);
}

test "RFC 9000 §7.3, after a Retry the server's retry_source_connection_id must echo it" {
    const retry_scid = [_]u8{ 0xca, 0xcb };
    var buffer: [128]u8 = undefined;
    var fixture: AdoptionFixture = .init(null);
    var client = fixture.client();

    var retry_bytes: [256]u8 = undefined;
    const retry_length = try setup.Retry.write(&retry_bytes, &AdoptionFixture.dcid, .{
        .destination_connection_id = &AdoptionFixture.client_cid,
        .source_connection_id = &retry_scid,
        .token = "retry-token",
    });
    const retry = try packet.parseRetry(try packet.parseInvariant(retry_bytes[0..retry_length]));
    try testing.expectEqual(
        setup.Client.Outcome.accepted,
        try client.onRetry(&retry, retry_bytes[0..retry_length]),
    );
    // The Retry's bytes are the datagram's, which the caller reuses; the machine
    // kept its own copy.
    @memset(retry_bytes[0..retry_length], 0xee);
    try testing.expectEqualSlices(u8, &retry_scid, client.retry_source_connection_id);

    // The server's first Initial after the Retry comes from the name it gave.
    const answered: TransportParameters = .{
        .initial_source_connection_id = &retry_scid,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };

    // Absent after a Retry is as wrong as a different one.
    fixture.stub.peer_parameters = AdoptionFixture.serverParameters(&buffer, answered);
    try testing.expectError(error.TransportParameter, client.installSpaces());

    var wrong = answered;
    wrong.retry_source_connection_id = &.{ 0xca, 0xff };
    fixture.stub.peer_parameters = AdoptionFixture.serverParameters(&buffer, wrong);
    try testing.expectError(error.TransportParameter, client.installSpaces());

    // Echoing the Retry's Source Connection ID is what is accepted.
    var right = answered;
    right.retry_source_connection_id = &retry_scid;
    fixture.stub.peer_parameters = AdoptionFixture.serverParameters(&buffer, right);
    try client.installSpaces();
    try testing.expect(client.peer != null);
}

test "RFC 9001 §8.2, the 1-RTT space waits for the peer's parameters" {
    var fixture: AdoptionFixture = .init(null);
    var client = fixture.client();

    // The driver has the application secrets and no parameters, which is a
    // handshake that skipped the extension: Handshake keys are fine, 1-RTT on
    // guessed limits is not.
    try testing.expectError(error.TransportParameter, client.installSpaces());
    try testing.expect(client.handshake != null);
    try testing.expect(client.app == null);
    try testing.expect(client.peer == null);

    // Once they arrive the same call installs it.
    var buffer: [128]u8 = undefined;
    fixture.stub.peer_parameters = AdoptionFixture.serverParameters(&buffer, .{
        .disable_active_migration = false,
        .grease_quic_bit = false,
    });
    try client.installSpaces();
    try testing.expect(client.app != null);
    try testing.expect(client.peer != null);
}

test "RFC 9000 §18.2, a malformed parameter set is TRANSPORT_PARAMETER_ERROR" {
    var fixture: AdoptionFixture = .init(&.{ 0x03, 0x01 });
    var client = fixture.client();
    try testing.expectError(error.TransportParameter, client.installSpaces());
    try testing.expect(client.peer == null);
}

test "RFC 9000 §18.2, a maximum initial_max_data is a limit and not an error" {
    // §18.2 puts no ceiling on initial_max_data or the three
    // initial_max_stream_data_* values beyond §16's rule that a parameter is a
    // variable-length integer, and the largest one is legal. It is adopted as a
    // limit: nothing adds it to another number that could overflow, so a bound
    // here would refuse a peer the RFC allows. initial_max_streams_* is the
    // different case, because a count above 2^60 names a stream id that has no
    // encoding.
    var buffer: [256]u8 = undefined;
    var fixture: AdoptionFixture = .init(AdoptionFixture.serverParameters(&buffer, .{
        .initial_max_data = varint.max,
        .initial_max_stream_data_bidi_remote = varint.max,
        .initial_max_stream_data_uni = varint.max,
        .initial_max_streams_bidi = 1,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    }));
    var client = fixture.client();
    try client.installSpaces();
    try testing.expectEqual(varint.max, client.peer.?.max_data);
    try testing.expectEqual(varint.max, client.peer.?.stream_data.bidi_remote);

    // The stream's own limit is the same number, taken whole.
    const opened = try client.openStream(0);
    try testing.expectEqual(varint.max, opened.send.limit);

    // The whole window is available, and spending it lands exactly on the limit
    // rather than wrapping past it.
    try testing.expectEqual(varint.max, client.send_window.available());
    try client.send_window.onSent(varint.max);
    try testing.expectEqual(@as(u64, 0), client.send_window.available());
    try testing.expectError(error.FlowControl, client.send_window.onSent(1));
}

test "RFC 9000 §4.6, initial_max_streams above 2^60 is TRANSPORT_PARAMETER_ERROR" {
    // Everything a client must accept from a server, plus one count: §4.6
    // makes the offending parameter the connection error, not some later
    // frame. The count is appended by hand because the encoder refuses to
    // write one this large.
    var buffer: [128]u8 = undefined;
    const identity = AdoptionFixture.serverParameters(&buffer, .{
        .disable_active_migration = false,
        .grease_quic_bit = false,
    });
    var writer: Writer = .init(buffer[identity.len..]);
    try varint.write(&writer, 0x09); // initial_max_streams_uni
    try varint.write(&writer, 8); // a value this large takes the 8-byte form
    try varint.write(&writer, max_streams + 1);

    var fixture: AdoptionFixture = .init(buffer[0 .. identity.len + writer.pos]);
    var client = fixture.client();
    try testing.expectError(error.TransportParameter, client.installSpaces());
    // TRANSPORT_PARAMETER_ERROR is the close code the io layer gives that
    // error, and nothing was adopted from the parameters that carried it.
    try testing.expect(client.peer == null);

    // The same bytes with the boundary count are adopted, so the refusal was
    // the count and not the shape it arrived in. 2^60 streams of one kind end
    // at id 2^62 - 1, which is the largest stream id there is.
    var at_boundary: Writer = .init(buffer[identity.len..]);
    try varint.write(&at_boundary, 0x09);
    try varint.write(&at_boundary, 8);
    try varint.write(&at_boundary, max_streams);
    var accepted: AdoptionFixture = .init(buffer[0 .. identity.len + at_boundary.pos]);
    var second = accepted.client();
    try second.installSpaces();
    try testing.expectEqual(max_streams, second.peer.?.max_streams.uni);
}

test "RFC 9000 §18.2, the peer's parameters carry their defaults and units" {
    const decoded: TransportParameters = .{
        .max_idle_timeout = 30_000,
        .max_ack_delay = 26,
        .ack_delay_exponent = 5,
        .disable_active_migration = true,
        .grease_quic_bit = false,
        .stateless_reset_token = @splat(0x7e),
    };
    const peer: PeerParameters = .fromDecoded(&decoded);
    try testing.expectEqual(Recovery.ms(30_000), peer.max_idle_timeout);
    try testing.expectEqual(Recovery.ms(26), peer.max_ack_delay);
    try testing.expectEqual(@as(u8, 5), peer.ack_delay_exponent);
    try testing.expect(peer.disable_active_migration);
    try testing.expectEqual(@as(u8, 0x7e), peer.stateless_reset_token.?[0]);
    // Absent parameters are their defaults, not zero.
    try testing.expectEqual(@as(u64, 65527), peer.max_udp_payload_size);
    try testing.expectEqual(@as(u64, 2), peer.active_connection_id_limit);

    const empty: PeerParameters = .fromDecoded(&TransportParameters.empty);
    try testing.expectEqual(Recovery.ms(25), empty.max_ack_delay);
    try testing.expectEqual(@as(u8, 3), empty.ack_delay_exponent);
    try testing.expectEqual(@as(u64, 0), empty.max_data);
    try testing.expectEqual(@as(Duration, 0), empty.max_idle_timeout);

    // A timeout too large for nanoseconds is "never", not a small number.
    const huge: TransportParameters = .{
        .max_idle_timeout = (1 << 62) - 1,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    try testing.expectEqual(math.maxInt(u64), PeerParameters.fromDecoded(&huge).max_idle_timeout);
}

test "RFC 9000 §18.2, the parameters this endpoint sends must agree with its configuration" {
    var loss: LossTables = .{};
    const dcid = [_]u8{0xd1};
    var buffer: [128]u8 = undefined;
    var conn: Conn = .init(.{
        .role = .server,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0xd2},
        .source_connection_id = &dcid,
        .receive_limit = 4096,
        .max_streams_bidi = 0,
        .max_streams_uni = 0,
    });

    // No parameters, undecodable ones, and a window that differs are all
    // disagreement; only the exact numbers and connection ID agree.
    try testing.expect(!ownParametersAgree(&conn));
    conn.transport_parameters = &.{ 0x03, 0x01 };
    try testing.expect(!ownParametersAgree(&conn));
    conn.transport_parameters = encodeParameters(&buffer, .server, .{
        .initial_source_connection_id = &dcid,
        .initial_max_data = 4095,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    });
    try testing.expect(!ownParametersAgree(&conn));
    conn.transport_parameters = encodeParameters(&buffer, .server, .{
        .initial_source_connection_id = &dcid,
        .initial_max_data = 4096,
        .initial_max_streams_bidi = 1,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    });
    try testing.expect(!ownParametersAgree(&conn));
    conn.transport_parameters = encodeParameters(&buffer, .server, .{
        .initial_source_connection_id = &.{0xd9},
        .initial_max_data = 4096,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    });
    try testing.expect(!ownParametersAgree(&conn));
    conn.transport_parameters = encodeParameters(&buffer, .server, .{
        .initial_source_connection_id = &dcid,
        .initial_max_data = 4096,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    });
    try testing.expect(ownParametersAgree(&conn));

    // RFC 9287 §3: advertising `grease_quic_bit` and accepting a clear QUIC bit
    // are one obligation, so either half on its own is a configuration that
    // closes a peer that did nothing wrong.
    conn.transport_parameters = encodeParameters(&buffer, .server, .{
        .initial_source_connection_id = &dcid,
        .initial_max_data = 4096,
        .disable_active_migration = false,
        .grease_quic_bit = true,
    });
    try testing.expect(!ownParametersAgree(&conn));
    conn.grease_quic_bit = true;
    try testing.expect(ownParametersAgree(&conn));
    conn.transport_parameters = encodeParameters(&buffer, .server, .{
        .initial_source_connection_id = &dcid,
        .initial_max_data = 4096,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    });
    try testing.expect(!ownParametersAgree(&conn));
}

test "RFC 9000 §13.3, a server sends HANDSHAKE_DONE once its handshake is confirmed" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0xa1, 0xa2 };
    var stub: seam.Stub = .{};

    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xa3},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0xa3},
        .source_connection_id = &dcid,
        .tls = stub.driver(),
    });
    installApp(&client, &server, @splat(0xa4), @splat(0xa5));

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;

    // The driver completes the handshake: the server is confirmed, and owes the
    // client the frame that says so.
    stub.confirmed = true;
    try testing.expect(server.handshakeConfirmed());
    const sent = (try server.writeConfirmation(&datagram, @intCast(datagram.len), 0)) orelse
        return error.TestUnexpectedResult;

    // The client reads it as HANDSHAKE_DONE, which is what confirms its side.
    try testing.expect(!client.handshakeConfirmed());
    const opened = try client.feed(datagram[0..sent], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 0), opened.frames.len);
    try testing.expect(client.handshakeConfirmed());

    // §7.1 of RFC 9002: the packet is ack-eliciting and counted in flight.
    try testing.expectEqual(@as(u64, 1), server.app.?.next_packet_number);
    const in_flight = server.app.?.recovery.inFlight();
    try testing.expectEqual(@as(usize, 1), in_flight.len);
    try testing.expect(in_flight[0].ack_eliciting and in_flight[0].in_flight);

    // It goes out once.
    try testing.expectEqual(@as(?u32, null), try server.writeConfirmation(&datagram, @intCast(datagram.len), 0));
    try testing.expectEqual(@as(u64, 1), server.app.?.next_packet_number);
}

test "RFC 9000 §13.3, a client never sends HANDSHAKE_DONE" {
    const dcid = [_]u8{ 0xa6, 0xa7 };
    var stub: seam.Stub = .{ .confirmed = true };

    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xa8},
        .tls = stub.driver(),
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0xa8},
        .source_connection_id = &dcid,
    });
    installApp(&client, &server, @splat(0xa9), @splat(0xaa));

    // Even confirmed (a received HANDSHAKE_DONE) with 1-RTT keys, the frame is
    // the server's to send.
    client.handshake_done = true;
    try testing.expect(client.handshakeConfirmed());
    var datagram: [512]u8 = undefined;
    try testing.expectEqual(@as(?u32, null), try client.writeConfirmation(&datagram, @intCast(datagram.len), 0));
    try testing.expectEqual(@as(u64, 0), client.app.?.next_packet_number);
}

test "RFC 9000 §13.3, HANDSHAKE_DONE is not sent before confirmation" {
    const dcid = [_]u8{ 0xab, 0xac };
    var stub: seam.Stub = .{};

    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xad},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0xad},
        .source_connection_id = &dcid,
        .tls = stub.driver(),
    });

    // No 1-RTT keys yet, confirmed or not: nothing to seal it in.
    var datagram: [512]u8 = undefined;
    stub.confirmed = true;
    try testing.expectEqual(@as(?u32, null), try server.writeConfirmation(&datagram, @intCast(datagram.len), 0));

    // Keys, but the handshake is not complete: still nothing owed.
    installApp(&client, &server, @splat(0xae), @splat(0xaf));
    stub.confirmed = false;
    try testing.expectEqual(@as(?u32, null), try server.writeConfirmation(&datagram, @intCast(datagram.len), 0));
    try testing.expectEqual(@as(u64, 0), server.app.?.next_packet_number);

    // Confirmation after the first call is not lost to it having been asked.
    stub.confirmed = true;
    try testing.expect((try server.writeConfirmation(&datagram, @intCast(datagram.len), 0)) != null);
}

test "RFC 9000 §19.20, only a server sends HANDSHAKE_DONE" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x91, 0x92 };

    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x93},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x93},
        .source_connection_id = &dcid,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x94);
    const server_secret: [protection.secret_length]u8 = @splat(0x95);
    installApp(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var payload: [16]u8 = undefined;
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .handshake_done = {} });

    // §19.20: a server that receives one has a peer answering as this endpoint,
    // which is PROTOCOL_VIOLATION rather than a frame to hand upstairs.
    const sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    try testing.expectError(error.ProtocolViolation, server.feed(
        datagram[0..sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));

    // §12.4: and it belongs to the application space in either role.
    const wrong_space = try server.writeFrames(.initial, writer.written(), &datagram, .data(0));
    try testing.expectError(error.WrongFrameSpace, client.feed(
        datagram[0..wrong_space],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));
}

test "RFC 9287 §3.1, the QUIC bit is cleared only after the peer offers it" {
    const dcid = [_]u8{ 0xc7, 0xc8 };
    const client_cid = [_]u8{0xc9};
    var stub: seam.Stub = .{};

    // No driver: the only peer limits that can exist are preseeded ones, and
    // §3.1 makes those worthless as a license. This is also what a caller gets
    // if it flips `grease_outbound` after construction, which is why the check
    // is not only the assertion in `init`.
    var driverless_loss: LossTables = .{};
    var driverless: Conn = .init(.{
        .role = .client,
        .loss = driverless_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_cid,
    });
    driverless.grease_outbound = true;
    driverless.adopt(.{ .grease_quic_bit = true });
    try testing.expect(!driverless.clearsQuicBit());

    // A client may not clear its first flight without a NEW_TOKEN, so the window
    // before the peer's parameters is closed on purpose.
    var willing_loss: LossTables = .{};
    var willing: Conn = .init(.{
        .role = .client,
        .loss = willing_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_cid,
        .tls = stub.driver(),
        .grease_outbound = true,
    });
    try testing.expect(!willing.clearsQuicBit());
    willing.adopt(.{ .grease_quic_bit = true });
    try testing.expect(willing.clearsQuicBit());

    // The peer not offering it is the answer the extension exists to respect.
    var quiet_loss: LossTables = .{};
    var quiet: Conn = .init(.{
        .role = .client,
        .loss = quiet_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_cid,
        .tls = stub.driver(),
        .grease_outbound = true,
    });
    quiet.adopt(.{});
    try testing.expect(!quiet.clearsQuicBit());

    // And an endpoint that drew the other coin never clears, offer or not.
    var plain_loss: LossTables = .{};
    var plain: Conn = .init(.{
        .role = .client,
        .loss = plain_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_cid,
        .tls = stub.driver(),
    });
    plain.adopt(.{ .grease_quic_bit = true });
    try testing.expect(!plain.clearsQuicBit());
}

test "RFC 9287 §3.1, the gate holds on the wire in both spaces and both roles" {
    const dcid = [_]u8{ 0xd1, 0xd2 };
    const peer_cid = [_]u8{0xd3};
    const secret: [protection.secret_length]u8 = @splat(0x17);
    const send_keys = protection.deriveSendKeys(&secret, .aes_128_gcm, .v1) catch unreachable;
    const recv_keys = protection.deriveReceiveKeys(&secret, .aes_128_gcm, .v1) catch unreachable;
    var stub: seam.Stub = .{};

    var payload: [16]u8 = undefined;
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .ping = {} });

    // Sends one Handshake packet and reports whether its QUIC bit is set. The
    // Handshake space is the one a greasing endpoint can move first: it opens
    // long headers, and a client's Initial is the flight §3.1 protects.
    const BitProbe = struct {
        fn send(conn: *Conn) !bool {
            var datagram: [1400]u8 = undefined;
            var payload_local: [16]u8 = undefined;
            var w: Writer = .init(&payload_local);
            try frame.write(&w, .{ .ping = {} });
            const sent = try conn.writeFrames(.handshake, w.written(), &datagram, .data(0));
            try testing.expect(sent > 0);
            return datagram[0] & 0x40 != 0;
        }
    };

    // Before any peer parameters: set, for both roles.
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &peer_cid,
        .tls = stub.driver(),
        .grease_outbound = true,
    });
    plantSpace(&client, .handshake, send_keys, recv_keys);
    try testing.expect(try BitProbe.send(&client));

    // The peer did not advertise it, so it is still set.
    client.adopt(.{});
    try testing.expect(try BitProbe.send(&client));

    // The peer did advertise it: cleared.
    var greasing_loss: LossTables = .{};
    var greasing: Conn = .init(.{
        .role = .client,
        .loss = greasing_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &peer_cid,
        .tls = stub.driver(),
        .grease_outbound = true,
    });
    plantSpace(&greasing, .handshake, send_keys, recv_keys);
    greasing.adopt(.{ .grease_quic_bit = true });
    try testing.expect(!try BitProbe.send(&greasing));

    // A server is the timing rule that matters most: "A server MUST set the QUIC
    // Bit to 0 only after processing transport parameters from a client."
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &peer_cid,
        .source_connection_id = &dcid,
        .tls = stub.driver(),
        .grease_outbound = true,
    });
    plantSpace(&server, .handshake, send_keys, recv_keys);
    try testing.expect(try BitProbe.send(&server));
    server.adopt(.{ .grease_quic_bit = true });
    try testing.expect(!try BitProbe.send(&server));
}

test "RFC 9287 §3.1, a greased packet is accepted by an endpoint that advertised the parameter" {
    const dcid = [_]u8{ 0xca, 0xcb };
    const client_cid = [_]u8{0xcc};
    var stub: seam.Stub = .{};
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_cid,
        // A driver is what makes the peer's parameters inbound; without one this
        // endpoint could not grease at all (§3.1's provenance rule).
        .tls = stub.driver(),
        .grease_outbound = true,
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &client_cid,
        .source_connection_id = &dcid,
        // The server advertised, so it owes the peer this tolerance.
        .grease_quic_bit = true,
        .transport_parameters = identityParameters(.server, &dcid, &dcid),
    });
    installApp(&client, &server, @splat(0xcd), @splat(0xce));
    // The handshake is what delivers the peer's parameters, and §3.1 makes them
    // the license to grease. A preseeded `Config.peer` cannot stand in for this:
    // it says nothing about what the peer advertised on this connection.
    client.adopt(.{ .grease_quic_bit = true });
    try testing.expect(client.clearsQuicBit());

    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var payload: [16]u8 = undefined;
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .ping = {} });

    const sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    // The bit is clear in the wire bytes, and the receiver's parser would have
    // refused it if the advertisement were not there.
    try testing.expectEqual(@as(u8, 0), datagram[0] & 0x40);
    const opened = try server.feed(datagram[0..sent], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 1), opened.frames.len);
}

test "RFC 9221 §3, a DATAGRAM the parameter never allowed is PROTOCOL_VIOLATION" {
    const dcid = [_]u8{ 0xb2, 0xb3 };
    const client_cid = [_]u8{0xb4};
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_cid,
    });
    // The receiver advertises only its identity, so it never sent 0x20.
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &client_cid,
        .source_connection_id = &dcid,
        .transport_parameters = identityParameters(.server, &dcid, &dcid),
    });
    installApp(&client, &server, @splat(0xb5), @splat(0xb6));

    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var payload: [16]u8 = undefined;
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .datagram = .{ .data = "hi", .length_present = false } });

    // §3: "An endpoint that receives a DATAGRAM frame when it has not
    // indicated support via the transport parameter MUST terminate the
    // connection with an error of type PROTOCOL_VIOLATION."
    const sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    try testing.expectError(error.ProtocolViolation, server.feed(
        datagram[0..sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));
}

test "RFC 9221 §3, a DATAGRAM larger than the value sent is PROTOCOL_VIOLATION" {
    const dcid = [_]u8{ 0xb7, 0xb8 };
    const client_cid = [_]u8{0xb9};
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_cid,
    });
    // The server will accept a ten-byte DATAGRAM frame, counted whole.
    var params_buffer: [64]u8 = undefined;
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &client_cid,
        .source_connection_id = &dcid,
        .transport_parameters = encodeParameters(&params_buffer, .server, .{
            .initial_source_connection_id = &dcid,
            .max_datagram_frame_size = 10,
            .disable_active_migration = false,
            .grease_quic_bit = false,
        }),
    });
    installApp(&client, &server, @splat(0xba), @splat(0xbb));

    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var payload: [32]u8 = undefined;

    // §3: the limit includes the frame type and the Length field, so type 0x31
    // plus a one-byte Length plus eight bytes of data is exactly ten and is
    // delivered to the caller like any other frame with no home in the machine.
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .datagram = .{ .data = "12345678", .length_present = true } });
    try testing.expectEqual(@as(usize, 10), writer.written().len);
    var sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const opened = try server.feed(
        datagram[0..sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(@as(usize, 1), opened.frames.len);
    try testing.expect(std.meta.activeTag(opened.frames[0]) == .datagram);
    try testing.expectEqualStrings("12345678", opened.frames[0].datagram.data);
    // §5.2: a DATAGRAM is ack-eliciting even though it is never retransmitted.
    try testing.expect(opened.ack_eliciting);
    // §5.3: it contributes nothing to flow control. A change that routed the
    // datagram through the data-limit accounting would move this number.
    try testing.expectEqual(@as(u64, 0), server.receive_window.used);

    // One more byte of data is eleven bytes of frame, and the same size rule
    // refuses it: this endpoint said ten.
    var over: Writer = .init(&payload);
    try frame.write(&over, .{ .datagram = .{ .data = "123456789", .length_present = true } });
    sent = try client.writeFrames(.app, over.written(), &datagram, .data(0));
    try testing.expectError(error.ProtocolViolation, server.feed(
        datagram[0..sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));

    // The 0x30 form counts its type byte too: ten bytes of data are eleven
    // bytes of frame, so the advertised ten refuses it as well.
    var no_length: Writer = .init(&payload);
    try frame.write(&no_length, .{ .datagram = .{ .data = "0123456789", .length_present = false } });
    try testing.expectEqual(@as(usize, 11), no_length.written().len);
    sent = try client.writeFrames(.app, no_length.written(), &datagram, .data(0));
    try testing.expectError(error.ProtocolViolation, server.feed(
        datagram[0..sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));
}

test "RFC 9221 §5, a DATAGRAM belongs to the application space" {
    const dcid = [_]u8{ 0xbc, 0xbd };
    const client_cid = [_]u8{0xbe};
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_cid,
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &client_cid,
        .source_connection_id = &dcid,
    });

    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var payload: [16]u8 = undefined;
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .datagram = .{ .data = "hi", .length_present = true } });

    // §5: DATAGRAM frames "MUST be protected with either 0-RTT or 1-RTT keys",
    // and the space check comes before the parameter check: this server never
    // advertised one, yet an Initial-space frame is the wrong space, not a
    // size violation.
    const sent = try client.writeFrames(.initial, writer.written(), &datagram, .data(0));
    try testing.expectError(error.WrongFrameSpace, server.feed(
        datagram[0..sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));
}

test "RFC 9000 §20.1, a driver failure carries the CRYPTO_ERROR to close with" {
    const dcid = [_]u8{0x81};
    var stub: seam.Stub = .{ .fail_next = true, .failure = 0x100 + 80 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x8a},
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &.{0x8a}),
    });

    var datagram: [1400]u8 = undefined;
    var frames: [1400]u8 = undefined;
    // The alert is one error, and the code the caller closes with is the
    // CRYPTO_ERROR value the driver named, not a table of alerts here.
    try testing.expectError(
        error.HandshakeFailed,
        client.writeHandshake(&frames, &datagram, @intCast(datagram.len), 0),
    );
    try testing.expectEqual(@as(u64, 0x150), client.tls.?.errorCode());
}

test "RFC 8446 §B.4, a suite a driver reports before it is negotiated is not acted on" {
    const dcid = [_]u8{0x96};
    const sha256: [32]u8 = @splat(0x44);
    // Before ServerHello a client has no negotiated suite, so a real driver's
    // answer here is a placeholder. This one is deliberately a suite the
    // package cannot protect with, and the machine must not refuse a handshake
    // over an answer it has no secret to use (§4.1.3 of RFC 8446).
    var stub: seam.Stub = .{ .cipher_suite = .aes_128_ccm_sha256 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x9c},
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &.{0x9c}),
    });

    try client.installSpaces();
    try testing.expect(client.handshake == null);
    try testing.expect(client.app == null);

    // The moment a secret exists, the reported suite is the one that would
    // protect it, and it is still refused by name rather than substituted.
    stub.handshake_secrets = .{ .client = &sha256, .server = &sha256 };
    try testing.expectError(error.UnsupportedCipherSuite, client.installSpaces());
}

// RFC 9001 §5.1, §5.2 and §5.4.3: TLS does not select the Initial suite.
test "TLS_AES_256_GCM_SHA384 installs Handshake keys without a change to Initial keys" {
    const dcid = [_]u8{0x95};
    const sha384: [48]u8 = @splat(0x33);
    var stub: seam.Stub = .{
        .cipher_suite = .aes_256_gcm_sha384,
        .handshake_secrets = .{ .client = &sha384, .server = &sha384 },
    };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x9b},
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &.{0x9b}),
    });

    defer client.deinit();
    try client.installSpaces();
    try testing.expectEqual(.aes_128_gcm, client.initial.?.send_keys.suite);
    try testing.expectEqual(.aes_256_gcm, client.handshake.?.send_keys.suite);
    try testing.expectEqual(.aes_256_gcm, client.handshake.?.receive_keys.suite);
    try testing.expectEqual(32, client.handshake.?.send_keys.headerKeyBytes().len);
    try testing.expect(client.app == null);
}

test "RFC 9001 §5.1, a SHA-256 suite rejects a 48-byte secret rather than truncate it" {
    const dcid = [_]u8{0x91};
    const sha384: [48]u8 = @splat(0x33);
    var stub: seam.Stub = .{
        .handshake_secrets = .{ .client = &sha384, .server = &sha384 },
    };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x9a},
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &.{0x9a}),
    });

    defer client.deinit();
    try testing.expectError(error.SecretLengthMismatch, client.installSpaces());
    try testing.expect(client.handshake == null);

    // Wrong length in the opposite direction, after the send keys succeed.
    stub.cipher_suite = .aes_256_gcm_sha384;
    stub.handshake_secrets.?.server = sha384[0..32];
    try testing.expectError(error.SecretLengthMismatch, client.installSpaces());
    try testing.expect(client.handshake == null);
    try testing.expect(client.app == null);
}

test "an endpoint with no driver has no handshake to write" {
    const dcid = [_]u8{0xa1};
    var conn_loss: LossTables = .{};
    var conn: Conn = .init(.{
        .role = .server,
        .loss = conn_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xaa},
    });

    var datagram: [1400]u8 = undefined;
    var frames: [1400]u8 = undefined;
    try conn.installSpaces();
    try testing.expect((try conn.writeHandshake(&frames, &datagram, @intCast(datagram.len), 0)) == null);
}

test "RFC 9000 §19.6, CRYPTO frames that arrive out of order reach the driver in order" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x61, 0x62 };
    const client_secret: [protection.secret_length]u8 = @splat(0x31);
    const server_secret: [protection.secret_length]u8 = @splat(0x32);
    var stub: seam.Stub = .{
        .handshake_secrets = .{ .client = &client_secret, .server = &server_secret },
    };
    var initial_crypto: [64]u8 = undefined;

    var client_loss: LossTables = .{};

    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x6a},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x6a},
        .source_connection_id = &.{0x6b},
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.server, &dcid, &.{0x6b}),
        .crypto = .{ .initial = &initial_crypto, .handshake = "", .app = "" },
    });

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var payload: [64]u8 = undefined;
    var events: [8]frame.Frame = undefined;

    // The second half of the message first: it is buffered, not delivered.
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .crypto = .{ .offset = 6, .data = "world" } });
    const sent_late = try client.writeFrames(.initial, writer.written(), &datagram, .data(0));
    _ = try server.feed(datagram[0..sent_late], &plaintext, &events, &stream_events, &report, 0);
    try testing.expectEqual(@as(u32, 0), stub.fed_calls);

    // The frame before it fills the gap and both halves leave in order.
    var head_writer: Writer = .init(&payload);
    try frame.write(&head_writer, .{ .crypto = .{ .offset = 0, .data = "hello " } });
    const sent_early = try client.writeFrames(.initial, head_writer.written(), &datagram, .data(0));
    const opened = try server.feed(datagram[0..sent_early], &plaintext, &events, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 0), opened.frames.len);
    try testing.expectEqual(@as(u32, 1), stub.fed_calls);
    try testing.expectEqualStrings("hello world", stub.fed[0..stub.fed_len]);
}

test "RFC 9000 §12.4, a frame that will not parse is an error and not a dropped packet" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{0x63};
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x6c},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x6c},
        .source_connection_id = &.{0x6d},
    });

    var datagram: [256]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var events: [8]frame.Frame = undefined;
    // 0x3f is a one-byte frame type the registry does not define.
    const bad = [_]u8{0x3f};
    const sent = try client.writeFrames(.initial, &bad, &datagram, .data(0));

    // The packet opened: its bytes are the peer's and they say something
    // invalid, which closes the connection (§12.4). Nothing is dropped.
    var walk: Datagram = .init(datagram[0..sent]);
    try testing.expectError(error.UnknownFrameType, walk.next(
        &server,
        &plaintext,
        &events,
        &stream_events,
        &report,
        0,
    ));
    try testing.expectEqual(@as(u16, 0), walk.dropped);
    // §13.2: a packet the machine did not process is not one it acknowledges,
    // so the range table never heard about this number.
    try testing.expectEqual(@as(?u64, null), server.initial.?.largest_received);
    try testing.expect(!server.ackOwed(.initial));

    // The same through one packet. Unprotecting mutates the datagram, so this
    // is a fresh packet rather than the same bytes again.
    const again = try client.writeFrames(.initial, &bad, &datagram, .data(0));
    try testing.expectError(error.UnknownFrameType, server.feed(
        datagram[0..again],
        &plaintext,
        &events,
        &stream_events,
        &report,
        0,
    ));
}

test "a stream configuration that cannot hold its own limits is refused" {
    var ring: [64]u8 = undefined;
    var other_ring: [64]u8 = undefined;
    var slots: [2]StreamTable.Slot = undefined;

    const Case = struct { slots: []const StreamTable.Slot, streams: []const Stream, valid: bool };
    const cases = [_]Case{
        // Nothing configured, and slots that match.
        .{ .slots = &slots, .streams = &.{ Conn.Stream.empty, Conn.Stream.empty }, .valid = true },
        // A ring that holds exactly the window it advertises.
        .{ .slots = &slots, .streams = &.{ Conn.Stream.init("", &ring, 64), Conn.Stream.empty }, .valid = true },
        // A ring one byte short of it: §4.1 says it cannot hold what it says.
        .{ .slots = &slots, .streams = &.{ Conn.Stream.init("", &ring, 65), Conn.Stream.empty }, .valid = false },
        // A limit with no ring behind it.
        .{ .slots = &slots, .streams = &.{ Conn.Stream.init("", "", 8), Conn.Stream.empty }, .valid = false },
        // A ring with a zero limit is a stream that receives nothing.
        .{ .slots = &slots, .streams = &.{ Conn.Stream.init("", &ring, 0), Conn.Stream.empty }, .valid = true },
        // One slot short of the streams it would have to hold.
        .{ .slots = slots[0..1], .streams = &.{ Conn.Stream.empty, Conn.Stream.empty }, .valid = false },
        // Two slots over one ring: each stream reassembles where the other
        // already has bytes.
        .{ .slots = &slots, .streams = &.{
            Conn.Stream.init("", &ring, 64),
            Conn.Stream.init("", &ring, 64),
        }, .valid = false },
        // The two halves of one bidirectional stream over one buffer.
        .{ .slots = &slots, .streams = &.{
            Conn.Stream.init(&ring, &ring, 64),
            Conn.Stream.empty,
        }, .valid = false },
        // Another stream's send buffer is this stream's ring.
        .{ .slots = &slots, .streams = &.{
            Conn.Stream.init(&ring, &other_ring, 64),
            Conn.Stream.init("", &ring, 64),
        }, .valid = false },
        // A partial overlap is still an overlap, not just an identical slice.
        .{ .slots = &slots, .streams = &.{
            Conn.Stream.init(ring[0..16], &other_ring, 64),
            Conn.Stream.init(ring[8..32], &other_ring, 64),
        }, .valid = false },
        // Abutting is not overlapping: one ends exactly where the next begins.
        .{ .slots = &slots, .streams = &.{
            Conn.Stream.init(ring[0..32], &.{}, 0),
            Conn.Stream.init(ring[32..64], &other_ring, 64),
        }, .valid = true },
        // Each stream with its own storage is the configuration this type asks
        // for.
        .{ .slots = &slots, .streams = &.{
            Conn.Stream.init(&other_ring, &ring, 64),
            Conn.Stream.empty,
        }, .valid = true },
    };

    for (cases) |case| {
        try testing.expectEqual(case.valid, streamsValid(case.slots, case.streams));
    }
}

test "RFC 9000 §2.1, opening a stream takes the peer's limit for it" {
    const dcid = [_]u8{ 0x41, 0x42 };
    var client_rings: [2][8]u8 = .{ undefined, undefined };
    var client_slots: [2]StreamTable.Slot = undefined;
    var client_streams: [2]Conn.Stream = .{
        Conn.Stream.init("", &client_rings[0], 8),
        Conn.Stream.init("", &client_rings[1], 8),
    };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x43},
        .stream_slots = &client_slots,
        .streams = &client_streams,
        .peer = .{
            .stream_data = .{ .bidi_remote = 10, .bidi_local = 0, .uni = 30 },

            .max_streams = .{ .bidi = 8, .uni = 8 },
        },
    });

    var server_rings: [2][8]u8 = .{ undefined, undefined };
    var server_slots: [2]StreamTable.Slot = undefined;
    var server_streams: [2]Conn.Stream = .{
        Conn.Stream.init("", &server_rings[0], 8),
        Conn.Stream.init("", &server_rings[1], 8),
    };
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x43},
        .source_connection_id = &dcid,
        .stream_slots = &server_slots,
        .streams = &server_streams,
        .peer = .{
            .stream_data = .{ .bidi_remote = 11, .bidi_local = 20, .uni = 0 },

            .max_streams = .{ .bidi = 8, .uni = 8 },
        },
    });

    // §4.1: a bidirectional stream this endpoint opens carries the limit the
    // peer named for the streams it receives, and a one-way stream carries the
    // one-way number. Two different transport parameters, two different limits.
    try testing.expectEqual(@as(u64, 10), (try client.openStream(0)).send.limit);
    try testing.expectEqual(@as(u64, 30), (try client.openStream(2)).send.limit);
    try testing.expectEqual(@as(u64, 11), (try server.openStream(1)).send.limit);

    // §2.1: the low bits say who opens a stream. Stream 1 is the server's, and
    // stream 0 is the client's; each endpoint refuses the other's.
    try testing.expectError(error.WrongDirection, client.openStream(1));
    try testing.expectError(error.WrongDirection, server.openStream(0));

    // Joining is not opening: with no slot behind the id there is no stream to
    // widen, and a stream this endpoint opened itself has its sending half
    // already.
    try testing.expectError(error.NotOpen, server.joinStream(0));
    try testing.expectError(error.AlreadyOpen, server.joinStream(1));
    try testing.expectError(error.AlreadyOpen, client.openStream(0));
}

const PeerStreamFixture = struct {
    const capacity = 8;

    client_loss: LossTables = .{},
    server_loss: LossTables = .{},
    client: Conn = undefined,
    server: Conn = undefined,
    server_sends: [capacity][64]u8 = undefined,
    server_rings: [capacity][64]u8 = undefined,
    server_slots: [capacity]StreamTable.Slot = undefined,
    server_streams: [capacity]Conn.Stream = undefined,
    acked: [8]Recovery.SentPacket = undefined,
    lost: [8]Recovery.SentPacket = undefined,
    report: Recovery.Events = undefined,
    stream_events: [8]StreamEvent = undefined,
    datagram: [1024]u8 = undefined,
    plaintext: [1400]u8 = undefined,
    frames: [8]frame.Frame = undefined,
    payload: [128]u8 = undefined,
    direct_recv: ?DirectRecvHook = null,
    receive_limit: u64 = 1024,

    fn init(self: *PeerStreamFixture) void {
        const dcid = [_]u8{ 0x2d, 0x2e };
        self.report = .init(&self.acked, &self.lost);
        for (0..capacity) |index| {
            self.server_streams[index] = Conn.Stream.init(
                &self.server_sends[index],
                &self.server_rings[index],
                64,
            );
        }
        self.client = .init(.{
            .role = .client,
            .loss = self.client_loss.value(),
            .original_destination_connection_id = &dcid,
            .destination_connection_id = &dcid,
            .source_connection_id = &.{0x2f},
        });
        self.server = .init(.{
            .role = .server,
            .loss = self.server_loss.value(),
            .original_destination_connection_id = &dcid,
            .destination_connection_id = &.{0x2f},
            .source_connection_id = &dcid,
            .stream_slots = &self.server_slots,
            .streams = &self.server_streams,
            .receive_limit = self.receive_limit,
            .max_streams_bidi = 3,
            .max_streams_uni = 3,
            .direct_recv = self.direct_recv,
            .peer = .{
                .stream_data = .{ .bidi_remote = 64, .bidi_local = 64, .uni = 64 },
                .max_streams = .{ .bidi = 8, .uni = 8 },
            },
        });
        installApp(&self.client, &self.server, @splat(0x30), @splat(0x31));
        if (self.direct_recv != null) self.server.handshake_done = true;
    }

    fn feed(self: *PeerStreamFixture, value: frame.Frame) !Opened {
        return self.feedTwo(value, null);
    }

    fn feedTwo(self: *PeerStreamFixture, first: frame.Frame, second: ?frame.Frame) !Opened {
        var writer: Writer = .init(&self.payload);
        try frame.write(&writer, first);
        if (second) |value| try frame.write(&writer, value);
        const sent = try self.client.writeFrames(.app, writer.written(), &self.datagram, .data(0));
        return self.server.feed(
            self.datagram[0..sent],
            &self.plaintext,
            &self.frames,
            &self.stream_events,
            &self.report,
            0,
        );
    }
};

fn expectPeerStreams(f: *PeerStreamFixture, expected: []const u64) !void {
    try testing.expectEqual(expected.len, f.server.stream_table.count());
    for (expected) |id| try testing.expect(f.server.stream(id) != null);
}

fn expectStreamPayload(f: *PeerStreamFixture, id: u64, expected: []const u8) !void {
    const entry = f.server.stream(id) orelse return error.TestUnexpectedResult;
    var buffer: [32]u8 = undefined;
    const read = try entry.recv.readInto(&buffer);
    try testing.expectEqualStrings(expected, buffer[0..read]);
}

const TestDirectSink = struct {
    bytes: [128]u8 = undefined,
    len: usize = 0,
    calls: usize = 0,
    take: usize = math.maxInt(usize),
    last_id: u64 = 0,

    fn onData(ctx: ?*anyopaque, stream_id_value: u64, data: []const u8) usize {
        const self: *TestDirectSink = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        self.last_id = stream_id_value;
        const count = @min(self.take, data.len);
        @memcpy(self.bytes[self.len..][0..count], data[0..count]);
        self.len += count;
        return count;
    }

    fn hook(self: *TestDirectSink) DirectRecvHook {
        return .{ .ctx = self, .on_data = onData };
    }

    fn written(self: *const TestDirectSink) []const u8 {
        return self.bytes[0..self.len];
    }
};

fn streamTestFrame(id: u64, offset: u64, data: []const u8, fin: bool) frame.Frame {
    return .{ .stream = .{
        .id = id,
        .offset = offset,
        .data = data,
        .fin = fin,
        .length_present = true,
    } };
}

// Keep the old full-table decision independent of the work index. These
// fixtures use fixed windows. The caller totals retired streams separately.
fn expectFlowScan(conn: *Conn, retired: u64) !void {
    var consumed = retired;
    var charged = retired;
    const slots = conn.stream_table.iterator();
    for (slots) |slot| {
        const recv = slot.recv orelse continue;
        consumed += recv.read_offset;
        charged += recv.final_size orelse recv.highest;
    }
    try testing.expectEqual(retired, conn.closed_consumed);
    try testing.expectEqual(consumed, conn.consumedBytes());
    try testing.expectEqual(charged, conn.receive_window.used);

    var buf: [PeerStreamFixture.capacity + 3]frame.Frame = undefined;
    const due = conn.flowControlOwed(&buf, 0);
    var count: usize = 0;
    const data = conn.receive_window.nextLimit(consumed) orelse
        if (conn.max_data_latest == .lost) conn.receive_window.limit else null;
    if (data) |limit| {
        try testing.expect(due.len > count and due[count] == .max_data);
        try testing.expectEqual(limit, due[count].max_data);
        count += 1;
    }
    var tracked = conn.stream_table.pending(.tracked, 0);
    for (slots) |*slot| {
        if (slot.recv == null) continue;
        const entry = streamOf(slot);
        if (entry.max_stream_data != .idle) try testing.expect(tracked.next() == slot);
        const limit = maxStreamDataOwed(entry) orelse continue;
        try testing.expect(due.len > count and due[count] == .max_stream_data);
        try testing.expectEqual(slot.id, due[count].max_stream_data.stream_id);
        try testing.expectEqual(limit, due[count].max_stream_data.maximum);
        count += 1;
    }
    try testing.expect(tracked.next() == null);
    for ([_]frame.Direction{ .bidi, .uni }) |direction| {
        const maximum = conn.maxStreamsOwed(direction) orelse continue;
        try testing.expect(due.len > count and due[count] == .max_streams);
        try testing.expectEqual(frame.MaxStreams{ .direction = direction, .maximum = maximum }, due[count].max_streams);
        count += 1;
    }
    try testing.expectEqual(count, due.len);
    try testing.expectEqual(count != 0, conn.hasFlowControlOwed());
}

// RFC 9000 §§4.2, 4.5, 4.6 and 13.3. A reset retires the unread suffix.
// The last live stream moves into the hole, then another ID reuses the buffers.
test "RFC 9000 §4.2, pending credit matches a full scan across retirement and reuse" {
    var sink: TestDirectSink = .{ .take = 3 };
    var f: PeerStreamFixture = .{ .direct_recv = sink.hook(), .receive_limit = 128 };
    f.init();
    const conn = &f.server;
    try expectFlowScan(conn, 0);
    const body = "0123456789abcdefghijklmn";
    _ = try f.feed(streamTestFrame(2, 0, body, false));
    const first = conn.stream(2).?;
    try testing.expectEqual(@as(u64, 3), first.recv.read_offset);
    try expectFlowScan(conn, 0);
    var copy: [5]u8 = undefined;
    _ = try first.recv.readInto(&copy);
    try first.recv.advanceRead(8);
    try expectFlowScan(conn, 0);

    // Opening 8 also creates idle streams 0 and 4. Join after a credit update
    // so the new send half cannot erase the outstanding receive work.
    sink.take = body.len;
    _ = try f.feed(streamTestFrame(8, 0, body, false));
    try expectFlowScan(conn, 0);
    var frames: [8]frame.Frame = undefined;
    const number = conn.app.?.next_packet_number;
    try testing.expect((try conn.writeFlowControl(&frames, &f.payload, &f.datagram, 1, 0)) == null);
    try expectFlowScan(conn, 0);
    _ = (try conn.writeFlowControl(&frames, &f.payload, &f.datagram, 128, 0)).?;
    const last = try conn.joinStream(8);
    try last.send.write("reply");
    try expectFlowScan(conn, 0);

    // 16 bytes read, 24 received, 37 charged. Only retirement returns the
    // difference. Neither a rejected nor a repeated reset alters the totals.
    const final = 37;
    const reset: frame.Frame = .{ .reset_stream = .{ .stream_id = 2, .error_code = 1, .final_size = final } };
    var short = reset;
    short.reset_stream.final_size = body.len - 1;
    try testing.expectError(error.FinalSize, f.feed(short));
    try expectFlowScan(conn, 0);
    _ = try f.feedTwo(reset, reset);
    _ = try first.recv.readReset();
    try expectFlowScan(conn, 0);
    try conn.closeStream(2);
    try expectFlowScan(conn, final);
    try expectSendScan(conn);
    conn.onPacketLost(number);
    try expectFlowScan(conn, final);

    _ = try f.feedTwo(streamTestFrame(6, 0, "reused", true), reset);
    const reused = conn.stream(6).?;
    try testing.expect(first == reused);
    try expectFlowScan(conn, final);
    try reused.recv.advanceRead(6);
    try expectFlowScan(conn, final);
    try conn.closeStream(6);
    try expectFlowScan(conn, final + 6);
    const resend = conn.app.?.next_packet_number;
    _ = (try conn.writeFlowControl(&frames, &f.payload, &f.datagram, 128, 0)).?;
    _ = try f.feed(streamTestFrame(8, body.len, body, false));
    try conn.onPacketAcked(resend);
    try expectFlowScan(conn, final + 6);

    // FIN charges the gap now. The application consumes it later.
    const end = 2 * body.len + 8;
    _ = try f.feed(streamTestFrame(8, end, "", true));
    try expectFlowScan(conn, final + 6);
    _ = try f.feed(streamTestFrame(8, 2 * body.len, "12345678", false));
    try last.recv.advanceRead(8);
    try expectFlowScan(conn, final + 6);
    try last.send.finish();
    _ = last.send.nextSegment(5).?;
    try last.send.onAck(0, 5, true);
    try conn.closeStream(8);
    try expectFlowScan(conn, final + 6 + end);
}

fn expectSendScan(conn: *Conn) !void {
    const slots = conn.stream_table.iterator();
    for ([_]usize{ 0, 1, 63, 64, 65, 127, 128, slots.len + 1 }) |cursor| {
        var pending = conn.stream_table.pending(.send, cursor);
        for (0..slots.len) |step| {
            const slot = &slots[(cursor + step) % slots.len];
            const send = slot.send orelse continue;
            if (send.peekSegment(1) == null) continue;
            try testing.expect(pending.next() == slot);
        }
        try testing.expect(pending.next() == null);
    }
}

// RFC 9000 §§2.3, 3.1, 4.1 and 13.3. The only send candidates can straddle
// a word boundary. A credit raise, a lost FIN or a lost range can wake one.
test "RFC 9000 §2.3, pending offers match the round-robin full scan across words" {
    const n = 130;
    var loss: LossTables = .{};
    var slots: [n]StreamTable.Slot = undefined;
    var streams: [n]Stream = undefined;
    var sends: [n][8]u8 = undefined;
    var rings: [n][8]u8 = undefined;
    for (&streams, &sends, &rings) |*entry, *send, *recv| entry.* = .init(send, recv, 8);
    var config = clientConfig(&.{0x12}, &.{0x34}, loss.value());
    config.stream_slots = &slots;
    config.streams = &streams;
    config.peer = .{ .max_streams = .{ .bidi = n + 1, .uni = 0 } };
    var conn: Conn = .init(config);
    defer conn.deinit();
    try expectSendScan(&conn);
    for (0..n) |i| _ = try conn.openStream(i * 4);
    for ([_]usize{ 0, 63, 64, 129 }) |i| {
        const send = &streams[i].send;
        try send.write("data");
        try expectSendScan(&conn);
        send.onMaxStreamData(4);
        try expectSendScan(&conn);
    }
    const send = &streams[63].send;
    _ = send.nextSegment(4).?;
    try expectSendScan(&conn);
    send.onLost(0, 4, false);
    try expectSendScan(&conn);
    try send.onAck(0, 4, false);
    try expectSendScan(&conn);
    try send.finish();
    try expectSendScan(&conn);
    _ = send.nextSegment(1).?;
    try expectSendScan(&conn);
    send.onLost(4, 0, true);
    try expectSendScan(&conn);
    try send.onAck(4, 0, true);
    _ = try streams[63].recv.onData(0, "", true);
    try streams[63].recv.advanceRead(0);
    try conn.closeStream(63 * 4);
    try expectSendScan(&conn);
    const reused = try conn.openStream(n * 4);
    try expectSendScan(&conn);
    try streams[129].send.reset(1);
    reused.send.onMaxStreamData(8);
    (try reused.send.writableContiguous())[0] = 'x';
    try reused.send.commitWrite(1);
    try expectSendScan(&conn);
}

test "RFC 9000 §4.2, direct consumption replenishes connection and stream credit" {
    var sink: TestDirectSink = .{};
    var f: PeerStreamFixture = .{ .direct_recv = sink.hook(), .receive_limit = 64 };
    f.init();
    const body = "0123456789abcdef";
    const opened = try f.feed(streamTestFrame(0, 0, body, false));
    const entry = f.server.stream(0) orelse return error.TestUnexpectedResult;

    try testing.expectEqualStrings(body, sink.written());
    try testing.expectEqual(@as(usize, 0), opened.streams.len);
    try testing.expectEqual(@as(u64, 16), entry.recv.read_offset);
    try testing.expectEqual(@as(u64, 16), f.server.receive_window.used);
    var owed: [4]frame.Frame = undefined;
    const due = f.server.flowControlOwed(&owed, 0);
    try testing.expectEqual(@as(usize, 2), due.len);
    try testing.expectEqual(@as(u64, 80), due[0].max_data);
    try testing.expectEqual(@as(u64, 80), due[1].max_stream_data.maximum);

    // A duplicate cannot enter the callback or charge either window again.
    const repeated = try f.feed(streamTestFrame(0, 0, body, false));
    try testing.expectEqual(@as(usize, 1), sink.calls);
    try testing.expectEqual(@as(usize, 0), repeated.streams.len);
    try testing.expectEqual(@as(u64, 16), f.server.receive_window.used);

    // An overlapping frame keeps its new suffix in the ring. The direct prefix
    // behind the read point is neither copied nor delivered a second time.
    const overlap = try f.feed(streamTestFrame(0, 8, "89abcdefijklmnop", false));
    try testing.expectEqual(@as(usize, 1), sink.calls);
    try testing.expectEqual(@as(u64, 24), f.server.receive_window.used);
    try testing.expectEqual(@as(usize, 1), overlap.streams.len);
    try testing.expect(overlap.streams[0].readable);
    try expectStreamPayload(&f, 0, "ijklmnop");
}

test "RFC 9000 §2.2, reordered bytes use the ring before direct delivery resumes" {
    var sink: TestDirectSink = .{};
    var f: PeerStreamFixture = .{ .direct_recv = sink.hook() };
    f.init();
    _ = try f.feed(streamTestFrame(0, 0, "abc", false));
    _ = try f.feed(streamTestFrame(0, 7, "XYZ", false));
    try testing.expectEqual(@as(usize, 1), sink.calls);

    const joined = try f.feed(streamTestFrame(0, 3, "defg", false));
    try testing.expectEqual(@as(usize, 1), sink.calls);
    try testing.expectEqual(@as(usize, 1), joined.streams.len);
    try expectStreamPayload(&f, 0, "defgXYZ");

    const direct = try f.feed(streamTestFrame(0, 10, "tail", false));
    try testing.expectEqualStrings("abctail", sink.written());
    try testing.expectEqual(@as(usize, 0), direct.streams.len);
    try testing.expectEqual(@as(u64, 14), f.server.receive_window.used);
}

test "RFC 9000 §3.2, direct zero and partial consumption leave FIN buffered" {
    var zero_sink: TestDirectSink = .{ .take = 0 };
    var zero: PeerStreamFixture = .{ .direct_recv = zero_sink.hook() };
    zero.init();
    const buffered = try zero.feed(streamTestFrame(0, 0, "zero", false));
    try testing.expectEqual(@as(usize, 1), zero_sink.calls);
    try testing.expectEqual(@as(usize, 0), zero_sink.len);
    try testing.expectEqual(@as(usize, 1), buffered.streams.len);
    try testing.expect(buffered.streams[0].readable);
    try expectStreamPayload(&zero, 0, "zero");

    var partial_sink: TestDirectSink = .{ .take = 3 };
    var partial: PeerStreamFixture = .{ .direct_recv = partial_sink.hook() };
    partial.init();
    const split = try partial.feed(streamTestFrame(0, 0, "abcdef", false));
    try testing.expectEqualStrings("abc", partial_sink.written());
    try testing.expectEqual(@as(usize, 1), split.streams.len);
    try testing.expect(split.streams[0].readable);
    try testing.expect(!split.streams[0].finished);
    try expectStreamPayload(&partial, 0, "def");

    var fin_sink: TestDirectSink = .{};
    var fin: PeerStreamFixture = .{ .direct_recv = fin_sink.hook() };
    fin.init();
    const finished = try fin.feed(streamTestFrame(0, 0, "done", true));
    try testing.expectEqual(@as(usize, 0), fin_sink.calls);
    try testing.expectEqual(@as(usize, 1), finished.streams.len);
    try testing.expect(finished.streams[0].readable);
    try testing.expect(finished.streams[0].finished);
    try expectStreamPayload(&fin, 0, "done");
    const fin_entry = fin.server.stream(0) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(ReceiveStream.State.data_read, fin_entry.recv.state);
}

test "RFC 9000 §19.8, empty frames preserve accounting around direct delivery" {
    var sink: TestDirectSink = .{};
    var f: PeerStreamFixture = .{ .direct_recv = sink.hook() };
    f.init();
    const empty = try f.feed(streamTestFrame(0, 8, "", false));
    const entry = f.server.stream(0) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 0), entry.recv.highest);
    try testing.expectEqual(@as(u64, 0), f.server.receive_window.used);
    try testing.expectEqual(@as(usize, 0), empty.streams.len);

    _ = try f.feed(streamTestFrame(0, 0, "abc", false));
    _ = try f.feed(streamTestFrame(0, 8, "", false));
    try testing.expectEqual(@as(u64, 3), entry.recv.highest);
    try testing.expectEqual(@as(u64, 3), f.server.receive_window.used);
    _ = try f.feed(streamTestFrame(0, 3, "defgh", false));
    _ = try f.feed(streamTestFrame(0, 8, "i", false));
    try testing.expectEqualStrings("abcdefghi", sink.written());
    try testing.expectEqual(@as(u64, 9), entry.recv.highest);
    try testing.expectEqual(@as(u64, 9), f.server.receive_window.used);
}

// RFC 9000 §§4.5 and 19.9: a reset can arrive before any stream data.
// Its final size counts once, even after the application retires the stream.
test "RFC 9000 §4.5, RESET_STREAM before data charges the final size once" {
    var f: PeerStreamFixture = .{ .receive_limit = 16 };
    f.init();
    const reset: frame.Frame = .{ .reset_stream = .{ .stream_id = 2, .error_code = 7, .final_size = 12 } };
    const opened = try f.feed(reset);
    try testing.expectEqual(@as(usize, 1), opened.streams.len);
    try testing.expect(opened.streams[0].reset);
    const entry = f.server.stream(2).?;
    try testing.expectEqual(@as(u64, 12), f.server.receive_window.used);
    try testing.expectEqual(@as(u64, 12), entry.recv.highest);
    try testing.expectEqual(@as(u64, 0), entry.recv.readable());
    try testing.expectEqual(@as(u64, 0), f.server.consumedBytes());

    const duplicate = try f.feedTwo(reset, streamTestFrame(2, 0, "late", false));
    try testing.expectEqual(@as(usize, 0), duplicate.streams.len);
    try testing.expectError(error.FinalSize, f.feed(.{ .reset_stream = .{
        .stream_id = 2,
        .error_code = 7,
        .final_size = 13,
    } }));
    try testing.expectEqual(@as(u64, 12), f.server.receive_window.used);
    try testing.expectEqual(@as(u64, 12), (try entry.recv.readReset()).final_size);
    try testing.expectEqual(@as(usize, 0), (try f.feed(reset)).streams.len);
    try f.server.closeStream(2);
    try testing.expectEqual(@as(usize, 0), (try f.feed(reset)).streams.len);
    try testing.expectEqual(@as(u64, 12), f.server.receive_window.used);
    try testing.expectEqual(@as(u64, 12), f.server.consumedBytes());
    var owed: [4]frame.Frame = undefined;
    try testing.expectEqual(@as(u64, 28), f.server.flowControlOwed(&owed, 0)[0].max_data);

    // A reset spends credit but cannot start the data rate measurement.
    try testing.expectEqual(@as(?u64, null), f.server.receive_window.last_update);
    _ = try f.feed(streamTestFrame(6, 0, "next", false));
    try testing.expectEqual(@as(?u64, 0), f.server.receive_window.last_update);
    try testing.expectEqual(@as(u64, 16), f.server.receive_window.used);
}

// RFC 9000 §§4.1 and 4.5: only the gap above the highest offset costs new
// credit. A rejected reset must leave the bytes and both windows intact.
test "RFC 9000 §4.5, RESET_STREAM checks connection credit before the reset takes effect" {
    var f: PeerStreamFixture = .{ .receive_limit = 16 };
    f.init();
    _ = try f.feed(streamTestFrame(0, 0, "data", false));
    const entry = f.server.stream(0).?;
    try entry.recv.advanceRead(2);
    _ = try f.feed(streamTestFrame(0, 6, "ij", false));
    _ = try f.feed(streamTestFrame(4, 0, "other", false));
    const reset: frame.ResetStream = .{ .stream_id = 0, .error_code = 9, .final_size = 11 };
    var proposed = reset;
    proposed.final_size = 12;
    try testing.expectError(error.FlowControl, f.feed(.{ .reset_stream = proposed }));
    proposed.final_size = 7;
    try testing.expectError(error.FinalSize, f.feed(.{ .reset_stream = proposed }));
    var count: usize = 0;
    try testing.expectError(error.NoSpace, f.server.onResetStream(.app, reset, &.{}, &count));
    try testing.expectEqual(@as(usize, 0), count);
    try testing.expectEqual(@as(u64, 13), f.server.receive_window.used);
    try testing.expectEqual(@as(u64, 2), f.server.consumedBytes());
    try testing.expectEqual(ReceiveStream.State.recv, entry.recv.state);
    try testing.expectEqual(@as(u64, 8), entry.recv.highest);
    try testing.expectEqual(@as(?u64, null), entry.recv.final_size);
    try testing.expectEqual(@as(?u64, null), entry.recv.reset_code);
    try testing.expectEqualStrings("ta", try entry.recv.peekContiguous());

    _ = try f.feed(.{ .reset_stream = reset });
    try testing.expectEqual(@as(u64, 16), f.server.receive_window.used);
    try testing.expectEqual(@as(u64, 11), entry.recv.highest);
    _ = try entry.recv.readReset();
    try f.server.closeStream(0);
    try testing.expectEqual(@as(u64, 11), f.server.consumedBytes());
    try testing.expectEqual(@as(u64, 16), f.server.receive_window.used);
}

// RFC 9000 §§4.5 and 19.8: FIN declares the final size even with no payload.
test "RFC 9000 §4.5, FIN before a gap and a matching reset share one charge" {
    var f: PeerStreamFixture = .{ .receive_limit = 8 };
    f.init();
    _ = try f.feed(streamTestFrame(0, 0, "abc", false));
    const entry = f.server.stream(0).?;
    try testing.expectError(error.FlowControl, f.feed(streamTestFrame(0, 9, "", true)));
    try testing.expectEqual(@as(u64, 3), f.server.receive_window.used);
    try testing.expectEqual(@as(u64, 3), entry.recv.highest);
    try testing.expectEqual(@as(?u64, null), entry.recv.final_size);
    _ = try f.feed(streamTestFrame(0, 8, "", true));
    try testing.expectEqual(ReceiveStream.State.size_known, entry.recv.state);
    try testing.expectEqual(@as(u64, 8), f.server.receive_window.used);
    _ = try f.feed(streamTestFrame(0, 3, "def", false));
    const reset = try f.feed(.{ .reset_stream = .{ .stream_id = 0, .error_code = 1, .final_size = 8 } });
    try testing.expectEqual(@as(usize, 1), reset.streams.len);
    try testing.expect(reset.streams[0].reset);
    try testing.expectEqual(@as(u64, 8), f.server.receive_window.used);
    try testing.expectEqual(@as(u64, 8), entry.recv.highest);
}

test "RFC 9000 §19.4, RESET_STREAM orders around direct delivery in one packet" {
    var sink: TestDirectSink = .{};
    var f: PeerStreamFixture = .{ .direct_recv = sink.hook() };
    f.init();
    const after = try f.feedTwo(
        streamTestFrame(0, 0, "abc", false),
        .{ .reset_stream = .{ .stream_id = 0, .error_code = 7, .final_size = 3 } },
    );
    try testing.expectEqualStrings("abc", sink.written());
    try testing.expectEqual(@as(usize, 1), after.streams.len);
    try testing.expect(after.streams[0].reset);
    try testing.expect(!after.streams[0].readable);
    const first = f.server.stream(0) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(ReceiveStream.State.reset_recvd, first.recv.state);

    const before = try f.feedTwo(
        .{ .reset_stream = .{ .stream_id = 4, .error_code = 9, .final_size = 3 } },
        streamTestFrame(4, 0, "abc", false),
    );
    try testing.expectEqual(@as(usize, 1), sink.calls);
    try testing.expectEqual(@as(usize, 1), before.streams.len);
    try testing.expect(before.streams[0].reset);
    const second = f.server.stream(4) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(ReceiveStream.State.reset_recvd, second.recv.state);
    try testing.expectEqual(@as(u64, 0), second.recv.read_offset);
}

test "RFC 9000 §§2.1,3.2, every opening frame creates lower-numbered peer streams" {
    inline for (.{
        frame.Frame{ .stream = .{ .id = 8, .offset = 0, .data = "x", .fin = false, .length_present = true } },
        frame.Frame{ .stream_data_blocked = .{ .stream_id = 8, .maximum = 0 } },
        frame.Frame{ .reset_stream = .{ .stream_id = 8, .error_code = 7, .final_size = 0 } },
        frame.Frame{ .max_stream_data = .{ .stream_id = 8, .maximum = 64 } },
        frame.Frame{ .stop_sending = .{ .stream_id = 8, .error_code = 7 } },
    }) |value| {
        var f: PeerStreamFixture = .{};
        f.init();
        const opened = try f.feed(value);
        try expectPeerStreams(&f, &.{ 0, 4, 8 });
        try testing.expect(f.server.stream(2) == null);
        switch (value) {
            .stream_data_blocked => try testing.expectEqual(@as(usize, 1), opened.frames.len),
            else => {},
        }
    }
}

test "RFC 9000 §19.13, STREAM_DATA_BLOCKED for a send-only stream is STREAM_STATE_ERROR" {
    var f: PeerStreamFixture = .{};
    f.init();
    const kind: stream_id.Kind = .{ .initiator = .server, .direction = .uni };
    const id = try kind.at(0);
    const entry = try f.server.openStream(id);
    const blocked: frame.Frame = .{ .stream_data_blocked = .{ .stream_id = id, .maximum = 0 } };

    try testing.expectError(error.StreamState, f.feed(blocked));

    // Reclaiming the slot does not give a send-only stream a receive half.
    try entry.send.reset(0);
    try entry.send.onResetAcked();
    try f.server.closeStream(id);
    try testing.expectError(error.StreamState, f.feed(blocked));
}

test "RFC 9000 §2.1, reordered later frames join their existing implicit streams" {
    var f: PeerStreamFixture = .{};
    f.init();
    _ = try f.feed(.{ .stream = .{ .id = 8, .offset = 0, .data = "eight", .fin = false, .length_present = true } });
    try expectPeerStreams(&f, &.{ 0, 4, 8 });

    _ = try f.feed(.{ .stream = .{ .id = 4, .offset = 0, .data = "four", .fin = false, .length_present = true } });
    _ = try f.feed(.{ .stream = .{ .id = 0, .offset = 0, .data = "zero", .fin = false, .length_present = true } });
    try expectPeerStreams(&f, &.{ 0, 4, 8 });
    try expectStreamPayload(&f, 0, "zero");
    try expectStreamPayload(&f, 4, "four");
    try expectStreamPayload(&f, 8, "eight");
}

test "RFC 9000 §§2.1,3.3, reclaimed peer stream IDs never reopen" {
    var f: PeerStreamFixture = .{};
    f.init();
    _ = try f.feed(.{ .stream = .{ .id = 8, .offset = 0, .data = "", .fin = false, .length_present = true } });
    _ = try f.feed(.{ .stream = .{ .id = 0, .offset = 0, .data = "gone", .fin = true, .length_present = true } });
    try expectStreamPayload(&f, 0, "gone");
    try f.server.closeStream(0);
    try testing.expect(f.server.stream(0) == null);

    // The reclaimed credit applies only after MAX_STREAMS carries it.
    var owed: [4]frame.Frame = undefined;
    var control: [64]u8 = undefined;
    _ = (try f.server.writeFlowControl(&owed, &control, &f.datagram, @intCast(f.datagram.len), 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 4), f.server.streams_advertised.bidi);

    // The next ID reuses the reclaimed entry without resurrecting stream 0.
    _ = try f.feed(.{ .stream = .{ .id = 12, .offset = 0, .data = "", .fin = false, .length_present = true } });
    try expectPeerStreams(&f, &.{ 4, 8, 12 });
    inline for (.{
        frame.Frame{ .stream = .{ .id = 0, .offset = 0, .data = "late", .fin = false, .length_present = true } },
        frame.Frame{ .stream_data_blocked = .{ .stream_id = 0, .maximum = 4 } },
        frame.Frame{ .reset_stream = .{ .stream_id = 0, .error_code = 7, .final_size = 4 } },
        frame.Frame{ .max_stream_data = .{ .stream_id = 0, .maximum = 64 } },
        frame.Frame{ .stop_sending = .{ .stream_id = 0, .error_code = 7 } },
    }) |delayed| {
        _ = try f.feed(delayed);
        try testing.expect(f.server.stream(0) == null);
        try expectPeerStreams(&f, &.{ 4, 8, 12 });
    }
}

test "RFC 9000 §2.1, peer unidirectional and bidirectional creation are independent" {
    var f: PeerStreamFixture = .{};
    f.init();
    _ = try f.feed(.{ .stream = .{ .id = 6, .offset = 0, .data = "", .fin = false, .length_present = true } });
    try expectPeerStreams(&f, &.{ 2, 6 });
    try testing.expect(f.server.stream(0) == null);

    _ = try f.feed(.{ .stream = .{ .id = 8, .offset = 0, .data = "", .fin = false, .length_present = true } });
    try expectPeerStreams(&f, &.{ 0, 2, 4, 6, 8 });
    _ = try f.feed(.{ .stream = .{ .id = 10, .offset = 0, .data = "", .fin = false, .length_present = true } });
    try expectPeerStreams(&f, &.{ 0, 2, 4, 6, 8, 10 });
    f.server.streams_allowed.bidi = 4;
    f.server.streams_advertised.bidi = 4;
    _ = try f.feed(.{ .stream = .{ .id = 12, .offset = 0, .data = "", .fin = false, .length_present = true } });
    try expectPeerStreams(&f, &.{ 0, 2, 4, 6, 8, 10, 12 });
}

test "RFC 9000 §4.6, an unsent grant cannot open a peer stream beyond advertised credit" {
    var f: PeerStreamFixture = .{};
    f.init();
    f.server.streams_allowed.bidi = 3;
    f.server.streams_advertised.bidi = 2;
    try testing.expectError(error.StreamLimit, f.feed(.{ .stream = .{
        .id = 8,
        .offset = 0,
        .data = "x",
        .fin = false,
        .length_present = true,
    } }));
    try testing.expectEqual(@as(usize, 0), f.server.stream_table.count());
}

test "RFC 9000 §2.1, insufficient storage refuses the whole implicit gap" {
    var f: PeerStreamFixture = .{};
    f.init();
    const kind: stream_id.Kind = .{ .initiator = .server, .direction = .bidi };
    for (0..6) |ordinal| _ = try f.server.openStream(try kind.at(ordinal));
    try testing.expectEqual(@as(usize, 6), f.server.stream_table.count());

    try testing.expectError(error.StreamLimit, f.feed(.{ .stream = .{
        .id = 8,
        .offset = 0,
        .data = "x",
        .fin = false,
        .length_present = true,
    } }));
    try testing.expectEqual(@as(usize, 6), f.server.stream_table.count());
    try testing.expect(f.server.stream(0) == null);
    try testing.expect(f.server.stream(4) == null);
    try testing.expect(f.server.stream(8) == null);
}

test "RFC 9000 §2.1, a huge implicit gap is refused before ID iteration" {
    var f: PeerStreamFixture = .{};
    f.init();
    f.server.streams_allowed.bidi = max_streams;
    f.server.streams_advertised.bidi = max_streams;
    const kind: stream_id.Kind = .{ .initiator = .client, .direction = .bidi };
    const huge = try kind.at((stream_id.max - 3) / 4);
    try testing.expectError(error.StreamLimit, f.feed(.{ .stream = .{
        .id = huge,
        .offset = 0,
        .data = "x",
        .fin = false,
        .length_present = true,
    } }));
    try testing.expectEqual(@as(usize, 0), f.server.stream_table.count());
}

test "RFC 9000 §2.1, a STREAM frame for an unknown stream opens it" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x21, 0x22 };
    var rings: [2][64]u8 = .{ undefined, undefined };
    var slots: [2]StreamTable.Slot = undefined;
    var streams: [2]Conn.Stream = .{
        Conn.Stream.init("", &rings[0], 64),
        Conn.Stream.init("", &rings[1], 64),
    };

    var client_loss: LossTables = .{};

    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x2a},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x2a},
        .source_connection_id = &dcid,
        .stream_slots = &slots,
        .streams = &streams,
        .receive_limit = 1024,
        .max_streams_bidi = 2,
        .peer = .{
            .stream_data = .{ .bidi_remote = 0, .bidi_local = 64, .uni = 0 },

            .max_streams = .{ .bidi = 8, .uni = 8 },
        },
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x25);
    const server_secret: [protection.secret_length]u8 = @splat(0x26);
    installApp(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var payload: [64]u8 = undefined;
    var events: [8]frame.Frame = undefined;

    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 4,
        .offset = 0,
        .data = "hello stream",
        .fin = true,
        .length_present = true,
    } });
    const sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));

    const opened = try server.feed(datagram[0..sent], &plaintext, &events, &stream_events, &report, 0);
    // The machine has a home for STREAM frames now, so none come back.
    try testing.expectEqual(@as(usize, 0), opened.frames.len);

    const entry = server.stream(4) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(ReceiveStream.State.data_recvd, entry.recv.state);

    var read_buffer: [32]u8 = undefined;
    const read = try entry.recv.readInto(&read_buffer);
    try testing.expectEqualStrings("hello stream", read_buffer[0..read]);
    // §4.1: the connection window counts the highest offset, not the bytes.
    try testing.expectEqual(@as(u64, 12), server.receive_window.used);

    // §2.1: the server answers on the same stream by joining it, which reuses
    // the slot the frame opened and takes the peer's bidi_local limit rather
    // than a number handed in again.
    const joined = try server.joinStream(4);
    try testing.expect(joined == entry);
    try testing.expectEqual(Conn.Stream.Halves.both, joined.halves);
    try testing.expectEqual(@as(u64, 64), joined.send.limit);
    try testing.expectEqual(SendStream.State.ready, joined.send.state);
    try testing.expectError(error.AlreadyOpen, server.joinStream(4));
}

test "RFC 9000 §3.2, a packet reports the streams it made readable" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [8]StreamEvent = undefined;
    const dcid = [_]u8{ 0x31, 0x32 };
    var rings: [3][64]u8 = .{ undefined, undefined, undefined };
    var slots: [3]StreamTable.Slot = undefined;
    var streams: [3]Conn.Stream = .{
        Conn.Stream.init("", &rings[0], 64),
        Conn.Stream.init("", &rings[1], 64),
        Conn.Stream.init("", &rings[2], 64),
    };

    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x3a},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x3a},
        .source_connection_id = &dcid,
        .stream_slots = &slots,
        .streams = &streams,
        .receive_limit = 1024,
        .max_streams_bidi = 3,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x35);
    const server_secret: [protection.secret_length]u8 = @splat(0x36);
    installApp(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var payload: [128]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var writer: Writer = .init(&payload);

    // In order and without FIN: the stream is readable for the first time.
    try frame.write(&writer, .{ .stream = .{
        .id = 4,
        .offset = 0,
        .data = "hello",
        .fin = false,
        .length_present = true,
    } });
    const first_sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const first = try server.feed(datagram[0..first_sent], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 1), first.streams.len);
    try testing.expectEqual(@as(u64, 4), first.streams[0].stream_id);
    try testing.expect(first.streams[0].readable);
    try testing.expect(!first.streams[0].finished);

    // Past a gap: the bytes are held, and nothing the application can read has
    // changed, so there is no record and no reason to look at the stream.
    writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 4,
        .offset = 10,
        .data = "world",
        .fin = false,
        .length_present = true,
    } });
    const held_sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const held = try server.feed(datagram[0..held_sent], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 0), held.streams.len);

    // Filling the gap joins the two runs into one readable extent.
    writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 4,
        .offset = 5,
        .data = "abcde",
        .fin = false,
        .length_present = true,
    } });
    const joined_sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const joined = try server.feed(datagram[0..joined_sent], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 1), joined.streams.len);
    try testing.expect(joined.streams[0].readable);
    try testing.expect(!joined.streams[0].finished);

    // §3.2: the FIN arrives alone at the final size, which completes the
    // stream. That is the second fact, and the stream is not readable again.
    writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 4,
        .offset = 15,
        .data = "",
        .fin = true,
        .length_present = true,
    } });
    const done_sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const done = try server.feed(datagram[0..done_sent], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 1), done.streams.len);
    try testing.expect(!done.streams[0].readable);
    try testing.expect(done.streams[0].finished);

    // A retransmission the peer sent before its acknowledgment arrived is
    // accepted and reported to nobody: it changed no answer.
    writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 4,
        .offset = 0,
        .data = "hello",
        .fin = false,
        .length_present = true,
    } });
    const again_sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const again = try server.feed(datagram[0..again_sent], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 0), again.streams.len);

    // One record per stream: two frames for stream 8 in one packet are one
    // fact, with the FIN making both flags true.
    writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 8,
        .offset = 0,
        .data = "ab",
        .fin = false,
        .length_present = true,
    } });
    try frame.write(&writer, .{ .stream = .{
        .id = 8,
        .offset = 2,
        .data = "cd",
        .fin = true,
        .length_present = true,
    } });
    const pair_sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const pair = try server.feed(datagram[0..pair_sent], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(@as(usize, 1), pair.streams.len);
    try testing.expectEqual(@as(u64, 8), pair.streams[0].stream_id);
    try testing.expect(pair.streams[0].readable);
    try testing.expect(pair.streams[0].finished);

    // A list with no room refuses instead of losing the fact.
    var none: [0]StreamEvent = .{};
    var count: usize = 0;
    try testing.expectError(error.NoSpace, noteStreamEvent(&none, &count, .{
        .stream_id = 0,
        .readable = true,
        .finished = false,
        .reset = false,
        .reset_owed = null,
    }));
    try testing.expectEqual(@as(usize, 0), count);
}

test "RFC 9000 §19.4, a reset ends the receive half and the application reads the code" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x51, 0x52 };
    var rings: [3][64]u8 = .{ undefined, undefined, undefined };
    var slots: [3]StreamTable.Slot = undefined;
    var streams: [3]Conn.Stream = .{
        Conn.Stream.init("", &rings[0], 64),
        Conn.Stream.init("", &rings[1], 64),
        Conn.Stream.init("", &rings[2], 64),
    };

    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x53},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x53},
        .source_connection_id = &dcid,
        .stream_slots = &slots,
        .streams = &streams,
        .receive_limit = 1024,
        .max_streams_bidi = 3,
        .peer = .{
            .stream_data = .{ .bidi_remote = 64, .bidi_local = 64, .uni = 0 },

            .max_streams = .{ .bidi = 8, .uni = 8 },
        },
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x54);
    const server_secret: [protection.secret_length]u8 = @splat(0x55);
    installApp(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var payload: [64]u8 = undefined;
    var writer: Writer = .init(&payload);

    // §19.4: the client gives up on stream 4 and names the bytes it will never
    // send. The machine ends the receive half and says so; nothing is left for
    // the caller's frame list.
    try frame.write(&writer, .{ .reset_stream = .{
        .stream_id = 4,
        .error_code = 0x1234,
        .final_size = 10,
    } });
    const sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const opened = try server.feed(
        datagram[0..sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(@as(usize, 0), opened.frames.len);
    try testing.expectEqual(@as(usize, 1), opened.streams.len);
    try testing.expectEqual(@as(u64, 4), opened.streams[0].stream_id);
    try testing.expect(opened.streams[0].reset);
    try testing.expect(!opened.streams[0].readable);

    const entry = server.stream(4) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(ReceiveStream.State.reset_recvd, entry.recv.state);
    try testing.expectEqual(@as(?u64, 10), entry.recv.final_size);

    // §4.5: the final size a reset names cannot change, and a second reset with
    // a different one is FINAL_SIZE_ERROR.
    writer = .init(&payload);
    try frame.write(&writer, .{ .reset_stream = .{
        .stream_id = 4,
        .error_code = 0x1235,
        .final_size = 12,
    } });
    const changed = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    try testing.expectError(error.FinalSize, server.feed(
        datagram[0..changed],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));

    // The same reset again changes nothing, so it is reported to nobody.
    writer = .init(&payload);
    try frame.write(&writer, .{ .reset_stream = .{
        .stream_id = 4,
        .error_code = 0x1234,
        .final_size = 10,
    } });
    const again = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const repeated = try server.feed(
        datagram[0..again],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(@as(usize, 0), repeated.streams.len);

    // The application takes the code and the exact final size the frame carried.
    const consumed = try entry.recv.readReset();
    try testing.expectEqual(@as(u64, 0x1234), consumed.error_code);
    try testing.expectEqual(@as(u64, 10), consumed.final_size);

    // §19.4: a send-only stream has no receive half to reset: stream 3 is the
    // server's own one-way stream.
    writer = .init(&payload);
    try frame.write(&writer, .{ .reset_stream = .{
        .stream_id = 3,
        .error_code = 1,
        .final_size = 0,
    } });
    const wrong_way = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    try testing.expectError(error.StreamState, server.feed(
        datagram[0..wrong_way],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));

    // §4.1: a final size past the advertised window is FLOW_CONTROL_ERROR.
    writer = .init(&payload);
    try frame.write(&writer, .{ .reset_stream = .{
        .stream_id = 8,
        .error_code = 2,
        .final_size = 65,
    } });
    const too_big = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    try testing.expectError(error.FlowControl, server.feed(
        datagram[0..too_big],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));
}

test "RFC 9000 §19.5, stop sending resets the sending half and owes a reset" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x61, 0x62 };
    var rings: [4][64]u8 = .{ undefined, undefined, undefined, undefined };
    var slots: [4]StreamTable.Slot = undefined;
    var streams: [4]Conn.Stream = .{
        Conn.Stream.init("", &rings[0], 64),
        Conn.Stream.init("", &rings[1], 64),
        Conn.Stream.init("", &rings[2], 64),
        Conn.Stream.init("", &rings[3], 64),
    };

    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x63},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x63},
        .source_connection_id = &dcid,
        .stream_slots = &slots,
        .streams = &streams,
        .receive_limit = 1024,
        .max_streams_bidi = 3,
        .peer = .{
            .stream_data = .{ .bidi_remote = 64, .bidi_local = 64, .uni = 0 },

            .max_streams = .{ .bidi = 8, .uni = 8 },
        },
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x64);
    const server_secret: [protection.secret_length]u8 = @splat(0x65);
    installApp(&client, &server, client_secret, server_secret);

    // The server's own bidirectional stream, which it has sent nothing on yet.
    const own = try server.openStream(1);
    try testing.expectEqual(SendStream.State.ready, own.send.state);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var payload: [64]u8 = undefined;
    var writer: Writer = .init(&payload);

    // §3.5: the peer stops reading, and the machine resets the sending half in
    // place. The RESET_STREAM is the caller's to send, with the code it asked
    // for.
    try frame.write(&writer, .{ .stop_sending = .{ .stream_id = 1, .error_code = 0x99 } });
    const sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const opened = try server.feed(
        datagram[0..sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(@as(usize, 0), opened.frames.len);
    try testing.expectEqual(@as(usize, 1), opened.streams.len);
    try testing.expectEqual(@as(?u64, 0x99), opened.streams[0].reset_owed);
    try testing.expectEqual(SendStream.State.reset_sent, own.send.state);
    try testing.expectEqual(@as(?u64, 0x99), own.send.reset_code);

    // §19.5: a receive-only stream is one this endpoint can never send on, and a
    // locally initiated stream that was never opened has no sending half to
    // stop. Both are STREAM_STATE_ERROR.
    writer = .init(&payload);
    try frame.write(&writer, .{ .stop_sending = .{ .stream_id = 2, .error_code = 1 } });
    const one_way = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    try testing.expectError(error.StreamState, server.feed(
        datagram[0..one_way],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));

    writer = .init(&payload);
    try frame.write(&writer, .{ .stop_sending = .{ .stream_id = 5, .error_code = 1 } });
    const unopened = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    try testing.expectError(error.StreamState, server.feed(
        datagram[0..unopened],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));

    // §3.2: a STOP_SENDING for a peer-initiated stream that no frame has
    // reached yet opens it, sending half included, so the request has a home.
    writer = .init(&payload);
    try frame.write(&writer, .{ .stop_sending = .{ .stream_id = 8, .error_code = 7 } });
    const early = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const fresh_opened = try server.feed(
        datagram[0..early],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(@as(?u64, 7), fresh_opened.streams[0].reset_owed);

    const fresh = server.stream(8) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(Conn.Stream.Halves.both, fresh.halves);
    try testing.expectEqual(@as(u64, 64), fresh.send.limit);
    try testing.expectEqual(SendStream.State.reset_sent, fresh.send.state);
}

test "RFC 9000 §19.11, the peer's MAX_STREAMS is the credit to open" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x8b, 0x8c };
    var rings: [2][64]u8 = .{ undefined, undefined };
    var slots: [2]StreamTable.Slot = undefined;
    var streams: [2]Conn.Stream = .{
        Conn.Stream.init("", &rings[0], 64),
        Conn.Stream.init("", &rings[1], 64),
    };

    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x8d},
        .stream_slots = &slots,
        .streams = &streams,
        .peer = .{
            .stream_data = .{ .bidi_remote = 64, .bidi_local = 0, .uni = 64 },

            .max_streams = .{ .bidi = 1, .uni = 0 },
        },
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x8d},
        .source_connection_id = &dcid,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x8e);
    const server_secret: [protection.secret_length]u8 = @splat(0x8f);
    installApp(&client, &server, client_secret, server_secret);

    // §4.6: the credit is a count of streams, so ordinal 0 fits one and ordinal
    // 1 does not; a one-way stream has its own, which is zero here.
    _ = try client.openStream(0);
    try testing.expectError(error.NoStreamCredit, client.openStream(4));
    try testing.expectError(error.NoStreamCredit, client.openStream(2));

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var payload: [64]u8 = undefined;
    var writer: Writer = .init(&payload);

    // §19.11: the frame raises the count, and the machine is where it lands.
    try frame.write(&writer, .{ .max_streams = .{ .direction = .bidi, .maximum = 2 } });
    const raised = try server.writeFrames(.app, writer.written(), &datagram, .data(0));
    const opened = try client.feed(
        datagram[0..raised],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(@as(usize, 0), opened.frames.len);
    _ = try client.openStream(4);

    // §4.6: a smaller count is loss or reordering, and it is ignored.
    writer = .init(&payload);
    try frame.write(&writer, .{ .max_streams = .{ .direction = .bidi, .maximum = 1 } });
    const lowered = try server.writeFrames(.app, writer.written(), &datagram, .data(0));
    _ = try client.feed(datagram[0..lowered], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(@as(u64, 2), client.peer_max_streams.bidi);
    try testing.expectError(error.NoStreamCredit, client.openStream(8));

    // §19.11: a count that permits a stream id this protocol cannot name is
    // FRAME_ENCODING_ERROR for the caller to close with.
    writer = .init(&payload);
    try frame.write(&writer, .{ .max_streams = .{
        .direction = .bidi,
        .maximum = (1 << 60) + 1,
    } });
    const too_many = try server.writeFrames(.app, writer.written(), &datagram, .data(0));
    try testing.expectError(error.StreamCountTooLarge, client.feed(
        datagram[0..too_many],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));

    // §12.4: MAX_STREAMS belongs to the application space.
    writer = .init(&payload);
    try frame.write(&writer, .{ .max_streams = .{ .direction = .bidi, .maximum = 4 } });
    const wrong_space = try server.writeFrames(.initial, writer.written(), &datagram, .data(0));
    try testing.expectError(error.WrongFrameSpace, client.feed(
        datagram[0..wrong_space],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));
}

test "RFC 9000 §19.9, a peer's MAX_DATA raises the connection allowance" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x81, 0x82 };

    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x83},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x83},
        .source_connection_id = &dcid,
        .peer = .{ .max_data = 64 },
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x84);
    const server_secret: [protection.secret_length]u8 = @splat(0x85);
    installApp(&client, &server, client_secret, server_secret);

    // §4.1: the peer's connection-wide allowance starts at what it advertised,
    // and the frame raises it where the machine keeps it.
    try testing.expectEqual(@as(u64, 64), server.send_window.available());

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var payload: [64]u8 = undefined;
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .max_data = 4096 });
    const sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const opened = try server.feed(
        datagram[0..sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(@as(usize, 0), opened.frames.len);
    try testing.expectEqual(@as(u64, 4096), server.send_window.available());

    // §12.4: MAX_DATA belongs to the application space, and one in an Initial is
    // a connection error rather than a frame the caller has to police.
    writer = .init(&payload);
    try frame.write(&writer, .{ .max_data = 8192 });
    const wrong_space = try client.writeFrames(.initial, writer.written(), &datagram, .data(0));
    try testing.expectError(error.WrongFrameSpace, server.feed(
        datagram[0..wrong_space],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));
}

test "RFC 9000 §19.10, a peer's credit reaches the stream it names" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x86, 0x87 };
    var rings: [4][64]u8 = .{ undefined, undefined, undefined, undefined };
    var slots: [4]StreamTable.Slot = undefined;
    var streams: [4]Conn.Stream = .{
        Conn.Stream.init("", &rings[0], 64),
        Conn.Stream.init("", &rings[1], 64),
        Conn.Stream.init("", &rings[2], 64),
        Conn.Stream.init("", &rings[3], 64),
    };

    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x88},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x88},
        .source_connection_id = &dcid,
        .stream_slots = &slots,
        .streams = &streams,
        .receive_limit = 1024,
        .max_streams_bidi = 3,
        .peer = .{
            .stream_data = .{ .bidi_remote = 10, .bidi_local = 20, .uni = 0 },

            .max_streams = .{ .bidi = 8, .uni = 8 },
        },
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x89);
    const server_secret: [protection.secret_length]u8 = @splat(0x8a);
    installApp(&client, &server, client_secret, server_secret);

    const own = try server.openStream(1);
    try testing.expectEqual(@as(u64, 10), own.send.limit);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var payload: [64]u8 = undefined;
    var writer: Writer = .init(&payload);

    // §19.10: the limit on a stream this endpoint opened moves where the stream
    // keeps it, and the frame is no longer the caller's to dispatch.
    try frame.write(&writer, .{ .max_stream_data = .{ .stream_id = 1, .maximum = 100 } });
    const sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const opened = try server.feed(
        datagram[0..sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(@as(usize, 0), opened.frames.len);
    try testing.expectEqual(@as(u64, 100), own.send.limit);

    // §4.1: a limit that does not increase is ignored, not an error.
    writer = .init(&payload);
    try frame.write(&writer, .{ .max_stream_data = .{ .stream_id = 1, .maximum = 50 } });
    const lower = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    _ = try server.feed(datagram[0..lower], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(@as(u64, 100), own.send.limit);

    // §19.10: a receive-only stream, and a locally initiated stream that was
    // never created, are both STREAM_STATE_ERROR.
    writer = .init(&payload);
    try frame.write(&writer, .{ .max_stream_data = .{ .stream_id = 2, .maximum = 100 } });
    const one_way = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    try testing.expectError(error.StreamState, server.feed(
        datagram[0..one_way],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));

    writer = .init(&payload);
    try frame.write(&writer, .{ .max_stream_data = .{ .stream_id = 5, .maximum = 100 } });
    const unopened = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    try testing.expectError(error.StreamState, server.feed(
        datagram[0..unopened],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));

    // §3.2: a MAX_STREAM_DATA for a peer-initiated stream opens it, sending half
    // included, and the limit it names is the credit the new half starts with.
    writer = .init(&payload);
    try frame.write(&writer, .{ .max_stream_data = .{ .stream_id = 8, .maximum = 100 } });
    const early = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    _ = try server.feed(datagram[0..early], &plaintext, &frames, &stream_events, &report, 0);

    const fresh = server.stream(8) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(Conn.Stream.Halves.both, fresh.halves);
    try testing.expectEqual(@as(u64, 100), fresh.send.limit);
}

test "RFC 9000 §3.3, a frame for a stream this endpoint closed is ignored" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x71, 0x72 };
    var rings: [2][64]u8 = .{ undefined, undefined };
    var slots: [2]StreamTable.Slot = undefined;
    var streams: [2]Conn.Stream = .{
        Conn.Stream.init("", &rings[0], 64),
        Conn.Stream.init("", &rings[1], 64),
    };

    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x73},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x73},
        .source_connection_id = &dcid,
        .stream_slots = &slots,
        .streams = &streams,
        .receive_limit = 1024,
        .peer = .{
            .stream_data = .{ .bidi_remote = 64, .uni = 64, .bidi_local = 64 },
            .max_streams = .{ .bidi = 8, .uni = 8 },
        },
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x74);
    const server_secret: [protection.secret_length]u8 = @splat(0x75);
    installApp(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var payload: [64]u8 = undefined;

    // The server opens stream 1 and its one-way stream 3, and finishes 1: the
    // sending half is reset and acknowledged, the receiving half ends with the
    // peer's FIN and is read out.
    const own = try server.openStream(1);
    try own.send.reset(0);
    try own.send.onResetAcked();
    _ = try server.openStream(3);

    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 1,
        .offset = 0,
        .data = "",
        .fin = true,
        .length_present = true,
    } });
    const fin_sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    _ = try server.feed(
        datagram[0..fin_sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    var read_buffer: [8]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), try own.recv.readInto(&read_buffer));
    try server.closeStream(1);
    try testing.expect(server.stream(1) == null);

    // §3.3: a STREAM frame delayed past the close arrives for an id the table no
    // longer holds. It was created, so it is not a violation, and there is
    // nothing left to deliver it to.
    writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 1,
        .offset = 0,
        .data = "late",
        .fin = false,
        .length_present = true,
    } });
    const late_sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const late = try server.feed(
        datagram[0..late_sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(@as(usize, 0), late.frames.len);
    try testing.expectEqual(@as(usize, 0), late.streams.len);
    try testing.expect(server.stream(1) == null);

    // The same delayed frame as a STOP_SENDING is ignored for the same reason.
    writer = .init(&payload);
    try frame.write(&writer, .{ .stop_sending = .{ .stream_id = 1, .error_code = 3 } });
    const stop_sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const stopped = try server.feed(
        datagram[0..stop_sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(@as(usize, 0), stopped.streams.len);

    // §3.3: a RESET_STREAM delayed past the close is ignored too. The driver
    // pool can leave a freed slot with no receive ring; calling streamFor on it
    // would assert in ReceiveStream.init.
    streams[0] = Conn.Stream.empty;
    writer = .init(&payload);
    try frame.write(&writer, .{ .reset_stream = .{
        .stream_id = 1,
        .error_code = 7,
        .final_size = 0,
    } });
    const delayed_reset_sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    const delayed_reset = try server.feed(
        datagram[0..delayed_reset_sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(@as(usize, 0), delayed_reset.frames.len);
    try testing.expectEqual(@as(usize, 0), delayed_reset.streams.len);
    try testing.expect(server.stream(1) == null);

    // §19.4: a RESET_STREAM for a locally initiated stream this endpoint never
    // opened is STREAM_STATE_ERROR, like a STREAM frame for stream 5 below.
    writer = .init(&payload);
    try frame.write(&writer, .{ .reset_stream = .{
        .stream_id = 5,
        .error_code = 7,
        .final_size = 0,
    } });
    const reset_never_sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    try testing.expectError(error.StreamState, server.feed(
        datagram[0..reset_never_sent],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));

    // §19.8: a STREAM frame for a send-only stream this endpoint still holds is
    // STREAM_STATE_ERROR, and so is one for a locally initiated id it never
    // opened. Stream 3 is the server's own one-way stream; stream 5 it has never
    // created.
    writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 3,
        .offset = 0,
        .data = "x",
        .fin = false,
        .length_present = true,
    } });
    const send_only = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    try testing.expectError(error.StreamState, server.feed(
        datagram[0..send_only],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));

    writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 5,
        .offset = 0,
        .data = "x",
        .fin = false,
        .length_present = true,
    } });
    const never = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    try testing.expectError(error.StreamState, server.feed(
        datagram[0..never],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    ));
}

test "RFC 9000 §4.2, reading a ring is what makes a window raise due" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{0x24};
    var rings: [2][64]u8 = .{ undefined, undefined };
    var slots: [2]StreamTable.Slot = undefined;
    var streams: [2]Conn.Stream = .{
        Conn.Stream.init("", &rings[0], 64),
        Conn.Stream.init("", &rings[1], 64),
    };

    var client_loss: LossTables = .{};

    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x2c},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x2c},
        .source_connection_id = &dcid,
        .stream_slots = &slots,
        .streams = &streams,
        .receive_limit = 64,
        .max_streams_bidi = 2,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x29);
    const server_secret: [protection.secret_length]u8 = @splat(0x2a);
    installApp(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var payload: [128]u8 = undefined;
    var events: [8]frame.Frame = undefined;
    var owed: [4]frame.Frame = undefined;

    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 4,
        .offset = 0,
        .data = &@as([60]u8, @splat(0x5a)),
        .fin = false,
        .length_present = true,
    } });
    const sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));
    _ = try server.feed(datagram[0..sent], &plaintext, &events, &stream_events, &report, 0);

    // §4.2: arriving bytes open nothing. The window is tied to what the
    // application consumed, so a peer cannot make the receiver advertise credit
    // it has not read.
    try testing.expectEqual(@as(usize, 0), server.flowControlOwed(&owed, 0).len);

    const entry = server.stream(4) orelse
        return error.TestUnexpectedResult;
    var read_buffer: [64]u8 = undefined;
    const read = try entry.recv.readInto(&read_buffer);
    try testing.expectEqual(@as(usize, 60), read);

    // 60 of the 64 advertised bytes are read, so 4 of credit are left: under
    // half a window. Both windows slide to 60 consumed plus their size.
    const due = server.flowControlOwed(&owed, 0);
    try testing.expectEqual(@as(usize, 2), due.len);
    try testing.expectEqual(@as(u64, 124), due[0].max_data);
    try testing.expectEqual(@as(u64, 4), due[1].max_stream_data.stream_id);
    try testing.expectEqual(@as(u64, 124), due[1].max_stream_data.maximum);

    // Deciding is not raising: until the caller says the frames left, the same
    // ones are still due.
    try testing.expectEqual(@as(usize, 2), server.flowControlOwed(&owed, 0).len);
    try testing.expectEqual(@as(u64, 64), server.receive_window.limit);
    try testing.expectEqual(@as(u64, 64), entry.recv.limit);

    _ = (try server.writeFlowControl(&owed, &payload, &datagram, @intCast(datagram.len), 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 124), server.receive_window.limit);
    try testing.expectEqual(@as(u64, 124), entry.recv.limit);
    try testing.expectEqual(@as(usize, 0), server.flowControlOwed(&owed, 0).len);

    // §4.2: a late or damaged frame cannot lower a limit.
    server.onFlowControlSent(1, &.{.{ .max_data = 8 }}, 0);
    try testing.expectEqual(@as(u64, 124), server.receive_window.limit);
}

test "RFC 9000 §4.2, connection and stream windows autotune up to their limits" {
    const dcid = [_]u8{0xf1};
    var server_ring: [256]u8 = undefined;
    var server_slots: [1]StreamTable.Slot = undefined;
    var server_streams: [1]Conn.Stream = .{Conn.Stream.init("", &server_ring, 64)};
    var server_loss: LossTables = .{};
    var client_loss: LossTables = .{};

    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0xf2},
        .source_connection_id = &dcid,
        .stream_slots = &server_slots,
        .streams = &server_streams,
        .receive_limit = 64,
        .receive_window_max = 512,
        .max_streams_bidi = 1,
    });
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xf2},
    });
    installApp(&client, &server, @splat(0xf3), @splat(0xf4));
    server.loss.shared.rtt.smoothed = 100;

    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var plaintext: [1400]u8 = undefined;
    var parsed: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;
    var datagram: [512]u8 = undefined;
    var frame_bytes: [256]u8 = undefined;
    var read: [256]u8 = undefined;
    var owed: [4]frame.Frame = undefined;
    var control_bytes: [64]u8 = undefined;

    const Feed = struct {
        fn stream(
            sender: *Conn,
            receiver: *Conn,
            offset: u64,
            data: []const u8,
            now: Duration,
            bytes: []u8,
            out: []u8,
            plain: []u8,
            frames: []frame.Frame,
            events: []StreamEvent,
            events_report: *Recovery.Events,
        ) !void {
            var writer: Writer = .init(bytes);
            try frame.write(&writer, .{ .stream = .{
                .id = 0,
                .offset = offset,
                .data = data,
                .fin = false,
                .length_present = true,
            } });
            const len = try sender.writeFrames(.app, writer.written(), out, .data(now));
            _ = try receiver.feed(out[0..len], plain, frames, events, events_report, now);
        }
    };

    _ = try Feed.stream(
        &client,
        &server,
        0,
        &@as([16]u8, @splat(0x31)),
        0,
        &frame_bytes,
        &datagram,
        &plaintext,
        &parsed,
        &stream_events,
        &report,
    );
    const entry = server.stream(0) orelse return error.TestUnexpectedResult;
    _ = try entry.recv.readInto(read[0..16]);

    // First received data started the autotune epoch at t=0, so consuming a
    // quarter window immediately doubles the stream window (64 -> 128) and
    // coalesces the 1.5x connection window (192) into the same MAX_DATA flight.
    const first = server.flowControlOwed(&owed, 0);
    try testing.expectEqual(@as(usize, 2), first.len);
    try testing.expectEqual(@as(u64, 208), first[0].max_data);
    try testing.expectEqual(@as(u64, 144), first[1].max_stream_data.maximum);
    _ = (try server.writeFlowControl(&owed, &control_bytes, &datagram, @intCast(datagram.len), 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 192), server.receive_window.window);
    try testing.expectEqual(@as(u64, 128), entry.recv.window_size);
    try testing.expectEqual(@as(u64, 208), server.receive_window.limit);
    try testing.expectEqual(@as(u64, 144), entry.recv.limit);

    _ = try Feed.stream(
        &client,
        &server,
        16,
        &@as([32]u8, @splat(0x32)),
        50,
        &frame_bytes,
        &datagram,
        &plaintext,
        &parsed,
        &stream_events,
        &report,
    );
    _ = try entry.recv.readInto(read[0..32]);

    // A second quick raise within two RTTs reaches the stream's 256-byte ring
    // cap and coalesces the 384-byte (1.5x) connection window in the same call.
    const second = server.flowControlOwed(&owed, 50);
    try testing.expectEqual(@as(usize, 2), second.len);
    try testing.expectEqual(@as(u64, 432), second[0].max_data);
    try testing.expectEqual(@as(u64, 304), second[1].max_stream_data.maximum);
    _ = (try server.writeFlowControl(&owed, &control_bytes, &datagram, @intCast(datagram.len), 50)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 384), server.receive_window.window);
    try testing.expectEqual(@as(u64, 256), entry.recv.window_size);
    try testing.expectEqual(@as(u64, 432), server.receive_window.limit);
    try testing.expectEqual(@as(u64, 304), entry.recv.limit);
    try testing.expectEqual(@as(usize, 0), server.flowControlOwed(&owed, 50).len);

    // After a slow interval (>= 2 RTTs), windows remain capped and do not grow.
    _ = try Feed.stream(
        &client,
        &server,
        48,
        &@as([64]u8, @splat(0x33)),
        500,
        &frame_bytes,
        &datagram,
        &plaintext,
        &parsed,
        &stream_events,
        &report,
    );
    _ = try entry.recv.readInto(read[0..64]);
    const third = server.flowControlOwed(&owed, 500);
    try testing.expectEqual(@as(usize, 1), third.len);
    try testing.expectEqual(@as(u64, 368), third[0].max_stream_data.maximum);
    _ = (try server.writeFlowControl(&owed, &control_bytes, &datagram, @intCast(datagram.len), 500)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 384), server.receive_window.window);
    try testing.expectEqual(@as(u64, 256), entry.recv.window_size);
    try testing.expectEqual(@as(usize, 0), server.flowControlOwed(&owed, 500).len);
}

test "RFC 9000 §4.2, closing streams preserves connection-level consumedBytes for MAX_DATA" {
    const dcid = [_]u8{0xd9};
    var send_a: [64]u8 = undefined;
    var recv_a: [64]u8 = undefined;
    var slots: [2]StreamTable.Slot = undefined;
    var streams: [2]Conn.Stream = .{
        Conn.Stream.init(&send_a, &recv_a, 64),
        Conn.Stream.empty,
    };
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x11},
        .source_connection_id = &dcid,
        .stream_slots = &slots,
        .streams = &streams,
        .receive_limit = 64,
        .max_streams_bidi = 0,
        .max_streams_uni = 2,
        .peer = .{ .max_data = 64, .stream_data = .{ .bidi_local = 64, .bidi_remote = 64, .uni = 0 } },
    });
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x11},
        .peer = .{
            .max_data = 64,
            .stream_data = .{ .bidi_local = 64, .bidi_remote = 64, .uni = 64 },
            .max_streams = .{ .bidi = 4, .uni = 4 },
        },
    });
    const secret: [protection.secret_length]u8 = @splat(0x71);
    installApp(&client, &server, secret, secret);

    var frame_bytes: [128]u8 = undefined;
    var datagram: [256]u8 = undefined;
    var plaintext: [256]u8 = undefined;
    var parsed: [8]frame.Frame = undefined;
    var stream_events: [8]StreamEvent = undefined;
    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);

    // Send a 32-byte unidirectional stream with FIN, read it, and close it.
    var w: Writer = .init(&frame_bytes);
    try frame.write(&w, .{ .stream = .{
        .id = 2,
        .offset = 0,
        .data = &@as([32]u8, @splat('a')),
        .fin = true,
        .length_present = true,
    } });
    const sent = try client.writeFrames(.app, w.written(), &datagram, .data(0));
    _ = try server.feed(datagram[0..sent], &plaintext, &parsed, &stream_events, &report, 0);
    const entry = server.stream(2) orelse return error.TestUnexpectedResult;
    var out_buf: [32]u8 = undefined;
    try testing.expectEqual(@as(usize, 32), try entry.recv.readInto(&out_buf));
    try server.closeStream(2);

    // Connection-level consumed bytes must remain 32 after stream 2 closes, so
    // MAX_DATA is still owed and raises the connection limit to 96.
    try testing.expectEqual(@as(u64, 32), server.consumedBytes());
    var owed: [4]frame.Frame = undefined;
    const due = server.flowControlOwed(&owed, 0);
    try testing.expect(due.len >= 1);
    try testing.expectEqual(@as(u64, 96), due[0].max_data);
}

test "RFC 9000 §4.6, a full stream table is peer-visible and not a dropped packet" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{0x23};
    var ring: [64]u8 = undefined;
    var slots: [1]StreamTable.Slot = undefined;
    var streams: [1]Conn.Stream = .{Conn.Stream.init("", &ring, 64)};

    var client_loss: LossTables = .{};

    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x2b},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x2b},
        .source_connection_id = &dcid,
        .stream_slots = &slots,
        .streams = &streams,
        .receive_limit = 1024,
        .max_streams_bidi = 1,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x27);
    const server_secret: [protection.secret_length]u8 = @splat(0x28);
    installApp(&client, &server, client_secret, server_secret);
    // A later grant gives stream 4 credit, but cannot add another fixed slot.
    try server.allowStreams(.bidi, 1);
    server.streams_advertised.bidi = 2;

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var payload: [64]u8 = undefined;
    var events: [8]frame.Frame = undefined;

    // Two streams in one packet, and room for one.
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 0,
        .offset = 0,
        .data = "a",
        .fin = true,
        .length_present = true,
    } });
    try frame.write(&writer, .{ .stream = .{
        .id = 4,
        .offset = 0,
        .data = "b",
        .fin = true,
        .length_present = true,
    } });
    const sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));

    // §4.6: the connection closes with STREAM_LIMIT_ERROR, so the caller must
    // see it. The walk does not swallow it the way it swallows a bad tag.
    var walk: Datagram = .init(datagram[0..sent]);
    try testing.expectError(error.StreamLimit, walk.next(&server, &plaintext, &events, &stream_events, &report, 0));
    try testing.expectEqual(@as(u16, 0), walk.dropped);
}

test "RFC 9000 §4.1, a peer past the stream limit is a connection error" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x24, 0x25 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x2c},
    });
    var ring: [64]u8 = undefined;
    var slots: [1]StreamTable.Slot = undefined;
    var streams: [1]Conn.Stream = .{Conn.Stream.init("", &ring, 4)};
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x2c},
        .source_connection_id = &dcid,
        .stream_slots = &slots,
        .streams = &streams,
        .receive_limit = 1024,
        .max_streams_bidi = 1,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x29);
    const server_secret: [protection.secret_length]u8 = @splat(0x2a);
    installApp(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var payload: [64]u8 = undefined;
    var events: [8]frame.Frame = undefined;

    // The stream's limit is 4 and the frame ends at 5 (§4.1).
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 0,
        .offset = 0,
        .data = "hello",
        .fin = false,
        .length_present = true,
    } });
    const sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));

    try testing.expectError(error.FlowControl, server.feed(
        datagram[0..sent],
        &plaintext,
        &events,
        &stream_events,
        &report,
        0,
    ));
    // The connection window was not touched: the stream refused it first.
    try testing.expectEqual(@as(u64, 0), server.receive_window.used);
}

test "RFC 9000 §4.1, a peer past the connection limit is a connection error" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x26, 0x27 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x2d},
    });
    var ring_a: [64]u8 = undefined;
    var ring_b: [64]u8 = undefined;
    var slots: [2]StreamTable.Slot = undefined;
    var streams: [2]Conn.Stream = .{
        Conn.Stream.init("", &ring_a, 64),
        Conn.Stream.init("", &ring_b, 64),
    };
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x2d},
        .source_connection_id = &dcid,
        .stream_slots = &slots,
        .streams = &streams,
        .receive_limit = 8,
        .max_streams_bidi = 2,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x2b);
    const server_secret: [protection.secret_length]u8 = @splat(0x2c);
    installApp(&client, &server, client_secret, server_secret);

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var payload: [64]u8 = undefined;
    var events: [8]frame.Frame = undefined;

    // Each stream is inside its own limit; together they pass the connection's.
    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 0,
        .offset = 0,
        .data = "12345",
        .fin = false,
        .length_present = true,
    } });
    try frame.write(&writer, .{ .stream = .{
        .id = 4,
        .offset = 0,
        .data = "67890",
        .fin = false,
        .length_present = true,
    } });
    const sent = try client.writeFrames(.app, writer.written(), &datagram, .data(0));

    try testing.expectError(error.FlowControl, server.feed(
        datagram[0..sent],
        &plaintext,
        &events,
        &stream_events,
        &report,
        0,
    ));
    // The first stream's five bytes were counted before the second blew it.
    try testing.expectEqual(@as(u64, 5), server.receive_window.used);
}

test "RFC 9000 §12.4, a STREAM frame in an Initial packet is a connection error" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{0x28};
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x2e},
    });
    var ring: [64]u8 = undefined;
    var slots: [1]StreamTable.Slot = undefined;
    var streams: [1]Conn.Stream = .{Conn.Stream.init("", &ring, 64)};
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x2e},
        .source_connection_id = &dcid,
        .stream_slots = &slots,
        .streams = &streams,
    });

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var payload: [64]u8 = undefined;
    var events: [8]frame.Frame = undefined;

    var writer: Writer = .init(&payload);
    try frame.write(&writer, .{ .stream = .{
        .id = 0,
        .offset = 0,
        .data = "x",
        .fin = false,
        .length_present = true,
    } });
    const sent = try client.writeFrames(.initial, writer.written(), &datagram, .data(0));

    try testing.expectError(error.WrongFrameSpace, server.feed(
        datagram[0..sent],
        &plaintext,
        &events,
        &stream_events,
        &report,
        0,
    ));
    try testing.expect(server.stream(0) == null);
}

test "RFC 9000 §19.8, a segment out of the send half goes out in a STREAM frame" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x29, 0x2a };
    var send_buffer: [64]u8 = undefined;
    var client_ring: [64]u8 = undefined;
    var client_slots: [2]StreamTable.Slot = undefined;
    var client_streams: [2]Conn.Stream = .{
        Conn.Stream.init(&send_buffer, &client_ring, 64),
        Conn.Stream.empty,
    };

    var receive_ring: [64]u8 = undefined;
    var server_slots: [2]StreamTable.Slot = undefined;
    var server_streams: [2]Conn.Stream = .{ Conn.Stream.init("", &receive_ring, 64), Conn.Stream.empty };

    var client_loss: LossTables = .{};

    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x2f},
        .stream_slots = &client_slots,
        .streams = &client_streams,
        .peer = .{
            .max_data = 64,
            .stream_data = .{ .bidi_remote = 64, .bidi_local = 64, .uni = 0 },
            .max_streams = .{ .bidi = 8, .uni = 8 },
        },
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x2f},
        .source_connection_id = &dcid,
        .stream_slots = &server_slots,
        .streams = &server_streams,
        .receive_limit = 64,
        .max_streams_bidi = 1,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x2d);
    const server_secret: [protection.secret_length]u8 = @splat(0x2e);
    installApp(&client, &server, client_secret, server_secret);

    const entry = try client.openStream(0);
    try entry.send.write("stream bytes");
    try entry.send.finish();

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var payload: [64]u8 = undefined;
    var events: [8]frame.Frame = undefined;

    var written: [1]Written = undefined;
    const flight = (try client.writeStreams(.{
        .offers = &.{.{ .stream_id = 0, .length = 64 }},
        .frames = &payload,
        .out = &datagram,
        .written = &written,
        .max_payload = 64,
        .now = 0,
    })) orelse return error.TestUnexpectedResult;
    // §19.8: the description says which packet the bytes went out under, and the
    // FIN rode on the segment that reached the final size.
    try testing.expectEqual(@as(u64, 0), flight.number);
    try testing.expectEqual(@as(usize, 1), flight.frames.len);
    try testing.expectEqual(@as(u64, 0), flight.frames[0].stream_id);
    try testing.expectEqual(@as(u32, 12), flight.frames[0].length);
    try testing.expect(flight.frames[0].fin);
    try testing.expectEqual(Consumed{ .taken = 1, .partial = 0 }, flight.consumed);

    _ = try server.feed(datagram[0..flight.length], &plaintext, &events, &stream_events, &report, 0);

    const received = server.stream(0) orelse
        return error.TestUnexpectedResult;
    // The FIN rode on the segment that reached the final size (§19.8), so the
    // stream knows its size before anything is read.
    try testing.expectEqual(ReceiveStream.State.data_recvd, received.recv.state);

    var read_buffer: [32]u8 = undefined;
    const read = try received.recv.readInto(&read_buffer);
    try testing.expectEqualStrings("stream bytes", read_buffer[0..read]);
    try testing.expectEqual(ReceiveStream.State.data_read, received.recv.state);
    // §4.1: the send allowance moved with the bytes.
    try testing.expectEqual(@as(u64, 12), client.send_window.sent);
}

test "RFC 9000 §12.2, a server flight of Initial and Handshake in one datagram" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x0d, 0x0e };
    var client_loss: LossTables = .{};
    var adopted_cid: [20]u8 = undefined;
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x0a},
        .connection_id_storage = &adopted_cid,
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x0a},
        .source_connection_id = &.{0x0b},
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x77);
    const server_secret: [protection.secret_length]u8 = @splat(0x88);
    installHandshake(&client, &server, client_secret, server_secret);

    // The flight the server cannot know the client can read: both levels in
    // one datagram, because it is one datagram's worth of network.
    var flight: [1024]u8 = undefined;
    const initial_payload = pings(3);
    const handshake_payload = pings(2);
    const initial_len = try server.writeFrames(.initial, &initial_payload, &flight, .data(0));
    const handshake_len = try server.writeFrames(.handshake, &handshake_payload, flight[initial_len..], .data(0));
    var datagram: Datagram = .init(flight[0 .. initial_len + handshake_len]);

    var plaintext: [1400]u8 = undefined;
    var events: [8]frame.Frame = undefined;

    const first = (try datagram.next(&client, &plaintext, &events, &stream_events, &report, 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(.initial, first.space);
    try testing.expectEqual(@as(usize, 3), first.frames.len);
    try testing.expectEqual(@as(?u64, 0), client.initial.?.largest_received);
    try testing.expectEqual(@as(?u64, null), client.handshake.?.largest_received);

    const second = (try datagram.next(&client, &plaintext, &events, &stream_events, &report, 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(.handshake, second.space);
    try testing.expectEqual(@as(usize, 2), second.frames.len);
    try testing.expectEqual(@as(?u64, 0), client.handshake.?.largest_received);

    try testing.expect((try datagram.next(&client, &plaintext, &events, &stream_events, &report, 0)) == null);
    try testing.expectEqual(@as(u16, 0), datagram.dropped);
    // Both spaces are accounted for separately, which is what the client needs
    // to answer each level with an ACK of its own (§13.2.1).
    try testing.expect(client.ackOwed(.initial));
    try testing.expect(client.ackOwed(.handshake));
}

test "RFC 9001 §4.1.1, a coalesced 1-RTT packet opens once the Finished is fed" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x3d, 0x3e };
    const client_cid = [_]u8{0x3a};
    const client_secret: [protection.secret_length]u8 = @splat(0x66);
    const server_secret: [protection.secret_length]u8 = @splat(0x67);
    const app_client_secret: [protection.secret_length]u8 = @splat(0x68);
    const app_server_secret: [protection.secret_length]u8 = @splat(0x69);

    var client_stub: seam.Stub = .{
        .handshake_secrets = .{ .client = &client_secret, .server = &server_secret },
        .app_secrets = .{ .client = &app_client_secret, .server = &app_server_secret },
        .peer_parameters = identityParameters(.server, &dcid, &dcid),
    };
    // A real driver derives the application secrets from the peer's Finished
    // (§7.1 of RFC 8446), so this one holds them back until the handshake's
    // bytes arrive. That is what makes the install's timing observable: the
    // 1-RTT packet is coalesced behind the packet carrying that Finished.
    var server_stub: seam.Stub = .{
        .handshake_secrets = .{ .client = &client_secret, .server = &server_secret },
        .app_secrets = .{ .client = &app_client_secret, .server = &app_server_secret },
        .app_secrets_after_feed = true,
        .confirm_after_feed = true,
        .peer_parameters = identityParameters(.client, &dcid, &client_cid),
    };

    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_cid,
        .tls = client_stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &client_cid),
    });
    var server_loss: LossTables = .{};
    var server_crypto: [128]u8 = undefined;
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &client_cid,
        .source_connection_id = &dcid,
        .tls = server_stub.driver(),
        .transport_parameters = identityParameters(.server, &dcid, &dcid),
        .crypto = .{ .initial = "", .handshake = &server_crypto, .app = "" },
    });

    try client.installSpaces();
    try server.installSpaces();
    try testing.expect(server.handshake != null);
    try testing.expect(!server.handshakeConfirmed());
    // Not yet: nothing has told this endpoint that the handshake's last message
    // arrived, so there is no 1-RTT space to read with.
    try testing.expect(server.app == null);

    // The client's Finished and its first 1-RTT packet in one datagram, which
    // §12.2 of RFC 9000 allows and §4.1.1 of RFC 9001 lets it send.
    var flight: [1024]u8 = undefined;
    var frames_buf: [64]u8 = undefined;
    var writer: Writer = .init(&frames_buf);
    try frame.write(&writer, .{ .crypto = .{ .offset = 0, .data = "Finished bytes" } });
    const handshake_len = try client.writeFrames(.handshake, writer.written(), &flight, .data(0));
    const app_len = try client.writeFrames(.app, &pings(1), flight[handshake_len..], .data(0));

    var datagram: Datagram = .init(flight[0 .. handshake_len + app_len]);
    var plaintext: [1400]u8 = undefined;
    var events: [8]frame.Frame = undefined;

    const finished = (try datagram.next(&server, &plaintext, &events, &stream_events, &report, 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(.handshake, finished.space);
    try testing.expectEqual(@as(u32, 1), server_stub.fed_calls);
    // The driver learned what it needed from this packet's bytes, and the
    // machine completed the handshake and installed the level before locating
    // the next packet. Waiting for the caller's next write would drop it.
    try testing.expect(server.handshakeConfirmed());
    try testing.expect(server.app != null);

    const one_rtt = (try datagram.next(&server, &plaintext, &events, &stream_events, &report, 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(.app, one_rtt.space);
    try testing.expectEqual(@as(usize, 1), one_rtt.frames.len);
    try testing.expectEqual(@as(u16, 0), datagram.dropped);
}

test "RFC 9001 §5.5, a packet that will not unprotect is dropped and the next is processed" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 0x1d, 0x1e };
    var client_loss: LossTables = .{};
    var adopted_cid: [20]u8 = undefined;
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x1a},
        .connection_id_storage = &adopted_cid,
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x1a},
        .source_connection_id = &dcid,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x99);
    const server_secret: [protection.secret_length]u8 = @splat(0xaa);
    installHandshake(&client, &server, client_secret, server_secret);

    var flight: [1024]u8 = undefined;
    const initial_len = try server.writeFrames(.initial, &pings(3), &flight, .data(0));
    const handshake_len = try server.writeFrames(.handshake, &pings(2), flight[initial_len..], .data(0));
    var datagram: Datagram = .init(flight[0 .. initial_len + handshake_len]);

    // A bit in the Initial's authentication tag. An attacker on the path can do
    // this to any datagram, so it must cost exactly one packet.
    datagram.bytes[initial_len - 8] ^= 0x01;

    var plaintext: [1400]u8 = undefined;
    var events: [8]frame.Frame = undefined;
    const opened = (try datagram.next(&client, &plaintext, &events, &stream_events, &report, 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(.handshake, opened.space);
    try testing.expectEqual(@as(usize, 2), opened.frames.len);
    try testing.expectEqual(@as(?u64, null), client.initial.?.largest_received);
    try testing.expectEqual(@as(?u64, 0), client.handshake.?.largest_received);
    try testing.expectEqual(@as(u16, 1), datagram.dropped);
    try testing.expect(!client.ackOwed(.initial));
    try testing.expect(client.ackOwed(.handshake));
}

test "RFC 9000 §12.2, a short header ends the datagram and nothing is read past it" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const server_id = [_]u8{ 0x31, 0x32 };
    const client_id = [_]u8{ 0x41, 0x42 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &server_id,
        .destination_connection_id = &server_id,
        .source_connection_id = &client_id,
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &server_id,
        .destination_connection_id = &client_id,
        .source_connection_id = &server_id,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0xbb);
    const server_secret: [protection.secret_length]u8 = @splat(0xcc);
    installApp(&client, &server, client_secret, server_secret);

    // A long header, then a short one: legal, and the short one is last
    // because its length is the rest of the datagram.
    var flight: [1024]u8 = undefined;
    const initial_len = try client.writeFrames(.initial, &pings(2), &flight, .data(0));
    const app_len = try client.writeFrames(.app, &pings(3), flight[initial_len..], .data(0));
    var datagram: Datagram = .init(flight[0 .. initial_len + app_len]);

    var plaintext: [1400]u8 = undefined;
    var events: [8]frame.Frame = undefined;
    const initial = (try datagram.next(&server, &plaintext, &events, &stream_events, &report, 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(.initial, initial.space);
    try testing.expectEqual(@as(usize, 2), initial.frames.len);
    const app = (try datagram.next(&server, &plaintext, &events, &stream_events, &report, 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(.app, app.space);
    try testing.expectEqual(@as(usize, 3), app.frames.len);
    // The whole tail of the datagram belonged to that packet.
    try testing.expectEqual(@as(u32, @intCast(app_len)), app.packet_len);
    try testing.expect((try datagram.next(&server, &plaintext, &events, &stream_events, &report, 0)) == null);
    try testing.expectEqual(@as(u16, 0), datagram.dropped);
}

test "RFC 9000 §12.2, bytes with no readable end stop the walk without an error" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{0x5d};
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x5a},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x5a},
        .source_connection_id = &.{0x5b},
    });

    var flight: [512]u8 = undefined;
    const initial_len = try client.writeFrames(.initial, &pings(3), &flight, .data(0));
    // A long header cut off inside its connection ID: no Length field, so
    // nothing says where the packet would have ended.
    const junk = [_]u8{ 0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x01, 0x02 };
    @memcpy(flight[initial_len..][0..junk.len], &junk);
    var datagram: Datagram = .init(flight[0 .. initial_len + junk.len]);

    var plaintext: [1400]u8 = undefined;
    var events: [8]frame.Frame = undefined;
    const opened = (try datagram.next(&server, &plaintext, &events, &stream_events, &report, 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 3), opened.frames.len);
    try testing.expect((try datagram.next(&server, &plaintext, &events, &stream_events, &report, 0)) == null);
    try testing.expectEqual(@as(u16, 1), datagram.dropped);
}

test "RFC 9000 §12.2, coalesced packets: only the first is taken, the length says where it ends" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 1, 2, 3 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{ 9, 9 },
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{ 9, 9 },
        .source_connection_id = &.{ 7, 7 },
    });

    var plaintext: [1400]u8 = undefined;
    var events: [8]frame.Frame = undefined;
    var combined: [1024]u8 = undefined;
    const first = try client.writeFrames(.initial, &pings(2), &combined, .data(0));
    const second = try client.writeFrames(.initial, &pings(2), combined[first..], .data(0));

    const opened = try server.feed(&combined, &plaintext, &events, &stream_events, &report, 0);
    try testing.expectEqual(@as(u32, @intCast(first)), opened.packet_len);
    try testing.expectEqual(@as(u64, 0), opened.packet_number);

    // The caller continues where the machine said the packet ended.
    const tail = combined[opened.packet_len..][0 .. first + second - opened.packet_len];
    const next = try server.feed(tail, &plaintext, &events, &stream_events, &report, 0);
    try testing.expectEqual(@as(u64, 1), next.packet_number);
}

test "RFC 9001 §5.5, a packet that will not unprotect changes nothing" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    const dcid = [_]u8{ 4, 5, 6 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{ 1, 1 },
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{ 1, 1 },
        .source_connection_id = &.{ 2, 2 },
    });

    var datagram: [256]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var events: [8]frame.Frame = undefined;
    const sent = try client.writeFrames(.initial, &pings(4), &datagram, .data(0));

    // One bit in the ciphertext, far from the header sample.
    datagram[sent - 20] ^= 0x01;
    try testing.expectError(
        error.AuthenticationFailed,
        server.feed(datagram[0..sent], &plaintext, &events, &stream_events, &report, 0),
    );
    try testing.expect(!server.ackOwed(.initial));
    try testing.expectEqual(@as(?u64, null), server.initial.?.largest_received);
}

test "a connection pins the address it is used from" {
    const dcid = [_]u8{ 0x81, 0x82 };
    var loss: LossTables = .{};
    var conn: Conn = .init(clientConfig(&dcid, &.{0x83}, loss.value()));

    // Nothing is recorded until the connection is used: `init` returns by value
    // and cannot see the address the caller gives it.
    try testing.expectEqual(@as(?*const Conn, null), conn.home);
    try testing.expect(atHome(null, &conn));

    // The first call records it, and a second call from the same address is
    // fine.
    var none: [0]frame.Frame = .{};
    _ = conn.flowControlOwed(&none, 0);
    try testing.expectEqual(@as(*const Conn, &conn), conn.home.?);
    try testing.expect(atHome(conn.home, &conn));

    // A copy at another address is what the assertion refuses: a
    // `RecoveryDriver` built over the first one holds `&conn.app.?.recovery`,
    // and the copy's spaces are somewhere else.
    var moved = conn;
    try testing.expect(!atHome(moved.home, &moved));
}

test "a client's configuration seeds its keys from the name it invented" {
    const dcid = [_]u8{ 0x84, 0x85 };
    var loss: LossTables = .{};
    const config = clientConfig(&dcid, &.{0x86}, loss.value());

    try testing.expectEqual(Role.client, config.role);
    // RFC 9001 §5.2: the Initial keys come from the original Destination
    // Connection ID, and §7.2 makes that the same name the client puts in its
    // first packet. One constructor is what keeps the two from disagreeing.
    try testing.expectEqualSlices(u8, &dcid, config.original_destination_connection_id);
    try testing.expectEqualSlices(u8, &dcid, config.destination_connection_id);
    try testing.expectEqualSlices(u8, &.{0x86}, config.source_connection_id);

    // Everything else is the caller's to fill in, and the defaults still build.
    const client: Conn = .init(config);
    try testing.expect(client.initial != null);
}

test "the loss state stays outside the machine, so a copy of it still works" {
    const dcid = [_]u8{ 0x77, 0x78 };
    var loss: LossTables = .{};
    const client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x79},
    });

    // `Conn.init` returns by value, so the caller's assignment is a move. Every
    // space names the caller's `Recovery`, never the `Conn`, and this is the
    // assertion that says so: a `Recovery` field inside `Conn` would leave these
    // pointing at the pre-move address, which is the bug that shows up days
    // later as recovery state changing on its own.
    try testing.expect(client.initial.?.recovery.shared == &loss.shared);
    var moved = client;
    try testing.expect(moved.initial.?.recovery.shared == &loss.shared);

    // The storage is shared, not copied: what the copy records lands in the
    // caller's table, and the slice is the same one both spaces hold.
    var datagram: [512]u8 = undefined;
    _ = try moved.writeFrames(.initial, &pings(2), &datagram, .data(0));
    try testing.expectEqual(@as(usize, 1), moved.initial.?.recovery.inFlight().len);
    try testing.expectEqual(@as(u64, 0), loss.sent_initial[0].packet_number);

    // And so is the estimator, which is the one piece a copy could silently
    // break: a sample taken through the copy is the connection's sample.
    moved.initial.?.recovery.shared.rtt.onSample(0, Recovery.ms(50), 0, .{});
    try testing.expectEqual(Recovery.ms(50), loss.shared.rtt.smoothed);
    try testing.expectEqual(Recovery.ms(50), client.initial.?.recovery.shared.rtt.latest);
}

test "RFC 9002 §6.2.1, a driver over the caller's spaces outlives the connection" {
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);

    const dcid = [_]u8{ 0x91, 0x92 };
    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x93},
    });

    // One ack-eliciting packet in flight arms the Initial space's probe timeout.
    var datagram: [512]u8 = undefined;
    _ = try client.writeFrames(.initial, &pings(2), &datagram, .data(0));

    // The driver is built over the caller's three spaces, which is where the
    // loss state lives now: no address inside the connection is needed, and
    // `init` placed all three so the two without keys are still readable.
    var handles: [3]*Recovery.Space = .{
        &loss.spaces[0],
        &loss.spaces[1],
        &loss.spaces[2],
    };
    var driver: RecoveryDriver = .init(&loss.shared, &handles);
    const options = client.recoveryOptions();
    const before = driver.deadline(options);
    try testing.expectEqual(Recovery.TimerKind.probe, before.kind);
    try testing.expectEqual(@as(usize, 0), before.space);

    // A copy of the connection at another address still points at the same loss
    // state, and the driver, which never knew the connection, is unaffected.
    const moved = client;
    try testing.expect(moved.initial.?.recovery == &loss.spaces[0]);
    const after = driver.deadline(options);
    try testing.expectEqual(before.at, after.at);
    try testing.expectEqual(before.space, after.space);

    // And it can fire: the probe is the Initial space's, from the caller's
    // storage.
    const fired = (try driver.poll(before.at, options, .client, &report)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(Recovery.TimeoutKind.probe, fired.kind);
    try testing.expectEqual(@as(usize, 0), fired.space);
}

test "RFC 9002 §6.1.1, an acknowledgment is what declares the gap lost" {
    const dcid = [_]u8{ 0x7a, 0x7b };
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;

    var client_loss: LossTables = .{};
    var adopted_cid: [20]u8 = undefined;
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x7c},
        .connection_id_storage = &adopted_cid,
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x7c},
        .source_connection_id = &.{0x7d},
    });

    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    const ms = Recovery.ms;

    // Four packets leave at the same instant. Only the last reaches the server:
    // the loss set is what an acknowledgment of a later packet establishes,
    // never what a timer guesses.
    _ = try client.writeFrames(.initial, &pings(1), &datagram, .data(ms(10)));
    _ = try client.writeFrames(.initial, &pings(1), &datagram, .data(ms(10)));
    _ = try client.writeFrames(.initial, &pings(1), &datagram, .data(ms(10)));
    try testing.expectEqual(@as(usize, 3), client.initial.?.recovery.inFlight().len);

    const fourth = try client.writeFrames(.initial, &pings(1), &datagram, .data(ms(10)));
    _ = try server.feed(datagram[0..fourth], &plaintext, &frames, &stream_events, &report, ms(20));
    const ack_len = (try server.writeAck(.initial, &datagram, @intCast(datagram.len), ms(20))).?;

    // §6.1.1: three packets newer than 0 are not needed; one acknowledgment of
    // packet 3 with nothing else in flight puts packet 0 outside the threshold.
    const at_client = try client.feed(datagram[0..ack_len], &plaintext, &frames, &stream_events, &report, ms(20));
    try testing.expectEqual(@as(usize, 0), at_client.frames.len);
    try testing.expectEqual(@as(usize, 1), report.ackedPackets().len);
    try testing.expectEqual(@as(u64, 3), report.ackedPackets()[0].packet_number);
    try testing.expectEqual(@as(usize, 1), report.lostPackets().len);
    try testing.expectEqual(@as(u64, 0), report.lostPackets()[0].packet_number);
    // §7.1: the lost bytes are the size of the packet that went missing, which is
    // what a congestion controller reacts to.
    try testing.expect(report.lost_bytes > 0);

    // The two in between stay in flight: one acknowledgment is not enough to call
    // them lost, and the time threshold is the timer's business (§6.1.2).
    try testing.expectEqual(@as(usize, 2), client.initial.?.recovery.inFlight().len);
    // §5.1: the sample is the packet 3 round trip, and it is the connection's.
    try testing.expectEqual(ms(10), client_loss.shared.rtt.latest);
}

test "RFC 9002 §6.2.1, a probe timeout is armed over the machine's own space" {
    const dcid = [_]u8{ 0x7e, 0x7f };
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);

    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x80},
    });

    var datagram: [512]u8 = undefined;
    const ms = Recovery.ms;
    _ = try client.writeFrames(.initial, &pings(1), &datagram, .data(ms(10)));

    // The caller's side of the timer: a driver over the spaces the machine owns.
    // The machine holds no clock, so this is where "when do I wake up" lives.
    var spaces = [_]*Recovery.Space{client.initial.?.recovery};
    var driver: RecoveryDriver = .init(&loss.shared, &spaces);

    // §6.2.1 with no sample yet: smoothed 333ms and variance 166.5ms, so the
    // period is 999ms after the last ack-eliciting packet went out.
    const timer = driver.deadline(.{});
    try testing.expectEqual(Recovery.TimerKind.probe, timer.kind);
    try testing.expectEqual(ms(10) + ms(999), timer.at);
    try testing.expect((try driver.poll(ms(10) + ms(998), .{}, .client, &report)) == null);

    // §6.2.4: a client that has not confirmed the handshake sends two probes.
    const fired = (try driver.poll(timer.at, .{}, .client, &report)).?;
    try testing.expectEqual(Recovery.TimeoutKind.probe, fired.kind);
    try testing.expectEqual(@as(u8, 2), fired.probes);
    // §6.2.1: the backoff doubled, and it doubled across the connection.
    try testing.expectEqual(ms(10) + ms(1998), driver.deadline(.{}).at);
    try testing.expectEqual(@as(u5, 1), loss.shared.pto_count);
}

test "a loss configuration with an empty table is refused" {
    var shared: Recovery = .init;
    var first: [4]Recovery.SentPacket = undefined;
    var second: [4]Recovery.SentPacket = undefined;
    var third: [4]Recovery.SentPacket = undefined;
    const none: []Recovery.SentPacket = first[0..0];

    const Case = struct {
        sent_initial: []Recovery.SentPacket,
        sent_handshake: []Recovery.SentPacket,
        sent_app: []Recovery.SentPacket,
        valid: bool,
    };
    const cases = [_]Case{
        .{ .sent_initial = &first, .sent_handshake = &second, .sent_app = &third, .valid = true },
        // A space with no table is a space whose lost packets nobody reports, so
        // each of the three has to be there.
        .{ .sent_initial = none, .sent_handshake = &second, .sent_app = &third, .valid = false },
        .{ .sent_initial = &first, .sent_handshake = none, .sent_app = &third, .valid = false },
        .{ .sent_initial = &first, .sent_handshake = &second, .sent_app = none, .valid = false },
        // Two spaces over one table: the records would overwrite each other and
        // the packet numbers would stop meaning anything.
        .{ .sent_initial = &first, .sent_handshake = &first, .sent_app = &third, .valid = false },
        // Half of one table and the other half, which is what a caller splitting
        // a buffer by hand looks like.
        .{ .sent_initial = first[0..2], .sent_handshake = first[2..4], .sent_app = &third, .valid = true },
    };

    var spaces: [3]Recovery.Space = undefined;
    var records: [4]SentStreams = @splat(SentStreams.empty);
    for (cases) |case| {
        const loss: Loss = .{
            .shared = &shared,
            .spaces = &spaces,
            .sent_initial = case.sent_initial,
            .sent_handshake = case.sent_handshake,
            .sent_app = case.sent_app,
            .sent_streams = &records,
        };
        try testing.expectEqual(case.valid, lossTablesValid(loss));
        try testing.expectEqual(case.sent_app.len, loss.table(.app).len);
    }

    // No STREAM records is a 1-RTT space that could never send stream data
    // whose loss it could repair (§13.3).
    const no_records: Loss = .{
        .shared = &shared,
        .spaces = &spaces,
        .sent_initial = &first,
        .sent_handshake = &second,
        .sent_app = &third,
        .sent_streams = records[0..0],
    };
    try testing.expect(!lossTablesValid(no_records));
}

test "RFC 9000 §13.1, an acknowledgment of a packet never sent is PROTOCOL_VIOLATION" {
    const dcid = [_]u8{ 0x81, 0x82 };
    var client_loss: LossTables = .{};
    var adopted_cid: [20]u8 = undefined;
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x83},
        .connection_id_storage = &adopted_cid,
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x83},
        .source_connection_id = &.{0x84},
    });

    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;

    // The client sends one packet. The server claims to have received packet 6,
    // which the client never used: not reordering, a broken or lying peer.
    _ = try client.writeFrames(.initial, &pings(1), &datagram, .data(0));
    server.initial.?.largest_received = 6;
    server.initial.?.record(6);
    const ack_len = (try server.writeAck(.initial, &datagram, @intCast(datagram.len), 0)).?;

    try testing.expectError(
        error.ProtocolViolation,
        client.feed(datagram[0..ack_len], &plaintext, &frames, &stream_events, &report, 0),
    );
    // The acknowledgement was refused before the estimator moved.
    try testing.expectEqual(@as(bool, false), client_loss.shared.rtt.first);
    try testing.expectEqual(@as(usize, 1), client.initial.?.recovery.inFlight().len);
}

test "a full sent table refuses the packet instead of forgetting it" {
    const dcid = [_]u8{0x85};
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x86},
    });

    var datagram: [256]u8 = undefined;
    var index: usize = 0;
    while (index < loss.sent_initial.len) : (index += 1) {
        _ = try client.writeFrames(.initial, &pings(1), &datagram, .data(0));
    }

    // The table is the caller's number, and a packet that cannot be recorded is
    // one whose frames are never reported lost. So the write refuses by name,
    // and the packet number did not move: nothing was sent.
    const before = client.initial.?.next_packet_number;
    try testing.expectError(
        error.NoSpace,
        client.writeFrames(.initial, &pings(1), &datagram, .data(0)),
    );
    try testing.expectEqual(before, client.initial.?.next_packet_number);

    // §13.2.1: an acknowledgment on its own is neither ack-eliciting nor in
    // flight, so it takes no room in the table even when the table is full.
    try testing.expectEqual(@as(usize, 0), report.ackedPackets().len);
}

test "RFC 9000 §19.3, a received ACK delay is scaled by the peer's exponent, not ours" {
    const dcid = [_]u8{ 0x87, 0x88 };
    var client_loss: LossTables = .{};
    var adopted_cid: [20]u8 = undefined;
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x89},
        .connection_id_storage = &adopted_cid,
        // Ours is what this endpoint advertises, and the peer scales by its own:
        // the two differ here so reading the wrong one changes every number below.
        .ack_delay_exponent = 5,
        .peer = .{ .ack_delay_exponent = 3 },
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x89},
        .source_connection_id = &.{0x8a},
    });

    // The unit conversion itself, including the operator that keeps a hostile
    // 2^62 from wrapping into a small delay.
    try testing.expectEqual(Recovery.ms(8), client.ackDelay(1000));
    try testing.expectEqual(math.maxInt(u64), client.ackDelay(math.maxInt(u64)));

    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var payload: [64]u8 = undefined;
    var writer: Writer = .init(&payload);
    const ms = Recovery.ms;

    // A first sample with no delay: smoothed 100ms, variance 50ms, min 100ms.
    _ = try client.writeFrames(.initial, &pings(1), &datagram, .data(0));
    try frame.write(&writer, .{ .ack = .{
        .largest = 0,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    } });
    const quiet: Write = .{ .now = 0, .ack_eliciting = false, .in_flight = false };
    const first = try server.writeFrames(.initial, writer.written(), &datagram, quiet);
    _ = try client.feed(datagram[0..first], &plaintext, &frames, &stream_events, &report, ms(100));
    try testing.expectEqual(ms(100), client_loss.shared.rtt.smoothed);

    // A second sample of 200ms whose ACK reports 1000 microseconds: at exponent
    // 3 that is 8ms, so the adjusted sample is 192ms. Without the scaling the
    // smoothed RTT would come out at 112.375ms instead of 111.5ms.
    _ = try client.writeFrames(.initial, &pings(1), &datagram, .data(ms(100)));
    writer = .init(&payload);
    try frame.write(&writer, .{ .ack = .{
        .largest = 1,
        .delay = 1000,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    } });
    const second = try server.writeFrames(.initial, writer.written(), &datagram, quiet);
    _ = try client.feed(datagram[0..second], &plaintext, &frames, &stream_events, &report, ms(300));
    // `latest` is the raw sample; the delay is subtracted from the value the
    // average takes (§5.3), not from the round trip itself.
    try testing.expectEqual(ms(200), client_loss.shared.rtt.latest);
    try testing.expectEqual(ms(111) + 500_000, client_loss.shared.rtt.smoothed);
}

test "RFC 9000 §10.2.1, a close is written once and nothing is processed after it" {
    const dcid = [_]u8{ 0x8b, 0x8c };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x8d},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x8d},
        .source_connection_id = &dcid,
    });

    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    var datagram: [1400]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var scratch: [1400]u8 = undefined;

    // A packet built before the close, for the "nothing is processed" check
    // below: unprotecting mutates a datagram in place, so each feed needs its own
    // bytes and this one is made while the machine still writes.
    var late: [256]u8 = undefined;
    const late_length = try client.writeFrames(.initial, &pings(1), &late, .data(0));

    // Only the Initial space has keys, so that is where the close goes: §10.2.1
    // asks for the highest-numbered space this endpoint can protect a packet in.
    const length = (try client.close(.{
        .error_code = error_code.Transport.protocol_violation.toInt(),
        .application = false,
        .frame_type = 0x08,
        .reason = "bad frames",
    }, &scratch, &datagram, @intCast(datagram.len), 0)).?;
    try testing.expectEqual(State.closing, client.state);
    // §13.2.1 and §7.1 of RFC 9002: a CONNECTION_CLOSE alone is neither
    // ack-eliciting nor in flight, so nothing in the sent table will ever be
    // reported lost for it.
    try testing.expectEqual(@as(usize, 1), client.initial.?.recovery.inFlight().len);

    // The peer reads it, learns the code, and enters the draining state.
    const opened = try server.feed(datagram[0..length], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(.initial, opened.space);
    try testing.expectEqual(State.draining, server.state);
    try testing.expectEqual(@as(usize, 1), opened.frames.len);
    const received = opened.frames[0].connection_close;
    try testing.expectEqual(error_code.Transport.protocol_violation.toInt(), received.error_code);
    try testing.expectEqual(@as(?u64, 0x08), received.frame_type);
    try testing.expectEqualStrings("bad frames", received.reason);
    try testing.expect(!received.application);

    // §10.2.1: a closing endpoint processes nothing more. §10.2.2: neither does
    // a draining one, and it sends nothing at all.
    try testing.expectError(
        error.Closed,
        client.feed(late[0..late_length], &plaintext, &frames, &stream_events, &report, 0),
    );
    try testing.expectError(
        error.Closed,
        server.feed(late[0..late_length], &plaintext, &frames, &stream_events, &report, 0),
    );
    try testing.expectError(
        error.Closed,
        client.writeFrames(.initial, &pings(1), &datagram, .data(0)),
    );
    try testing.expectError(
        error.Closed,
        server.writeFrames(.initial, &pings(1), &datagram, .data(0)),
    );
    try testing.expectError(error.Closed, server.writeAck(.initial, &datagram, @intCast(datagram.len), 0));
    try testing.expect(!server.ackOwed(.initial));

    // §10.2.1: a closing endpoint answers a packet that arrives too late. The
    // answer is another CONNECTION_CLOSE, and it is the one write a closed
    // connection still makes. §10.2.2: a draining one sends nothing at all.
    const sealed = (try client.close(
        .{ .error_code = 0, .application = false, .frame_type = 0, .reason = "" },
        &scratch,
        &datagram,
        @intCast(datagram.len),
        0,
    )).?;
    try testing.expect(sealed > 0);
    try testing.expectError(
        error.Closed,
        server.close(
            .{ .error_code = 0, .application = false, .frame_type = 0, .reason = "" },
            &scratch,
            &datagram,
            @intCast(datagram.len),
            0,
        ),
    );
    // A stream segment is not consumed by a connection that cannot send it.
    var described: [1]Written = undefined;
    try testing.expectError(
        error.Closed,
        client.writeStreams(.{
            .offers = &.{.{ .stream_id = 0, .length = 64 }},
            .frames = &scratch,
            .out = &datagram,
            .written = &described,
            .max_payload = 64,
            .now = 0,
        }),
    );
    try testing.expectError(error.Closed, client.writeHandshake(&scratch, &datagram, @intCast(datagram.len), 0));
}

test "RFC 9000 §10.2.3 and §14.1, a client Initial close is a padded transport close" {
    const dcid = [_]u8{ 0x90, 0x91 };
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x92},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x92},
        .source_connection_id = &dcid,
    });

    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    var datagram: [1400]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var scratch: [1400]u8 = undefined;

    const length = (try client.close(.{
        .application = true,
        .error_code = 0x100,
        .frame_type = 0,
        .reason = "app secret",
    }, &scratch, &datagram, @intCast(datagram.len), 0)).?;
    try testing.expect(length >= min_initial_datagram);
    try testing.expect(packet.isInitial(datagram[0..length]));

    const opened = try server.feed(datagram[0..length], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(.initial, opened.space);
    try testing.expectEqual(@as(usize, 1), opened.frames.len);
    const received = opened.frames[0].connection_close;
    try testing.expect(!received.application);
    try testing.expectEqual(error_code.Transport.application_error.toInt(), received.error_code);
    try testing.expectEqual(@as(?u64, 0), received.frame_type);
    try testing.expectEqualStrings("", received.reason);
}

test "RFC 9000 §10.2.3, Handshake and server Initial closes convert application errors" {
    const dcid = [_]u8{ 0x93, 0x94 };
    const client_secret: [protection.secret_length]u8 = @splat(0x43);
    const server_secret: [protection.secret_length]u8 = @splat(0x44);
    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    var datagram: [1400]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var scratch: [1400]u8 = undefined;

    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x95},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x95},
        .source_connection_id = &dcid,
    });
    installHandshake(&client, &server, client_secret, server_secret);

    const handshake_length = (try client.close(.{
        .application = true,
        .error_code = 0x100,
        .frame_type = 0,
        .reason = "app secret",
    }, &scratch, &datagram, @intCast(datagram.len), 0)).?;
    try testing.expect(handshake_length < min_initial_datagram);
    const handshake_opened = try server.feed(
        datagram[0..handshake_length],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(.handshake, handshake_opened.space);
    const handshake_close = handshake_opened.frames[0].connection_close;
    try testing.expect(!handshake_close.application);
    try testing.expectEqual(error_code.Transport.application_error.toInt(), handshake_close.error_code);
    try testing.expectEqual(@as(?u64, 0), handshake_close.frame_type);
    try testing.expectEqualStrings("", handshake_close.reason);

    var initial_server_loss: LossTables = .{};
    var initial_server: Conn = .init(.{
        .role = .server,
        .loss = initial_server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x95},
        .source_connection_id = &dcid,
    });
    var initial_client_loss: LossTables = .{};
    var initial_client: Conn = .init(.{
        .role = .client,
        .loss = initial_client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x95},
    });
    const initial_length = (try initial_server.close(.{
        .application = true,
        .error_code = 0x100,
        .frame_type = 0,
        .reason = "app secret",
    }, &scratch, &datagram, @intCast(datagram.len), 0)).?;
    try testing.expect(initial_length < min_initial_datagram);
    const initial_opened = try initial_client.feed(
        datagram[0..initial_length],
        &plaintext,
        &frames,
        &stream_events,
        &report,
        0,
    );
    try testing.expectEqual(.initial, initial_opened.space);
    const initial_close = initial_opened.frames[0].connection_close;
    try testing.expect(!initial_close.application);
    try testing.expectEqual(error_code.Transport.application_error.toInt(), initial_close.error_code);
    try testing.expectEqual(@as(?u64, 0), initial_close.frame_type);
    try testing.expectEqualStrings("", initial_close.reason);
}

test "RFC 9000 §19.19, an application close carries the application's code" {
    const dcid = [_]u8{0x8e};
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0x8f},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x8f},
        .source_connection_id = &dcid,
    });
    const client_secret: [protection.secret_length]u8 = @splat(0x41);
    const server_secret: [protection.secret_length]u8 = @splat(0x42);
    installApp(&client, &server, client_secret, server_secret);

    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var stream_events: [16]StreamEvent = undefined;
    var datagram: [512]u8 = undefined;
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var scratch: [64]u8 = undefined;

    // 1-RTT keys exist, so the close goes there and the peer reads it in the
    // application space (§10.2.1).
    const length = (try client.close(
        .{ .application = true, .error_code = 0x100, .frame_type = 0, .reason = "app secret" },
        &scratch,
        &datagram,
        @intCast(datagram.len),
        0,
    )).?;
    const opened = try server.feed(datagram[0..length], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expectEqual(.app, opened.space);
    const received = opened.frames[0].connection_close;
    try testing.expect(received.application);
    try testing.expectEqual(@as(u64, 0x100), received.error_code);
    // §19.19: an application close has no frame type field at all.
    try testing.expectEqual(@as(?u64, null), received.frame_type);
    try testing.expectEqualStrings("app secret", received.reason);
    try testing.expectEqual(State.draining, server.state);
}

/// The transport parameters an endpoint that sets no limits must still send
/// (§7.3): its own connection ID, and from a server the one the client first
/// addressed. Built at compile time so a test can hand the slice to a config
/// without a buffer to keep alive; the same bytes are what a stub reports as
/// the peer's.
fn identityParameters(
    comptime sender: TransportParameters.Role,
    comptime original: []const u8,
    comptime source: []const u8,
) []const u8 {
    const bytes = comptime blk: {
        var buffer: [64]u8 = undefined;
        var writer: Writer = .init(&buffer);
        const parameters: TransportParameters = .{
            .original_destination_connection_id = if (sender == .server) original else null,
            .initial_source_connection_id = source,
            .disable_active_migration = false,
            .grease_quic_bit = false,
        };
        TransportParameters.encode(&writer, parameters, sender) catch unreachable;
        const written = buffer[0..writer.written().len].*;
        break :blk written;
    };
    return &bytes;
}

/// `parameters` encoded as `sender` would send them, into the test's buffer.
fn encodeParameters(
    buffer: []u8,
    sender: TransportParameters.Role,
    parameters: TransportParameters,
) []const u8 {
    var writer: Writer = .init(buffer);
    TransportParameters.encode(&writer, parameters, sender) catch unreachable;
    return writer.written();
}

/// Stand in for the TLS driver: hand an endpoint a space directly, with the
/// keys crossed the way its role needs them. Tests that run the seam use
/// `handshake.Stub` instead and let the machine install the space.
fn plantSpace(conn: *Conn, id: SpaceId, send: protection.SendKeys, receive: protection.ReceiveKeys) void {
    assert(id != .initial);
    // What a driver fills in: the keys for the level, and nothing else. The
    // counters, the ranges, and the loss handle start where the connection
    // leaves them: a reinstall keeps the table the caller gave for the space.
    const installed: Space = .{
        .send_keys = send,
        .receive_keys = receive,
        .recovery = placeRecovery(conn.loss, id),
        .next_packet_number = 0,
        .largest_received = null,
        .acked_through = null,
        .ranges = undefined,
        .range_count = 0,
        .last_gap_fill_tx_pn = 0,
    };
    switch (id) {
        .initial => unreachable,
        .handshake => conn.handshake = installed,
        .app => conn.app = installed,
    }
}

fn installHandshake(
    client: *Conn,
    server: *Conn,
    client_secret: [protection.secret_length]u8,
    server_secret: [protection.secret_length]u8,
) void {
    installPaired(client, server, .handshake, client_secret, server_secret);
}

/// One packet `sender` seals with a reserved bit of byte 0 set: the header a
/// peer that got §17.2 or §17.3.1 wrong puts on the wire.
///
/// The reserved bits are inside the AEAD's header, so they are set before
/// protection and sealed over, not flipped afterwards: a header protection mask
/// is an XOR, and setting them on the unprotected byte is what survives it. The
/// low bit of each mask (0x04 for a long header, 0x08 for a short one) is used,
/// because one bit set is enough to make the header invalid.
fn sealWithReservedBit(sender: *Conn, id: SpaceId, payload: []const u8, out: []u8) Error!u32 {
    const pn: u64 = 0;
    const pn_len: u3 = 2;
    var writer: Writer = .init(out);
    const pn_offset = switch (id) {
        .initial, .handshake => (try packet.writeLong(&writer, .{
            .kind = if (id == .initial) .initial else .handshake,
            .version = sender.version,
            .destination_connection_id = sender.destination_connection_id,
            .source_connection_id = sender.source_connection_id,
            .packet_number_len = pn_len,
            .body_len = @as(u32, pn_len) + @as(u32, @intCast(payload.len)) + protection.tag_length,
        })).packet_number,
        .app => (try packet.writeShort(&writer, .{
            .destination_connection_id = sender.destination_connection_id,
            .packet_number_len = pn_len,
        })).packet_number,
    };
    try packet_number.write(&writer, pn, pn_len);

    out[0] |= if (out[0] & 0x80 != 0) 0x04 else 0x08;

    const space = try sender.spaceFor(id);
    return protection.sealPacketWith(&space.send_keys, pn, pn_offset, pn_len, payload, out);
}

fn installApp(
    client: *Conn,
    server: *Conn,
    client_secret: [protection.secret_length]u8,
    server_secret: [protection.secret_length]u8,
) void {
    installPaired(client, server, .app, client_secret, server_secret);
}

fn installPaired(
    client: *Conn,
    server: *Conn,
    id: SpaceId,
    client_secret: [protection.secret_length]u8,
    server_secret: [protection.secret_length]u8,
) void {
    const client_send = protection.deriveSendKeys(&client_secret, .aes_128_gcm, .v1) catch unreachable;
    const server_recv = protection.deriveReceiveKeys(&client_secret, .aes_128_gcm, .v1) catch unreachable;
    const server_send = protection.deriveSendKeys(&server_secret, .aes_128_gcm, .v1) catch unreachable;
    const client_recv = protection.deriveReceiveKeys(&server_secret, .aes_128_gcm, .v1) catch unreachable;
    plantSpace(client, id, client_send, client_recv);
    plantSpace(server, id, server_send, server_recv);
}

/// Declare `sender`'s oldest unacknowledged 1-RTT packet lost the way the wire
/// does (RFC 9002 §6.1.1): three later packets leave, `receiver` hears only the
/// last, and its acknowledgment puts the oldest past the packet threshold.
fn loseOldest(sender: *Conn, receiver: *Conn, report: *Recovery.Events) !void {
    var datagram: [256]u8 = undefined;
    var plaintext: [512]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;
    _ = try sender.writeFrames(.app, &pings(1), &datagram, .data(0));
    _ = try sender.writeFrames(.app, &pings(1), &datagram, .data(0));
    const last = try sender.writeFrames(.app, &pings(1), &datagram, .data(0));
    _ = try receiver.feed(datagram[0..last], &plaintext, &frames, &stream_events, report, 0);
    const ack = (try receiver.writeAck(.app, &datagram, @intCast(datagram.len), 0)).?;
    _ = try sender.feed(datagram[0..ack], &plaintext, &frames, &stream_events, report, 0);
}

/// A client with one stream to send on and a server to read it, both with
/// 1-RTT keys: the shape every §13.3 STREAM test starts from. Built in place,
/// because a `Conn` pins its address on first use.
const ResendFixture = struct {
    send_buffer: [64]u8 = undefined,
    client_ring: [64]u8 = undefined,
    server_ring: [64]u8 = undefined,
    client_slots: [1]StreamTable.Slot = undefined,
    client_streams: [1]Conn.Stream = undefined,
    server_slots: [1]StreamTable.Slot = undefined,
    server_streams: [1]Conn.Stream = undefined,
    client_loss: LossTables = .{},
    server_loss: LossTables = .{},
    client: Conn = undefined,
    server: Conn = undefined,
    acked: [16]Recovery.SentPacket = undefined,
    lost: [16]Recovery.SentPacket = undefined,
    report: Recovery.Events = undefined,
    written: [stream_frames_per_packet]Written = undefined,
    frame_bytes: [256]u8 = undefined,
    datagram: [512]u8 = undefined,
    offers: [1]Offer = .{.{ .stream_id = 0, .length = 64 }},

    /// `records` is how many STREAM records the client gets, out of 16.
    fn init(self: *ResendFixture, records: usize) void {
        const dcid = [_]u8{0xe1};
        self.client_streams = .{Conn.Stream.init(&self.send_buffer, &self.client_ring, 64)};
        self.server_streams = .{Conn.Stream.init("", &self.server_ring, 64)};
        self.report = .init(&self.acked, &self.lost);
        var client_loss = self.client_loss.value();
        client_loss.sent_streams = client_loss.sent_streams[0..records];
        self.client = .init(.{
            .role = .client,
            .loss = client_loss,
            .original_destination_connection_id = &dcid,
            .destination_connection_id = &dcid,
            .source_connection_id = &.{0xe2},
            .stream_slots = &self.client_slots,
            .streams = &self.client_streams,
            .peer = .{
                .max_data = 64,

                .stream_data = .{ .bidi_remote = 64, .bidi_local = 0, .uni = 0 },

                .max_streams = .{ .bidi = 1, .uni = 0 },
            },
        });
        self.server = .init(.{
            .role = .server,
            .loss = self.server_loss.value(),
            .original_destination_connection_id = &dcid,
            .destination_connection_id = &.{0xe2},
            .source_connection_id = &dcid,
            .stream_slots = &self.server_slots,
            .streams = &self.server_streams,
            .receive_limit = 64,
            .max_streams_bidi = 1,
        });
        installApp(&self.client, &self.server, @splat(0xe3), @splat(0xe4));
    }

    fn packing(self: *ResendFixture, max_payload: u32) Packing {
        return .{
            .offers = &self.offers,
            .frames = &self.frame_bytes,
            .out = &self.datagram,
            .written = &self.written,
            .max_payload = max_payload,
            .now = 0,
        };
    }
};

test "RFC 9000 §13.3, lost STREAM data is sent again at the same offset" {
    var f: ResendFixture = .{};
    f.init(16);
    const entry = try f.client.openStream(0);
    try entry.send.write("hello");
    try entry.send.finish();
    const first = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 0), first.number);
    try testing.expectEqual(SendStream.State.data_sent, entry.send.state);

    // The packet never arrives, and the acknowledgment of a later one says so.
    try loseOldest(&f.client, &f.server, &f.report);
    try testing.expectEqual(@as(u64, 0), f.report.lostPackets()[0].packet_number);

    // §13.3: the bytes go again in a new STREAM frame, at the offset they had,
    // with the FIN they had. Nothing was copied: they are still the caller's.
    const again = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;
    try testing.expect(again.number > first.number);
    try testing.expectEqual(@as(usize, 1), again.frames.len);
    try testing.expectEqual(Written{ .stream_id = 0, .offset = 0, .length = 5, .fin = true }, again.frames[0]);
    // A retransmission spends no new credit (§4.1): the five bytes were counted
    // once, when they first left.
    try testing.expectEqual(@as(u64, 5), f.client.send_window.sent);

    // The peer reads them where they belong, and nothing is owed a third time.
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;
    _ = try f.server.feed(f.datagram[0..again.length], &plaintext, &frames, &stream_events, &f.report, 0);
    var read: [16]u8 = undefined;
    const count = try f.server.stream(0).?.recv.readInto(&read);
    try testing.expectEqualStrings("hello", read[0..count]);
    try testing.expect((try f.client.writeStreams(f.packing(512))) == null);

    // The retransmission's acknowledgment is what ends the stream (§3.1): the
    // machine hands the recorded range back to the stream it came from.
    const ack = (try f.server.writeAck(.app, &f.datagram, @intCast(f.datagram.len), 0)).?;
    _ = try f.client.feed(f.datagram[0..ack], &plaintext, &frames, &stream_events, &f.report, 0);
    try testing.expectEqual(SendStream.State.data_recvd, entry.send.state);
}

test "RFC 9000 §3.1, a lone FIN lost after its bytes were acknowledged goes again, and the peer sees the end" {
    var f: ResendFixture = .{};
    f.init(16);
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;
    const entry = try f.client.openStream(0);
    try entry.send.write("data");
    const bytes = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;
    _ = try f.server.feed(f.datagram[0..bytes.length], &plaintext, &frames, &stream_events, &f.report, 0);

    // The application ends the stream after the bytes left, so the FIN rides a
    // zero-length frame in a packet of its own (§19.8), which never arrives.
    try entry.send.finish();
    const fin = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(Written{ .stream_id = 0, .offset = 4, .length = 0, .fin = true }, fin.frames[0]);

    // Every byte is acknowledged and the FIN is not: the stream is not over.
    const ack = (try f.server.writeAck(.app, &f.datagram, @intCast(f.datagram.len), 0)).?;
    _ = try f.client.feed(f.datagram[0..ack], &plaintext, &frames, &stream_events, &f.report, 0);
    try testing.expectEqual(SendStream.State.data_sent, entry.send.state);

    // The FIN's packet is declared lost, and the FIN goes again (§13.3).
    try loseOldest(&f.client, &f.server, &f.report);
    try testing.expectEqual(fin.number, f.report.lostPackets()[0].packet_number);
    const again = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(Written{ .stream_id = 0, .offset = 4, .length = 0, .fin = true }, again.frames[0]);

    // The peer learns the stream ended, and its acknowledgment ends it here.
    _ = try f.server.feed(f.datagram[0..again.length], &plaintext, &frames, &stream_events, &f.report, 0);
    try testing.expectEqual(ReceiveStream.State.data_recvd, f.server.stream(0).?.recv.state);
    const last = (try f.server.writeAck(.app, &f.datagram, @intCast(f.datagram.len), 0)).?;
    _ = try f.client.feed(f.datagram[0..last], &plaintext, &frames, &stream_events, &f.report, 0);
    try testing.expectEqual(SendStream.State.data_recvd, entry.send.state);
}

test "RFC 9000 §13.3, a retransmission needs no credit the peer has not given" {
    var f: ResendFixture = .{};
    f.init(16);
    const entry = try f.client.openStream(0);
    // The peer's whole connection window, in one packet.
    try entry.send.write(&@as([40]u8, @splat('q')));
    _ = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;
    f.client.send_window.limit = 40;
    try testing.expectEqual(@as(u64, 0), f.client.send_window.available());

    try loseOldest(&f.client, &f.server, &f.report);
    // §4.1 counts the highest offset sent, which a retransmission does not move,
    // so a window with nothing left still carries the lost bytes again.
    const again = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(Written{ .stream_id = 0, .offset = 0, .length = 40, .fin = false }, again.frames[0]);
    try testing.expectEqual(@as(u64, 40), f.client.send_window.sent);
}

test "RFC 9000 §13.3, a loss the caller's timer declares is handed over once" {
    var f: ResendFixture = .{};
    f.init(16);
    const entry = try f.client.openStream(0);
    try entry.send.write("timer");
    const first = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;

    // RFC 9002 §6.1.2: a later packet is acknowledged, so the first is lost once
    // its time threshold passes, which is the caller's timer to notice.
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;
    const ms = Recovery.ms;
    const later = try f.client.writeFrames(.app, &pings(1), &f.datagram, .data(0));
    _ = try f.server.feed(f.datagram[0..later], &plaintext, &frames, &stream_events, &f.report, 0);
    const ack = (try f.server.writeAck(.app, &f.datagram, @intCast(f.datagram.len), 0)).?;
    _ = try f.client.feed(f.datagram[0..ack], &plaintext, &frames, &stream_events, &f.report, ms(100));
    try testing.expectEqual(@as(usize, 0), f.report.lostPackets().len);

    var spaces = [_]*Recovery.Space{ f.client.initial.?.recovery, f.client.app.?.recovery };
    var driver: RecoveryDriver = .init(&f.client_loss.shared, &spaces);
    const due = driver.deadline(.{});
    try testing.expectEqual(Recovery.TimerKind.loss, due.kind);
    const fired = (try driver.poll(due.at, .{}, .client, &f.report)).?;
    try testing.expectEqual(Recovery.TimeoutKind.loss, fired.kind);
    try testing.expectEqual(first.number, f.report.lostPackets()[0].packet_number);

    // The machine never saw that loss, so the caller hands it over. Twice is
    // the same as once: the first call consumed the record.
    f.client.onPacketsLost(.app, f.report.lostPackets());
    f.client.onPacketsLost(.app, f.report.lostPackets());
    const again = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(Written{ .stream_id = 0, .offset = 0, .length = 5, .fin = false }, again.frames[0]);
    try testing.expect((try f.client.writeStreams(f.packing(512))) == null);
}

test "RFC 9002 A.5, the STREAM record table is NoSpace before anything is sealed" {
    // Two records against a sent table of sixteen: the third packet of stream
    // data has nowhere to say what it carried.
    var f: ResendFixture = .{};
    f.init(2);
    const entry = try f.client.openStream(0);
    try entry.send.write("abcdefghij");
    f.offers[0].length = 3;
    _ = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;
    _ = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;

    // A packet whose ranges cannot be recorded is one whose loss could never be
    // repaired, so it is refused by name, and nothing moved: no packet number,
    // no stream cursor, no credit.
    try testing.expectError(error.NoSpace, f.client.writeStreams(f.packing(512)));
    try testing.expectEqual(@as(u64, 2), f.client.app.?.next_packet_number);
    try testing.expectEqual(@as(u64, 6), entry.send.sent);
    try testing.expectEqual(@as(u64, 6), f.client.send_window.sent);
    try testing.expectEqual(@as(usize, 2), f.client.app.?.recovery.inFlight().len);

    // An acknowledgment frees the records with the packets, and the stream goes
    // on from where it stopped.
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;
    const ping = try f.client.writeFrames(.app, &pings(1), &f.datagram, .data(0));
    _ = try f.server.feed(f.datagram[0..ping], &plaintext, &frames, &stream_events, &f.report, 0);
    f.server.app.?.record(0);
    f.server.app.?.record(1);
    const ack = (try f.server.writeAck(.app, &f.datagram, @intCast(f.datagram.len), 0)).?;
    _ = try f.client.feed(f.datagram[0..ack], &plaintext, &frames, &stream_events, &f.report, 0);
    const next = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 6), next.frames[0].offset);
}

test "RFC 9000 §17.2.2.1, a loss in a discarded space owes nothing" {
    var f: ResendFixture = .{};
    f.init(16);
    const entry = try f.client.openStream(0);
    try entry.send.write("gone");
    _ = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;
    const sent = f.client.app.?.recovery.inFlight()[0];

    // RFC 9002 §6.4: the packets go with the keys, and so do their records. A
    // report of one of them afterwards finds nothing to resend.
    try f.client.discard(.app);
    for (f.client_loss.sent_streams) |record| try testing.expectEqual(@as(u8, 0), record.len);
    f.client.onPacketsLost(.app, &.{sent});
    try testing.expectEqual(@as(usize, 0), entry.send.lost_len);
    try testing.expectEqual(@as(?SendStream.Segment, null), entry.send.peekSegment(64));

    // The handshake spaces the same way: their CRYPTO bytes are gone with the
    // keys, so a loss there has nothing to replay.
    var crypto_sent: [16]u8 = undefined;
    f.client.crypto_sent[@backingInt(SpaceId.initial)] = .{ .bytes = &crypto_sent, .len = 5, .sent = 0 };
    try f.client.discard(.initial);
    f.client.onPacketsLost(.initial, &.{sent});
    try testing.expectEqual(@as(usize, 0), f.client.replayCrypto(.initial).len);
}

test "RFC 9000 §13.3, an ACK is never retransmitted" {
    var f: ResendFixture = .{};
    f.init(16);
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;
    const ping = try f.client.writeFrames(.app, &pings(1), &f.datagram, .data(0));
    _ = try f.server.feed(f.datagram[0..ping], &plaintext, &frames, &stream_events, &f.report, 0);

    // §13.2.1 and RFC 9002 §7.1: a packet carrying only an ACK is not
    // ack-eliciting and not in flight, so it is never recorded.
    const number = f.server.app.?.next_packet_number;
    _ = try f.server.writeAck(.app, &f.datagram, @intCast(f.datagram.len), 0);
    try testing.expectEqual(@as(usize, 0), f.server.app.?.recovery.inFlight().len);
    try testing.expect(!f.server.ackOwed(.app));

    // A caller that reports it lost anyway owes nothing: the next ACK carries
    // the newest ranges when something new arrives, never the old frame.
    f.server.onPacketsLost(.app, &.{.{
        .packet_number = number,
        .time_sent = 0,
        .ack_eliciting = false,
        .in_flight = false,
        .sent_bytes = 0,
    }});
    try testing.expect(!f.server.ackOwed(.app));
    var owed: [4]frame.Frame = undefined;
    try testing.expectEqual(@as(usize, 0), f.server.flowControlOwed(&owed, 0).len);
    try testing.expectEqual(@as(?u32, null), try f.server.writeConfirmation(&f.datagram, @intCast(f.datagram.len), 0));
}

test "RFC 9000 §13.3, a lost MAX_DATA and MAX_STREAM_DATA go again with the current limits" {
    var f: ResendFixture = .{};
    f.init(16);
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;
    var owed: [4]frame.Frame = undefined;
    var control_bytes: [64]u8 = undefined;

    // The peer sends 40 of the 64 bytes and the application reads them, which
    // leaves under half of either window and makes both raises due (§4.2).
    const entry = try f.client.openStream(0);
    try entry.send.write(&@as([40]u8, @splat('m')));
    const data = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;
    _ = try f.server.feed(f.datagram[0..data.length], &plaintext, &frames, &stream_events, &f.report, 0);
    var read: [64]u8 = undefined;
    _ = try f.server.stream(0).?.recv.readInto(&read);

    const first = f.server.app.?.next_packet_number;
    _ = (try f.server.writeFlowControl(&owed, &control_bytes, &f.datagram, @intCast(f.datagram.len), 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 104), f.server.receive_window.limit);
    try testing.expectEqual(@as(usize, 0), f.server.flowControlOwed(&owed, 0).len);

    // §13.3: "An updated value is sent in a MAX_DATA frame if the packet
    // containing the most recently sent MAX_DATA frame is declared lost". The
    // limit already rose, so the value is the current one, not a new raise.
    try loseOldest(&f.server, &f.client, &f.report);
    try testing.expectEqual(first, f.report.lostPackets()[0].packet_number);
    const due = f.server.flowControlOwed(&owed, 0);
    try testing.expectEqual(@as(usize, 2), due.len);
    try testing.expectEqual(@as(u64, 104), due[0].max_data);
    try testing.expectEqual(@as(u64, 0), due[1].max_stream_data.stream_id);
    try testing.expectEqual(@as(u64, 104), due[1].max_stream_data.maximum);

    const second = (try f.server.writeFlowControl(
        &owed,
        &control_bytes,
        &f.datagram,
        @intCast(f.datagram.len),
        0,
    )) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 0), f.server.flowControlOwed(&owed, 0).len);
    _ = try f.client.feed(f.datagram[0..second], &plaintext, &frames, &stream_events, &f.report, 0);
    try testing.expectEqual(@as(u64, 104), f.client.send_window.limit);

    // A report of the older copy changes nothing: a newer one is in flight.
    f.server.onPacketsLost(.app, &.{.{
        .packet_number = first,
        .time_sent = 0,
        .ack_eliciting = true,
        .in_flight = true,
        .sent_bytes = 0,
    }});
    try testing.expectEqual(@as(usize, 0), f.server.flowControlOwed(&owed, 0).len);
}

test "RFC 9000 §13.3, a lost MAX_STREAMS goes again with the count advertised" {
    var f: ResendFixture = .{};
    f.init(16);
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;
    var owed: [4]frame.Frame = undefined;
    var control_bytes: [64]u8 = undefined;

    // The peer opens stream 0 and finishes it, the application reads it, and
    // the slot comes free: one more bidirectional stream is owed (§4.6).
    const entry = try f.client.openStream(0);
    try entry.send.write("x");
    try entry.send.finish();
    const data = (try f.client.writeStreams(f.packing(512))) orelse return error.TestUnexpectedResult;
    _ = try f.server.feed(f.datagram[0..data.length], &plaintext, &frames, &stream_events, &f.report, 0);
    var read: [4]u8 = undefined;
    _ = try f.server.stream(0).?.recv.readInto(&read);
    _ = try f.server.stream(0).?.recv.readInto(&read);
    try f.server.closeStream(0);

    _ = (try f.server.writeFlowControl(&owed, &control_bytes, &f.datagram, @intCast(f.datagram.len), 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 2), f.server.streams_advertised.bidi);

    try loseOldest(&f.server, &f.client, &f.report);
    const due = f.server.flowControlOwed(&owed, 0);
    try testing.expectEqual(@as(usize, 1), due.len);
    try testing.expectEqual(frame.MaxStreams{ .direction = .bidi, .maximum = 2 }, due[0].max_streams);
}

test "RFC 9000 §4.6 and §13.3, credit the caller grants is owed as MAX_STREAMS, and again when lost" {
    var f: ResendFixture = .{};
    f.init(16);
    var owed: [4]frame.Frame = undefined;
    var control_bytes: [64]u8 = undefined;

    // Nothing closed, so only the caller's grant is owed, in its direction.
    try testing.expectEqual(@as(usize, 0), f.server.flowControlOwed(&owed, 0).len);
    try f.server.allowStreams(.uni, 2);
    const due = f.server.flowControlOwed(&owed, 0);
    try testing.expectEqual(@as(usize, 1), due.len);
    try testing.expectEqual(frame.MaxStreams{ .direction = .uni, .maximum = 2 }, due[0].max_streams);

    _ = (try f.server.writeFlowControl(&owed, &control_bytes, &f.datagram, @intCast(f.datagram.len), 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 2), f.server.streams_advertised.uni);
    try testing.expectEqual(@as(usize, 0), f.server.flowControlOwed(&owed, 0).len);

    try loseOldest(&f.server, &f.client, &f.report);
    const again = f.server.flowControlOwed(&owed, 0);
    try testing.expectEqual(@as(usize, 1), again.len);
    try testing.expectEqual(frame.MaxStreams{ .direction = .uni, .maximum = 2 }, again[0].max_streams);

    // §19.11: no count past 2^60, and a refused grant leaves the credit alone.
    f.server.streams_allowed.bidi = max_streams;
    try testing.expectError(error.StreamCountTooLarge, f.server.allowStreams(.bidi, 1));
    try testing.expectEqual(max_streams, f.server.streams_allowed.bidi);
}

test "a sent STREAM record is one fixed size per packet" {
    // Four descriptors of 24 bytes and a packet number: the caller's cost per
    // slot of `sent_app`, stated so a change to it is a decision.
    try testing.expect(@sizeOf(Written) <= 24);
    try testing.expect(@sizeOf(SentStreams) <= 112);
}

test "RFC 9000 §13.3, a lost HANDSHAKE_DONE is sent once more, not twice" {
    const dcid = [_]u8{0xe5};
    // The server reads the client's acknowledgment, so its driver has to hand
    // over parameters that agree with the connection (§7.3).
    var stub: seam.Stub = .{
        .confirmed = true,
        .peer_parameters = identityParameters(.client, &dcid, &.{0xe6}),
    };
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);
    var client_loss: LossTables = .{};
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &.{0xe6},
    });
    var server_loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0xe6},
        .source_connection_id = &dcid,
        .tls = stub.driver(),
        .transport_parameters = identityParameters(.server, &dcid, &dcid),
    });
    installApp(&client, &server, @splat(0xe7), @splat(0xe8));

    var datagram: [512]u8 = undefined;
    _ = (try server.writeConfirmation(&datagram, @intCast(datagram.len), 0)) orelse return error.TestUnexpectedResult;
    try loseOldest(&server, &client, &report);
    try testing.expectEqual(@as(u64, 0), report.lostPackets()[0].packet_number);
    try testing.expect(!client.handshakeConfirmed());

    // §13.3: "The HANDSHAKE_DONE frame MUST be retransmitted until it is
    // acknowledged." Once for the one loss, and then it is in flight again.
    const again = (try server.writeConfirmation(&datagram, @intCast(datagram.len), 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(?u32, null), try server.writeConfirmation(&datagram, @intCast(datagram.len), 0));

    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;
    _ = try client.feed(datagram[0..again], &plaintext, &frames, &stream_events, &report, 0);
    try testing.expect(client.handshakeConfirmed());
}

/// A client and a server with both Handshake and application keys, for the
/// §12.4 and §19 frame rules that need no stream. One helper builds the pair;
/// `feedFrame` seals a frame the sender would never really send, which is the
/// point of a conformance case.
const FrameFixture = struct {
    client_loss: LossTables = .{},
    server_loss: LossTables = .{},
    client: Conn = undefined,
    server: Conn = undefined,
    client_ring: [64]u8 = undefined,
    client_slots: [1]StreamTable.Slot = undefined,
    client_streams: [1]Conn.Stream = undefined,
    acked: [8]Recovery.SentPacket = undefined,
    lost: [8]Recovery.SentPacket = undefined,
    report: Recovery.Events = undefined,
    stream_events: [8]StreamEvent = undefined,
    datagram: [1024]u8 = undefined,
    plaintext: [1400]u8 = undefined,
    frames: [8]frame.Frame = undefined,
    payload: [64]u8 = undefined,

    fn init(self: *FrameFixture) void {
        const dcid = [_]u8{ 0xf1, 0xf2 };
        self.report = .init(&self.acked, &self.lost);
        self.client_streams = .{Conn.Stream.init("", &self.client_ring, 64)};
        self.client = .init(.{
            .role = .client,
            .loss = self.client_loss.value(),
            .original_destination_connection_id = &dcid,
            .destination_connection_id = &dcid,
            .source_connection_id = &.{0xf3},
            .stream_slots = &self.client_slots,
            .streams = &self.client_streams,
            .max_streams_bidi = 1,
        });
        self.server = .init(.{
            .role = .server,
            .loss = self.server_loss.value(),
            .original_destination_connection_id = &dcid,
            .destination_connection_id = &.{0xf3},
            .source_connection_id = &dcid,
        });
        installHandshake(&self.client, &self.server, @splat(0xf4), @splat(0xf5));
        installApp(&self.client, &self.server, @splat(0xf6), @splat(0xf7));
    }

    fn feedFrame(
        self: *FrameFixture,
        sender: *Conn,
        receiver: *Conn,
        space: SpaceId,
        value: frame.Frame,
    ) !Opened {
        var writer: Writer = .init(&self.payload);
        try frame.write(&writer, value);
        return self.feedBytes(sender, receiver, space, writer.written());
    }

    fn feedBytes(
        self: *FrameFixture,
        sender: *Conn,
        receiver: *Conn,
        space: SpaceId,
        bytes: []const u8,
    ) !Opened {
        const sent = try sender.writeFrames(space, bytes, &self.datagram, .data(0));
        return receiver.feed(
            self.datagram[0..sent],
            &self.plaintext,
            &self.frames,
            &self.stream_events,
            &self.report,
            0,
        );
    }
};

test "RFC 9000 §12.4, PATH_CHALLENGE and PATH_RESPONSE in Handshake are PROTOCOL_VIOLATION" {
    var f: FrameFixture = .{};
    f.init();

    inline for (.{
        frame.Frame{ .path_challenge = @splat(0x11) },
        frame.Frame{ .path_response = @splat(0x22) },
    }) |value| {
        try testing.expectError(
            error.WrongFrameSpace,
            f.feedFrame(&f.server, &f.client, .handshake, value),
        );
        // The same frames are the application space's to hand up.
        const opened = try f.feedFrame(&f.server, &f.client, .app, value);
        try testing.expectEqual(@as(usize, 1), opened.frames.len);
    }
}

test "RFC 9000 §12.4, NEW_CONNECTION_ID in Handshake is PROTOCOL_VIOLATION" {
    var f: FrameFixture = .{};
    f.init();

    const value: frame.Frame = .{ .new_connection_id = .{
        .sequence = 1,
        .retire_prior_to = 0,
        .connection_id = "x",
        .reset_token = @splat(0x33),
    } };
    try testing.expectError(
        error.WrongFrameSpace,
        f.feedFrame(&f.server, &f.client, .handshake, value),
    );
    const opened = try f.feedFrame(&f.server, &f.client, .app, value);
    try testing.expectEqual(@as(usize, 1), opened.frames.len);
}

test "RFC 9000 §12.4, DATA_BLOCKED and STREAM_DATA_BLOCKED in Handshake are PROTOCOL_VIOLATION" {
    var f: FrameFixture = .{};
    f.init();

    inline for (.{
        frame.Frame{ .data_blocked = 64 },
        frame.Frame{ .stream_data_blocked = .{ .stream_id = 1, .maximum = 64 } },
    }) |value| {
        try testing.expectError(
            error.WrongFrameSpace,
            f.feedFrame(&f.server, &f.client, .handshake, value),
        );
        const opened = try f.feedFrame(&f.server, &f.client, .app, value);
        try testing.expectEqual(@as(usize, 1), opened.frames.len);
    }
}

test "RFC 9000 §19.7, a server refuses NEW_TOKEN from a client, and a client accepts one" {
    var f: FrameFixture = .{};
    f.init();

    // §19.7: clients MUST NOT send NEW_TOKEN, so the server closes.
    try testing.expectError(
        error.ProtocolViolation,
        f.feedFrame(&f.client, &f.server, .app, .{ .new_token = "token" }),
    );

    // A server may send one, and the client hands it to the caller for a
    // later connection.
    const opened = try f.feedFrame(&f.server, &f.client, .app, .{ .new_token = "token" });
    try testing.expectEqual(@as(usize, 1), opened.frames.len);
    switch (opened.frames[0]) {
        .new_token => |token| try testing.expectEqualSlices(u8, "token", token),
        else => return error.TestUnexpectedResult,
    }
}

test "RFC 9000 §19.16, RETIRE_CONNECTION_ID for a sequence never issued is PROTOCOL_VIOLATION" {
    var f: FrameFixture = .{};
    f.init();

    // This build never sends NEW_CONNECTION_ID, so sequence 0 is the only one
    // it has issued. Sequence 1 was never sent to the peer.
    try testing.expectError(
        error.ProtocolViolation,
        f.feedFrame(&f.client, &f.server, .app, .{ .retire_connection_id = 1 }),
    );
    // Retiring the connection ID the handshake named is valid.
    const opened = try f.feedFrame(&f.client, &f.server, .app, .{ .retire_connection_id = 0 });
    try testing.expectEqual(@as(usize, 1), opened.frames.len);
    switch (opened.frames[0]) {
        .retire_connection_id => |sequence| try testing.expectEqual(@as(u64, 0), sequence),
        else => return error.TestUnexpectedResult,
    }
    // §12.4: and it belongs to the application space either way.
    try testing.expectError(
        error.WrongFrameSpace,
        f.feedFrame(&f.client, &f.server, .handshake, .{ .retire_connection_id = 0 }),
    );
}

test "RFC 9000 §5.1.1 & §19.16, noteIssuedConnectionId extends valid RETIRE_CONNECTION_ID bounds" {
    var f: FrameFixture = .{};
    f.init();

    // Before issuing sequence 1, retiring 1 is PROTOCOL_VIOLATION.
    try testing.expectError(
        error.ProtocolViolation,
        f.feedFrame(&f.client, &f.server, .app, .{ .retire_connection_id = 1 }),
    );
    // Issuing sequence 1 permits retiring 1 while sequence 2 remains rejected.
    f.server.noteIssuedConnectionId(1);
    const opened = try f.feedFrame(&f.client, &f.server, .app, .{ .retire_connection_id = 1 });
    try testing.expectEqual(@as(usize, 1), opened.frames.len);
    switch (opened.frames[0]) {
        .retire_connection_id => |sequence| try testing.expectEqual(@as(u64, 1), sequence),
        else => return error.TestUnexpectedResult,
    }
    try testing.expectError(
        error.ProtocolViolation,
        f.feedFrame(&f.client, &f.server, .app, .{ .retire_connection_id = 2 }),
    );
}

test "RFC 9000 §19.14, STREAMS_BLOCKED above 2^60 is STREAM_LIMIT_ERROR or FRAME_ENCODING_ERROR" {
    var f: FrameFixture = .{};
    f.init();

    try testing.expectError(
        error.StreamCountTooLarge,
        f.feedFrame(&f.client, &f.server, .app, .{ .streams_blocked = .{
            .direction = .bidi,
            .maximum = (1 << 60) + 1,
        } }),
    );
    // 2^60 itself still names the last encodable stream ID.
    const opened = try f.feedFrame(&f.client, &f.server, .app, .{ .streams_blocked = .{
        .direction = .uni,
        .maximum = 1 << 60,
    } });
    try testing.expectEqual(@as(usize, 1), opened.frames.len);
    // §12.4: and the frame is application-space only.
    try testing.expectError(
        error.WrongFrameSpace,
        f.feedFrame(&f.client, &f.server, .handshake, .{ .streams_blocked = .{
            .direction = .bidi,
            .maximum = 1,
        } }),
    );
}

test "RFC 9000 §12.4, a packet with no frames is PROTOCOL_VIOLATION and PADDING is still legal" {
    var f: FrameFixture = .{};
    f.init();

    const empty = try f.client.writeFrames(.app, &[_]u8{}, &f.datagram, .data(0));
    try testing.expectError(error.ProtocolViolation, f.server.feed(
        f.datagram[0..empty],
        &f.plaintext,
        &f.frames,
        &f.stream_events,
        &f.report,
        0,
    ));

    // A packet containing one PADDING frame contains a frame, so it is valid
    // even though it is not ack-eliciting.
    const padding = try f.client.writeFrames(.app, &[_]u8{0x00}, &f.datagram, .data(0));
    const opened = try f.server.feed(
        f.datagram[0..padding],
        &f.plaintext,
        &f.frames,
        &f.stream_events,
        &f.report,
        0,
    );
    // PADDING has no meaning to hand anyone, so the packet opens with no
    // caller frames and is simply not ack-eliciting.
    try testing.expectEqual(@as(usize, 0), opened.frames.len);
    try testing.expect(!opened.ack_eliciting);
}

test "RFC 9000 §12.4, a frame cut short is FRAME_ENCODING_ERROR, not INTERNAL_ERROR" {
    var f: FrameFixture = .{};
    f.init();

    // STREAM type 0x0a (LEN present), stream 0, a length of 5, and one byte.
    const truncated = [_]u8{ 0x0a, 0x00, 0x05, 'x' };
    try testing.expectError(
        error.Truncated,
        f.feedBytes(&f.client, &f.server, .app, &truncated),
    );
}

test "RFC 9000 §13.1, an ACK for a packet never sent is PROTOCOL_VIOLATION" {
    var f: FrameFixture = .{};
    f.init();

    var writer: Writer = .init(&f.payload);
    try frame.write(&writer, .{ .ack = .{
        .largest = 5,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = "",
        .ecn = null,
    } });
    try testing.expectError(
        error.ProtocolViolation,
        f.feedBytes(&f.client, &f.server, .app, writer.written()),
    );
}

test "RFC 9001 §4.9.2, installSpaces does not re-install discarded Handshake keys" {
    const dcid = [_]u8{ 0x81, 0x82 };
    const hs_client: [protection.secret_length]u8 = @splat(0x11);
    const hs_server: [protection.secret_length]u8 = @splat(0x22);
    const app_client: [protection.secret_length]u8 = @splat(0x33);
    const app_server: [protection.secret_length]u8 = @splat(0x44);

    // Wrap `seam.Stub` with a call counter on `.secrets` so a regression that
    // re-queries and re-derives Handshake keys after discard fails loudly.
    const Spy = struct {
        const Self = @This();
        inner: seam.Stub,
        handshake_secret_calls: usize = 0,

        fn driver(self: *Self) seam.Driver {
            return .{
                .ctx = self,
                .vtable = &.{
                    .setTransportParameters = setTp,
                    .peerTransportParameters = peerTp,
                    .feed = feedFn,
                    .next = nextFn,
                    .secrets = secretsFn,
                    .suite = suiteFn,
                    .confirmed = confirmedFn,
                    .alpn = alpnFn,
                    .errorCode = errCodeFn,
                },
            };
        }

        fn setTp(ctx: *anyopaque, bytes: []const u8) seam.Error!void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            return self.inner.driver().setTransportParameters(bytes);
        }
        fn peerTp(ctx: *anyopaque) seam.Error!?[]const u8 {
            const self: *Self = @ptrCast(@alignCast(ctx));
            return self.inner.driver().peerTransportParameters();
        }
        fn feedFn(ctx: *anyopaque, level: seam.Level, bytes: []const u8) seam.Error!void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            return self.inner.driver().feed(level, bytes);
        }
        fn nextFn(ctx: *anyopaque) seam.Error!?seam.Message {
            const self: *Self = @ptrCast(@alignCast(ctx));
            return self.inner.driver().next();
        }
        fn secretsFn(ctx: *anyopaque, level: seam.Level) seam.Error!?seam.Secrets {
            const self: *Self = @ptrCast(@alignCast(ctx));
            if (level == .handshake) self.handshake_secret_calls += 1;
            return self.inner.driver().secrets(level);
        }
        fn suiteFn(ctx: *anyopaque) seam.Suite {
            const self: *Self = @ptrCast(@alignCast(ctx));
            return self.inner.driver().suite();
        }
        fn confirmedFn(ctx: *anyopaque) bool {
            const self: *Self = @ptrCast(@alignCast(ctx));
            return self.inner.driver().confirmed();
        }
        fn alpnFn(ctx: *anyopaque) ?[]const u8 {
            const self: *Self = @ptrCast(@alignCast(ctx));
            return self.inner.driver().alpn();
        }
        fn errCodeFn(ctx: *anyopaque) u64 {
            const self: *Self = @ptrCast(@alignCast(ctx));
            return self.inner.driver().errorCode();
        }
    };

    var spy: Spy = .{ .inner = .{
        .handshake_secrets = .{ .client = &hs_client, .server = &hs_server },
        .app_secrets = .{ .client = &app_client, .server = &app_server },
        .confirmed = true,
        .peer_parameters = identityParameters(.client, &dcid, &.{0x8a}),
    } };
    var loss: LossTables = .{};
    var server: Conn = .init(.{
        .role = .server,
        .loss = loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &.{0x8a},
        .source_connection_id = &dcid,
        .tls = spy.driver(),
        .transport_parameters = identityParameters(.server, &dcid, &dcid),
    });

    try server.installSpaces();
    try testing.expect(server.handshake == null);
    try testing.expect(server.app != null);
    try testing.expect(server.handshakeConfirmed());
    try testing.expectEqual(@as(usize, 1), spy.handshake_secret_calls);

    // Subsequent calls after confirmation must not re-query or re-derive keys.
    try server.installSpaces();
    try server.installSpaces();
    try testing.expect(server.handshake == null);
    try testing.expectEqual(@as(usize, 1), spy.handshake_secret_calls);
}

test "RFC 9000 §13.2.1, non-ack-eliciting packets record ranges without gaps or owing an ACK" {
    var f: ResendFixture = .{};
    f.init(16);
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;

    // Packet 0: ack-eliciting.
    const p0 = try f.client.writeFrames(.app, &pings(1), &f.datagram, .data(0));
    _ = try f.server.feed(f.datagram[0..p0], &plaintext, &frames, &stream_events, &f.report, 0);
    try testing.expect(f.server.ackOwed(.app));
    const ack0 = (try f.server.writeAck(.app, &f.datagram, @intCast(f.datagram.len), 0)).?;
    _ = try f.client.feed(f.datagram[0..ack0], &plaintext, &frames, &stream_events, &f.report, 0);
    try testing.expect(!f.client.ackOwed(.app));

    // Packet 1: non-ack-eliciting (PADDING only). It must be recorded in the
    // received range so packet 2 does not create a gap, yet owe no ACK.
    const quiet: Write = .{ .now = 0, .ack_eliciting = false, .in_flight = false };
    const p1 = try f.client.writeFrames(.app, &[_]u8{0x00}, &f.datagram, quiet);
    const o1 = try f.server.feed(f.datagram[0..p1], &plaintext, &frames, &stream_events, &f.report, 0);
    try testing.expect(!o1.ack_eliciting);
    try testing.expect(!f.server.ackOwed(.app));

    // Packet 2: ack-eliciting. Ranges stay contiguous (range_count == 1).
    const p2 = try f.client.writeFrames(.app, &pings(1), &f.datagram, .data(0));
    _ = try f.server.feed(f.datagram[0..p2], &plaintext, &frames, &stream_events, &f.report, 0);
    try testing.expect(f.server.ackOwed(.app));
    try testing.expectEqual(@as(u8, 1), f.server.app.?.range_count);
    try testing.expectEqual(@as(u64, 0), f.server.app.?.ranges[0].smallest);
    try testing.expectEqual(@as(u64, 2), f.server.app.?.ranges[0].largest);
}

test "RFC 9000 §13.2, writeStreams piggybacks an owed 1-RTT ACK" {
    var f: ResendFixture = .{};
    f.init(16);
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;

    // Server sends an ack-eliciting packet at t=0; client owes an ACK.
    const ping = try f.server.writeFrames(.app, &pings(1), &f.datagram, .data(0));
    _ = try f.client.feed(f.datagram[0..ping], &plaintext, &frames, &stream_events, &f.report, 0);
    try testing.expect(f.client.ackOwed(.app));

    // Client sends stream data at t=1ms: the owed ACK rides in the same packet.
    const entry = try f.client.openStream(0);
    try entry.send.write("hello");
    var packing = f.packing(512);
    packing.now = Recovery.ms(1);
    const sent = (try f.client.writeStreams(packing)) orelse return error.TestUnexpectedResult;
    try testing.expect(!f.client.ackOwed(.app));

    // Server opens the single packet and receives both STREAM data and its ACK.
    _ = try f.server.feed(f.datagram[0..sent.length], &plaintext, &frames, &stream_events, &f.report, Recovery.ms(1));
    try testing.expectEqual(@as(usize, 1), f.report.ackedPackets().len);
    try testing.expectEqual(@as(u64, 0), f.report.ackedPackets()[0].packet_number);
}

test "RFC 9000 §13.2, writeFlowControl bounds piggybacked ACK by output buffer room" {
    var f: ResendFixture = .{};
    f.init(16);
    var plaintext: [1400]u8 = undefined;
    var frames: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;

    // Server sends an ack-eliciting packet so client owes an ACK.
    const ping = try f.server.writeFrames(.app, &pings(1), &f.datagram, .data(0));
    _ = try f.client.feed(f.datagram[0..ping], &plaintext, &frames, &stream_events, &f.report, 0);
    try testing.expect(f.client.ackOwed(.app));

    // Client grants stream credit so MAX_STREAMS is owed (2 bytes encoded).
    try f.client.allowStreams(.bidi, 1);

    // Tight output buffer: holds the 1-RTT framing plus MAX_STREAMS, but not
    // an extra 5-byte ACK. Passing a generous `max_payload` must still succeed
    // without overflowing `out` and leave the ACK owed.
    var control: [4]frame.Frame = undefined;
    const owed = f.client.flowControlOwed(&control, 0);
    var measure: Writer = .init(&f.frame_bytes);
    for (owed) |value| try frame.write(&measure, value);
    const overhead = 1 + f.client.destination_connection_id.len + f.client.packet_number_len + protection.tag_length;
    var tight_out: [64]u8 = undefined;
    const exact = overhead + measure.written().len;
    const sent = (try f.client.writeFlowControl(
        &control,
        &f.frame_bytes,
        tight_out[0..exact],
        512,
        0,
    )) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u32, @intCast(exact)), sent);
    try testing.expect(f.client.ackOwed(.app));
}

test "RFC 9001 §6, 1-RTT key update rotates phases, handles reordered packets, and resists forged flips" {
    try expectKeyUpdate(.aes_128_gcm_sha256);
    try expectKeyUpdate(.aes_256_gcm_sha384);
    try expectKeyUpdate(.chacha20_poly1305_sha256);
}

fn expectKeyUpdate(comptime suite: seam.Suite) !void {
    const dcid = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
    const scid = [_]u8{ 0x55, 0x66, 0x77, 0x88 };
    const len = comptime (suite.protectionSuite() catch unreachable).secretLength();
    const app_client: [len]u8 = @splat(0x31);
    const app_server: [len]u8 = @splat(0x42);

    var client_stub: seam.Stub = .{
        .cipher_suite = suite,
        .app_secrets = .{ .client = &app_client, .server = &app_server },
        .peer_parameters = identityParameters(.server, &dcid, &scid),
    };
    var server_stub: seam.Stub = .{
        .cipher_suite = suite,
        .app_secrets = .{ .client = &app_client, .server = &app_server },
        .confirmed = true,
        .peer_parameters = identityParameters(.client, &dcid, &dcid),
    };
    var client_loss: LossTables = .{};
    var server_loss: LossTables = .{};
    var client_streams: [2]Stream = @splat(Stream.empty);
    var server_streams: [2]Stream = @splat(Stream.empty);
    var client_slots: [2]StreamTable.Slot = undefined;
    var server_slots: [2]StreamTable.Slot = undefined;
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &scid,
        .source_connection_id = &dcid,
        .tls = client_stub.driver(),
        .transport_parameters = identityParameters(.client, &dcid, &dcid),
        .stream_slots = &client_slots,
        .streams = &client_streams,
    });
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .tls = server_stub.driver(),
        .transport_parameters = identityParameters(.server, &dcid, &scid),
        .stream_slots = &server_slots,
        .streams = &server_streams,
    });
    defer client.deinit();
    defer server.deinit();
    try client.installSpaces();
    try server.installSpaces();
    // Confirm the client handshake via HANDSHAKE_DONE (§4.1.2).
    var buf: [256]u8 = undefined;
    var plaintext: [256]u8 = undefined;
    var frames_buf: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;
    var acked: [16]Recovery.SentPacket = undefined;
    var lost: [16]Recovery.SentPacket = undefined;
    var report: Recovery.Events = .init(&acked, &lost);

    // Before client confirmation, an authenticated server key update must fail
    // with KeyUpdate (KEY_UPDATE_ERROR), while a forged flip is AuthenticationFailed.
    {
        var forged: [128]u8 = undefined;
        const flen = try server.writeFrames(.app, &pings(1), &forged, .data(0));
        forged[0] ^= 0x04;
        try testing.expectError(
            error.AuthenticationFailed,
            client.feed(forged[0..flen], &plaintext, &frames_buf, &stream_events, &report, 0),
        );
        try testing.expect(!client.app_keys.key_phase);

        // Build an authenticated phase-1 packet before client confirmation.
        const next_secret = protection.updateSecret(app_server, .v1);
        var next_keys = protection.updateKeys(
            next_secret,
            server.app.?.send_keys.hp,
            server.app.?.send_keys.suite,
            .v1,
        );
        defer next_keys.deinit();
        var premature: [128]u8 = undefined;
        var w: Writer = .init(&premature);
        const pn_off = (try packet.writeShort(&w, .{
            .destination_connection_id = &dcid,
            .packet_number_len = 2,
            .key_phase = true,
        })).packet_number;
        try packet_number.write(&w, 9, 2);
        const plen = try protection.sealPacket(&next_keys, 9, pn_off, 2, &pings(4), &premature);
        try testing.expectError(
            error.KeyUpdate,
            client.feed(premature[0..plen], &plaintext, &frames_buf, &stream_events, &report, 0),
        );
        try testing.expect(!client.app_keys.key_phase);
    }

    // Confirm client handshake.
    const done_len = (try server.writeConfirmation(&buf, @intCast(buf.len), 0)).?;
    _ = try client.feed(buf[0..done_len], &plaintext, &frames_buf, &stream_events, &report, 0);
    try testing.expect(client.handshakeConfirmed());

    // Exchange one phase-0 packet and ACK so both sides have acknowledged sends.
    const c0 = try client.writeFrames(.app, &pings(1), &buf, .data(0));
    _ = try server.feed(buf[0..c0], &plaintext, &frames_buf, &stream_events, &report, 0);
    const s_ack0 = (try server.writeAck(.app, &buf, @intCast(buf.len), 0)).?;
    _ = try client.feed(buf[0..s_ack0], &plaintext, &frames_buf, &stream_events, &report, 0);

    // Hold back one phase-0 server packet to deliver reordered after the update.
    var delayed_phase0: [128]u8 = undefined;
    const delayed_len = try server.writeFrames(.app, &pings(1), &delayed_phase0, .data(0));

    // Server initiates key update (phase 0 -> 1); client rotates both rx and tx.
    try server.initiateKeyUpdate();
    try testing.expect(server.app_keys.key_phase);
    const s1 = try server.writeFrames(.app, &pings(1), &buf, .data(0));
    _ = try client.feed(buf[0..s1], &plaintext, &frames_buf, &stream_events, &report, 0);
    try testing.expect(client.app_keys.key_phase);
    const next_client = protection.updateSecret(app_client, .v1);
    const next_server = protection.updateSecret(app_server, .v1);
    try testing.expectEqualSlices(u8, &next_client, client.app_keys.send_secret[0..len]);
    try testing.expectEqualSlices(u8, &next_server, client.app_keys.receive_secret[0..len]);

    // Delayed phase-0 packet still opens using prev_receive_keys without
    // rolling back client.app_keys.key_phase (§6.5).
    _ = try client.feed(delayed_phase0[0..delayed_len], &plaintext, &frames_buf, &stream_events, &report, 0);
    try testing.expect(client.app_keys.key_phase);

    // Client responds under phase 1; server opens it and clears awaiting_peer_update.
    const c1 = try client.writeFrames(.app, &pings(1), &buf, .data(0));
    _ = try server.feed(buf[0..c1], &plaintext, &frames_buf, &stream_events, &report, 0);
    try testing.expect(!server.app_keys.awaiting_peer_update);

    // Client ACK of server's phase-1 packet lets server initiate phase 1 -> 0.
    const c_ack1 = (try client.writeAck(.app, &buf, @intCast(buf.len), 0)).?;
    _ = try server.feed(buf[0..c_ack1], &plaintext, &frames_buf, &stream_events, &report, 0);
    try testing.expect(server.app_keys.send_acked);

    // Second key update (phase 1 -> 0).
    try server.initiateKeyUpdate();
    try testing.expect(!server.app_keys.key_phase);
    const s2 = try server.writeFrames(.app, &pings(1), &buf, .data(0));
    _ = try client.feed(buf[0..s2], &plaintext, &frames_buf, &stream_events, &report, 0);
    try testing.expect(!client.app_keys.key_phase);

    // Client responds under phase 0.
    const c2 = try client.writeFrames(.app, &pings(1), &buf, .data(0));
    _ = try server.feed(buf[0..c2], &plaintext, &frames_buf, &stream_events, &report, 0);
    try testing.expect(!server.app_keys.awaiting_peer_update);

    // Discarding `.app` zeroes the retained traffic secrets.
    try client.discard(.app);
    try testing.expect(!client.app_keys.has_secrets);
    const cleared: [protection.max_secret_length]u8 = @splat(0);
    try testing.expectEqualSlices(u8, &cleared, &client.app_keys.send_secret);
    try testing.expectEqualSlices(u8, &cleared, &client.app_keys.receive_secret);
}

test "Conn tracks inflight_max_stream_data and sent_stream_overflow across ack, loss, and overflow" {
    var f: ResendFixture = .{};
    f.init(8);

    // Open stream 0 on client, send 40 bytes to server, consume them, and send
    // MAX_STREAM_DATA -> inflight_max_stream_data == 1.
    var stream_events: [4]StreamEvent = undefined;
    var parsed: [8]frame.Frame = undefined;
    var plaintext: [256]u8 = undefined;
    var frame_bytes: [64]u8 = undefined;
    var written: [4]Written = undefined;
    const cli_stream = try f.client.openStream(0);
    try cli_stream.send.write(&@as([40]u8, @splat(0x41)));
    const init_pkt = (try f.client.writeStreams(.{
        .offers = &.{.{ .stream_id = 0, .length = 40 }},
        .frames = &frame_bytes,
        .out = &f.datagram,
        .written = &written,
        .max_payload = 64,
        .now = 0,
    })).?;
    _ = try f.server.feed(f.datagram[0..init_pkt.length], &plaintext, &parsed, &stream_events, &f.report, 0);
    const srv_stream = f.server.stream(0) orelse return error.TestUnexpectedResult;
    var read_buf: [64]u8 = undefined;
    _ = try srv_stream.recv.readInto(&read_buf);

    var owed: [8]frame.Frame = undefined;
    var ctrl: [128]u8 = undefined;
    try testing.expectEqual(@as(u16, 0), f.server.inflight_max_stream_data);
    const fc_len = (try f.server.writeFlowControl(&owed, &ctrl, &f.datagram, @intCast(f.datagram.len), 0)).?;
    try testing.expectEqual(@as(u16, 1), f.server.inflight_max_stream_data);
    // Non-stream flow-control packet did not touch sent_stream_count or overflow.
    try testing.expectEqual(@as(u16, 0), f.server.sent_stream_count);
    try testing.expectEqual(@as(u16, 0), f.server.sent_stream_overflow);

    // Losing that packet decrements inflight_max_stream_data back to 0.
    try loseOldest(&f.server, &f.client, &f.report);
    try testing.expectEqual(@as(u16, 0), f.server.inflight_max_stream_data);

    // Re-send and ACK -> inflight_max_stream_data rises to 1 and returns to 0.
    const fc2_len = (try f.server.writeFlowControl(&owed, &ctrl, &f.datagram, @intCast(f.datagram.len), 1)).?;
    try testing.expectEqual(@as(u16, 1), f.server.inflight_max_stream_data);
    _ = try f.client.feed(f.datagram[0..fc2_len], &plaintext, &parsed, &stream_events, &f.report, 1);
    const ack_len = (try f.client.writeAck(.app, &f.datagram, @intCast(f.datagram.len), 1)).?;
    _ = try f.server.feed(f.datagram[0..ack_len], &plaintext, &parsed, &stream_events, &f.report, 1);
    try testing.expectEqual(@as(u16, 0), f.server.inflight_max_stream_data);
    _ = fc_len;

    // Clear initial client stream record, then exercise sent_stream_overflow by
    // holding packet N in slot N % len while sending packet N + records.len.
    f.client.onPacketLost(init_pkt.number);
    try testing.expectEqual(@as(u16, 0), f.client.sent_stream_count);
    try testing.expectEqual(@as(u16, 0), f.client.sent_stream_overflow);
    const rec_len = f.client.loss.sent_streams.len;
    try cli_stream.send.write("a");
    const first_pkt = (try f.client.writeStreams(.{
        .offers = &.{.{ .stream_id = 0, .length = 1 }},
        .frames = &frame_bytes,
        .out = &f.datagram,
        .written = &written,
        .max_payload = 64,
        .now = 10,
    })).?;
    try testing.expectEqual(@as(u16, 1), f.client.sent_stream_count);
    try testing.expectEqual(@as(u16, 0), f.client.sent_stream_overflow);

    // Advance next_packet_number by rec_len so the next STREAM packet collides
    // on the same preferred slot and spills into an overflow slot.
    f.client.app.?.next_packet_number = first_pkt.number + rec_len;
    try cli_stream.send.write("b");
    const second_pkt = (try f.client.writeStreams(.{
        .offers = &.{.{ .stream_id = 0, .length = 1 }},
        .frames = &frame_bytes,
        .out = &f.datagram,
        .written = &written,
        .max_payload = 64,
        .now = 11,
    })).?;
    try testing.expectEqual(@as(u16, 2), f.client.sent_stream_count);
    try testing.expectEqual(@as(u16, 1), f.client.sent_stream_overflow);
    try testing.expect(f.client.sentRecord(second_pkt.number) != null);

    // Releasing both records returns both counters to zero cleanly.
    f.client.onPacketLost(second_pkt.number);
    try testing.expectEqual(@as(u16, 1), f.client.sent_stream_count);
    try testing.expectEqual(@as(u16, 0), f.client.sent_stream_overflow);
    f.client.onPacketLost(first_pkt.number);
    try testing.expectEqual(@as(u16, 0), f.client.sent_stream_count);
    try testing.expectEqual(@as(u16, 0), f.client.sent_stream_overflow);
}

test "RFC 9000 §13.2.4, acknowledged ACK prunes stale received ACK ranges" {
    var f: ResendFixture = .{};
    f.init(16);
    var plaintext: [256]u8 = undefined;
    var parsed: [8]frame.Frame = undefined;
    var stream_events: [4]StreamEvent = undefined;

    // Server sends packets 0, 1, 2, 3, 4; packets 1 and 3 are lost on the wire.
    var pkts: [5][128]u8 = undefined;
    var lens: [5]u32 = undefined;
    for (0..5) |i| {
        lens[i] = try f.server.writeFrames(.app, &pings(1), &pkts[i], .data(@intCast(i)));
    }
    _ = try f.client.feed(pkts[0][0..lens[0]], &plaintext, &parsed, &stream_events, &f.report, 0);
    _ = try f.client.feed(pkts[2][0..lens[2]], &plaintext, &parsed, &stream_events, &f.report, 2);
    _ = try f.client.feed(pkts[4][0..lens[4]], &plaintext, &parsed, &stream_events, &f.report, 4);
    try testing.expectEqual(@as(u16, 3), f.client.app.?.range_count);

    // Client sends standalone ACK covering [4], [2], [0] (largest=4).
    const c_ack_len = (try f.client.writeAck(.app, &f.datagram, @intCast(f.datagram.len), 5)).?;
    try testing.expectEqual(@as(u8, 1), f.client.sent_ack_len);
    _ = try f.server.feed(f.datagram[0..c_ack_len], &plaintext, &parsed, &stream_events, &f.report, 6);

    // Server sends a packet whose ACK acknowledges the client's ACK packet.
    const s_ack_len = (try f.server.writeAck(.app, &f.datagram, @intCast(f.datagram.len), 7)).?;
    _ = try f.client.feed(f.datagram[0..s_ack_len], &plaintext, &parsed, &stream_events, &f.report, 8);

    // Stale ranges [2] and [0] are pruned, leaving only the newest range [4..5] (range_count == 1).
    try testing.expectEqual(@as(u16, 1), f.client.app.?.range_count);
    try testing.expectEqual(@as(u64, 4), f.client.app.?.ranges[0].smallest);
    try testing.expectEqual(@as(u64, 5), f.client.app.?.ranges[0].largest);
    try testing.expectEqual(@as(u8, 0), f.client.sent_ack_len);

    // A previously-missing reordered packet 1 arriving AFTER pruning MUST still
    // be recorded so the client acknowledges it and the peer can detect spurious loss.
    _ = try f.client.feed(pkts[1][0..lens[1]], &plaintext, &parsed, &stream_events, &f.report, 9);
    try testing.expectEqual(@as(u16, 2), f.client.app.?.range_count);
    try testing.expectEqual(@as(u64, 1), f.client.app.?.ranges[1].smallest);
    try testing.expectEqual(@as(u64, 1), f.client.app.?.ranges[1].largest);

    // If a late packet fills a gap AFTER an ACK is sent (`c_pn_a`) and BEFORE
    // `c_pn_a` is confirmed by the peer, confirming `c_pn_a` MUST NOT prune the
    // newly arrived late packet before a newer ACK (`c_pn_b`) carries it.
    const c_ack_a = (try f.client.writeAck(.app, &f.datagram, @intCast(f.datagram.len), 10)).?;
    _ = try f.server.feed(f.datagram[0..c_ack_a], &plaintext, &parsed, &stream_events, &f.report, 11);
    // Late packet 3 arrives AFTER c_ack_a left (merges [4..5] -> [3..5], touches below leading).
    _ = try f.client.feed(pkts[3][0..lens[3]], &plaintext, &parsed, &stream_events, &f.report, 12);
    // Server confirms c_ack_a -> deferred because last_gap_fill_tx_pn > c_ack_a's pn.
    const s_ack_a = (try f.server.writeAck(.app, &f.datagram, @intCast(f.datagram.len), 13)).?;
    _ = try f.client.feed(f.datagram[0..s_ack_a], &plaintext, &parsed, &stream_events, &f.report, 14);
    try testing.expectEqual(@as(u16, 2), f.client.app.?.range_count);

    // Client now sends c_ack_b (covering packet 3) and server confirms it -> stale [1] prunes cleanly.
    const c_ack_b = (try f.client.writeAck(.app, &f.datagram, @intCast(f.datagram.len), 15)).?;
    _ = try f.server.feed(f.datagram[0..c_ack_b], &plaintext, &parsed, &stream_events, &f.report, 16);
    const s_ack_b = (try f.server.writeAck(.app, &f.datagram, @intCast(f.datagram.len), 17)).?;
    _ = try f.client.feed(f.datagram[0..s_ack_b], &plaintext, &parsed, &stream_events, &f.report, 18);
    try testing.expectEqual(@as(u16, 1), f.client.app.?.range_count);
}

test "Conn.Datagram.next preserves earlier frame events on mid-packet TooManyGaps without committing ACK" {
    var f: ResendFixture = .{};
    f.init(16);

    // Exhaust the server's shared RangePool on stream 0 (8 inline + 1024 pool gaps).
    var big_ring: [8192]u8 = undefined;
    const s0 = (try f.server.streamFor(0)).?;
    s0.recv.buffer = &big_ring;
    s0.recv.limit = big_ring.len;
    s0.recv.window_size = big_ring.len;
    s0.recv.max_window = big_ring.len;
    f.server.receive_window.limit = 64 * 1024;
    const max_gaps: usize = ReceiveStream.pending_capacity + RangePool.capacity;
    var g: usize = 0;
    while (g < max_gaps) : (g += 1) {
        const off: u64 = 2 + @as(u64, g) * 2;
        try testing.expect((try s0.recv.onData(off, "x", false)) == .accepted);
    }
    try testing.expectEqual(@as(u16, 0), f.server.range_pool.free_count);

    // Seal a single 1-RTT packet containing:
    //  1) an in-order STREAM frame on stream 0 at offset 0 (succeeds, emits readable event)
    //  2) an out-of-order STREAM frame on stream 0 past all 1032 gaps (hits TooManyGaps)
    var frame_buf: [128]u8 = undefined;
    var w: Writer = .init(&frame_buf);
    try frame.write(&w, .{ .stream = .{
        .id = 0,
        .offset = 0,
        .data = "o",
        .fin = false,
        .length_present = true,
    } });
    try frame.write(&w, .{ .stream = .{
        .id = 0,
        .offset = 2 + @as(u64, max_gaps) * 2,
        .data = "y",
        .fin = false,
        .length_present = true,
    } });
    const pkt_len = try f.client.writeFrames(.app, w.written(), &f.datagram, .data(1));

    var dg: Datagram = .init(f.datagram[0..pkt_len]);
    var plaintext: [512]u8 = undefined;
    var parsed: [8]frame.Frame = undefined;
    var stream_events: [8]StreamEvent = undefined;
    const opened = (try dg.next(&f.server, &plaintext, &parsed, &stream_events, &f.report, 2)).?;
    try testing.expectEqual(@as(u16, 1), dg.dropped);
    // Packet was NOT committed to ACK ranges (sender will retransmit the dropped frame).
    try testing.expectEqual(@as(u16, 0), f.server.app.?.range_count);
    // Stream 0's readable event from the earlier frame WAS preserved.
    try testing.expectEqual(@as(usize, 1), opened.streams.len);
    try testing.expectEqual(@as(u64, 0), opened.streams[0].stream_id);
    try testing.expect(opened.streams[0].readable);
}
