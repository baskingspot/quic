//! One connection's machine, protocol state, stream slots, and recovery.
//!
//! The socket owns the tasks, mutex, conditions, clock origin, and datagram
//! buffers. This record points at that socket. A pool can later multiply this
//! record without a change to the socket loop.
//!
//! Everything below runs with `socket.mutex` held unless it says otherwise.
//! The receive and the condition waits are the only places a task releases it.
//!
//! A stream's buffers come from the endpoint's pool (`Pool`) and sit in the
//! machine's stream entries (`Conn.Stream.send_buffer`, `recv_buffer`) only
//! while they are needed. The machine hands a new stream the lowest free entry
//! and writes into that entry's buffers at once, a peer's stream included, in
//! the middle of a datagram. So before every datagram and every open, the
//! lowest free entries carry buffers, one per stream the peer may still open
//! (`reserve`), and the peer is never granted a stream there are no buffers
//! for (`replenish`).

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;

const quic = @import("quic");
const Conn = quic.Conn;
const error_code = quic.error_code;
const frame = quic.frame;
const Recovery = quic.Recovery;
const RecoveryDriver = quic.RecoveryDriver;
const stream_id = quic.stream_id;
const StreamTable = quic.StreamTable;
const TransportParameters = quic.TransportParameters;

/// The handle above the core. These tests drive `Stream.write`, because that is
/// what registers on the condition in production; the core alone cannot show
/// the call site they pin.
const Stream = @import("../io.zig").Stream;
const Socket = @import("Socket.zig");

const Core = @This();

/// The width of the connection IDs this endpoint issues. One length for every
/// connection, chosen once, so a datagram's destination ID is a fixed-width
/// key for the socket's table.
pub const id_len = 8;

/// Where a connection is in its life. `listening` is a server that has not
/// met its client, so there is no machine yet; `closed` holds `failure`.
pub const Phase = enum { listening, handshaking, established, closed };

/// Where a server connection is in the endpoint's accept queue.
pub const AcceptState = enum { none, queued, handed };

/// Why a connection ended, which every waiter on it is told.
pub const Failure = error{
    /// The peer sent CONNECTION_CLOSE (§10.2.2), or `Connection.close` ran.
    ConnectionClosed,
    /// §10.1: nothing arrived for the idle timeout, so the connection is
    /// discarded without a word.
    IdleTimeout,
    /// §6.2: the server answered Version Negotiation with a list that does not
    /// hold the version this client offered, so the attempt is abandoned. There
    /// is nothing to send: the connection never existed.
    VersionNegotiation,
} || Conn.Error || Io.net.Socket.ReceiveError;

/// Who holds a stream slot. Exhaustive: a slot is never both pending and held.
pub const Handle = enum {
    /// No application handle: the slot is free, or is a stream nobody owns.
    none,
    /// The peer opened it and `acceptStream` has not handed it out.
    pending,
    /// A `Stream` names it, with the slot's current generation.
    held,
    /// The application closed it; the slot goes back once both halves end.
    released,
};

/// One stream slot's shell state, beside the machine's `Conn.Stream` at the
/// same index.
pub const Slot = struct {
    /// Bumped when a handle is released, so a stale `Stream` names nothing.
    generation: u32,
    /// Read waits on it; the receiver broadcasts it when the stream changes.
    changed: Io.Condition,
    handle: Handle,
    /// A RESET_STREAM the sender owes: `Stream.reset`, `shutdown(.both)`, a
    /// peer's STOP_SENDING, or a lost one.
    owe_reset: bool,
    /// A STOP_SENDING the sender owes: `Stream.stopSending`, `shutdown(.recv)`,
    /// or a lost one.
    owe_stop: bool,
    /// Writers currently parked on `changed` waiting for send-ring room.
    write_waiters: u16,

    /// The slot of a stream nobody holds: what a fresh or reclaimed slot is.
    pub const empty: Slot = .{
        .generation = 0,
        .changed = .init,
        .handle = .none,
        .owe_reset = false,
        .owe_stop = false,
        .write_waiters = 0,
    };
};

/// One frame this shell composed itself in a 1-RTT packet, which it has to send
/// again if the packet is lost (§13.3). Only RESET_STREAM and STOP_SENDING: the
/// machine records and resends the STREAM ranges, HANDSHAKE_DONE, and the flow
/// control frames it writes, ACKs are never retransmitted, and PING and PADDING
/// carry nothing to repair.
pub const Entry = union(enum) {
    reset_stream: u64,
    stop_sending: u64,
};

/// The owed frame one sent 1-RTT packet carried, by packet number. Each goes
/// in a packet of its own, so a record holds one; `entry` null is free.
pub const Record = struct {
    packet_number: u64,
    entry: ?Entry,

    /// No frame to resend: the record is free.
    pub const empty: Record = .{ .packet_number = 0, .entry = null };
};

/// One stream's two buffers, which the pool hands out and takes back together.
pub const Buffers = struct {
    send: []u8,
    recv: []u8,
};

/// Where stream buffers come from: the endpoint's pool, behind the two calls
/// the core makes, both with `mutex` held. `create` is the one place a
/// connection allocates once it runs.
pub const Pool = struct {
    context: *anyopaque,
    create: *const fn (context: *anyopaque) error{OutOfMemory}!Buffers,
    destroy: *const fn (context: *anyopaque, buffers: Buffers) void,
};

/// The caller-owned buffers that belong to one connection.
pub const Storage = struct {
    /// CRYPTO reassembly and replay at each encryption level.
    crypto: Conn.CryptoStorage,
    crypto_sent: Conn.CryptoStorage,
    /// Scratch for the first Initial's two connection IDs.
    connection_ids: []u8,
    adopted_id: []u8,
    /// §17.2.5: where a Retry's token and Source Connection ID are copied, so
    /// they outlive the datagram they arrived in. Empty until a client sets it.
    retry_storage: []u8,
    original_id: []u8,
    own_id: []u8,
    parameter_bytes: []u8,
    /// The machine's stream-table slots, entries, and this shell's slots.
    stream_slots: []StreamTable.Slot,
    /// `attach` sets the entries and shell slots, which have the same length.
    streams: []Conn.Stream,
    slots: []Slot,
    records: []Record,
};

/// §14.1: a datagram carrying an ack-eliciting Initial is at least 1200 bytes.
/// The smallest Initial header this shell writes is 34 bytes with the tag (an
/// empty destination ID and its own 8-byte source ID), so a payload this long
/// always reaches 1200, and the longest header (a 20-byte destination) leaves
/// the packet at 1220.
pub const initial_payload_floor = Conn.min_initial_datagram - 34;

/// §17.2: the longest connection ID, which is what a destination ID may be.
const max_peer_id_len = 20;

/// The most a CRYPTO frame's own fields can take: the type byte, an eight-byte
/// offset, and an eight-byte length, which is a varint's widest form (§16).
const max_crypto_frame_overhead = 1 + 8 + 8;

/// The most a packet's own framing can take before its payload: a long header
/// with a 20-byte destination ID and this endpoint's own source ID, a four-byte
/// Length varint (§16's widest form, so a packet over 16383 bytes is covered
/// too), a four-byte packet number, and the tag. The cap the anti-amplification
/// budget hands the machine leaves this much of the budget for everything that
/// is not payload, so a payload that fits leaves a packet that fits. A client's
/// Initial may carry a token on top of this, and a client is never limited.
const packet_overhead = 1 + 4 + 1 + max_peer_id_len + 1 + id_len + 4 + 4 + quic.protection.tag_length;

/// The shared socket state. The connection does not own this pointer.
socket: *Socket,
/// Where packets go. A server learns it from the first datagram; §9 says a
/// datagram from anywhere else is not followed, because this layer validates no
/// path, so it is dropped.
peer: Io.net.IpAddress,
storage: Storage,
phase: Phase,
/// Meaningful once `phase` is `closed`.
failure: Failure,
/// This connection's destination connection ID as the socket's table keys it,
/// or null while it is not in the table.
route_key: ?u64 = null,
/// The destination ID of the first Initial, for duplicate-Initial routing.
initial_id: []const u8,
/// Incremented on reuse, so an old public handle names no later connection.
generation: u64,
/// Whether `accept` still owes the application this connection or its failure.
accept_state: AcceptState,
/// The machine, built in place by `begin`. The endpoint owns it beside this
/// core, and neither moves after `begin`.
conn: *Conn = undefined,
recovery_spaces: [3]*Recovery.Space,
recovery: RecoveryDriver = undefined,
/// §10.1: when a packet last opened, which restarts the idle timer.
received_at: Conn.Duration,
/// This endpoint's max_idle_timeout, in nanoseconds; zero is none.
idle_timeout: Conn.Duration,
/// §13.2.2: maximum delay before sending a standalone 1-RTT ACK.
max_ack_delay: Conn.Duration,
/// §13.2.2: deadline for the currently deferred 1-RTT ACK, if any.
app_ack_deadline: ?Conn.Duration,
/// Ack-eliciting 1-RTT packets received since the last 1-RTT ACK was sent.
app_ack_eliciting: u8,
/// True when an out-of-order or gap 1-RTT packet requires an immediate ACK.
app_ack_immediate: bool,
/// Highest 1-RTT packet number observed by `onPacket`, to detect gaps/reordering.
app_last_pn: ?u64,
/// Total `owe_reset` + `owe_stop` flags set across `storage.slots`.
owe_control: u16,
/// Total writers currently parked across `storage.slots`.
write_waiters: u16,
/// Slots in `.released` state waiting for both stream halves to terminate.
released_streams: u16,
/// Occupied entries in `storage.records`.
active_records: u16,
/// How many streams this endpoint has opened, per direction.
opened: Conn.StreamLimits,
pool: Pool,
/// How many streams the peer has opened, per direction: each took one entry.
peer_opened: Conn.StreamLimits,
/// §4.6: how many streams the peer may have opened and the application not
/// yet accepted, per direction, which `replenish` keeps it at.
peer_backlog: Conn.StreamLimits,

pub const Options = struct {
    socket: *Socket,
    peer: Io.net.IpAddress,
    conn: *Conn,
    storage: Storage,
    loss: Conn.Loss,
    idle_timeout_ms: u64,
    max_ack_delay_ms: u64,
    pool: Pool,
    /// The stream counts this endpoint advertised, per direction.
    peer_streams: Conn.StreamLimits,
};

/// Build the core in place: `recovery` points at `recovery_spaces`.
pub fn init(self: *Core, options: Options) void {
    const storage = options.storage;
    assert(storage.records.len > 0);
    assert(options.socket.storage.scratch.len >= initial_payload_floor);
    assert(options.socket.storage.datagram_out.len > packet_overhead);
    assert(storage.streams.len == storage.slots.len);
    for (storage.slots) |*slot| slot.* = Slot.empty;
    for (storage.records) |*record| record.* = Record.empty;
    self.* = .{
        .socket = options.socket,
        .peer = options.peer,
        .storage = storage,
        .phase = .listening,
        .failure = error.ConnectionClosed,
        .route_key = null,
        .initial_id = &.{},
        .generation = 0,
        .accept_state = .none,
        .conn = options.conn,
        .recovery_spaces = .{ &options.loss.spaces[0], &options.loss.spaces[1], &options.loss.spaces[2] },
        .recovery = undefined,
        .received_at = 0,
        .idle_timeout = options.idle_timeout_ms *| std.time.ns_per_ms,
        .max_ack_delay = options.max_ack_delay_ms *| std.time.ns_per_ms,
        .app_ack_deadline = null,
        .app_ack_eliciting = 0,
        .app_ack_immediate = false,
        .app_last_pn = null,
        .owe_control = 0,
        .write_waiters = 0,
        .released_streams = 0,
        .active_records = 0,
        .opened = Conn.StreamLimits.empty,
        .pool = options.pool,
        .peer_opened = Conn.StreamLimits.empty,
        .peer_backlog = options.peer_streams,
    };
    self.recovery = .init(options.loss.shared, &self.recovery_spaces);
}

/// Hand the core the machine's stream entries and their shell slots, empty and
/// without buffers. Separate from `init` because the endpoint allocates them,
/// and a core that exists is one `deinit` can tear down whether or not that
/// allocation worked.
pub fn attach(self: *Core, streams: []Conn.Stream, slots: []Slot) void {
    assert(self.phase == .listening);
    assert(streams.len == slots.len);
    for (streams) |*entry| entry.* = Conn.Stream.empty;
    for (slots) |*slot| slot.* = Slot.empty;
    self.storage.streams = streams;
    self.storage.slots = slots;
}

/// Return a closed core to the free pool. Allocated tables stay in place, live
/// stream buffers go back, and every old handle's generation becomes stale.
pub fn reset(self: *Core, loss: Conn.Loss) void {
    assert(self.phase == .closed);
    assert(self.route_key == null);
    for (self.storage.streams) |*entry| {
        if (entry.send_buffer.len > 0) {
            self.pool.destroy(self.pool.context, .{ .send = entry.send_buffer, .recv = entry.recv_buffer });
        }
        entry.* = Conn.Stream.empty;
    }
    for (self.storage.slots) |*slot| {
        slot.generation +%= 1;
        slot.handle = .none;
        slot.owe_reset = false;
        slot.owe_stop = false;
        slot.write_waiters = 0;
    }
    for (self.storage.records) |*record| record.* = Record.empty;
    self.generation +%= 1;
    self.accept_state = .none;
    self.phase = .listening;
    self.initial_id = &.{};
    self.failure = error.ConnectionClosed;
    self.received_at = 0;
    self.app_ack_deadline = null;
    self.app_ack_eliciting = 0;
    self.app_ack_immediate = false;
    self.app_last_pn = null;
    self.owe_control = 0;
    self.write_waiters = 0;
    self.released_streams = 0;
    self.active_records = 0;
    self.opened = Conn.StreamLimits.empty;
    self.peer_opened = Conn.StreamLimits.empty;
    self.recovery_spaces = .{ &loss.spaces[0], &loss.spaces[1], &loss.spaces[2] };
    self.recovery = .init(loss.shared, &self.recovery_spaces);
}

/// Build the machine and walk the datagram that started it. The endpoint owns
/// task startup because one socket drives every core.
pub fn begin(self: *Core, config: Conn.Config, first: ?[]u8) void {
    assert(self.phase == .listening);
    // In place: the machine is first used, and so pinned, after this.
    self.conn.* = .init(config);
    self.initial_id = config.original_destination_connection_id;
    // Before the first datagram: the socket cannot deliver to a connection the
    // table does not name, and `first` is walked just below.
    self.socket.register(self, config.source_connection_id);
    self.phase = .handshaking;
    self.received_at = self.clock();
    // The caller holds the socket mutex, so the sender cannot run meanwhile.
    if (first) |data| self.onDatagram(data);
}

/// Wait until the handshake is done or the connection has failed.
pub fn awaitEstablished(self: *Core, io: Io) (Failure || Io.Cancelable)!void {
    try self.socket.mutex.lock(io);
    defer self.socket.mutex.unlock(io);
    while (self.phase == .handshaking) try self.socket.changed.wait(io, &self.socket.mutex);
    if (self.phase == .closed) return self.failure;
    assert(self.phase == .established);
}

/// Cancel both tasks and return once neither runs. Idempotent.
pub fn stop(self: *Core, io: Io) void {
    self.socket.stop(io);
}

/// Send what the application already wrote, then CONNECTION_CLOSE with an
/// application `code` (§10.2.3). A single-connection endpoint stops its tasks.
/// A pool keeps the other connections' tasks running.
///
/// Cleanup, like a `defer`: a canceled caller still sends the close, so the
/// whole of it runs with cancelation blocked.
///
/// A single-connection endpoint stops its tasks even when the connection has
/// already failed. A `connect` that timed out is closed before its caller sees
/// the error, and the receive task would otherwise sit in the socket forever.
pub fn close(self: *Core, io: Io, code: u64, generation: u64) void {
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    self.socket.mutex.lockUncancelable(io);
    const ours = self.generation == generation;
    const current = ours and self.phase != .listening and self.phase != .closed;
    self.socket.mutex.unlock(io);
    // A single-connection endpoint keeps its old stop-before-close behavior,
    // and the tasks are its one core's whether the connection is open or not.
    // A pool keeps the other connections' tasks running.
    if (ours and self.socket.capacity == 1) self.stop(io);
    if (!current) return;
    self.socket.mutex.lockUncancelable(io);
    defer self.socket.mutex.unlock(io);
    if (self.generation != generation) return;
    if (self.phase == .listening or self.phase == .closed) return;
    // Nothing is a cancelation point while protection is blocked.
    self.flush() catch unreachable;
    if (self.phase == .closed) return;
    self.sendClose(.{ .error_code = code, .application = true, .frame_type = 0, .reason = "" });
    self.end(error.ConnectionClosed);
}

/// The failure, once the connection has one.
pub fn alive(self: *const Core) Failure!void {
    if (self.phase == .closed) return self.failure;
}

/// The machine's stream behind a handle, or `error.StreamClosed` when the
/// handle is stale: its slot was released, and may be someone else's now.
pub fn held(self: *Core, index: u16, generation: u32) error{StreamClosed}!*Conn.Stream {
    const slot = &self.storage.slots[index];
    if (slot.generation != generation) return error.StreamClosed;
    // A release bumps the generation, so a handle that still matches is held.
    assert(slot.handle == .held);
    return &self.conn.streams[index];
}

/// A slot a handle now names, and the generation that names it.
pub const Held = struct {
    index: u16,
    generation: u32,
    /// §2.1: the wire stream id, the number the protocol above QUIC keys by.
    id: u64,
};

fn hold(self: *Core, index: u16) Held {
    const slot = &self.storage.slots[index];
    assert(slot.handle == .none or slot.handle == .pending);
    slot.handle = .held;
    const entry = &self.conn.streams[index];
    const id = if (entry.canSend()) entry.send.id else entry.recv.id;
    return .{ .index = index, .generation = slot.generation, .id = id };
}

/// The next stream the peer opened, lowest ID first, waiting for one. Taking
/// it lets the peer open another (`replenish`).
pub fn acceptStream(self: *Core, io: Io, generation: u64) (Failure || Io.Cancelable)!Held {
    try self.socket.mutex.lock(io);
    defer self.socket.mutex.unlock(io);
    while (true) {
        if (self.generation != generation) return error.ConnectionClosed;
        // A stream that arrived with the close is still the application's.
        if (try self.takePending()) |index| {
            const taken = self.hold(index);
            self.replenish();
            return taken;
        }
        try self.alive();
        try self.socket.changed.wait(io, &self.socket.mutex);
    }
}

/// Open the next stream of `direction`, waiting for the peer's credit (§4.6).
/// A table with no free entry but the ones the peer's credit holds is
/// `error.StreamLimit`: only a handle's close can free one, so waiting would be
/// waiting on the caller. A pool that cannot grow is `error.OutOfMemory`, and
/// the connection goes on as it was.
pub fn openStream(
    self: *Core,
    io: Io,
    direction: stream_id.Direction,
    generation: u64,
) (Failure || Io.Cancelable || error{OutOfMemory})!Held {
    try self.socket.mutex.lock(io);
    defer self.socket.mutex.unlock(io);
    const kind: stream_id.Kind = .{ .initiator = self.initiator(), .direction = direction };
    const count = switch (direction) {
        .bidi => &self.opened.bidi,
        .uni => &self.opened.uni,
    };
    while (true) {
        if (self.generation != generation) return error.ConnectionClosed;
        try self.alive();
        const id = kind.at(count.*) catch return error.StreamLimit;
        const reserved = self.reserve();
        if (self.freeEntries() <= reserved) return error.StreamLimit;
        // One entry past the reserve gets buffers too: the machine takes the
        // lowest, and the rest stay the peer's. A wait below hands it back.
        try self.arm(reserved + 1);
        const entry = self.conn.openStream(id) catch |err| switch (err) {
            error.NoStreamCredit => {
                try self.socket.changed.wait(io, &self.socket.mutex);
                continue;
            },
            else => |e| return e,
        };
        count.* += 1;
        const index = self.indexOf(entry);
        assert(self.storage.slots[index].handle == .none);
        return self.hold(index);
    }
}

/// Give a slot back: the handle goes stale now, and the machine's slot frees
/// once both halves are terminal (`reclaim`), its buffers going back to the
/// pool unless the peer's credit needs them.
pub fn release(self: *Core, index: u16) void {
    const slot = &self.storage.slots[index];
    assert(slot.handle == .held);
    slot.handle = .released;
    self.released_streams += 1;
    slot.generation +%= 1;
    slot.changed.broadcast(self.socket.io);
    self.reclaim(index);
    self.rearm();
    self.replenish();
}

/// §3.5: ask the peer to stop sending with application error `code`, if the
/// receive half is still taking bytes and was not already asked. The first
/// code wins, so `close` after `Stream.stopSending` owes nothing.
pub fn stopReceiving(self: *Core, index: u16, code: u64) void {
    const entry = &self.conn.streams[index];
    if (!entry.canRecv()) return;
    if (entry.recv.onStopSending(code) == null) return;
    self.setOweStop(index);
}

/// §3.1: abandon the send half with RESET_STREAM carrying application error
/// `code`. A half that already ended, or was already reset, owes nothing.
pub fn resetSending(self: *Core, index: u16, code: u64) void {
    const entry = &self.conn.streams[index];
    if (!entry.canSend()) return;
    entry.send.reset(code) catch return;
    self.setOweReset(index);
}

fn setOweReset(self: *Core, index: u16) void {
    const slot = &self.storage.slots[index];
    if (!slot.owe_reset) {
        slot.owe_reset = true;
        self.owe_control += 1;
    }
}

fn setOweStop(self: *Core, index: u16) void {
    const slot = &self.storage.slots[index];
    if (!slot.owe_stop) {
        slot.owe_stop = true;
        self.owe_control += 1;
    }
}

fn clearOweReset(self: *Core, index: u16) void {
    const slot = &self.storage.slots[index];
    if (slot.owe_reset) {
        slot.owe_reset = false;
        self.owe_control -= 1;
    }
}

fn clearOweStop(self: *Core, index: u16) void {
    const slot = &self.storage.slots[index];
    if (slot.owe_stop) {
        slot.owe_stop = false;
        self.owe_control -= 1;
    }
}

/// §3.1: end the send half with a FIN. Idempotent, and a no-op on a half that
/// was reset or never existed.
pub fn finishSending(self: *Core, index: u16) void {
    const entry = &self.conn.streams[index];
    if (!entry.canSend()) return;
    if (entry.send.final_size != null or entry.send.reset_code != null) return;
    entry.send.finish() catch unreachable;
}

// -- The sender ------------------------------------------------------------

/// One pass of the sender: the timers that are due, then everything owed. Null
/// once the connection is closed, and otherwise when to wake next.
///
/// Timers first, because a timer makes work owed: a loss timer marks STREAM
/// ranges, a HANDSHAKE_DONE, and the MAX_* frames owed again (§13.3), and only
/// a flush sends them. The other way round, that work waits for an unrelated
/// wake, and with nothing else in flight there is no probe timer to give one
/// (RFC 9002 A.8): the connection sits until its idle timeout.
pub fn turn(self: *Core) Io.Cancelable!?Io.Timeout {
    const now = self.clock();
    try self.onTimers(now);
    if (self.phase == .closed) return null;
    try self.flushAt(now);
    if (self.phase == .closed) return null;
    return self.nextTimeout();
}

/// Condition wakes deferred until `socket.mutex` is released, so woken
/// application threads acquire the mutex without contending with the receiver.
pub const PendingWakes = struct {
    connection: ?*Core,
    slots: [16]u16,
    slot_len: u8,
    all_slots: bool,
    socket_changed: bool,
    wake_sender: bool,

    pub const empty: PendingWakes = .{
        .connection = null,
        .slots = undefined,
        .slot_len = 0,
        .all_slots = false,
        .socket_changed = false,
        .wake_sender = false,
    };

    pub fn addSlot(self: *PendingWakes, core: *Core, index: u16) void {
        self.connection = core;
        if (self.all_slots) return;
        for (self.slots[0..self.slot_len]) |existing| {
            if (existing == index) return;
        }
        if (self.slot_len < self.slots.len) {
            self.slots[self.slot_len] = index;
            self.slot_len += 1;
        } else {
            self.all_slots = true;
        }
    }

    pub fn flush(self: *const PendingWakes, socket: *Socket) void {
        if (self.connection) |core| {
            if (self.all_slots) {
                for (core.storage.slots) |*slot| slot.changed.broadcast(socket.io);
            } else {
                for (self.slots[0..self.slot_len]) |index| {
                    core.storage.slots[index].changed.broadcast(socket.io);
                }
            }
        }
        if (self.socket_changed) socket.changed.broadcast(socket.io);
        if (self.wake_sender) socket.wake.signal(socket.io);
    }
};

// -- Receiving -------------------------------------------------------------

/// Walk one datagram, every packet in it (§12.2), then settle what changed.
pub fn onDatagram(self: *Core, data: []u8) void {
    self.onDatagramDeferred(data, null);
}

/// Same as `onDatagram`, optionally deferring condition wakes into `wakes` so
/// the caller can issue them after unlocking `socket.mutex`.
pub fn onDatagramDeferred(self: *Core, data: []u8, wakes: ?*PendingWakes) void {
    const now = self.clock();
    // §17.2.5 and §6.2: a Retry and a Version Negotiation packet answer the
    // flight this endpoint sent; they are not packets the connection opens, and
    // the walk below would drop them as unreadable. Only while the attempt is
    // live: afterward they are stale and belong in the bin either way.
    // A client, and only a client: §17.2.5.1 has a server sending Retry and
    // never receiving one, and §6.2's Version Negotiation is the answer to a
    // client's choice of version. A server that intercepted either would tear
    // down its own handshake on a packet any peer can send.
    if (self.phase == .handshaking and self.conn.role == .client) {
        self.onSetupResponse(data, now) catch |err| return self.fail(err);
        if (self.phase == .closed) return;
    }

    const prev_streams = self.conn.stream_table.count();
    var walk: Conn.Datagram = .init(data);
    while (true) {
        const opened = walk.next(
            self.conn,
            self.socket.storage.plaintext,
            self.socket.storage.frames,
            self.socket.storage.stream_events,
            &self.socket.events,
            now,
        ) catch |err| return self.fail(err);
        const packet = opened orelse break;
        self.received_at = now;
        self.onPacket(packet, now, wakes) catch |err| return self.fail(err);
        if (self.phase == .closed) return;
    }
    self.settle(now, prev_streams, wakes);
}

/// The two datagrams that are answers to the attempt rather than packets in it,
/// handled before the walk sees them.
///
/// RFC 9368 §2.1: a Version Negotiation packet is discarded if any packet from
/// the server has been processed, and if it lists the version this client chose.
/// Otherwise `connection_setup` names a version the next attempt could use, and
/// this driver ends the attempt instead of starting one: a `Core` is bound to the
/// version it was built with, and reconnecting is the caller's decision.
///
/// §17.2.5: a Retry rekeys the Initial space and hands the client the token and
/// the name to use from then on. The machine keeps the ClientHello, so the
/// flight goes out again under the new keys without asking the driver for it.
fn onSetupResponse(self: *Core, data: []u8, now: Conn.Duration) Failure!void {
    switch (setupResponse(data) orelse return) {
        .version_negotiation => |*response| switch (try self.conn.onVersionNegotiation(response)) {
            // §6.2: ignored when the server has said something else first, or
            // when the list holds the version this client offered. The machine
            // keeps that state, so it answers rather than a timestamp.
            .ignore => return,
            .abandon => return error.VersionNegotiation,
            // The answer a caller could act on. Nothing in this driver can
            // start a second attempt under it, so it is reported as the end of
            // this one.
            .negotiate => return error.VersionNegotiation,
        },
        .retry => |*retry| {
            const outcome = self.conn.onRetry(retry, data) catch |err| switch (err) {
                // §17.2.5.2: "Clients MUST discard Retry packets that have a
                // Retry Integrity Tag that cannot be validated." An empty token
                // and a Retry too large for this endpoint's buffer are the same
                // kind of packet: thrown away, with the attempt still running.
                error.IntegrityCheckFailed, error.EmptyToken, error.NoSpace => return,
                else => return err,
            };
            switch (outcome) {
                // Not ours, or late. The connection waits.
                .ignored => return,
                .accepted => return self.replayCrypto(.initial, now),
            }
        },
    }
}

/// The datagrams that answer this endpoint's attempt rather than join it:
/// §6.2's Version Negotiation and §17.2.5's Retry. `null` is everything else,
/// which is every packet the connection is meant to open and every packet it is
/// meant to drop for its own reasons.
///
/// Pure, and split out so a test can pin which datagrams get intercepted without
/// standing up a socket. A datagram that does not parse is `null` on purpose:
/// the walk below is where a malformed packet belongs, and it already knows how
/// to say so.
fn setupResponse(data: []const u8) ?SetupResponse {
    const invariant = quic.packet.parseInvariant(data) catch return null;
    if (invariant.version == .negotiation) {
        return .{ .version_negotiation = quic.packet.parseVersionNegotiation(invariant) catch return null };
    }
    // RFC 9369 §3.2: the type bits are the version's, not the protocol's.
    // Version 2 puts Retry at 0b00, where version 1 puts Initial, so reading
    // them as version 1's calls a version 2 Retry an Initial and leaves the
    // walk to fail the attempt on a packet this function exists to intercept.
    const kind = quic.packet.kindFromWire(invariant.version, @intCast((invariant.first >> 4) & 0x03));
    if (kind != .retry) return null;
    return .{ .retry = quic.packet.parseRetry(invariant) catch return null };
}

const SetupResponse = union(enum) {
    version_negotiation: quic.packet.VersionNegotiation,
    retry: quic.packet.Retry,
};

/// Act on one opened packet: what its ACK cleared and lost, the streams it
/// changed, and the frames the machine handed back.
fn onPacket(self: *Core, opened: Conn.Opened, now: Conn.Duration, wakes: ?*PendingWakes) Failure!void {
    if (opened.space == .app) {
        const pn = opened.packet_number;
        const out_of_order = if (self.app_last_pn) |last|
            pn != last + 1
        else
            false;
        if (self.app_last_pn == null or pn > self.app_last_pn.?) {
            self.app_last_pn = pn;
        }
        if (opened.ack_eliciting) {
            self.app_ack_eliciting +|= 1;
            if (out_of_order) self.app_ack_immediate = true;
            if (self.app_ack_deadline == null) {
                self.app_ack_deadline = now +| self.max_ack_delay;
            }
        }
    }
    // The report describes this packet alone; the next `next` clears it.
    try self.onAcked(opened.space, self.socket.events.ackedPackets(), wakes);
    try self.onLost(opened.space, self.socket.events.lostPackets(), now);
    for (opened.streams) |event| self.onStreamEvent(event, wakes);
    for (opened.frames) |value| switch (value) {
        // §10.2.2: the peer closed. The machine is draining and sends nothing.
        .connection_close => return self.fail(error.ConnectionClosed),
        // PING needs only the ACK the sender owes. The rest (NEW_TOKEN,
        // NEW_CONNECTION_ID, PATH_CHALLENGE, and the BLOCKED frames) have no
        // home in this shell yet and are dropped.
        else => {},
    };
}

/// The sent 1-RTT packets an ACK cleared: a reset they carried is acknowledged
/// on its stream (§3.1). The machine already acknowledged the stream bytes, and
/// a handshake space keeps no records. Wake writers because acknowledged bytes
/// also free send-ring storage.
fn onAcked(
    self: *Core,
    id: Conn.SpaceId,
    packets: []const Recovery.SentPacket,
    wakes: ?*PendingWakes,
) Failure!void {
    if (id != .app) return;
    if (self.active_records > 0) {
        for (packets) |packet| {
            const index = self.findRecord(packet.packet_number) orelse continue;
            switch (self.storage.records[index].entry.?) {
                .reset_stream => |id_reset| reset: {
                    const stream = self.conn.stream(id_reset) orelse break :reset;
                    if (!stream.canSend() or stream.send.state != .reset_sent) break :reset;
                    // Reset Sent is the one state the acknowledgment is legal in.
                    stream.send.onResetAcked() catch unreachable;
                },
                .stop_sending => {},
            }
            self.storage.records[index] = Record.empty;
            self.active_records -= 1;
        }
    }
    if (self.write_waiters > 0) {
        for (self.storage.slots, 0..) |*slot, index| {
            if (slot.write_waiters > 0) {
                if (wakes) |pending| {
                    pending.addSlot(self, @intCast(index));
                } else {
                    slot.changed.broadcast(self.socket.io);
                }
            }
        }
    }
}

/// Packets declared lost (§6.1 of RFC 9002): a handshake space replays its
/// CRYPTO bytes, and a 1-RTT packet's owed frame goes out again in a new one.
/// The machine has already marked what it wrote as owed again.
fn onLost(self: *Core, id: Conn.SpaceId, packets: []const Recovery.SentPacket, now: Conn.Duration) Failure!void {
    if (packets.len == 0) return;
    if (id != .app) return self.replayCrypto(id, now);
    for (packets) |packet| try self.resend(packet.packet_number, now);
}

fn onStreamEvent(self: *Core, event: Conn.StreamEvent, wakes: ?*PendingWakes) void {
    const entry = self.conn.stream(event.stream_id) orelse return;
    const index = self.indexOf(entry);
    // §3.5: the machine already reset the send half; the frame is ours to send.
    if (event.reset_owed != null) self.setOweReset(index);
    if (wakes) |pending| {
        pending.addSlot(self, index);
    } else {
        self.storage.slots[index].changed.broadcast(self.socket.io);
    }
}

/// After a datagram: find the streams the peer opened, free the ones that
/// ended, ready the entries for the next datagram, note the handshake, and wake
/// everyone who might care.
fn settle(self: *Core, now: Conn.Duration, prev_streams: usize, wakes: ?*PendingWakes) void {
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
    self.noteEstablished(wakes);
    const wake_sender = if (self.hasImmediateSend(now))
        self.socket.takeSenderWake()
    else if (self.phase != .closed and self.socket.send_sleeping)
        self.socket.takeDeadlineWake(self.nextTimeout())
    else
        false;
    if (wakes) |pending| {
        pending.socket_changed = true;
        if (wake_sender) pending.wake_sender = true;
    } else {
        self.socket.changed.broadcast(self.socket.io);
        if (wake_sender) self.socket.wake.signal(self.socket.io);
    }
}

/// Whether this connection owes a packet that must go out now rather than
/// waiting for a timer or the next application write.
fn hasImmediateSend(self: *Core, now: Conn.Duration) bool {
    if (self.phase != .established) return true;
    if (self.conn.initial != null or self.conn.handshake != null) return true;
    if (self.conn.role == .server and
        (!self.conn.confirmation_sent or self.conn.confirmation == .lost)) return true;
    if (self.owe_control > 0) return true;
    if (self.conn.ackOwed(.app) and self.appAckDue(now)) return true;
    if (self.conn.hasFlowControlOwed()) return true;
    for (self.conn.stream_table.iterator()) |slot| {
        const send = slot.send orelse continue;
        const seg = send.peekSegment(1) orelse continue;
        if (seg.retransmit or seg.data.len == 0 or self.conn.send_window.available() > 0) return true;
    }
    return false;
}

/// Transition from `.handshaking` to `.established` once the handshake is
/// far enough along for the application, notifying waiters on `socket.changed`.
fn noteEstablished(self: *Core, wakes: ?*PendingWakes) void {
    if (self.phase == .handshaking and self.established()) {
        self.phase = .established;
        self.socket.established(self);
        if (wakes) |pending| {
            pending.socket_changed = true;
        } else {
            self.socket.changed.broadcast(self.socket.io);
        }
    }
}

/// Whether the handshake is far enough along for the application.
///
/// A server is done when it is confirmed (§4.1.2 of RFC 9001). A client is
/// confirmed only by HANDSHAKE_DONE, half a round trip later, and needs only
/// the 1-RTT keys and the server's limits to open a stream; its Finished goes
/// out first because the sender drains handshake bytes before stream data.
fn established(self: *Core) bool {
    return switch (self.conn.role) {
        .server => self.conn.handshakeConfirmed(),
        .client => self.conn.app != null and self.conn.peer != null,
    };
}

/// Free a released slot once both halves are terminal (§3.1, §3.2). Bytes the
/// application will never read are drained here, and a peer's reset consumed,
/// because nobody else is left to do it.
fn reclaim(self: *Core, index: u16) void {
    const slot = &self.storage.slots[index];
    if (slot.handle != .released) return;
    const entry = &self.conn.streams[index];
    if (entry.canRecv()) drain(&entry.recv);
    self.conn.closeStream(idOf(entry)) catch return;
    self.resetSlot(index);
}

fn resetSlot(self: *Core, index: u16) void {
    // A writer can still be registered on `changed` until it returns from its
    // wait. Keep the condition alive; only the slot's bookkeeping resets.
    self.clearOweReset(index);
    self.clearOweStop(index);
    if (self.storage.slots[index].handle == .released) {
        self.released_streams -= 1;
    }
    self.storage.slots[index].handle = .none;
}

fn drain(recv: *quic.ReceiveStream) void {
    if (recv.state == .reset_recvd) {
        _ = recv.readReset() catch unreachable;
        return;
    }
    if (recv.state != .data_recvd) return;
    var sink: [256]u8 = undefined;
    while (recv.readable() > 0) _ = recv.readInto(&sink) catch unreachable;
    // An empty read settles a stream whose last byte was already read.
    _ = recv.readInto(sink[0..0]) catch unreachable;
}

/// The lowest-numbered stream waiting for `acceptStream`, now held. A
/// bidirectional one gets its send half here, so the handle can answer.
fn takePending(self: *Core) Failure!?u16 {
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

// -- Stream buffers --------------------------------------------------------

/// §4.6: streams the peer may still open in `direction`: its credit less the
/// streams it has opened. Each one would take a free entry.
fn unspent(self: *const Core, direction: stream_id.Direction) u64 {
    return switch (direction) {
        .bidi => self.conn.streams_allowed.bidi -| self.peer_opened.bidi,
        .uni => self.conn.streams_allowed.uni -| self.peer_opened.uni,
    };
}

/// How many free entries need buffers before the machine sees another
/// datagram: one per stream the peer may open in it.
fn reserve(self: *const Core) usize {
    return @intCast(self.unspent(.bidi) + self.unspent(.uni));
}

fn freeEntries(self: *const Core) usize {
    var count: usize = 0;
    for (self.storage.streams) |*entry| count += @intFromBool(!entry.isOpen());
    return count;
}

/// Peer streams of `direction` that `acceptStream` has not handed out.
fn pendingCount(self: *const Core, direction: stream_id.Direction) u64 {
    var count: u64 = 0;
    for (self.storage.slots, self.storage.streams) |slot, *entry| {
        if (slot.handle != .pending) continue;
        count += @intFromBool(stream_id.direction(idOf(entry)) == direction);
    }
    return count;
}

/// `arm` for the reserve, after the machine opened or freed entries. The
/// buffers it needs are already in free entries: the peer's open used up a
/// reserved entry with its credit, and a freed entry keeps its buffers, which is
/// what backs the credit `Conn.closeStream` returns to the peer. So this only
/// moves and returns buffers, and never allocates; were it ever short, the
/// pool's refusal leaves an entry bare and a peer stream there fails the
/// connection rather than anything here.
fn rearm(self: *Core) void {
    self.arm(self.reserve()) catch |err| switch (err) {
        error.OutOfMemory => return,
    };
}

/// Give buffers to exactly the `count` lowest free entries, the ones the
/// machine hands its next streams (`Conn.freeStream`), and take them from every
/// other free entry. Buffers move between entries first, the pool fills what
/// is still bare, and what is left over goes back to it.
pub fn arm(self: *Core, count: usize) error{OutOfMemory}!void {
    const entries = self.storage.streams;
    // `entries[0..cut]` holds the first `count` free entries.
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
            self.pool.destroy(self.pool.context, buffers);
        }
    }
    while (nextBare(entries[0..cut], hole)) |index| : (hole = index + 1) {
        place(&entries[index], try self.pool.create(self.pool.context));
    }
}

/// The first free entry from `from` on with no buffers.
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
    entry.send_buffer = buffers.send;
    entry.recv_buffer = buffers.recv;
    // §4.1: the window a stream advertises is its ring.
    entry.recv_limit_bytes = buffers.recv.len;
}

fn disarm(entry: *Conn.Stream) Buffers {
    assert(!entry.isOpen());
    const buffers: Buffers = .{ .send = entry.send_buffer, .recv = entry.recv_buffer };
    entry.* = Conn.Stream.empty;
    return buffers;
}

/// §4.6: let the peer open another stream for each one the application took,
/// up to `peer_backlog` waiting or grantable in each direction. The buffers
/// come first and the credit after, so the peer never holds credit for a
/// stream with nowhere to land. Without a free entry, or the memory for one,
/// nothing is granted: the peer waits for credit, which is flow control doing
/// its job, not a failure. Only the application's accepts make a shortfall,
/// so nothing a peer sends makes this allocate.
fn replenish(self: *Core) void {
    assert(self.phase != .listening);
    if (self.phase == .closed) return;
    var granted = false;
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
            granted = true;
        }
    }
    // The sender owes the peer a MAX_STREAMS now.
    if (granted) self.socket.wakeSender();
}

// -- Sending ---------------------------------------------------------------

/// Flush owed packets directly from an application thread holding `socket.mutex`,
/// avoiding a round-trip wakeup through `sendTask`, then update `sendTask`'s
/// timer only if the next deadline moved earlier.
pub fn flushDirect(self: *Core) void {
    if (self.phase == .closed) return;
    self.flushOwed(self.clock()) catch |err| switch (err) {
        error.Canceled => self.socket.io.recancel(),
        else => |e| self.fail(e),
    };
    if (self.phase != .closed and self.socket.send_sleeping) {
        self.socket.wakeForDeadline(self.nextTimeout());
    }
}

/// Send everything owed, failing the connection on anything but cancelation.
fn flush(self: *Core) Io.Cancelable!void {
    return self.flushAt(self.clock());
}

fn flushAt(self: *Core, now: Conn.Duration) Io.Cancelable!void {
    self.flushOwed(now) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => |e| self.fail(e),
    };
}

/// Handshake bytes, HANDSHAKE_DONE, the stream control frames, window
/// updates, stream data, then ACKs.
fn flushOwed(self: *Core, now: Conn.Duration) Failure!void {
    // One cap per packet, asked again every time: what one packet sends shrinks
    // the budget the next may spend, and a loop that kept the first answer
    // would overshoot it once for every packet after.
    if (!self.conn.handshake_done or self.conn.initial != null or self.conn.handshake != null) {
        while (true) {
            const length = (try self.conn.writeHandshake(
                self.socket.storage.scratch,
                self.socket.storage.datagram_out,
                self.payloadCap(),
                now,
            )) orelse break;
            try self.transmit(length);
        }
        // Writing a client's Finished derives its 1-RTT keys inside
        // `writeHandshake`; transition now instead of waiting for a later
        // datagram (such as HANDSHAKE_DONE) to run `settle`.
        self.noteEstablished(null);
    }
    if (self.conn.role == .server and
        (!self.conn.confirmation_sent or self.conn.confirmation == .lost))
    {
        try self.sendConfirmation(now);
    }
    if (self.conn.app != null) {
        try self.sendControl(now);
        try self.sendFlowControl(now);
        try self.sendStreams(now);
    }
    var owed: [3]Conn.SpaceId = undefined;
    for (self.conn.acksOwed(&owed)) |id| {
        if (id == .app and !self.appAckDue(now)) continue;
        const length = (try self.conn.writeAck(
            id,
            self.socket.storage.datagram_out,
            self.payloadCap(),
            now,
        )) orelse continue;
        try self.transmit(length);
    }
    if (!self.conn.ackOwed(.app)) {
        self.app_ack_eliciting = 0;
        self.app_ack_immediate = false;
        self.app_ack_deadline = null;
    }
}

/// §13.2.1 & §13.2.2: send a standalone 1-RTT ACK immediately before handshake
/// confirmation, after two ack-eliciting packets, when a gap or reordering was
/// observed, or once `max_ack_delay` expires. Otherwise let the next outgoing
/// 1-RTT packet piggyback it.
fn appAckDue(self: *const Core, now: Conn.Duration) bool {
    if (!self.conn.handshakeConfirmed()) return true;
    if (self.app_ack_eliciting >= 2) return true;
    if (self.app_ack_immediate) return true;
    if (self.app_ack_deadline) |deadline| {
        if (now >= deadline) return true;
    }
    return self.max_ack_delay == 0;
}

/// A server's HANDSHAKE_DONE. The machine says it is owed again when the
/// packet carrying it is lost (§13.3).
fn sendConfirmation(self: *Core, now: Conn.Duration) Failure!void {
    if (!self.sentHasRoom(.app)) return;
    const length = (try self.conn.writeConfirmation(
        self.socket.storage.datagram_out,
        self.payloadCap(),
        now,
    )) orelse return;
    try self.transmit(length);
}

/// The RESET_STREAM and STOP_SENDING frames owed, one per packet.
fn sendControl(self: *Core, now: Conn.Duration) Failure!void {
    if (self.owe_control == 0) return;
    for (self.storage.slots, self.conn.streams, 0..) |*slot, *entry, index| {
        if (!entry.isOpen()) continue;
        // The flag is cleared only once the frame has left: §8.1 can stop a
        // packet the budget cannot afford, and a frame that never left must stay
        // owed or the peer is never told.
        if (slot.owe_reset) {
            if (!self.appHasRoom()) return;
            if (!try self.sendOwed(.{ .reset_stream = idOf(entry) }, now)) return;
            self.clearOweReset(@intCast(index));
        }
        if (slot.owe_stop) {
            if (!self.appHasRoom()) return;
            if (!try self.sendOwed(.{ .stop_sending = idOf(entry) }, now)) return;
            self.clearOweStop(@intCast(index));
        }
    }
}

/// One owed frame in its own packet, unless the stream moved past needing it.
/// False means the packet it needs is bigger than the budget allows now, so the
/// caller keeps the frame owed.
fn sendOwed(self: *Core, owed: Entry, now: Conn.Duration) Failure!bool {
    var writer: quic.Writer = .init(self.socket.storage.scratch);
    if (!try self.rewrite(&writer, owed)) return true;
    if (writer.written().len > self.payloadCap()) return false;
    try self.sendApp(writer.written(), owed, now);
    return true;
}

/// §4.2: the window updates the application's reads made due, and the ones
/// whose newest copy was lost (§13.3). The machine keeps both.
fn sendFlowControl(self: *Core, now: Conn.Duration) Failure!void {
    if (!self.sentHasRoom(.app)) return;
    const storage = &self.socket.storage;
    const out = storage.datagram_out;
    const length = (try self.conn.writeFlowControl(
        storage.control,
        storage.scratch,
        out,
        self.payloadCap(),
        now,
    )) orelse return;
    try self.transmit(length);
}

/// Every stream with bytes or a FIN to send, lost ranges first, packed by the
/// machine until nothing is left that the peer's credit allows (§4.1, §13.3).
fn sendStreams(self: *Core, now: Conn.Duration) Failure!void {
    const out = self.socket.storage.datagram_out;
    while (self.sentHasRoom(.app)) {
        var count: usize = 0;
        for (self.conn.stream_table.iterator()) |slot| {
            const send = slot.send orelse continue;
            if (send.peekSegment(@intCast(out.len)) == null) continue;
            self.socket.storage.offers[count] = .{ .stream_id = slot.id, .length = @intCast(out.len) };
            count += 1;
        }
        if (count == 0) return;
        const packet = (try self.conn.writeStreams(.{
            .offers = self.socket.storage.offers[0..count],
            .frames = self.socket.storage.scratch,
            .out = out,
            .written = self.socket.storage.written,
            .max_payload = self.payloadCap(),
            .now = now,
        })) orelse return;
        try self.transmit(packet.length);
        if (packet.consumed.taken == count and packet.consumed.partial == 0) return;
    }
}

/// Seal `payload` in a 1-RTT packet, record `entry` against its number, and
/// send it. The caller checked `appHasRoom`.
fn sendApp(self: *Core, payload: []const u8, entry: Entry, now: Conn.Duration) Failure!void {
    const number = self.conn.app.?.next_packet_number;
    const length = try self.conn.writeFrames(.app, payload, self.socket.storage.datagram_out, .data(now));
    self.claimRecord(number, entry);
    try self.transmit(length);
}

/// Put one sealed packet on the wire.
///
/// A socket that refuses a datagram is not retried and not fatal: the packet is
/// already recorded in flight (§6 of RFC 9002), so loss recovery sends what it
/// carried again, and an endpoint that can never send times out idle.
fn transmit(self: *Core, length: u32) Io.Cancelable!void {
    const socket = self.socket;
    const out = socket.storage.datagram_out[0..length];
    socket.socket.send(socket.io, &self.peer, out) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => {},
    };
}

// -- Timers and loss -------------------------------------------------------

/// §10.1's idle timer, then the loss and probe timers of RFC 9002 §6.
fn onTimers(self: *Core, now: Conn.Duration) Io.Cancelable!void {
    if (self.idleDeadline()) |deadline| {
        if (now >= deadline) return self.fail(error.IdleTimeout);
    }
    // §8.1 and §6.2.2.1 of RFC 9002: a server that cannot afford the packet a
    // deadline asks for must not spend the deadline either. Firing it without
    // sending would push the next one out and lose the probe; the idle timer
    // above still runs, so a blocked connection still dies of silence.
    const due = self.recovery.deadline(self.conn.recoveryOptions());
    if (due.kind != .none and !self.recoveryAffordable(due)) return;
    self.pollRecovery(now) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => |e| self.fail(e),
    };
}

fn pollRecovery(self: *Core, now: Conn.Duration) Failure!void {
    const side: Recovery.Side = switch (self.conn.role) {
        .client => .client,
        .server => .server,
    };
    const options = self.conn.recoveryOptions();
    const fired = (try self.recovery.poll(now, options, side, &self.socket.events)) orelse return;
    // `recovery_spaces` is in `SpaceId` order, as `Conn.Loss.spaces` is.
    const id: Conn.SpaceId = @fromBackingInt(@intCast(fired.space));
    switch (fired.kind) {
        .loss => {
            // A timer's losses are the caller's to hand over: the machine saw
            // the ones an acknowledgment declared, not these (§13.3).
            self.conn.onPacketsLost(id, self.socket.events.lostPackets());
            try self.onLost(id, self.socket.events.lostPackets(), now);
        },
        .probe => try self.probe(id, fired.probes, now),
    }
}

/// §6.2.4 of RFC 9002: one or two ack-eliciting packets. In a handshake space
/// the CRYPTO bytes the peer may be missing are the most useful thing to send;
/// otherwise a PING.
fn probe(self: *Core, id: Conn.SpaceId, count: u8, now: Conn.Duration) Failure!void {
    if (id != .app and self.conn.replayCrypto(id).len > 0) return self.replayCrypto(id, now);
    var sent: u8 = 0;
    while (sent < @max(count, 1)) : (sent += 1) {
        if (!self.sentHasRoom(id)) return;
        var writer: quic.Writer = .init(self.socket.storage.scratch);
        try frame.write(&writer, .ping);
        const payload = self.padded(id, &writer, self.payloadCap()) orelse return;
        const out = self.socket.storage.datagram_out;
        const length = try self.conn.writeFrames(id, payload, out, .data(now));
        try self.transmit(length);
    }
}

/// §13.3: re-send a handshake space's CRYPTO bytes at their own offsets, in
/// chunks that fit a datagram. The peer drops what it already has (§19.6).
fn replayCrypto(self: *Core, id: Conn.SpaceId, now: Conn.Duration) Failure!void {
    const bytes = self.conn.replayCrypto(id);
    var offset: usize = 0;
    while (offset < bytes.len) {
        if (!self.sentHasRoom(id)) return;
        // §8.1: the cap shrinks with every packet a replay sends, so it is asked
        // again here rather than scaled once for the whole flight.
        // A null budget is no bound of its own, so the buffers are: the frame is
        // built in the scratch and the packet it becomes is sealed into the
        // datagram, and both have to hold it. Chunking by the cap alone wrote a
        // whole 2 KiB replay into a 1500-byte buffer.
        const cap = self.payloadCap();
        const out = self.socket.storage.datagram_out;
        const packet_room: usize = out.len -| packet_overhead;
        const bound = @min(@as(usize, cap), @min(self.socket.storage.scratch.len, packet_room));
        const room = bound -| max_crypto_frame_overhead;
        if (room == 0) return;
        const chunk = @min(room, bytes.len - offset);
        var writer: quic.Writer = .init(self.socket.storage.scratch);
        try frame.write(&writer, .{ .crypto = .{
            .offset = offset,
            .data = bytes[offset..][0..chunk],
        } });
        const payload = self.padded(id, &writer, cap) orelse return;
        const length = try self.conn.writeFrames(id, payload, out, .data(now));
        try self.transmit(length);
        offset += chunk;
    }
}

/// §14.1: an Initial payload grown with PADDING so its datagram reaches 1200, or
/// null when the packet could not be built within `cap`. A short Initial is
/// one the peer drops, so not sending it is the only honest answer.
fn padded(self: *Core, id: Conn.SpaceId, writer: *const quic.Writer, cap: u32) ?[]const u8 {
    if (writer.pos > cap) return null;
    if (id != .initial or writer.pos >= initial_payload_floor) return writer.written();
    if (cap < initial_payload_floor) return null;
    @memset(self.socket.storage.scratch[writer.pos..initial_payload_floor], 0);
    return self.socket.storage.scratch[0..initial_payload_floor];
}

/// Send a lost 1-RTT packet's owed frame again, in one new packet, under the
/// same record, if it still means something.
fn resend(self: *Core, number: u64, now: Conn.Duration) Failure!void {
    const index = self.findRecord(number) orelse return;
    const entry = self.storage.records[index].entry.?;
    var writer: quic.Writer = .init(self.socket.storage.scratch);
    const needed = try self.rewrite(&writer, entry);
    // The record is this frame's only memory of the packet that carried it, so
    // it is cleared only once the frame is sent again or handed back below.
    self.storage.records[index] = Record.empty;
    self.active_records -= 1;
    if (!needed) return;
    // §8.1: a packet the budget cannot afford is not sent, and the frame goes
    // back to the slot that owed it rather than to a record no flush reads.
    if (writer.written().len > self.payloadCap()) return self.reowe(entry);
    // The lost packet left the sent table and its record is free again.
    assert(self.appHasRoom());
    const fresh = self.conn.app.?.next_packet_number;
    const length = try self.conn.writeFrames(.app, writer.written(), self.socket.storage.datagram_out, .data(now));
    self.storage.records[index] = .{ .packet_number = fresh, .entry = entry };
    self.active_records += 1;
    try self.transmit(length);
}

/// Hand a lost frame back to the slot that owed it, when §8.1's budget could not
/// afford its packet. The slot's flag is where a frame that has not left is
/// remembered, and `sendControl` packs it again on the next flush.
fn reowe(self: *Core, owed: Entry) void {
    const id = switch (owed) {
        .reset_stream => |value| value,
        .stop_sending => |value| value,
    };
    const stream = self.conn.stream(id) orelse return;
    const index = self.indexOf(stream);
    switch (owed) {
        .reset_stream => self.setOweReset(index),
        .stop_sending => self.setOweStop(index),
    }
}

/// Write `entry` again if it still means something, and say whether it did.
fn rewrite(self: *Core, writer: *quic.Writer, entry: Entry) Failure!bool {
    switch (entry) {
        .reset_stream => |id| return writeReset(writer, self.conn.stream(id) orelse return false),
        .stop_sending => |id| return writeStop(writer, self.conn.stream(id) orelse return false),
    }
}

/// §19.4: RESET_STREAM, while the send half is in Reset Sent. The final size is
/// what was sent, which is the credit the stream used (§4.5).
fn writeReset(writer: *quic.Writer, entry: *Conn.Stream) Failure!bool {
    if (!entry.canSend() or entry.send.state != .reset_sent) return false;
    try frame.write(writer, .{ .reset_stream = .{
        .stream_id = entry.send.id,
        .error_code = entry.send.reset_code.?,
        .final_size = entry.send.sent,
    } });
    return true;
}

/// §19.5: STOP_SENDING, while the receive half could still be sent bytes.
fn writeStop(writer: *quic.Writer, entry: *Conn.Stream) Failure!bool {
    if (!entry.canRecv()) return false;
    const code = entry.recv.stop_sending_code orelse return false;
    switch (entry.recv.state) {
        .recv, .size_known => {},
        .data_recvd, .data_read, .reset_recvd, .reset_read => return false,
    }
    try frame.write(writer, .{ .stop_sending = .{ .stream_id = entry.recv.id, .error_code = code } });
    return true;
}

// -- Ending ----------------------------------------------------------------

/// End the connection over `err`, telling the peer why when there is a peer
/// left to tell.
pub fn fail(self: *Core, err: Failure) void {
    if (self.phase == .closed) return;
    switch (err) {
        // §10.2.2, §10.1, and §6.2: a draining connection, an idle one, and a
        // failed attempt all send nothing.
        error.ConnectionClosed, error.IdleTimeout, error.VersionNegotiation => {},
        else => self.sendClose(.{
            .error_code = self.transportCode(err),
            .application = false,
            .frame_type = 0,
            .reason = "",
        }),
    }
    self.end(err);
}

/// Seal and send one CONNECTION_CLOSE, best effort: the connection is over
/// whether or not it leaves.
fn sendClose(self: *Core, args: Conn.Close) void {
    const out = self.socket.storage.datagram_out;
    // §8.1 has no exception for CONNECTION_CLOSE: a packet the budget cannot
    // afford is not sent, and the peer's idle timeout ends the connection
    // instead. A peer that cannot be reached is not made reachable by one more
    // packet.
    const sealed = self.conn.close(
        args,
        self.socket.storage.scratch,
        out,
        self.payloadCap(),
        self.clock(),
    ) catch return;
    const length = sealed orelse return;
    self.socket.socket.send(self.socket.io, &self.peer, out[0..length]) catch |err| switch (err) {
        // Not swallowed: the task's next cancelation point sees it again.
        error.Canceled => self.socket.io.recancel(),
        else => {},
    };
}

/// Record the failure and wake every waiter, so each one returns it.
fn end(self: *Core, err: Failure) void {
    assert(self.phase != .closed);
    self.socket.unregister(self);
    self.failure = err;
    self.phase = .closed;
    self.socket.changed.broadcast(self.socket.io);
    self.socket.wakeSender();
    for (self.storage.slots) |*slot| slot.changed.broadcast(self.socket.io);
    self.socket.closed(self);
}

/// §20.1: the transport error code a failure closes the connection with.
fn transportCode(self: *Core, err: Failure) u64 {
    // The handshake is the one failure whose code only the driver knows: it is
    // CRYPTO_ERROR plus the TLS alert.
    if (err == error.HandshakeFailed) {
        return if (self.conn.tls) |tls| tls.errorCode() else error_code.Transport.internal_error.toInt();
    }
    return error_code.forConnectionError(err).toInt();
}

// -- Bookkeeping -----------------------------------------------------------

/// Nanoseconds since `init`, the clock the machine is handed.
fn clock(self: *const Core) Conn.Duration {
    const elapsed = self.socket.origin.durationTo(Io.Timestamp.now(self.socket.io, .awake));
    return @intCast(@max(elapsed.nanoseconds, 0));
}

/// §10.1: the effective idle timeout is the smaller of the two endpoints'
/// nonzero ones, counted from the last packet that opened.
fn idleDeadline(self: *const Core) ?Conn.Duration {
    var timeout = self.idle_timeout;
    if (self.conn.peer) |peer| {
        if (peer.max_idle_timeout != 0) {
            timeout = if (timeout == 0) peer.max_idle_timeout else @min(timeout, peer.max_idle_timeout);
        }
    }
    if (timeout == 0) return null;
    return self.received_at +| timeout;
}

/// When the sender must wake on its own: the idle timer or the recovery
/// deadline, whichever is first.
fn nextTimeout(self: *Core) Io.Timeout {
    var at = self.idleDeadline();
    const due = self.recovery.deadline(self.conn.recoveryOptions());
    // §6.2.2.1 of RFC 9002: a deadline this connection cannot act on must not
    // wake it either. Without this, `turn` hands the sender an expired timer
    // every pass and it wakes in a tight loop with nothing to send.
    if (due.kind != .none and self.recoveryAffordable(due)) {
        at = if (at) |idle| @min(idle, due.at) else due.at;
    }
    if (self.conn.ackOwed(.app)) {
        if (self.app_ack_deadline) |ack_at| {
            at = if (at) |existing| @min(existing, ack_at) else ack_at;
        }
    }
    const deadline = at orelse return .none;
    return .{ .deadline = .{
        .raw = self.socket.origin.addDuration(.fromNanoseconds(@intCast(deadline))),
        .clock = .awake,
    } };
}

/// §8.1: the payload bytes one more packet may carry. The output buffer bounds
/// it, and while the peer's address is unvalidated so does the three-times
/// budget: a packet's header, packet number, and tag are charged against the
/// same budget, so the cap keeps `packet_overhead` for them. A budget that
/// cannot pay for even that much is zero, which every writer refuses.
///
/// A null budget means §8.1 does not limit this endpoint — a client, or a
/// server whose peer has proved it can receive — and the datagram is still the
/// bound, less the same framing. It is never "no limit at all": a writer that
/// read it that way built a packet larger than the buffer it had, which is a
/// flush that fails with NoSpace and a connection that dies.
fn payloadCap(self: *const Core) u32 {
    return capFor(self.conn.amplificationBudget(), self.socket.storage.datagram_out.len);
}

/// The cap itself, split out so a test can pin both directions without standing
/// up a socket. Null is "§8.1 does not apply", and the answer is the datagram
/// less the packet's own framing — never the widest u32: the framing is charged
/// to the packet whether or not a budget paid for it, and a cap that forgot it
/// let a writer build a payload the seal then refused. A message larger than one
/// datagram is chunked by whoever holds the buffers, not written whole. A budget
/// whose framing cannot fit even an empty payload is zero, which every writer
/// refuses.
fn capFor(budget: ?u64, datagram: usize) u32 {
    const allowed: u64 = budget orelse datagram;
    const room = @min(@as(u64, datagram), allowed);
    if (room <= packet_overhead) return 0;
    return @intCast(room - packet_overhead);
}

/// §8.1: whether a recovery deadline's packet fits the budget. False means the
/// deadline is not armed and not fired, because a probe that cannot leave is
/// worse than a probe deferred: §6.2.2.1 asks a blocked server not to probe.
///
/// A deadline this endpoint may act on is the common case, and an unvalidated
/// server's budget grows with every datagram the peer sends, so waiting is
/// waiting on the peer, not a stall.
fn recoveryAffordable(self: *const Core, due: RecoveryDriver.Deadline) bool {
    const space: Conn.SpaceId = @fromBackingInt(@intCast(due.space));
    return recoveryFits(self.conn.amplificationBudget(), self.socket.storage.datagram_out.len, space);
}

/// Whether a probe in `space` fits `budget`, split out for the test below.
///
/// The minimums are the writers' own, not an estimate: the cap is the one
/// `capFor` hands them, an Initial needs §14.1's payload floor because a shorter
/// packet is dropped, a Handshake probe prefers the CRYPTO replay, whose first
/// frame needs room for its own fields, and a 1-RTT probe is a one-byte PING.
/// A deadline that passed a looser check would be spent on a packet nobody
/// sent, which is a PTO burned.
fn recoveryFits(budget: ?u64, datagram: usize, space: Conn.SpaceId) bool {
    const cap = capFor(budget, datagram);
    return switch (space) {
        .initial => cap >= initial_payload_floor,
        .handshake => cap > max_crypto_frame_overhead,
        .app => cap > 0,
    };
}

/// Room for one more tracked 1-RTT packet carrying an owed frame: a sent-table
/// slot and a free record of this shell's.
fn appHasRoom(self: *Core) bool {
    if (!self.sentHasRoom(.app)) return false;
    return self.active_records < self.storage.records.len;
}

/// Room for one more tracked packet in `id`'s space: keys and a sent-table
/// slot. What the machine writes it records itself, in a table as long.
fn sentHasRoom(self: *Core, id: Conn.SpaceId) bool {
    const space = self.conn.spaceFor(id) catch return false;
    return space.recovery.hasRoom();
}

/// Record `entry` against packet `number`. Every tracked 1-RTT packet holds a
/// sent-table slot, the table and the records are the same length, and
/// `appHasRoom` checked both.
fn claimRecord(self: *Core, number: u64, entry: Entry) void {
    for (self.storage.records) |*slot| {
        if (slot.entry != null) continue;
        slot.* = .{ .packet_number = number, .entry = entry };
        self.active_records += 1;
        return;
    }
    unreachable;
}

fn findRecord(self: *const Core, number: u64) ?usize {
    for (self.storage.records, 0..) |slot, index| {
        if (slot.entry != null and slot.packet_number == number) return index;
    }
    return null;
}

fn indexOf(self: *const Core, entry: *const Conn.Stream) u16 {
    const offset = @intFromPtr(entry) - @intFromPtr(self.conn.streams.ptr);
    const index = offset / @sizeOf(Conn.Stream);
    assert(index < self.conn.streams.len);
    return @intCast(index);
}

fn initiator(self: *const Core) stream_id.Initiator {
    return switch (self.conn.role) {
        .client => .client,
        .server => .server,
    };
}

/// The ID of an open stream, from whichever half it has.
fn idOf(entry: *const Conn.Stream) u64 {
    assert(entry.isOpen());
    return if (entry.canRecv()) entry.recv.id else entry.send.id;
}

// -- Tests -------------------------------------------------------------------

const testing = std.testing;

/// A client core with 1-RTT keys from a stub driver, no tasks, and a socket
/// whose peer is `observer`, beside a server machine with the same keys that
/// the test feeds by hand. Built in place: the machines pin their addresses.
const LossFixture = struct {
    threaded: Io.Threaded = undefined,
    observer: Io.net.Socket = undefined,
    socket: Socket = undefined,
    core: Core = undefined,
    core_conn: Conn = undefined,
    server: Conn = undefined,
    client_stub: quic.handshake.Stub = undefined,
    server_stub: quic.handshake.Stub = undefined,
    client_loss: Recovery = Recovery.init(),
    server_loss: Recovery = Recovery.init(),
    spaces: [2][3]Recovery.Space = undefined,
    sent: [2][3][8]Recovery.SentPacket = undefined,
    sent_streams: [2][8]Conn.SentStreams = @splat(@splat(Conn.SentStreams.empty)),
    acked: [8]Recovery.SentPacket = undefined,
    lost: [8]Recovery.SentPacket = undefined,
    send_buffer: [64]u8 = undefined,
    recv_buffer: [64]u8 = undefined,
    server_send_buffer: [64]u8 = undefined,
    server_recv_buffer: [64]u8 = undefined,
    server_send_buffer_b: [64]u8 = undefined,
    server_recv_buffer_b: [64]u8 = undefined,
    stream_slots: [1]StreamTable.Slot = undefined,
    streams: [1]Conn.Stream = undefined,
    server_stream_slots: [2]StreamTable.Slot = undefined,
    server_streams: [2]Conn.Stream = undefined,
    datagram_in: [1500]u8 = undefined,
    opening_ids: [40]u8 = undefined,
    datagram_out: [1500]u8 = undefined,
    plaintext: [1500]u8 = undefined,
    scratch: [1500]u8 = undefined,
    frames: [16]frame.Frame = undefined,
    stream_events: [1]Conn.StreamEvent = undefined,
    control: [4]frame.Frame = undefined,
    offers: [1]Conn.Offer = undefined,
    written: [Conn.stream_frames_per_packet]Conn.Written = undefined,
    slots: [1]Slot = undefined,
    records: [8]Record = undefined,
    parameter_bytes: [2][64]u8 = undefined,

    // Storage, not constants: `Conn` borrows these for the life of the test, so
    // they have to outlive `init`'s frame. As locals they were read from a dead
    // stack frame that happened not to have been overwritten yet.
    client_id: [1]u8 = undefined,
    server_id: [1]u8 = undefined,
    const secrets: [4][32]u8 = .{ @splat(0x11), @splat(0x22), @splat(0x33), @splat(0x44) };

    fn loss(self: *LossFixture, side: usize, shared: *Recovery) Conn.Loss {
        return .{
            .shared = shared,
            .spaces = &self.spaces[side],
            .sent_initial = &self.sent[side][0],
            .sent_handshake = &self.sent[side][1],
            .sent_app = &self.sent[side][2],
            .sent_streams = &self.sent_streams[side],
        };
    }

    fn socketStorage(self: *LossFixture) Socket.Storage {
        return .{
            .datagram_in = &self.datagram_in,
            .opening_ids = &self.opening_ids,
            .datagram_out = &self.datagram_out,
            .plaintext = &self.plaintext,
            .scratch = &self.scratch,
            .frames = &self.frames,
            .stream_events = &self.stream_events,
            .control = &self.control,
            .offers = &self.offers,
            .written = &self.written,
        };
    }

    fn storage(self: *LossFixture) Storage {
        return .{
            .crypto = Conn.CryptoStorage.empty,
            .crypto_sent = Conn.CryptoStorage.empty,
            .connection_ids = &.{},
            .adopted_id = &.{},
            .retry_storage = &.{},
            .original_id = &.{},
            .own_id = &.{},
            .parameter_bytes = &.{},
            .stream_slots = &.{},
            .streams = &self.streams,
            .slots = &self.slots,
            .records = &self.records,
        };
    }

    /// The fixture's one stream has buffers of its own, so the pool is never
    /// asked for more, and has nothing to take back.
    const no_pool: Pool = .{ .context = undefined, .create = refuse, .destroy = keep };

    fn refuse(_: *anyopaque) error{OutOfMemory}!Buffers {
        return error.OutOfMemory;
    }

    fn keep(_: *anyopaque, _: Buffers) void {}

    fn encode(
        self: *LossFixture,
        index: usize,
        sender: TransportParameters.Role,
        parameters: TransportParameters,
    ) []const u8 {
        var writer: quic.Writer = .init(&self.parameter_bytes[index]);
        TransportParameters.encode(&writer, parameters, sender) catch unreachable;
        return writer.written();
    }

    fn init(self: *LossFixture) !void {
        self.client_id = .{0xc1};
        self.server_id = .{0x5e};
        self.threaded = .init(testing.allocator, .{});
        errdefer self.threaded.deinit();
        const io = self.threaded.io();
        const any: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        self.observer = try any.bind(io, .{ .mode = .dgram });
        errdefer self.observer.close(io);
        const socket = try any.bind(io, .{ .mode = .dgram });
        errdefer socket.close(io);

        // Each stub stands in for TLS: the same secrets on both ends, and the
        // other end's transport parameters. The server grants one stream of
        // each kind, and a 64-byte window on one.
        const client_parameters = self.encode(0, .client, .{
            .initial_source_connection_id = &self.client_id,
            .disable_active_migration = false,
            .grease_quic_bit = false,
        });
        const both: quic.handshake.Secrets = .{ .client = &secrets[0], .server = &secrets[1] };
        const app: quic.handshake.Secrets = .{ .client = &secrets[2], .server = &secrets[3] };
        const server_parameters = self.encode(1, .server, .{
            .original_destination_connection_id = &self.server_id,
            .initial_source_connection_id = &self.server_id,
            // Room for the 64-byte ring and a frame header: the connection
            // window is spent on headers too, so exactly 64 would split the
            // write across two packets.
            .initial_max_data = 256,
            .initial_max_stream_data_bidi_remote = 64,
            .initial_max_stream_data_uni = 64,
            .initial_max_streams_bidi = 1,
            .initial_max_streams_uni = 1,
            .disable_active_migration = false,
            .grease_quic_bit = false,
        });
        self.client_stub = .{ .handshake_secrets = both, .app_secrets = app, .peer_parameters = server_parameters };
        self.server_stub = .{ .handshake_secrets = both, .app_secrets = app, .peer_parameters = client_parameters };

        self.streams = .{Conn.Stream.init(&self.send_buffer, &self.recv_buffer, 0)};
        // The server's window is what the client may send it, so the bytes a
        // test writes from the client land in the server's ring. One stream of
        // each kind needs one entry each.
        self.server_streams = .{
            Conn.Stream.init(&self.server_send_buffer, &self.server_recv_buffer, 64),
            Conn.Stream.init(&self.server_send_buffer_b, &self.server_recv_buffer_b, 64),
        };
        self.socket.init(.{
            .io = io,
            .socket = socket,
            .connections = (&self.core)[0..1],
            .capacity = 1,
            .storage = self.socketStorage(),
            .events = .init(&self.acked, &self.lost),
            .seed = 0x5EED,
            .id_len = 1,
        });
        self.core.init(.{
            .socket = &self.socket,
            .peer = self.observer.address,
            .conn = &self.core_conn,
            .storage = self.storage(),
            .loss = self.loss(0, &self.client_loss),
            .idle_timeout_ms = 0,
            .max_ack_delay_ms = TransportParameters.default_max_ack_delay,
            .pool = no_pool,
            .peer_streams = Conn.StreamLimits.empty,
        });
        var config = Conn.clientConfig(&self.server_id, &self.client_id, self.loss(0, &self.client_loss));
        config.tls = self.client_stub.driver();
        config.transport_parameters = client_parameters;
        config.stream_slots = &self.stream_slots;
        config.streams = &self.streams;
        self.core.conn.* = .init(config);
        try self.core.conn.installSpaces();
        // The fixture builds its machine by hand rather than through `begin`,
        // so it registers the same connection ID by hand too.
        self.socket.register(&self.core, &self.client_id);
        self.core.phase = .established;

        self.server = .init(.{
            .role = .server,
            .loss = self.loss(1, &self.server_loss),
            .original_destination_connection_id = &self.server_id,
            .destination_connection_id = &self.client_id,
            .source_connection_id = &self.server_id,
            .tls = self.server_stub.driver(),
            .stream_slots = &self.server_stream_slots,
            .streams = &self.server_streams,
            .max_streams_bidi = 1,
            .max_streams_uni = 1,
            .receive_limit = 256,
            // The same bytes the client's stub was handed, so the fixture cannot
            // advertise one window and hold another.
            .transport_parameters = server_parameters,
        });
        try self.server.installSpaces();
    }

    fn deinit(self: *LossFixture) void {
        const io = self.threaded.io();
        self.core.socket.close(io);
        self.observer.close(io);
        self.threaded.deinit();
        self.* = undefined;
    }

    /// Send what the core owes, and feed back what the server acknowledges.
    fn exchange(self: *LossFixture, io: Io) !void {
        _ = try self.core.turn();
        var datagram: [1500]u8 = undefined;
        const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } };
        const message = try self.observer.receiveTimeout(io, &datagram, timeout);
        try self.acknowledge(message.data);
    }

    /// Hand the server a datagram, and the core what the server acknowledges.
    fn acknowledge(self: *LossFixture, datagram: []u8) !void {
        var plaintext: [1500]u8 = undefined;
        var frames: [4]frame.Frame = undefined;
        var events: [1]Conn.StreamEvent = undefined;
        var acked: [8]Recovery.SentPacket = undefined;
        var lost: [8]Recovery.SentPacket = undefined;
        var report: Recovery.Events = .init(&acked, &lost);
        _ = try self.server.feed(datagram, &plaintext, &frames, &events, &report, 0);
        var ack: [64]u8 = undefined;
        const length = (try self.server.writeAck(.app, &ack, @intCast(ack.len), 0)).?;
        self.core.onDatagram(ack[0..length]);
    }
};

/// File scope: the fixture holds two machines, which must not move.
var loss_fixture: LossFixture = .{};
var reclaim_fixture: LossFixture = .{};

test "the loss fixture owns the connection IDs its machines borrow" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();

    // `Conn` borrows these for the life of the connection, so they must be
    // storage the fixture owns: both machines' destination and source IDs
    // point at these fields, not at anything with a shorter lifetime.
    try testing.expectEqual(@intFromPtr(&f.server_id[0]), @intFromPtr(f.core.conn.destination_connection_id.ptr));
    try testing.expectEqual(@intFromPtr(&f.client_id[0]), @intFromPtr(f.core.conn.source_connection_id.ptr));
    try testing.expectEqual(@intFromPtr(&f.client_id[0]), @intFromPtr(f.server.destination_connection_id.ptr));
    try testing.expectEqual(@intFromPtr(&f.server_id[0]), @intFromPtr(f.server.source_connection_id.ptr));
}

/// An `Io` that is the real one with one entry changed: a `futexWait` on the one
/// futex a test names is held after it wakes, until the test lets it go. That is
/// the boundary `Io.Condition` crosses between its wake and consuming the
/// signal, and there is no other place to stand on it: the waiter is inside
/// `wait`, with the connection's mutex already let go.
///
/// Every other entry is the real vtable's, handed the real userdata, so nothing
/// but the watched wait changes and the code under test cannot tell this is here.
const GatedIo = struct {
    real: Io = undefined,
    vtable: Io.VTable = undefined,
    /// The futex whose waits are held, or null for none.
    watched: ?*const u32 = null,
    /// Waiters that have entered the watched wait, so a signal can find them.
    parked: std.atomic.Value(u32) = .init(0),
    /// Waiters that woke and are held before consuming their signal.
    held: std.atomic.Value(u32) = .init(0),
    /// The test's hand on the held waiters: releasing bumps it.
    gate: std.atomic.Value(u32) = .init(0),

    /// This fake's vtable over the real userdata: every entry but the watched
    /// wait is the real implementation, and it needs the pointer it was built
    /// with. `self` is the file-scope `gated`, which the override also uses.
    fn io(self: *GatedIo) Io {
        return .{ .userdata = self.real.userdata, .vtable = &self.vtable };
    }

    fn wait(_: ?*anyopaque, ptr: *const u32, expected: u32, timeout: Io.Timeout) Io.Cancelable!void {
        const self = &gated;
        const watched = self.watched orelse return self.real.futexWaitTimeout(u32, ptr, expected, timeout);
        if (ptr != watched) return self.real.futexWaitTimeout(u32, ptr, expected, timeout);
        // A condition registers its waiter before it unlocks and gets here, so
        // a broadcast from this point finds it. That is the order a test needs.
        self.announce(&self.parked);
        try self.real.futexWaitTimeout(u32, ptr, expected, timeout);
        // Woken, and not yet consumed: hold until the test says go. The gate is
        // read before the hold is announced, because the test releases it as
        // soon as it sees the hold: a version read after that would match the
        // release and sleep through it.
        const version = self.gate.load(.acquire);
        self.announce(&self.held);
        while (self.gate.load(.acquire) == version) try self.real.futexWait(u32, &self.gate.raw, version);
    }

    /// Bump `counter` and wake whoever waits for it, which is the test.
    fn announce(self: *GatedIo, counter: *std.atomic.Value(u32)) void {
        _ = counter.fetchAdd(1, .release);
        self.real.futexWake(u32, &counter.raw, 1);
    }

    /// Let every held waiter go.
    fn release(self: *GatedIo) void {
        self.announce(&self.gate);
    }

    /// Put the real vtable in place with the watched wait replaced.
    fn arm(real: Io, watched: *const u32) void {
        gated = .{ .real = real, .watched = watched, .vtable = real.vtable.* };
        gated.vtable.futexWait = wait;
    }
};

/// File scope: where the fake in `GatedIo.arm` lives, so the pointer it hands
/// out outlives the test's stack.
var gated: GatedIo = .{};

/// Wait until `counter` leaves `from`. The gated `Io` wakes on every bump, and a
/// bump between the load and the wait makes the wait return at once.
///
/// Bounded: if the writer never gets there the fixture broke, and a test that
/// hangs is worse than one that fails.
fn awaitCounter(io: Io, counter: *std.atomic.Value(u32), from: u32) !void {
    const deadline = Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromSeconds(5), .clock = .awake });
    while (counter.load(.acquire) == from) {
        try io.futexWaitTimeout(u32, &counter.raw, from, .{ .deadline = deadline });
        if (counter.load(.acquire) == from and deadline.untilNow(io).raw.nanoseconds >= 0) {
            return error.TestUnexpectedResult;
        }
    }
}

/// A writer parked in its stream's condition and held after the wake that frees
/// the ring, on a slot production reclamation has already freed.
const Suspended = struct {
    io: Io,
    writer: Io.Future(Stream.WriteError!usize),
    slot: *Slot,
};

/// Steps 1 to 4: fill the send ring so `Stream.write` parks, let the peer
/// acknowledge the bytes, hold the writer after its wake but before it consumes
/// the signal, then finish the stream, acknowledge that, and release the handle.
fn parkWriter(real: Io, f: *LossFixture) !Suspended {
    // A one-way stream this endpoint opened: the send half is the whole stream,
    // so only its FIN has to be acknowledged before the slot can go back.
    const id = (stream_id.Kind{ .initiator = .client, .direction = .uni }).at(0) catch unreachable;
    const entry = try f.core.conn.openStream(id);
    const index = f.core.indexOf(entry);
    const handle = f.core.hold(index);
    const slot = &f.core.storage.slots[index];
    const stream: Stream = .{
        .core = &f.core,
        .index = index,
        .generation = handle.generation,
        .connection_generation = f.core.generation,
        .id = handle.id,
    };

    // The core's broadcasts go through the same `Io` as the waiter's park, so
    // the wake the test holds is the production one.
    GatedIo.arm(real, &slot.changed.epoch.raw);
    const io = gated.io();
    f.core.socket.io = io;

    // 1. Fill the ring, so the next write has nowhere to put a byte and parks.
    const payload = @as([64]u8, @splat(0x5a));
    try testing.expectEqual(f.send_buffer.len, payload.len);
    try testing.expectEqual(payload.len, try stream.tryWrite(io, &payload));
    var writer = try io.concurrent(Stream.write, .{ stream, io, "x" });
    errdefer _ = writer.cancel(io) catch {};
    try awaitCounter(io, &gated.parked, 0);

    {
        try f.core.socket.mutex.lock(io);
        defer f.core.socket.mutex.unlock(io);

        // 2. Peer progress frees ring space and broadcasts: the writer's wake.
        try f.exchange(io);

        // 3. It woke, and has not consumed the signal yet.
        try awaitCounter(io, &gated.held, 0);

        // 4. FIN, its acknowledgment, then the release. Both halves are over,
        //    so the `reclaim` in `release` is the call that frees the slot.
        f.core.finishSending(index);
        try f.exchange(io);
        f.core.release(index);
        try testing.expectEqual(Handle.none, slot.handle);

        // The bookkeeping reset; the condition a waiter is still registered on
        // did not, because it has a signal left to consume.
        const state = slot.changed.state.load(.monotonic);
        try testing.expectEqual(@as(u16, 1), state.waiters);
        try testing.expectEqual(@as(u16, 1), state.signals);
    }

    return .{ .io = io, .writer = writer, .slot = slot };
}

/// A condition with nothing left registered on it, and no signal stuck in it.
fn expectSettled(slot: *Slot) !void {
    const state = slot.changed.state.load(.monotonic);
    try testing.expectEqual(@as(u16, 0), state.waiters);
    try testing.expectEqual(@as(u16, 0), state.signals);
}

test "RFC 9000 §6.2 and §17.2.5, only a Retry or a Version Negotiation is intercepted" {
    const dcid = [_]u8{ 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98 };
    const scid = [_]u8{ 0x99, 0x9a };

    // §17.2: an ordinary Initial is a packet the walk sees, not an answer.
    var initial: [64]u8 = undefined;
    var writer: quic.Writer = .init(&initial);
    _ = try quic.packet.writeLong(&writer, .{
        .kind = .initial,
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number_len = 1,
        .body_len = 32,
    });
    try testing.expect(setupResponse(writer.written()) == null);

    // §6.2: a Version Negotiation packet, which carries no version and no type.
    var negotiation: [64]u8 = undefined;
    writer = .init(&negotiation);
    try quic.packet.writeVersionNegotiation(&writer, .{
        .destination_connection_id = &scid,
        .source_connection_id = &dcid,
        .versions = &.{.v1},
    });
    try testing.expect(setupResponse(writer.written()).? == .version_negotiation);

    // §17.2.5: a Retry, tagged against the connection ID the client invented.
    var retry: [128]u8 = undefined;
    const length = try quic.connection_setup.Retry.write(&retry, &dcid, .{
        .destination_connection_id = &scid,
        .source_connection_id = &dcid,
        .token = "t",
    });
    try testing.expect(setupResponse(retry[0..length]).? == .retry);

    // RFC 9369 §3.2: version 2 puts Retry at 0b00, where version 1 has Initial.
    // The bits alone name no packet type: the version in the header decides.
    var v2_retry: [128]u8 = undefined;
    const v2_length = try quic.connection_setup.Retry.write(&v2_retry, &dcid, .{
        .version = .v2,
        .destination_connection_id = &scid,
        .source_connection_id = &dcid,
        .token = "t",
    });
    try testing.expect(setupResponse(v2_retry[0..v2_length]).? == .retry);

    // Anything the parser cannot read is the walk's business, not this one's.
    try testing.expect(setupResponse(&.{}) == null);
    try testing.expect(setupResponse(&.{ 0x00, 0x01, 0x02 }) == null);
}

test "RFC 9000 §17.2.5.2, a Retry the client must discard leaves the attempt alone" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();

    f.core.phase = .handshaking;
    var retry_storage: [256]u8 = undefined;
    f.core.conn.retry_storage = &retry_storage;
    const original = f.core.conn.destination_connection_id;
    const original_token = f.core.conn.token;

    // A correctly addressed Retry with one bit of its tag flipped: "Clients MUST
    // discard Retry packets that have a Retry Integrity Tag that cannot be
    // validated." Discarded means the name and token are untouched, and the
    // connection is not closed.
    const retry_scid = [_]u8{ 0x7e, 0x7f };
    var bytes: [256]u8 = undefined;
    const length = try quic.connection_setup.Retry.write(&bytes, original, .{
        .destination_connection_id = f.core.conn.source_connection_id,
        .source_connection_id = &retry_scid,
        .token = "retry-token",
    });
    bytes[length - 1] ^= 0x01;
    f.core.onDatagram(bytes[0..length]);

    try testing.expectEqualSlices(u8, original, f.core.conn.destination_connection_id);
    try testing.expectEqualStrings(original_token, f.core.conn.token);
    try testing.expect(f.core.phase != .closed);
}

test "RFC 9000 §6.2, a Version Negotiation packet with no common version ends the attempt" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();

    f.core.phase = .handshaking;
    var bytes: [64]u8 = undefined;
    var writer: quic.Writer = .init(&bytes);
    try quic.packet.writeVersionNegotiation(&writer, .{
        .destination_connection_id = f.core.conn.source_connection_id,
        .source_connection_id = f.core.conn.destination_connection_id,
        // A version this build has never heard of, and not the one it chose.
        .versions = &.{@fromBackingInt(@intCast(0x0a0a0a0a))},
    });
    f.core.onDatagram(writer.written());

    // §6.2: the client abandons the attempt. Nothing goes on the wire, because
    // the connection never existed.
    try testing.expectEqual(Core.Phase.closed, f.core.phase);
    try testing.expect(f.core.failure == error.VersionNegotiation);
}

test "RFC 9000 §17.2.5, a Retry reaches the client through the endpoint's peek" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();

    // The fixture leaves its machine established; a Retry answers an attempt, so
    // put it back to one and give it the storage the endpoint reserves.
    f.core.phase = .handshaking;
    // The same reservation `Sizing` makes for a client core.
    var retry_storage: [256]u8 = undefined;
    f.core.conn.retry_storage = &retry_storage;

    // §17.2.5.1: the tag covers the connection ID the client invented, which is
    // still the one it is addressing until a Retry arrives.
    const retry_scid = [_]u8{ 0x7a, 0x7b, 0x7c, 0x7d };
    var bytes: [256]u8 = undefined;
    const length = try quic.connection_setup.Retry.write(
        &bytes,
        f.core.conn.destination_connection_id,
        .{
            .destination_connection_id = f.core.conn.source_connection_id,
            .source_connection_id = &retry_scid,
            .token = "retry-token",
        },
    );

    f.core.onDatagram(bytes[0..length]);

    // §17.2.5.3: the attempt continues under the name the server chose and the
    // token it gave. The phase is not the assertion here — the fixture's machine
    // already holds both key spaces, so `settle` promotes it either way.
    try testing.expectEqualSlices(u8, &retry_scid, f.core.conn.destination_connection_id);
    try testing.expectEqualStrings("retry-token", f.core.conn.token);
}

test "RFC 9369 §4.1, a version 2 Retry reaches a version 2 client and replays its ClientHello" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();
    const io = f.threaded.io();

    // The fixture's machine speaks version 1. This attempt is version 2, which
    // is what a client that took `.negotiate` from a Version Negotiation
    // packet builds. The Initial keys are still version 1's until the Retry
    // rekeys them, which is exactly what this test watches happen.
    f.core.phase = .handshaking;
    f.core.conn.version = .v2;

    // A ClientHello for the Retry to make this endpoint send again.
    var sent: [32]u8 = undefined;
    f.core.conn.crypto_sent[0].bytes = &sent;
    var stub: quic.handshake.Stub = .{
        .outbox = &.{.{ .level = .initial, .bytes = "ClientHello" }},
    };
    f.core.conn.tls = stub.driver();
    _ = (try f.core.conn.writeHandshake(&f.scratch, &f.datagram_out, f.datagram_out.len, 0)).?;
    try testing.expectEqualStrings("ClientHello", f.core.conn.replayCrypto(.initial));

    // The Retry names the name the client invented, and its tag is version
    // 2's (§3.3.3), as is the type bit that says Retry (§3.2).
    var retry_storage: [256]u8 = undefined;
    f.core.conn.retry_storage = &retry_storage;
    const retry_scid = [_]u8{ 0x7a, 0x7b, 0x7c, 0x7d };
    var bytes: [256]u8 = undefined;
    const length = try quic.connection_setup.Retry.write(
        &bytes,
        f.core.conn.destination_connection_id,
        .{
            .version = .v2,
            .destination_connection_id = f.core.conn.source_connection_id,
            .source_connection_id = &retry_scid,
            .token = "retry-token",
        },
    );

    // Before `setupResponse` read the type bits by version, this Retry read as
    // an Initial, went to the walk, and failed the attempt on
    // WrongPacketType. It is intercepted now, accepted, and the ClientHello
    // goes out again under the token and the name the Retry chose.
    f.core.onDatagram(bytes[0..length]);
    try testing.expect(f.core.phase != .closed);
    try testing.expectEqualSlices(u8, &retry_scid, f.core.conn.destination_connection_id);
    try testing.expectEqualStrings("retry-token", f.core.conn.token);

    var replayed: [1500]u8 = undefined;
    const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } };
    const message = try f.observer.receiveTimeout(io, &replayed, timeout);
    const long = (try quic.packet.parse(message.data, 0)).long;
    try testing.expectEqual(quic.packet.Version.v2, long.version);
    try testing.expectEqual(quic.packet.Kind.initial, long.kind);
    try testing.expectEqualSlices(u8, &retry_scid, long.destination_connection_id);
    try testing.expectEqualStrings("retry-token", long.token);
}

test "a reclaimed slot's held writer returns StreamClosed" {
    const f = &reclaim_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();

    var suspended = try parkWriter(f.threaded.io(), f);
    const io = suspended.io;
    defer _ = suspended.writer.cancel(io) catch {};

    // 5. Let it go. The handle names a slot that was released, so the write
    //    fails rather than landing in whatever stream holds the slot next.
    gated.release();
    try testing.expectError(error.StreamClosed, suspended.writer.await(io));
    try expectSettled(suspended.slot);
}

test "a reclaimed slot's held writer cancels without underflowing" {
    const f = &reclaim_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();

    var suspended = try parkWriter(f.threaded.io(), f);
    const io = suspended.io;
    defer _ = suspended.writer.cancel(io) catch {};

    // 5. Cancel instead of resuming: deregistering a waiter has to take its own
    //    counts down, not the counts of a condition that was reset under it.
    try testing.expectError(error.Canceled, suspended.writer.cancel(io));
    try expectSettled(suspended.slot);
}

test "RFC 9000 §19.5, a stop-sending code survives close and is sent once" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();
    const io = f.threaded.io();

    const entry = try f.core.conn.openStream(0);
    const index = f.core.indexOf(entry);
    // The application stops with a code, then closes on the way out, both
    // before the sender runs: the handler's `defer stream.close(io)` pattern.
    f.core.stopReceiving(index, 0x10c);
    f.core.finishSending(index);
    f.core.stopReceiving(index, 0);
    _ = try f.core.turn();

    // The STOP_SENDING went out beside the FIN. Feed them in the order the
    // socket has them; the stop is the one that sets the peer's code.
    var datagram: [1500]u8 = undefined;
    const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } };
    const message = try f.observer.receiveTimeout(io, &datagram, timeout);
    try f.acknowledge(message.data);
    var peer = f.server.stream(entry.send.id) orelse return error.TestUnexpectedResult;
    if (peer.send.stop_sending_code == null) {
        const next = try f.observer.receiveTimeout(io, &datagram, timeout);
        try f.acknowledge(next.data);
        peer = f.server.stream(entry.send.id) orelse return error.TestUnexpectedResult;
    }
    try testing.expectEqual(@as(?u64, 0x10c), peer.send.stop_sending_code);

    // A close after the frame went out queues nothing more and keeps the code.
    f.core.stopReceiving(index, 0);
    try testing.expectEqual(false, f.core.storage.slots[index].owe_stop);
    try testing.expectEqual(@as(?u64, 0x10c), f.core.conn.streams[index].recv.stop_sending_code);
}

test "RFC 9002 §6.1.2, a loss timer's STREAM data leaves in the same turn, with nothing else in flight" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();
    const io = f.threaded.io();

    // The stream's bytes leave in packet 0, and the network drops them.
    const entry = try f.core.conn.openStream(0);
    try entry.send.write("lost");
    _ = try f.core.turn();
    var dropped: [1500]u8 = undefined;
    _ = try f.observer.receiveTimeout(io, &dropped, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });

    // Packet 1, a PING, arrives and is acknowledged. Packet 0 is short of the
    // packet threshold, so only the loss timer declares it lost, once the time
    // threshold passes; and then nothing is left in flight to arm a probe.
    var ping: [64]u8 = undefined;
    const length = try f.core.conn.writeFrames(.app, &.{0x01}, &ping, .data(f.core.clock()));
    // §5.2: the first sample *sets* the estimate, so it cannot be seeded. Give
    // the ping a 300 ms round trip on the machine's own clock instead. A
    // loopback round trip is microseconds, which leaves the loss delay at the
    // 1 ms granularity and lets a slow scheduler declare packet 0 lost at the
    // ACK, before the timer this test is about can ever be armed.
    f.core.socket.origin = Io.Timestamp.subDuration(f.core.socket.origin, .fromMilliseconds(300));
    try f.acknowledge(ping[0..length]);
    const due = f.core.recovery.deadline(f.core.conn.recoveryOptions());
    try testing.expectEqual(Recovery.TimerKind.loss, due.kind);

    // Advance the machine's clock to the deadline rather than sleeping to it:
    // the clock reads `origin`, so moving that back moves now forward, and the
    // turn below is the same one every run.
    const ahead: Io.Duration = .fromNanoseconds(@intCast(due.at -| f.core.clock() + 1));
    f.core.socket.origin = Io.Timestamp.subDuration(f.core.socket.origin, ahead);
    try testing.expect(f.core.clock() >= due.at);

    // One turn of the sender fires the timer, and the bytes go again before it
    // parks: not at the next wake, which here would never come. They are no
    // longer owed, and one packet in flight carries them.
    _ = try f.core.turn();
    try testing.expectEqual(@as(usize, 0), entry.send.lost_len);
    var carrying: usize = 0;
    for (&f.sent_streams[0]) |*record| carrying += record.written().len;
    try testing.expectEqual(@as(usize, 1), carrying);
}

test "RFC 9000 §8.1, the cap bounds the wire, not the buffer" {
    // 4096 is the buffer that made attempt 2 send nothing: the budget was 3600,
    // and the gate compared it to the buffer's width.
    const datagram = 4096;
    // A client, or a server whose peer is validated: §8.1 does not apply, and
    // the buffer less its framing is still the bound. A cap of "the widest u32"
    // is what wrote a 2 KiB CRYPTO frame into a 1500-byte scratch and failed the
    // flush; a cap of the whole buffer would leave the framing unpaid for and
    // refuse the seal in turn.
    try testing.expectEqual(@as(u32, datagram - packet_overhead), capFor(null, datagram));
    try testing.expectEqual(@as(u32, 1500 - packet_overhead), capFor(null, 1500));
    // The first budget a 1200-byte ClientHello buys, less the packet's own
    // framing: a payload that fits the cap leaves a packet that fits the budget.
    try testing.expectEqual(@as(u32, 3600 - packet_overhead), capFor(3600, datagram));
    // The same budget in a smaller buffer: the buffer still bounds one packet.
    try testing.expectEqual(@as(u32, 1500 - packet_overhead), capFor(3600, 1500));
    // A budget the framing cannot fit is no payload at all, not a negative one.
    try testing.expectEqual(@as(u32, 0), capFor(packet_overhead, datagram));
    try testing.expectEqual(@as(u32, 0), capFor(0, datagram));

    // §6.2.2.1 of RFC 9002: a deadline is armed only when its packet fits, and
    // the minimums are the writers': §14.1's payload floor for an Initial, and a
    // CRYPTO frame's own fields for the spaces that replay before they ping.
    try testing.expect(recoveryFits(null, datagram, .initial));
    try testing.expect(recoveryFits(initial_payload_floor + packet_overhead, datagram, .initial));
    try testing.expect(!recoveryFits(initial_payload_floor + packet_overhead - 1, datagram, .initial));
    const handshake_first = packet_overhead + max_crypto_frame_overhead + 1;
    try testing.expect(recoveryFits(handshake_first, datagram, .handshake));
    try testing.expect(!recoveryFits(handshake_first - 1, datagram, .handshake));
    // A 1-RTT probe is a PING: one payload byte is all it needs.
    try testing.expect(recoveryFits(packet_overhead + 1, datagram, .app));
    try testing.expect(!recoveryFits(packet_overhead, datagram, .app));
}

test "RFC 9000 §8.1, a budget under the Initial floor's cost spends no probe" {
    // recoveryFits called an Initial affordable at §14.1's 1200 bytes, but the
    // floor is a payload plus the packet's own framing, and 1200 buys a payload
    // under it: the probe found nothing to send, returned, and the deadline had
    // already moved, so the PTO was spent on no packet at all. That window is
    // 1200 through 1224 here.
    const datagram = 1500;
    const first_affordable = initial_payload_floor + packet_overhead;
    var budget: u64 = Conn.min_initial_datagram;
    while (budget < first_affordable) : (budget += 1) {
        try testing.expect(!recoveryFits(budget, datagram, .initial));
        // ...and the writer says the same thing the gate does: the cap this
        // budget buys is under the floor padded() needs.
        try testing.expect(capFor(budget, datagram) < initial_payload_floor);
    }
    // The first budget that pays for the floor is where a probe may go.
    try testing.expectEqual(@as(u32, initial_payload_floor), capFor(first_affordable, datagram));
    try testing.expect(recoveryFits(first_affordable, datagram, .initial));
}

test "RFC 9000 §13.3, a replay larger than a datagram leaves in packets that fit" {
    // A client has no §8.1 budget, so the cap said "no limit" and replayCrypto
    // took the whole flight as one frame: 2 KiB into a 1500-byte scratch is
    // error.NoSpace, and the flush turns that into a dead connection. The chunk
    // is the buffers' size, and the cap is the datagram's less its framing.
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();

    var flight: [2000]u8 = undefined;
    for (&flight, 0..) |*byte, index| byte.* = @intCast(index % 251);
    const id = Conn.SpaceId.handshake;
    f.core.conn.crypto_sent[@backingInt(id)] = .{
        .bytes = &flight,
        .len = flight.len,
        .sent = flight.len,
    };
    // §8.1 does not limit a client, and the datagram less its framing still does.
    try testing.expectEqual(
        @as(u32, @intCast(f.datagram_out.len - packet_overhead)),
        f.core.payloadCap(),
    );

    try f.core.replayCrypto(id, 0);

    const keys = f.core.conn.handshake.?.send_keys;
    const io = f.threaded.io();
    var datagram: [1500]u8 = undefined;
    var plaintext: [1500]u8 = undefined;
    const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } };
    var received: usize = 0;
    var packets: usize = 0;
    while (received < flight.len) {
        const message = try f.observer.receiveTimeout(io, &datagram, timeout);
        packets += 1;
        // Every packet fits the datagram the socket had, and carries the next
        // bytes of the flight at their own offset.
        try testing.expect(message.data.len <= f.datagram_out.len);
        const long = try quic.packet.parseLong(message.data);
        const opened = try quic.protection.openPacket(&keys, message.data, long.body_offset, null, &plaintext);
        try testing.expectEqual(@as(u8, 0x06), opened.payload[0]);
        var cursor: quic.Cursor = .init(opened.payload[1..]);
        const at = try quic.varint.decode(&cursor);
        const count = try quic.varint.decode(&cursor);
        try testing.expectEqual(@as(u64, received), at);
        try testing.expectEqualSlices(
            u8,
            flight[received..][0..@intCast(count)],
            opened.payload[1 + cursor.pos ..][0..@intCast(count)],
        );
        received += @intCast(count);
    }
    // The whole flight, in more than one packet.
    try testing.expectEqual(@as(usize, flight.len), received);
    try testing.expect(packets > 1);
}

test "RFC 9000 §13.2.2, a confirmed 1-RTT connection defers a standalone ACK until a second packet or max_ack_delay" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();

    // Mark the handshake confirmed so delayed ACK applies to 1-RTT.
    f.core.conn.handshake_done = true;

    // One in-order ack-eliciting 1-RTT packet from the peer: owed, but deferred.
    var p0: [64]u8 = undefined;
    const len0 = try f.server.writeFrames(.app, &.{0x01}, &p0, .data(0));
    f.core.onDatagram(p0[0..len0]);
    try testing.expect(f.core.conn.ackOwed(.app));
    try testing.expect(!f.core.appAckDue(f.core.clock()));
    _ = try f.core.turn();
    try testing.expect(f.core.conn.ackOwed(.app));

    // A second ack-eliciting packet makes the ACK immediately due.
    var p1: [64]u8 = undefined;
    const len1 = try f.server.writeFrames(.app, &.{0x01}, &p1, .data(0));
    f.core.onDatagram(p1[0..len1]);
    try testing.expect(f.core.appAckDue(f.core.clock()));
    _ = try f.core.turn();
    try testing.expect(!f.core.conn.ackOwed(.app));

    // A single packet followed by max_ack_delay elapsing also sends the ACK.
    var p2: [64]u8 = undefined;
    const len2 = try f.server.writeFrames(.app, &.{0x01}, &p2, .data(0));
    f.core.onDatagram(p2[0..len2]);
    try testing.expect(f.core.conn.ackOwed(.app));
    try testing.expect(!f.core.appAckDue(f.core.clock()));
    f.core.socket.origin = Io.Timestamp.subDuration(
        f.core.socket.origin,
        .fromMilliseconds(TransportParameters.default_max_ack_delay + 1),
    );
    try testing.expect(f.core.appAckDue(f.core.clock()));
    _ = try f.core.turn();
    try testing.expect(!f.core.conn.ackOwed(.app));
}

test "RFC 9001 §4.1.1, a client establishes after sending Finished without waiting for HANDSHAKE_DONE" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();

    // Put the client core back into the pre-Finished state: peer transport
    // parameters are adopted, Handshake keys are present, and the TLS driver
    // holds a queued Finished message plus 1-RTT secrets, while `conn.app` is
    // still uninstalled.
    f.core.phase = .handshaking;
    f.core.conn.app = null;
    f.core.conn.spaces_installed.app = false;
    f.core.conn.handshake_done = false;
    var sent_handshake: [64]u8 = undefined;
    f.core.conn.crypto_sent[@backingInt(Conn.SpaceId.handshake)] = .{
        .bytes = &sent_handshake,
        .len = 0,
        .sent = 0,
    };
    const finished = "client finished";
    f.client_stub.outbox = &.{.{ .level = .handshake, .bytes = finished }};
    f.client_stub.outbox_at = 0;

    // `turn` drives `flushOwed` -> `writeHandshake`, which installs `conn.app`
    // and sends Finished. The client must transition to `.established` right
    // away, with no trailing datagram or HANDSHAKE_DONE required.
    _ = try f.core.turn();
    try testing.expect(f.core.conn.app != null);
    try testing.expectEqual(Phase.established, f.core.phase);
}
