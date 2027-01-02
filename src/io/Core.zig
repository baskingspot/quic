//! One connection's `std.Io` shell around `quic.Driver`.
//!
//! `quic.Driver` owns the protocol state, recovery timers, stream bookkeeping,
//! delayed-ACK policy, and one-packet-per-call transmit polling. This module
//! binds a `Driver` to a shared `Socket` (mutex, condition variables, UDP send,
//! and monotonic clock) so `io.Endpoint` can multiplex connections on `std.Io`.
//!
//! Everything below runs with `socket.mutex` held unless it says otherwise.
//! The receive and the condition waits are the only places a task releases it.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const testing = std.testing;
const builtin = @import("builtin");

const quic = @import("quic");
const Conn = quic.Conn;
const Driver = quic.Driver;
const frame = quic.frame;
const Recovery = quic.Recovery;
const stream_id = quic.stream_id;
const StreamTable = quic.StreamTable;
const TransportParameters = quic.TransportParameters;

/// The handle above the core. These tests drive `Stream.write`, because that is
/// what registers on the condition in production; the core alone cannot show
/// the call site they pin.
const Stream = @import("../io.zig").Stream;
const Socket = @import("Socket.zig");

pub const Buffers = Driver.Buffers;
pub const Entry = Driver.Entry;
pub const Handle = Driver.Handle;
pub const Held = Driver.Held;
pub const id_len = Driver.id_len;
pub const initial_payload_floor = Driver.initial_payload_floor;
pub const Pool = Driver.Pool;
pub const Record = Driver.Record;

const Core = @This();

/// Where a connection is in its life. `listening` is a server that has not
/// met its client, so there is no machine yet; `closed` holds `failure`.
pub const Phase = enum { listening, handshaking, established, closed };

/// Where a server connection is in the endpoint's accept queue.
pub const AcceptState = enum { none, queued, handed };

/// Why a connection ended, which every waiter on it is told.
pub const Failure = Driver.Failure || Io.net.Socket.ReceiveError;

/// One stream slot's `std.Io` synchronization state, beside `Driver.Slot` and
/// `Conn.Stream` at the same index.
pub const Slot = struct {
    /// Read and write waits park on this condition; the receiver broadcasts it
    /// when the stream changes.
    changed: Io.Condition,
    /// Writers currently parked on `changed` waiting for send-ring room.
    write_waiters: u16,

    pub const empty: Slot = .{
        .changed = .init,
        .write_waiters = 0,
    };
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
    /// The machine's stream-table slots, entries, driver slots, and io slots.
    stream_slots: []StreamTable.Slot,
    /// `attach` sets the entries and both slot arrays, which have the same length.
    streams: []Conn.Stream,
    slots: []Slot,
    driver_slots: []Driver.Slot,
    records: []Record,
};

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
/// Additional local connection IDs issued via `NEW_CONNECTION_ID` registered
/// in `socket.routes` for each `driver.local_cids` slot.
alias_keys: [Driver.max_local_cids]?u64,
/// Last `driver.local_cids_gen` synchronized into `socket.routes`.
synced_cid_gen: u32,
/// The destination ID of the first Initial, for duplicate-Initial routing.
initial_id: []const u8,
/// Incremented on reuse, so an old public handle names no later connection.
generation: u64,
/// Whether `accept` still owes the application this connection or its failure.
accept_state: AcceptState,
/// The machine, built in place by `begin`. The endpoint owns it beside this
/// core, and neither moves after `begin`.
conn: *Conn = undefined,
/// The runtime-neutral protocol driver backing this core.
driver: Driver = undefined,
/// Handshake, stream acceptance and stream credit waits share this condition.
/// It survives `reset` so a waiter from the old generation can still return.
changed: Io.Condition,
/// Total writers currently parked across `storage.slots`.
write_waiters: u16,

// ast-grep-ignore: public-struct-field-default -- options bag: callers override individual knobs
pub const Options = struct {
    socket: *Socket,
    peer: Io.net.IpAddress,
    conn: *Conn,
    storage: Storage,
    loss: Conn.Loss,
    idle_timeout_ms: u64,
    max_ack_delay_ms: u64,
    keep_alive_ms: u64 = 0,
    ack_eliciting_threshold: u8 = 2,
    enable_pmtud: bool = false,
    pool: Pool,
    /// The stream counts this endpoint advertised, per direction.
    peer_streams: Conn.StreamLimits,
    /// The generation this core starts with. A re-prepared endpoint passes the
    /// previous generation plus one, so old handles go stale.
    generation: u64 = 0,
};

/// Build the core in place: `driver` pins pointers into itself.
pub fn init(self: *Core, options: Options) void {
    const storage = options.storage;
    assert(storage.records.len > 0);
    assert(options.socket.storage.scratch.len >= initial_payload_floor);
    assert(options.socket.storage.datagram_out.len > packet_overhead);
    assert(storage.streams.len == storage.slots.len);
    assert(storage.streams.len == storage.driver_slots.len);
    for (storage.slots) |*slot| slot.* = Slot.empty;
    self.* = .{
        .socket = options.socket,
        .peer = options.peer,
        .storage = storage,
        .phase = .listening,
        .failure = error.ConnectionClosed,
        .route_key = null,
        .alias_keys = @splat(null),
        .synced_cid_gen = 0,
        .initial_id = &.{},
        .generation = options.generation,
        .accept_state = .none,
        .conn = options.conn,
        .driver = undefined,
        .changed = .init,
        .write_waiters = 0,
    };
    self.driver.init(.{
        .peer = addressFromIp(options.peer),
        .conn = options.conn,
        .storage = .{
            .streams = storage.streams,
            .stream_slots = storage.stream_slots,
            .slots = storage.driver_slots,
            .records = storage.records,
            .max_datagram = @intCast(options.socket.storage.datagram_out.len),
        },
        .loss = options.loss,
        .idle_timeout_ms = options.idle_timeout_ms,
        .max_ack_delay_ms = options.max_ack_delay_ms,
        .keep_alive_ms = options.keep_alive_ms,
        .ack_eliciting_threshold = options.ack_eliciting_threshold,
        .enable_pmtud = options.enable_pmtud,
        .pool = options.pool,
        .peer_streams = options.peer_streams,
    });
}

/// Hand the core the machine's stream entries and both slot arrays.
pub fn attach(
    self: *Core,
    streams: []Conn.Stream,
    slots: []Slot,
    driver_slots: []Driver.Slot,
) void {
    assert(self.phase == .listening);
    assert(streams.len == slots.len);
    assert(streams.len == driver_slots.len);
    for (slots) |*slot| slot.* = Slot.empty;
    self.storage.streams = streams;
    self.storage.slots = slots;
    self.storage.driver_slots = driver_slots;
    self.driver.attach(streams, driver_slots);
}

/// Return a closed core to the free pool. Allocated tables stay in place, live
/// stream buffers go back, and every old handle's generation becomes stale.
pub fn reset(self: *Core, loss: Conn.Loss) void {
    assert(self.phase == .closed);
    assert(self.route_key == null);
    if (self.driver.phase != .closed) {
        self.driver.phase = .closed;
    }
    self.driver.reset(loss);
    for (self.storage.slots) |*slot| slot.write_waiters = 0;
    self.generation +%= 1;
    self.alias_keys = @splat(null);
    self.synced_cid_gen = 0;
    self.accept_state = .none;
    self.phase = .listening;
    self.initial_id = &.{};
    self.failure = error.ConnectionClosed;
    self.write_waiters = 0;
}

/// Build the machine and walk the datagram that started it.
pub fn begin(self: *Core, config: Conn.Config, first: ?[]u8) void {
    assert(self.phase == .listening);
    self.driver.peer = addressFromIp(self.peer);
    self.initial_id = config.original_destination_connection_id;
    // Register before `driver.begin` walks `first`, matching the socket routing contract.
    self.socket.register(self, config.source_connection_id);
    self.phase = .handshaking;
    var sc = self.driverScratch();
    const now = self.clock();
    self.driver.begin(config, now, &sc, first);
    if (first != null) self.afterFeed(now, null);
}

/// Wait until the handshake is done or the connection has failed.
pub fn awaitEstablished(self: *Core, io: Io) (Failure || Io.Cancelable)!void {
    try self.socket.mutex.lock(io);
    defer self.socket.mutex.unlock(io);
    while (self.phase == .handshaking) try self.changed.wait(io, &self.socket.mutex);
    if (self.phase == .closed) return self.failure;
    assert(self.phase == .established);
}

/// Cancel both tasks and return once neither runs. Idempotent.
pub fn stop(self: *Core, io: Io) void {
    self.socket.stop(io);
}

/// Send what the application already wrote, then CONNECTION_CLOSE with an
/// application `code` (§10.2.3).
pub fn close(self: *Core, io: Io, code: u64, generation: u64) void {
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    self.socket.mutex.lockUncancelable(io);
    const ours = self.generation == generation;
    const current = ours and self.phase != .listening and self.phase != .closed;
    self.socket.mutex.unlock(io);
    if (ours and self.socket.capacity == 1) self.stop(io);
    if (!current) return;
    self.socket.mutex.lockUncancelable(io);
    defer self.socket.mutex.unlock(io);
    if (self.generation != generation) return;
    if (self.phase == .listening or self.phase == .closed) return;
    const now = self.clock();
    _ = self.flushAt(now) catch unreachable;
    if (self.phase == .closed) return;
    self.driver.close(code);
    self.flushPendingClose(now);
    self.end(error.ConnectionClosed);
}

/// The failure, once the connection has one.
pub fn alive(self: *const Core) Failure!void {
    if (self.phase == .closed) return self.failure;
}

/// The machine's stream behind a handle, or `error.StreamClosed` when stale.
pub fn held(self: *Core, index: u16, generation: u32) error{StreamClosed}!*Conn.Stream {
    return self.driver.heldStream(.{ .index = index, .generation = generation, .id = 0 });
}

/// The next stream the peer opened, lowest ID first, waiting for one.
pub fn acceptStream(self: *Core, io: Io, generation: u64) (Failure || Io.Cancelable)!Held {
    try self.socket.mutex.lock(io);
    defer self.socket.mutex.unlock(io);
    while (true) {
        if (self.generation != generation) return error.ConnectionClosed;
        self.syncDriverPhase();
        const taken = self.driver.acceptStream() catch |err| return @as(Failure, err);
        if (taken) |h| {
            if (self.conn.hasFlowControlOwed()) self.socket.wakeSender();
            return h;
        }
        try self.alive();
        try self.changed.wait(io, &self.socket.mutex);
    }
}

/// Open the next stream of `direction`, waiting for peer credit (§4.6).
pub fn openStream(
    self: *Core,
    io: Io,
    direction: stream_id.Direction,
    generation: u64,
) (Failure || Io.Cancelable || error{OutOfMemory})!Held {
    try self.socket.mutex.lock(io);
    defer self.socket.mutex.unlock(io);
    while (true) {
        if (self.generation != generation) return error.ConnectionClosed;
        try self.alive();
        self.syncDriverPhase();
        return self.driver.tryOpenStream(direction) catch |err| switch (err) {
            error.NotEstablished, error.NoStreamCredit => {
                try self.changed.wait(io, &self.socket.mutex);
                continue;
            },
            error.OutOfMemory => return error.OutOfMemory,
            else => |e| return @as(Failure, e),
        };
    }
}

/// Give a slot back: bump generation, wake waiters on this slot, and reclaim.
pub fn release(self: *Core, index: u16) void {
    self.syncDriverPhase();
    self.driver.releaseIndex(index);
    self.storage.slots[index].changed.broadcast(self.socket.io);
    self.driver.rearm();
    self.driver.replenish();
    if (self.conn.hasFlowControlOwed()) self.socket.wakeSender();
    self.drainDriverEvents(null);
}

pub fn stopReceiving(self: *Core, index: u16, code: u64) void {
    self.driver.stopReceivingIndex(index, code);
}

pub fn resetSending(self: *Core, index: u16, code: u64) void {
    self.driver.resetSendingIndex(index, code);
}

pub fn finishSending(self: *Core, index: u16) void {
    self.driver.finishSendingIndex(index);
}

pub fn arm(self: *Core, count: usize) error{OutOfMemory}!void {
    try self.driver.arm(count);
}

// -- The sender ------------------------------------------------------------

/// One pass of the sender: advance timers, then drain due packets up to the
/// per-turn flush budget. If the budget stops the pass with work still owed,
/// return an already-due deadline so the sender task yields the reactor and
/// resumes without sleeping.
pub fn turn(self: *Core) Io.Cancelable!?Io.Timeout {
    const now = self.clock();
    self.syncDriverPhase();
    var sc = self.driverScratch();
    self.driver.advance(now, &sc);
    self.syncAfterDriver(now, null);
    if (self.phase == .closed) return null;
    const budget_hit = try self.flushAt(now);
    if (self.phase == .closed) return null;
    if (budget_hit) return self.timeoutAt(now);
    return self.nextTimeout();
}

/// Condition wakes for one driver turn. The receiver flushes after unlock.
pub const PendingWakes = struct {
    connection: ?*Core,
    slots: [16]u16,
    slot_len: u8,
    all_slots: bool,
    /// Only establishment can put a connection on the socket's accept queue.
    change: enum { none, streams, established },
    wake_sender: bool,

    pub const empty: PendingWakes = .{
        .connection = null,
        .slots = undefined,
        .slot_len = 0,
        .all_slots = false,
        .change = .none,
        .wake_sender = false,
    };

    pub fn addSlot(self: *PendingWakes, core: *Core, index: u16) void {
        if (self.connection) |owner| assert(owner == core);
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
            if (self.change == .established) socket.changed.broadcast(socket.io);
            if (self.change != .none) core.changed.broadcast(socket.io);
            if (self.all_slots) {
                for (core.storage.slots) |*slot| slot.changed.broadcast(socket.io);
            } else {
                for (self.slots[0..self.slot_len]) |index| {
                    core.storage.slots[index].changed.broadcast(socket.io);
                }
            }
        }
        if (self.wake_sender) socket.wake.signal(socket.io);
    }
};

// -- Receiving -------------------------------------------------------------

pub fn onDatagram(self: *Core, data: []u8) void {
    self.onDatagramDeferred(data, null);
}

pub fn onDatagramDeferred(self: *Core, data: []u8, wakes: ?*PendingWakes) void {
    self.onDatagramFromDeferred(null, data, wakes);
}

pub fn onDatagramFromDeferred(
    self: *Core,
    from: ?*const Io.net.IpAddress,
    data: []u8,
    wakes: ?*PendingWakes,
) void {
    const now = self.clock();
    self.syncDriverPhase();
    var sc = self.driverScratch();
    const source: ?Driver.Address = if (from) |addr| addressFromIp(addr.*) else null;
    self.driver.feed(now, source, data, &sc);
    self.syncPeerFromDriver();
    self.afterFeed(now, wakes);
}

fn afterFeed(self: *Core, now: Conn.Duration, wakes: ?*PendingWakes) void {
    self.syncAfterDriver(now, wakes);
    if (self.phase == .closed) return;

    // A Retry queues an Initial replay in `Driver`; transmit it immediately to
    // match the synchronous socket contract.
    if (self.driver.pending_replay != null) {
        self.flushPendingReplay(now);
        if (self.phase == .closed) return;
    }

    const wake_sender = if (self.driver.hasImmediateTransmit(now))
        self.socket.takeSenderWake()
    else if (self.phase != .closed and self.socket.send_sleeping)
        self.socket.takeDeadlineWake(self.nextTimeout())
    else
        false;
    if (!wake_sender) return;
    if (wakes) |pending| {
        pending.wake_sender = true;
    } else {
        self.socket.wake.signal(self.socket.io);
    }
}

/// Flush owed packets directly from a caller thread without routing through the
/// sender task. Falls back to `wakeSender` if a send blocks or fails.
pub fn flushDirect(self: *Core) void {
    if (self.phase == .listening or self.phase == .closed) return;
    self.syncDriverPhase();
    self.syncCidRoutes();
    const now = self.clock();
    const out = self.socket.storage.datagram_out;
    var sc = self.driverScratch();
    var sent: u32 = 0;
    if (out.len > flush_batch_bytes) {
        while (true) {
            const tx = (self.driver.pollTransmit(now, out, &sc) catch unreachable) orelse break;
            const dest = ipFromAddress(tx.dest);
            self.transmitSliceTo(&dest, out[0..tx.len]) catch {
                self.socket.wakeSender();
                return;
            };
            sent += 1;
            if (self.driver.phase == .closed or sent >= flush_turn_datagrams) break;
        }
        self.syncAfterDriver(now, null);
        if (self.driver.phase != .closed and sent >= flush_turn_datagrams) {
            self.socket.wakeSender();
        }
        return;
    }

    var cur_now = now;
    const flat = &self.socket.flush_flat;
    var packets: [flush_batch_len]FlushPacket = undefined;
    var used: usize = 0;
    var count: usize = 0;
    while (true) {
        const batch_cap = @min(flush_batch_len, flush_turn_datagrams - sent);
        while (count < batch_cap and used + out.len <= flush_batch_bytes) {
            const tx = (self.driver.pollTransmit(
                cur_now,
                flat[used..][0..out.len],
                &sc,
            ) catch unreachable) orelse break;
            if (!tx.dest.eql(self.driver.peer)) {
                if (count > 0) {
                    self.sendBatch(flat[0..used], packets[0..count]) catch {
                        self.socket.wakeSender();
                        return;
                    };
                }
                const alt = ipFromAddress(tx.dest);
                self.transmitSliceTo(&alt, flat[used..][0..tx.len]) catch {
                    self.socket.wakeSender();
                    return;
                };
                used = 0;
                count = 0;
                if (self.driver.phase == .closed) break;
                continue;
            }
            packets[count] = .{ .off = used, .len = tx.len };
            used += tx.len;
            count += 1;
            if (self.driver.phase == .closed) break;
        }
        if (count == 0) break;
        const full_batch = count == batch_cap or used + out.len > flush_batch_bytes;
        self.sendBatch(flat[0..used], packets[0..count]) catch {
            self.socket.wakeSender();
            return;
        };
        sent += @intCast(count);
        used = 0;
        count = 0;
        if (self.driver.phase == .closed) break;
        if (sent >= flush_turn_datagrams) break;
        if (!full_batch and !self.driver.isPacerBlocked()) break;
        cur_now = self.clock();
    }
    self.syncAfterDriver(cur_now, null);
    if (self.driver.phase != .closed and sent >= flush_turn_datagrams) {
        self.socket.wakeSender();
        return;
    }
    if (self.phase != .closed and self.socket.send_sleeping) {
        if (self.socket.takeDeadlineWake(self.nextTimeout())) {
            self.socket.wake.signal(self.socket.io);
        }
    }
}

/// End the connection with `err`, transmitting a queued `CONNECTION_CLOSE`
/// when `err` is a protocol/transport failure.
pub fn fail(self: *Core, err: Failure) void {
    if (self.phase == .closed) return;
    switch (err) {
        error.ConnectionClosed,
        error.IdleTimeout,
        error.VersionNegotiation,
        => {
            self.driver.fail(switch (err) {
                error.ConnectionClosed => error.ConnectionClosed,
                error.IdleTimeout => error.IdleTimeout,
                error.VersionNegotiation => error.VersionNegotiation,
                else => unreachable,
            });
            self.end(err);
        },
        else => {
            if (asDriverFailure(err)) |driver_err| {
                self.syncDriverPhase();
                self.driver.fail(driver_err);
                self.flushPendingClose(self.clock());
            } else {
                self.driver.phase = .closed;
            }
            self.end(err);
        },
    }
}

pub const flush_batch_bytes = quic.Defaults.udp_payload_max;
const flush_batch_len = 44;
/// Datagrams one `turn` or direct flush may send before yielding the reactor.
/// A large sent table or congestion window must not let one fiber encrypt and
/// send a multi-megabyte burst while the receive task and stream copy fibers
/// wait behind the socket mutex.
const flush_turn_datagrams: u32 = 64;

const FlushPacket = struct {
    off: usize,
    len: usize,
};

/// Drain due packets up to `flush_turn_datagrams`. Returns true when the
/// budget stopped the drain while more packets may be waiting.
fn flushAt(self: *Core, now: Conn.Duration) Io.Cancelable!bool {
    self.syncCidRoutes();
    const out = self.socket.storage.datagram_out;
    var sc = self.driverScratch();
    var sent: u32 = 0;
    if (out.len > flush_batch_bytes) {
        while (true) {
            const tx = (self.driver.pollTransmit(now, out, &sc) catch unreachable) orelse break;
            try self.transmit(tx.len);
            sent += 1;
            if (self.driver.phase == .closed or sent >= flush_turn_datagrams) break;
        }
        self.syncAfterDriver(now, null);
        return self.driver.phase != .closed and sent >= flush_turn_datagrams;
    }

    // Poll up to a batch of datagrams and hand them to the Io in one
    // net_send operation. On Linux, runs of equal-size datagrams become one
    // UDP_SEGMENT message; the fallback is one sendmmsg batch.
    var cur_now = now;
    const flat = &self.socket.flush_flat;
    var packets: [flush_batch_len]FlushPacket = undefined;
    var used: usize = 0;
    var count: usize = 0;
    while (true) {
        const batch_cap = @min(flush_batch_len, flush_turn_datagrams - sent);
        while (count < batch_cap and used + out.len <= flush_batch_bytes) {
            const tx = (self.driver.pollTransmit(
                cur_now,
                flat[used..][0..out.len],
                &sc,
            ) catch unreachable) orelse break;
            if (!tx.dest.eql(self.driver.peer)) {
                if (count > 0) {
                    try self.sendBatch(flat[0..used], packets[0..count]);
                }
                const alt = ipFromAddress(tx.dest);
                try self.transmitSliceTo(&alt, flat[used..][0..tx.len]);
                used = 0;
                count = 0;
                if (self.driver.phase == .closed) break;
                continue;
            }
            packets[count] = .{ .off = used, .len = tx.len };
            used += tx.len;
            count += 1;
            if (self.driver.phase == .closed) break;
        }
        if (count == 0) break;
        const full_batch = count == batch_cap or used + out.len > flush_batch_bytes;
        try self.sendBatch(flat[0..used], packets[0..count]);
        sent += @intCast(count);
        used = 0;
        count = 0;
        if (self.driver.phase == .closed) break;
        if (sent >= flush_turn_datagrams) {
            self.syncAfterDriver(cur_now, null);
            return true;
        }
        if (!full_batch and !self.driver.isPacerBlocked()) break;
        cur_now = self.clock();
    }
    self.syncAfterDriver(cur_now, null);
    return false;
}

fn sendBatch(
    self: *Core,
    data: []const u8,
    packets: []const FlushPacket,
) Io.Cancelable!void {
    if (comptime builtin.os.tag == .linux) {
        const udp = quic.udp;
        var messages: [flush_batch_len]Io.net.OutgoingMessage = undefined;
        var controls: [flush_batch_len][udp.segment_cmsg_space]u8 align(udp.cmsg_align) = undefined;
        var message_count: usize = 0;
        var index: usize = 0;
        while (index < packets.len) {
            const segment_len = packets[index].len;
            var total: usize = 0;
            var group_end = index;
            while (group_end < packets.len) {
                const len = packets[group_end].len;
                if (len == segment_len) {
                    total += len;
                    group_end += 1;
                    continue;
                }
                if (len < segment_len and group_end == packets.len - 1) {
                    total += len;
                    group_end += 1;
                }
                break;
            }
            const message = &messages[message_count];
            message.* = .{
                .address = &self.peer,
                .data_ptr = data.ptr + packets[index].off,
                .data_len = total,
            };
            if (group_end - index > 1) {
                const control = &controls[message_count];
                const used = udp.putSegment(control, 0, @intCast(segment_len));
                message.control = control[0..used];
            }
            message_count += 1;
            index = group_end;
        }
        try self.sendMessages(messages[0..message_count]);
        return;
    }

    var messages: [flush_batch_len]Io.net.OutgoingMessage = undefined;
    for (packets, messages[0..packets.len]) |packet, *message| {
        message.* = .{
            .address = &self.peer,
            .data_ptr = data.ptr + packet.off,
            .data_len = packet.len,
        };
    }
    try self.sendMessages(messages[0..packets.len]);
}

fn sendMessages(self: *Core, messages: []Io.net.OutgoingMessage) Io.Cancelable!void {
    var sent: usize = 0;
    while (sent < messages.len) {
        const send_err, const count = self.socket.socket.sendManyTimeout(
            self.socket.io,
            messages[sent..],
            .{},
            .none,
        );
        sent += count;
        if (send_err) |err| {
            if (err == error.Canceled) return error.Canceled;
            return;
        }
        if (count == 0) return;
    }
}

fn flushPendingClose(self: *Core, now: Conn.Duration) void {
    if (self.driver.phase != .closing) return;
    const out = self.socket.storage.datagram_out;
    var sc = self.driverScratch();
    if (self.driver.pollTransmit(now, out, &sc) catch null) |tx| {
        self.transmit(tx.len) catch |err| switch (err) {
            error.Canceled => self.socket.io.recancel(),
        };
    }
}

fn flushPendingReplay(self: *Core, now: Conn.Duration) void {
    const out = self.socket.storage.datagram_out;
    var sc = self.driverScratch();
    while (self.driver.pending_replay != null) {
        const tx = (self.driver.pollTransmit(now, out, &sc) catch unreachable) orelse break;
        self.transmit(tx.len) catch |err| switch (err) {
            error.Canceled => {
                self.socket.io.recancel();
                break;
            },
        };
    }
    self.syncAfterDriver(now, null);
}

fn syncAfterDriver(self: *Core, now: Conn.Duration, wakes: ?*PendingWakes) void {
    self.syncPeerFromDriver();
    self.syncCidRoutes();
    self.drainDriverEvents(wakes);
    if (self.driver.phase == .closing) {
        self.flushPendingClose(now);
        self.end(self.driver.failure);
    } else if (self.driver.phase == .closed and self.phase != .closed) {
        self.end(self.driver.failure);
    }
}

fn drainDriverEvents(self: *Core, wakes: ?*PendingWakes) void {
    // Sender turns and local operations use the same wake targets as the
    // receiver, but flush them here with the mutex still held.
    var immediate: PendingWakes = .empty;
    const pending = wakes orelse &immediate;
    defer if (wakes == null) immediate.flush(self.socket);

    const overflowed = self.driver.takeEventsOverflowed();
    var streams_changed = false;
    var saw_writable = false;
    while (self.driver.pollEvent()) |ev| {
        switch (ev) {
            .stream_opened, .stream_closed, .stream_credit => streams_changed = true,
            .stream_readable => |id| self.wakeStreamId(id, pending),
            .stream_reset => |info| self.wakeStreamId(info.stream_id, pending),
            .stream_stopped => |info| self.wakeStreamId(info.stream_id, pending),
            .stream_writable => saw_writable = true,
            .established, .failed, .closed => {},
        }
    }
    // The queue can drop `.established` on overflow. A wake alone cannot
    // complete `awaitEstablished` or put the connection on the accept queue.
    const established = self.phase == .handshaking and self.driver.phase == .established;
    if (established) {
        self.phase = .established;
        self.socket.established(self);
    }
    if (established or streams_changed or overflowed) {
        pending.connection = self;
        pending.change = if (established) .established else .streams;
    }
    if (overflowed) pending.all_slots = true;
    if (pending.all_slots) return;
    if (saw_writable and self.write_waiters > 0) {
        for (self.storage.slots, 0..) |*slot, index| {
            if (slot.write_waiters == 0) continue;
            pending.addSlot(self, @intCast(index));
        }
    }
}

fn wakeStreamId(self: *Core, id: u64, pending: *PendingWakes) void {
    const entry = self.conn.stream(id) orelse return;
    pending.addSlot(self, self.driver.indexOf(entry));
}

fn end(self: *Core, err: Failure) void {
    if (self.phase == .closed) return;
    self.phase = .closed;
    self.failure = err;
    for (&self.alias_keys) |*slot| {
        if (slot.*) |key| {
            self.socket.unregisterAlias(key);
            slot.* = null;
        }
    }
    self.socket.unregister(self);
    self.socket.closed(self);
    self.changed.broadcast(self.socket.io);
    for (self.storage.slots) |*slot| slot.changed.broadcast(self.socket.io);
}

fn syncCidRoutes(self: *Core) void {
    if (self.phase == .closed or self.route_key == null) return;
    if (self.synced_cid_gen == self.driver.local_cids_gen) return;
    self.synced_cid_gen = self.driver.local_cids_gen;
    for (self.driver.local_cids, 0..) |cid, i| {
        if (cid.active and cid.sequence == 0) {
            if (self.alias_keys[i]) |old_key| {
                self.socket.unregisterAlias(old_key);
                self.alias_keys[i] = null;
            }
            continue;
        }
        if (cid.active and cid.len == self.socket.id_len) {
            const wanted = Socket.keyOf(cid.slice());
            if (self.alias_keys[i] == wanted) continue;
            if (self.alias_keys[i]) |old_key| {
                self.socket.unregisterAlias(old_key);
                self.alias_keys[i] = null;
            }
            self.alias_keys[i] = self.socket.registerAlias(self, cid.slice());
        } else if (self.alias_keys[i]) |old_key| {
            self.socket.unregisterAlias(old_key);
            self.alias_keys[i] = null;
        }
    }
}

fn transmit(self: *Core, length: u32) Io.Cancelable!void {
    try self.transmitSliceTo(&self.peer, self.socket.storage.datagram_out[0..length]);
}

fn transmitSliceTo(self: *Core, dest: *const Io.net.IpAddress, payload: []const u8) Io.Cancelable!void {
    self.socket.socket.send(self.socket.io, dest, payload) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => {},
    };
}

fn syncPeerFromDriver(self: *Core) void {
    const addr = ipFromAddress(self.driver.peer);
    if (!self.peer.eql(&addr)) self.peer = addr;
}

fn ipFromAddress(addr: Driver.Address) Io.net.IpAddress {
    return switch (addr.family) {
        .ip4 => .{ .ip4 = .{ .bytes = addr.ip[0..4].*, .port = addr.port } },
        .ip6 => .{ .ip6 = .{
            .bytes = addr.ip,
            .port = addr.port,
            .interface = .{ .index = addr.scope_id },
        } },
    };
}

/// Sync `self.phase` into `self.driver.phase` when unit-test fixtures mutate
/// `core.phase` directly without going through `begin()`.
fn syncDriverPhase(self: *Core) void {
    if (self.driver.phase == .closing or self.driver.phase == .closed) return;
    switch (self.phase) {
        .listening => self.driver.phase = .idle,
        .handshaking => self.driver.phase = .handshaking,
        .established => self.driver.phase = .established,
        .closed => self.driver.phase = .closed,
    }
}

fn driverScratch(self: *Core) Driver.Scratch {
    return .{
        .scratch = self.socket.storage.scratch,
        .plaintext = self.socket.storage.plaintext,
        .frames = self.socket.storage.frames,
        .stream_events = self.socket.storage.stream_events,
        .offers = self.socket.storage.offers,
        .written = self.socket.storage.written,
        .control = self.socket.storage.control,
        .events = &self.socket.events,
    };
}

fn timeoutAt(self: *const Core, at: Conn.Duration) Io.Timeout {
    return .{ .deadline = .{
        .raw = Io.Timestamp.addDuration(self.socket.origin, .fromNanoseconds(@intCast(at))),
        .clock = .awake,
    } };
}

/// When the sender next has work to do, or `.none` when nothing is armed.
pub fn nextTimeout(self: *const Core) Io.Timeout {
    const at = self.driver.nextDeadline() orelse return .none;
    return self.timeoutAt(at);
}

fn clock(self: *const Core) Conn.Duration {
    const elapsed = Io.Clock.awake.now(self.socket.io).durationTo(self.socket.origin).nanoseconds;
    if (elapsed >= 0) return 0;
    return @intCast(-elapsed);
}

fn addressFromIp(addr: Io.net.IpAddress) Driver.Address {
    return switch (addr) {
        .ip4 => |v4| Driver.Address.ip4(v4.bytes, v4.port),
        .ip6 => |v6| Driver.Address.ip6(v6.bytes, v6.port, v6.interface.index),
    };
}

fn asDriverFailure(err: Failure) ?Driver.Failure {
    inline for (@typeInfo(Driver.Failure).error_set.error_names.?) |name| {
        if (err == @field(Driver.Failure, name)) {
            return @field(Driver.Failure, name);
        }
    }
    return null;
}

// -- Helpers forwarded for existing unit tests -----------------------------

fn replayCrypto(self: *Core, id: Conn.SpaceId, now: Conn.Duration) Failure!void {
    self.syncDriverPhase();
    self.driver.queueReplay(id);
    self.flushPendingReplay(now);
}

fn payloadCap(self: *const Core) u32 {
    return self.driver.payloadCap();
}

fn appAckDue(self: *const Core, now: Conn.Duration) bool {
    return self.driver.appAckDue(now);
}

fn indexOf(self: *const Core, entry: *const Conn.Stream) u16 {
    return self.driver.indexOf(entry);
}

fn hold(self: *Core, index: u16) Held {
    const slot = &self.storage.driver_slots[index];
    assert(slot.handle == .none or slot.handle == .pending);
    slot.handle = .held;
    const entry = &self.conn.streams[index];
    const id = if (entry.canSend()) entry.send.id else entry.recv.id;
    return .{ .index = index, .generation = slot.generation, .id = id };
}

const setupResponse = Driver.setupResponse;
const capFor = Driver.capFor;
const recoveryFits = Driver.recoveryFits;
const packet_overhead = Driver.packet_overhead;
const max_crypto_frame_overhead = 1 + 8 + 8;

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
    client_loss: Recovery = .init,
    server_loss: Recovery = .init,
    spaces: [2][3]Recovery.Space = undefined,
    sent: [2][3][128]Recovery.SentPacket = undefined,
    sent_streams: [2][128]Conn.SentStreams = @splat(@splat(Conn.SentStreams.empty)),
    acked: [128]Recovery.SentPacket = undefined,
    lost: [128]Recovery.SentPacket = undefined,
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
    driver_slots: [1]Driver.Slot = undefined,
    records: [128]Record = undefined,
    parameter_bytes: [2][64]u8 = undefined,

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
            .driver_slots = &self.driver_slots,
            .records = &self.records,
        };
    }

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
            .initial_max_data = 256,
            .initial_max_stream_data_bidi_remote = 64,
            .initial_max_stream_data_uni = 64,
            .initial_max_streams_bidi = 1,
            .initial_max_streams_uni = 1,
            .disable_active_migration = false,
            .grease_quic_bit = false,
        });
        self.client_stub = .{ .handshake_secrets = both, .app_secrets = app, .peer_parameters = server_parameters };
        self.server_stub = .{
            .handshake_secrets = both,
            .app_secrets = app,
            .peer_parameters = client_parameters,
            .confirmed = true,
        };

        self.streams = .{Conn.Stream.init(&self.send_buffer, &self.recv_buffer, 0)};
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
        self.socket.register(&self.core, &self.client_id);
        self.core.phase = .established;
        self.core.driver.phase = .established;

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

    fn exchange(self: *LossFixture, io: Io) !void {
        _ = try self.core.turn();
        var datagram: [1500]u8 = undefined;
        const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } };
        const message = try self.observer.receiveTimeout(io, &datagram, timeout);
        try self.acknowledge(message.data);
    }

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

var loss_fixture: LossFixture = .{};
var reclaim_fixture: LossFixture = .{};

test "the loss fixture owns the connection IDs its machines borrow" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();

    try testing.expectEqual(@intFromPtr(&f.server_id[0]), @intFromPtr(f.core.conn.destination_connection_id.ptr));
    try testing.expectEqual(@intFromPtr(&f.client_id[0]), @intFromPtr(f.core.conn.source_connection_id.ptr));
    try testing.expectEqual(@intFromPtr(&f.client_id[0]), @intFromPtr(f.server.destination_connection_id.ptr));
    try testing.expectEqual(@intFromPtr(&f.server_id[0]), @intFromPtr(f.server.source_connection_id.ptr));
}

// `Condition.wait` registers the waiter and drops the mutex before its futex
// call. Run the receiver at exactly that point. A second wait or a missing
// signal fails with Canceled instead of a timeout or a hung test.
const WakeProbe = struct {
    unrelated: ?Step = null,
    target: Step,
    waited: bool = false,

    const Step = struct {
        core: *Core,
        event: union(enum) { packet: []u8, establish, fail, reuse: Conn.Loss },

        fn run(self: Step) void {
            const core = self.core;
            const socket = core.socket;
            var pending: PendingWakes = .empty;
            if (!socket.mutex.tryLock()) unreachable;
            switch (self.event) {
                .packet => |data| core.onDatagramDeferred(data, &pending),
                .establish => {
                    core.driver.noteEstablished();
                    core.drainDriverEvents(null);
                },
                .fail => core.fail(error.IdleTimeout),
                .reuse => |loss| {
                    core.fail(error.ConnectionClosed);
                    core.reset(loss);
                },
            }
            socket.mutex.unlock(socket.io);
            pending.flush(socket);
        }
    };

    const vtable: Io.VTable = blk: {
        var table = Io.failing.vtable.*;
        table.futexWait = wait;
        break :blk table;
    };

    fn io(self: *WakeProbe) Io {
        return .{ .userdata = self, .vtable = &vtable };
    }

    fn wait(ctx: ?*anyopaque, epoch: *const u32, expected: u32, _: Io.Timeout) Io.Cancelable!void {
        const self: *WakeProbe = @ptrCast(@alignCast(ctx.?));
        if (self.waited) return error.Canceled;
        self.waited = true;
        if (self.unrelated) |step| {
            step.run();
            if (@atomicLoad(u32, epoch, .acquire) != expected) return error.Canceled;
        }
        self.target.run();
        if (@atomicLoad(u32, epoch, .acquire) == expected) return error.Canceled;
    }
};

// RFC 9000 §§2.1, 19.8 and 19.11: a STREAM opens a stream on its own
// connection. MAX_STREAMS on a different connection cannot satisfy the wait.
test "connection wake: acceptStream ignores another core on the same socket" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();
    const other = &reclaim_fixture;
    other.* = .{};
    try other.init();
    defer other.deinit();
    other.core.socket = &f.socket;
    defer other.core.socket = &other.socket;

    try f.core.conn.allowStreams(.uni, 1);
    _ = (try f.core.conn.writeFlowControl(&f.control, &f.scratch, &f.datagram_out, 128, 0)).?;
    var credit: [64]u8 = undefined;
    const n = try other.server.writeFrames(.app, &.{ 0x12, 2 }, &credit, .data(0));
    var stream: [64]u8 = undefined;
    // FIN with length zero on server-initiated unidirectional stream 3.
    const m = try f.server.writeFrames(.app, &.{ 0x0b, 3, 0 }, &stream, .data(0));
    var probe: WakeProbe = .{
        .unrelated = .{ .core = &other.core, .event = .{ .packet = credit[0..n] } },
        .target = .{ .core = &f.core, .event = .{ .packet = stream[0..m] } },
    };
    const accepted = try f.core.acceptStream(probe.io(), f.core.generation);
    try testing.expect(probe.waited);
    try testing.expectEqual(@as(u64, 2), other.core.conn.peer_max_streams.bidi);
    try testing.expectEqual(@as(u64, 3), accepted.id);
}

// RFC 9000 §4.6: only a higher MAX_STREAMS limit grants new credit.
test "connection wake: openStream ignores a PING and resumes on MAX_STREAMS" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();
    f.core.conn.peer_max_streams.bidi = 0;
    var ping: [64]u8 = undefined;
    const n = try f.server.writeFrames(.app, &.{0x01}, &ping, .data(0));
    var credit: [64]u8 = undefined;
    const m = try f.server.writeFrames(.app, &.{ 0x12, 1 }, &credit, .data(0));
    var probe: WakeProbe = .{
        .unrelated = .{ .core = &f.core, .event = .{ .packet = ping[0..n] } },
        .target = .{ .core = &f.core, .event = .{ .packet = credit[0..m] } },
    };
    const opened = try f.core.openStream(probe.io(), .bidi, f.core.generation);
    try testing.expect(probe.waited);
    try testing.expectEqual(@as(u64, 0), opened.id);
}

// RFC 9001 §4.1.1: the driver can finish the handshake on a sender turn.
// The connection and the accept queue both need a wake, even on overflow.
test "connection wake: a full event queue cannot hide handshake completion" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();
    var queue: [1]Driver.Event = .{.{ .stream_readable = 0 }};
    for ([_]bool{ false, true }) |socket_wait| {
        f.core.phase = .handshaking;
        f.core.driver.phase = .handshaking;
        f.core.driver.events.external = &queue;
        f.core.driver.events.len = 1;
        var probe: WakeProbe = .{ .target = .{ .core = &f.core, .event = .establish } };
        if (socket_wait) {
            try f.socket.mutex.lock(probe.io());
            defer f.socket.mutex.unlock(probe.io());
            try f.socket.changed.wait(probe.io(), &f.socket.mutex);
        } else {
            try f.core.awaitEstablished(probe.io());
        }
        try testing.expect(probe.waited);
        try testing.expectEqual(Phase.established, f.core.phase);
    }
}

// RFC 9000 §§10.1 and 10.2: termination wakes the caller even if the pool
// reuses its core before the waiter can take the mutex again.
test "connection wake: failure and immediate reuse release old waiters" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();
    var probe: WakeProbe = .{ .target = .{
        .core = &f.core,
        .event = .{ .reuse = f.loss(0, &f.client_loss) },
    } };
    try testing.expectError(error.ConnectionClosed, f.core.acceptStream(probe.io(), f.core.generation));
    try testing.expect(probe.waited);
    f.core.phase = .handshaking;
    f.core.driver.phase = .handshaking;
    probe = .{ .target = .{ .core = &f.core, .event = .fail } };
    try testing.expectError(error.IdleTimeout, f.core.awaitEstablished(probe.io()));
    try testing.expect(probe.waited);
}

const GatedIo = struct {
    real: Io = undefined,
    vtable: Io.VTable = undefined,
    watched: ?*const u32 = null,
    parked: std.atomic.Value(u32) = .init(0),
    held: std.atomic.Value(u32) = .init(0),
    gate: std.atomic.Value(u32) = .init(0),

    fn io(self: *GatedIo) Io {
        return .{ .userdata = self.real.userdata, .vtable = &self.vtable };
    }

    fn wait(_: ?*anyopaque, ptr: *const u32, expected: u32, timeout: Io.Timeout) Io.Cancelable!void {
        const self = &gated;
        const watched = self.watched orelse return self.real.futexWaitTimeout(u32, ptr, expected, timeout);
        if (ptr != watched) return self.real.futexWaitTimeout(u32, ptr, expected, timeout);
        self.announce(&self.parked);
        try self.real.futexWaitTimeout(u32, ptr, expected, timeout);
        const version = self.gate.load(.acquire);
        self.announce(&self.held);
        while (self.gate.load(.acquire) == version) try self.real.futexWait(u32, &self.gate.raw, version);
    }

    fn announce(self: *GatedIo, counter: *std.atomic.Value(u32)) void {
        _ = counter.fetchAdd(1, .release);
        self.real.futexWake(u32, &counter.raw, 1);
    }

    fn release(self: *GatedIo) void {
        self.announce(&self.gate);
    }

    fn arm(real: Io, watched: *const u32) void {
        gated = .{ .real = real, .watched = watched, .vtable = real.vtable.* };
        gated.vtable.futexWait = wait;
    }
};

var gated: GatedIo = .{};

fn awaitCounter(io: Io, counter: *std.atomic.Value(u32), from: u32) !void {
    const deadline = Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromSeconds(5), .clock = .awake });
    while (counter.load(.acquire) == from) {
        try io.futexWaitTimeout(u32, &counter.raw, from, .{ .deadline = deadline });
        if (counter.load(.acquire) == from and deadline.untilNow(io).raw.nanoseconds >= 0) {
            return error.TestUnexpectedResult;
        }
    }
}

const Suspended = struct {
    io: Io,
    writer: Io.Future(Stream.WriteError!usize),
    slot: *Slot,
};

fn parkWriter(real: Io, f: *LossFixture) !Suspended {
    const id = (stream_id.Kind{ .initiator = .client, .direction = .uni }).at(0) catch unreachable;
    const entry = try f.core.conn.openStream(id);
    const index = f.core.indexOf(entry);
    const handle = f.core.hold(index);
    const slot = &f.core.storage.slots[index];
    const driver_slot = &f.core.storage.driver_slots[index];
    const stream: Stream = .{
        .core = &f.core,
        .index = index,
        .generation = handle.generation,
        .connection_generation = f.core.generation,
        .id = handle.id,
    };

    GatedIo.arm(real, &slot.changed.epoch.raw);
    const io = gated.io();
    f.core.socket.io = io;

    const payload = @as([64]u8, @splat(0x5a));
    try testing.expectEqual(f.send_buffer.len, payload.len);
    try testing.expectEqual(payload.len, try stream.tryWrite(io, &payload));
    var writer = try io.concurrent(Stream.write, .{ stream, io, "x" });
    errdefer _ = writer.cancel(io) catch {};
    try awaitCounter(io, &gated.parked, 0);

    {
        try f.core.socket.mutex.lock(io);
        defer f.core.socket.mutex.unlock(io);

        try f.exchange(io);
        try awaitCounter(io, &gated.held, 0);

        f.core.finishSending(index);
        try f.exchange(io);
        f.core.release(index);
        try testing.expectEqual(Handle.none, driver_slot.handle);

        const state = slot.changed.state.load(.monotonic);
        try testing.expectEqual(@as(u16, 1), state.waiters);
        try testing.expectEqual(@as(u16, 1), state.signals);
    }

    return .{ .io = io, .writer = writer, .slot = slot };
}

fn expectSettled(slot: *Slot) !void {
    const state = slot.changed.state.load(.monotonic);
    try testing.expectEqual(@as(u16, 0), state.waiters);
    try testing.expectEqual(@as(u16, 0), state.signals);
}

test "RFC 9000 §6.2 and §17.2.5, only a Retry or a Version Negotiation is intercepted" {
    const dcid = [_]u8{ 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98 };
    const scid = [_]u8{ 0x99, 0x9a };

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

    var negotiation: [64]u8 = undefined;
    writer = .init(&negotiation);
    try quic.packet.writeVersionNegotiation(&writer, .{
        .destination_connection_id = &scid,
        .source_connection_id = &dcid,
        .versions = &.{.v1},
    });
    try testing.expect(setupResponse(writer.written()).? == .version_negotiation);

    var retry: [128]u8 = undefined;
    const length = try quic.connection_setup.Retry.write(&retry, &dcid, .{
        .destination_connection_id = &scid,
        .source_connection_id = &dcid,
        .token = "t",
    });
    try testing.expect(setupResponse(retry[0..length]).? == .retry);

    var v2_retry: [128]u8 = undefined;
    const v2_length = try quic.connection_setup.Retry.write(&v2_retry, &dcid, .{
        .version = .v2,
        .destination_connection_id = &scid,
        .source_connection_id = &dcid,
        .token = "t",
    });
    try testing.expect(setupResponse(v2_retry[0..v2_length]).? == .retry);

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
        .versions = &.{@fromBackingInt(@intCast(0x0a0a0a0a))},
    });
    f.core.onDatagram(writer.written());

    try testing.expectEqual(Core.Phase.closed, f.core.phase);
    try testing.expect(f.core.failure == error.VersionNegotiation);
}

test "RFC 9000 §17.2.5, a Retry reaches the client through the endpoint's peek" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();

    f.core.phase = .handshaking;
    var retry_storage: [256]u8 = undefined;
    f.core.conn.retry_storage = &retry_storage;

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

    try testing.expectEqualSlices(u8, &retry_scid, f.core.conn.destination_connection_id);
    try testing.expectEqualStrings("retry-token", f.core.conn.token);
}

test "RFC 9369 §4.1, a version 2 Retry reaches a version 2 client and replays its ClientHello" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();
    const io = f.threaded.io();

    f.core.phase = .handshaking;
    f.core.conn.version = .v2;

    var sent: [32]u8 = undefined;
    f.core.conn.crypto_sent[0].bytes = &sent;
    var stub: quic.handshake.Stub = .{
        .outbox = &.{.{ .level = .initial, .bytes = "ClientHello" }},
    };
    f.core.conn.tls = stub.driver();
    _ = (try f.core.conn.writeHandshake(&f.scratch, &f.datagram_out, f.datagram_out.len, 0)).?;
    try testing.expectEqualStrings("ClientHello", f.core.conn.replayCrypto(.initial));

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
    f.core.stopReceiving(index, 0x10c);
    f.core.finishSending(index);
    f.core.stopReceiving(index, 0);
    _ = try f.core.turn();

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

    f.core.stopReceiving(index, 0);
    try testing.expectEqual(false, f.core.storage.driver_slots[index].owe_stop);
    try testing.expectEqual(@as(?u64, 0x10c), f.core.conn.streams[index].recv.stop_sending_code);
}

test "RFC 9002 §6.1.2, a loss timer's STREAM data leaves in the same turn, with nothing else in flight" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();
    const io = f.threaded.io();

    const entry = try f.core.conn.openStream(0);
    try entry.send.write("lost");
    _ = try f.core.turn();
    var dropped: [1500]u8 = undefined;
    _ = try f.observer.receiveTimeout(io, &dropped, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });

    var ping: [64]u8 = undefined;
    const length = try f.core.conn.writeFrames(.app, &.{0x01}, &ping, .data(f.core.clock()));
    f.core.socket.origin = Io.Timestamp.subDuration(f.core.socket.origin, .fromMilliseconds(300));
    try f.acknowledge(ping[0..length]);
    const due = f.core.driver.recovery.deadline(f.core.conn.recoveryOptions());
    try testing.expectEqual(Recovery.TimerKind.loss, due.kind);

    const ahead: Io.Duration = .fromNanoseconds(@intCast(due.at -| f.core.clock() + 1));
    f.core.socket.origin = Io.Timestamp.subDuration(f.core.socket.origin, ahead);
    try testing.expect(f.core.clock() >= due.at);

    _ = try f.core.turn();
    try testing.expectEqual(@as(usize, 0), entry.send.lost_len);
    var carrying: usize = 0;
    for (&f.sent_streams[0]) |*record| carrying += record.written().len;
    try testing.expectEqual(@as(usize, 1), carrying);
}

test "RFC 9000 §8.1, the cap bounds the wire, not the buffer" {
    const datagram = 4096;
    try testing.expectEqual(@as(u32, datagram - packet_overhead), capFor(null, datagram));
    try testing.expectEqual(@as(u32, 1500 - packet_overhead), capFor(null, 1500));
    try testing.expectEqual(@as(u32, 3600 - packet_overhead), capFor(3600, datagram));
    try testing.expectEqual(@as(u32, 1500 - packet_overhead), capFor(3600, 1500));
    try testing.expectEqual(@as(u32, 0), capFor(packet_overhead, datagram));
    try testing.expectEqual(@as(u32, 0), capFor(0, datagram));

    try testing.expect(recoveryFits(null, datagram, .initial));
    try testing.expect(recoveryFits(initial_payload_floor + packet_overhead, datagram, .initial));
    try testing.expect(!recoveryFits(initial_payload_floor + packet_overhead - 1, datagram, .initial));
    const handshake_first = packet_overhead + max_crypto_frame_overhead + 1;
    try testing.expect(recoveryFits(handshake_first, datagram, .handshake));
    try testing.expect(!recoveryFits(handshake_first - 1, datagram, .handshake));
    try testing.expect(recoveryFits(packet_overhead + 1, datagram, .app));
    try testing.expect(!recoveryFits(packet_overhead, datagram, .app));
}

test "RFC 9000 §8.1, a budget under the Initial floor's cost spends no probe" {
    const datagram = 1500;
    const first_affordable = initial_payload_floor + packet_overhead;
    var budget: u64 = Conn.min_initial_datagram;
    while (budget < first_affordable) : (budget += 1) {
        try testing.expect(!recoveryFits(budget, datagram, .initial));
        try testing.expect(capFor(budget, datagram) < initial_payload_floor);
    }
    try testing.expectEqual(@as(u32, initial_payload_floor), capFor(first_affordable, datagram));
    try testing.expect(recoveryFits(first_affordable, datagram, .initial));
}

test "RFC 9000 §13.3, a replay larger than a datagram leaves in packets that fit" {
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
    try testing.expectEqual(
        @as(u32, @intCast(f.datagram_out.len - packet_overhead)),
        f.core.payloadCap(),
    );

    try f.core.replayCrypto(id, 0);

    var keys = quic.protection.deriveReceiveKeys(
        f.client_stub.handshake_secrets.?.client,
        .aes_128_gcm,
        .v1,
    ) catch unreachable;
    defer keys.deinit();
    const io = f.threaded.io();
    var datagram: [1500]u8 = undefined;
    var plaintext: [1500]u8 = undefined;
    const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } };
    var received: usize = 0;
    var packets: usize = 0;
    while (received < flight.len) {
        const message = try f.observer.receiveTimeout(io, &datagram, timeout);
        packets += 1;
        try testing.expect(message.data.len <= f.datagram_out.len);
        const long = try quic.packet.parseLong(message.data);
        const opened = try quic.protection.openPacketWith(&keys, message.data, long.body_offset, null, &plaintext);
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
    try testing.expectEqual(@as(usize, flight.len), received);
    try testing.expect(packets > 1);
}

test "RFC 9000 §13.2.2, a confirmed 1-RTT connection defers a standalone ACK until a second packet or max_ack_delay" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();

    f.core.conn.handshake_done = true;

    var p0: [64]u8 = undefined;
    const len0 = try f.server.writeFrames(.app, &.{0x01}, &p0, .data(0));
    f.core.onDatagram(p0[0..len0]);
    try testing.expect(f.core.conn.ackOwed(.app));
    try testing.expect(!f.core.appAckDue(f.core.clock()));
    _ = try f.core.turn();
    try testing.expect(f.core.conn.ackOwed(.app));

    var p1: [64]u8 = undefined;
    const len1 = try f.server.writeFrames(.app, &.{0x01}, &p1, .data(0));
    f.core.onDatagram(p1[0..len1]);
    try testing.expect(f.core.appAckDue(f.core.clock()));
    _ = try f.core.turn();
    try testing.expect(!f.core.conn.ackOwed(.app));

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

    _ = try f.core.turn();
    try testing.expect(f.core.conn.app != null);
    try testing.expectEqual(Phase.established, f.core.phase);
}

test "Core.turn yields after the flush budget with stream data still queued" {
    const f = &loss_fixture;
    f.* = .{};
    try f.init();
    defer f.deinit();

    var big: [96 * 1024]u8 = undefined;
    var chunk: [4096]u8 = undefined;
    for (&chunk, 0..) |*byte, i| byte.* = @intCast(i % 251);
    f.core.conn.streams[0].send_buffer = &big;
    f.core.conn.send_window.limit = big.len * 2;
    f.core.driver.congestion.window = big.len * 2;
    f.core.driver.pacer.started = true;
    f.core.driver.pacer.max_burst = big.len * 2;
    f.core.driver.pacer.tokens = big.len * 2;
    const entry = try f.core.conn.openStream(0);
    entry.send.limit = big.len;
    for (0..big.len / chunk.len) |_| try entry.send.write(&chunk);

    const first = (try f.core.turn()) orelse return error.TestUnexpectedResult;
    const now = Io.Timestamp.now(f.threaded.io(), .awake);
    try testing.expect(first == .deadline);
    try testing.expect(first.deadline.raw.nanoseconds <= now.nanoseconds);
    try testing.expect(entry.send.sent < big.len);
    try testing.expect(entry.send.sent > 0);

    _ = try f.core.turn();
    try testing.expectEqual(@as(u64, big.len), entry.send.sent);
}
