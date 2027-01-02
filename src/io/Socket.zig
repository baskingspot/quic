//! One UDP socket's shared state, receive task, and send task.
//!
//! Two tasks run, and neither uses `Io.async`:
//!
//! - `Io.async` can run its function inline when the `Io` has no concurrency
//!   available. A task that ends only on cancellation then never returns, and
//!   `accept` never returns either. `Io.concurrent` reports
//!   `error.ConcurrencyUnavailable` instead.
//! - One task cannot wait on a socket and an `Io.Condition` at once. The
//!   receiver blocks in `Io.net.Socket.receive`. The sender parks on `wake` with the
//!   next timer as its deadline. A `Stream.write` wakes the sender without a
//!   socket operation.
//!
//! Both tasks share one `Io.Group`. `stop` cancels and awaits the group, so no
//! task outlives the storage it references.
//!
//! The socket owns the mutex, sender wake and accept queue condition.
//! Each connection and stream has its own condition under the same mutex.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const builtin = @import("builtin");

const quic = @import("quic");
const Conn = quic.Conn;
const frame = quic.frame;
const Recovery = quic.Recovery;
const stdx = @import("stdx");

const Core = @import("Core.zig");

const Socket = @This();

/// The most connections one socket routes between. `SizingLimits.connections`
/// is checked against it where the endpoint is built.
pub const max_connections = 64;

/// RFC 9368 §5: this listener accepts and offers the same versions. A server
/// deployment can report a smaller fully deployed set in its parameters.
pub const server_versions = [_]quic.packet.Version{ .v1, .v2 };

comptime {
    for (server_versions) |wire| assert(quic.packet.supportedVersion(wire));
    // RFC 9000 §§8.1 and 17.2.1: a reply fits after both borrowed IDs in
    // the request, even with two 255-byte IDs and no excess padding.
    const max_header = 7 + 2 * 255;
    assert(2 * max_header + 4 * server_versions.len <= quic.packet.min_initial_datagram);
}

/// The connection-ID table's hash. Connection IDs are eight random bytes this
/// endpoint chose, but a client routes on IDs the *server* chose, so the seed
/// is what stops a peer from picking IDs that collide on purpose.
const CidContext = struct {
    seed: u64,

    pub fn hash(self: CidContext, key: u64) u64 {
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, key, .little);
        return stdx.hash.RapidHash.hash(self.seed, &bytes);
    }

    pub fn eql(_: CidContext, a: u64, b: u64) bool {
        return a == b;
    }
};

/// Destination connection ID to connection, for every active CID across all
/// live connections on this socket (up to `max_local_cids` per connection).
pub const Routes = stdx.bounded_array_hash_map.Custom(
    u64,
    *Core,
    CidContext,
    max_connections * quic.Driver.max_local_cids,
);

/// The endpoint's connection lifecycle callbacks, invoked with `mutex` held.
pub const Handler = struct {
    context: *anyopaque,
    accept: *const fn (context: *anyopaque, from: *const Io.net.IpAddress, data: []u8) void,
    established: *const fn (context: *anyopaque, connection: *Core) void,
    closed: *const fn (context: *anyopaque, connection: *Core) void,
};

/// What the receive task does with one datagram.
pub const Routed = union(enum) {
    deliver: *Core,
    negotiate: quic.packet.Invariant,
    accept,
    drop,
    stop,
};

/// The caller-owned buffers that the socket's tasks share.
pub const Storage = struct {
    /// The receiver's datagram, filled without the mutex held.
    datagram_in: []u8,
    /// Two connection IDs from the first Initial, before a core is claimed.
    opening_ids: []u8,
    /// Every packet sealed by the task that holds the mutex.
    datagram_out: []u8,
    plaintext: []u8,
    /// Frames composed before they are sealed. It also carries an Initial's
    /// padding, so it holds `Core.initial_payload_floor` bytes at least.
    scratch: []u8,
    frames: []frame.Frame,
    stream_events: []Conn.StreamEvent,
    /// What `Conn.flowControlOwed` writes into.
    control: []frame.Frame,
    offers: []Conn.Offer,
    written: []Conn.Written,
};

io: Io,
socket: Io.net.Socket,
mutex: Io.Mutex,
/// `Endpoint.accept` waits for an established connection or a socket failure.
/// Stream events wake only the affected `Core` or stream slot.
changed: Io.Condition,
/// The sender has something to send.
wake: Io.Condition,
/// The deadline `sendTask` is currently parked on, protected by `mutex`.
next_wake: Io.Timeout,
/// Whether `sendTask` is parked inside `wake.waitTimeout`, protected by `mutex`.
send_sleeping: bool,
group: Io.Group,
/// The zero of every `Conn.Duration` on this socket.
origin: Io.Timestamp,
storage: Storage,
events: Recovery.Events,
/// Every core this socket drives, active or free.
connections: []Core,
/// How many connections the endpoint allows, capped by `max_connections`.
capacity: u16,
/// Whether an unknown Initial can claim a server core. Client endpoints leave
/// this false.
allow_accept: bool,
/// The endpoint's accept and slot-lifecycle callbacks.
handler: ?Handler = null,
/// Tests observe drops and half-open connections without a spurious `accept` wake.
received: if (builtin.is_test) struct { count: u64, changed: Io.Condition } else void,
/// Whether the task group is running.
started: bool,
/// The destination connection IDs this socket answers for, mutated only with
/// `mutex` held.
routes: Routes = undefined,
/// The width of every connection ID on this socket. `listen` and `connect`
/// issue `Core.id_len`; the test fixtures use one byte.
id_len: u8,
/// How many connections are in `routes`.
live: u16,
/// The socket failure that ended the receive task, if one occurred.
failure: ?Core.Failure = null,
/// Shared TX batching buffer protected by `mutex`, large enough for one full
/// 64 KiB Linux UDP GSO message at any datagram size (including 9000 B jumbo).
flush_flat: [Core.flush_batch_bytes]u8 = undefined,

// ast-grep-ignore: public-struct-field-default -- options bag: a caller passes it to `Socket.init`
pub const Options = struct {
    io: Io,
    socket: Io.net.Socket,
    connections: []Core,
    capacity: u16,
    allow_accept: bool = false,
    handler: ?Handler = null,
    storage: Storage,
    events: Recovery.Events,
    /// Seeds the table's hash; one per endpoint, from the platform's random.
    seed: u64,
    /// The width of every connection ID this socket answers for.
    id_len: u8,
};

/// Build the socket state in place. Its connection points back at this socket.
pub fn init(self: *Socket, options: Options) void {
    assert(options.storage.scratch.len >= Core.initial_payload_floor);
    self.* = .{
        .io = options.io,
        .socket = options.socket,
        .mutex = .init,
        .changed = .init,
        .wake = .init,
        .next_wake = .none,
        .send_sleeping = false,
        .group = .init,
        .origin = Io.Timestamp.now(options.io, .awake),
        .storage = options.storage,
        .events = options.events,
        .connections = options.connections,
        .capacity = options.capacity,
        .allow_accept = options.allow_accept,
        .handler = options.handler,
        .received = if (builtin.is_test) .{ .count = 0, .changed = .init } else {},
        .started = false,
        .routes = undefined,
        .id_len = options.id_len,
        .live = 0,
        .failure = null,
    };
    self.routes = .initContext(.{ .seed = options.seed });
}

/// Spawn the socket's receive and send tasks.
pub fn start(self: *Socket) Io.ConcurrentError!void {
    self.mutex.lockUncancelable(self.io);
    if (self.failure != null) {
        self.mutex.unlock(self.io);
        return;
    }
    if (self.started) {
        self.mutex.unlock(self.io);
        return;
    }
    self.started = true;
    self.group.concurrent(self.io, receiveTask, .{self}) catch |err| {
        self.started = false;
        self.mutex.unlock(self.io);
        return err;
    };
    self.group.concurrent(self.io, sendTask, .{self}) catch |err| {
        self.mutex.unlock(self.io);
        self.group.cancel(self.io);
        self.mutex.lockUncancelable(self.io);
        self.started = false;
        self.mutex.unlock(self.io);
        return err;
    };
    self.mutex.unlock(self.io);
}

/// Cancel both tasks and return once neither runs. Idempotent.
pub fn stop(self: *Socket, io: Io) void {
    self.mutex.lockUncancelable(io);
    self.started = false;
    self.mutex.unlock(io);
    self.group.cancel(io);
}

/// Close the underlying socket.
pub fn close(self: *Socket, io: Io) void {
    self.socket.close(io);
}

/// Wait for datagrams and hand each one to its connection.
fn receiveTask(self: *Socket) Io.Cancelable!void {
    while (true) {
        // Neither receive nor a stateless reply blocks the sender.
        const message = self.socket.receive(self.io, self.storage.datagram_in) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => |e| {
                try self.mutex.lock(self.io);
                defer self.mutex.unlock(self.io);
                return self.failAll(e);
            },
        };
        var wakes: Core.PendingWakes = Core.PendingWakes.empty;
        var reply: []const u8 = &.{};
        {
            try self.mutex.lock(self.io);
            defer self.mutex.unlock(self.io);
            switch (self.route(&message.from, message.data)) {
                .deliver => |connection| connection.onDatagramFromDeferred(&message.from, message.data, &wakes),
                .negotiate => |*header| reply = versionReply(message.data, header),
                .accept => if (self.handler) |handler| handler.accept(handler.context, &message.from, message.data),
                .drop => {},
                .stop => return,
            }
            if (builtin.is_test) {
                self.received.count += 1;
                self.received.changed.broadcast(self.io);
            }
        }
        wakes.flush(self);
        if (reply.len != 0) {
            // A failed stateless reply belongs to no connection (§6.1).
            self.socket.send(self.io, &message.from, reply) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => {},
            };
        }
    }
}

/// RFC 9000 §17.2.1: use the receiver's buffer past the IDs, not the
/// sender's shared output. The bound above covers both header lengths.
fn versionReply(data: []u8, header: *const quic.packet.Invariant) []const u8 {
    assert(data.len >= quic.packet.min_initial_datagram);
    var writer: quic.Writer = .init(data[header.rest_offset..]);
    quic.connection_setup.VersionNegotiation.write(&writer, header, &server_versions) catch unreachable;
    return writer.written();
}

/// Tell every live connection about a socket failure.
fn failAll(self: *Socket, err: Core.Failure) void {
    self.failure = err;
    for (self.connections) |*connection| {
        switch (connection.phase) {
            .handshaking, .established => connection.fail(err),
            .listening, .closed => {},
        }
    }
    self.started = false;
    self.send_sleeping = false;
    self.next_wake = .none;
    self.wake.signal(self.io);
    self.changed.broadcast(self.io);
    if (builtin.is_test) self.received.changed.broadcast(self.io);
}

/// Queue a newly established connection with the endpoint.
pub fn established(self: *Socket, connection: *Core) void {
    if (self.handler) |handler| handler.established(handler.context, connection);
}

/// Let the endpoint retire a closed connection from its accept queue.
pub fn closed(self: *Socket, connection: *Core) void {
    if (self.handler) |handler| handler.closed(handler.context, connection);
}

/// Add a connection's source connection ID to the table, so datagrams that
/// name it reach that connection. `mutex` must be held.
pub fn register(self: *Socket, connection: *Core, id: []const u8) void {
    assert(id.len == self.id_len);
    assert(self.live < max_connections);
    const value = keyOf(id);
    self.routes.putAssumeCapacity(value, connection);
    connection.route_key = value;
    self.live += 1;
}

/// A connection ID as the table's key: its bytes, low first, zero-padded to
/// eight. Every ID on a socket is the same width, so the padding is only the
/// difference between that width and a word.
pub fn keyOf(id: []const u8) u64 {
    assert(id.len <= 8);
    var bytes: [8]u8 = @splat(0);
    @memcpy(bytes[0..id.len], id);
    return std.mem.readInt(u64, &bytes, .little);
}

/// Register an additional local connection ID issued via `NEW_CONNECTION_ID`
/// without changing the live connection count. `mutex` must be held.
pub fn registerAlias(self: *Socket, connection: *Core, id: []const u8) ?u64 {
    if (id.len != self.id_len) return null;
    const value = keyOf(id);
    if (self.routes.get(value) != null) return null;
    self.routes.put(value, connection) catch return null;
    return value;
}

/// Remove a previously registered alias connection ID. `mutex` must be held.
pub fn unregisterAlias(self: *Socket, key: u64) void {
    _ = self.routes.swapRemove(key);
}

/// Drop a connection's entry. Idempotent, and `mutex` must be held.
pub fn unregister(self: *Socket, connection: *Core) void {
    if (connection.route_key == null) return;
    _ = self.routes.swapRemove(connection.route_key.?);
    connection.route_key = null;
    self.live -= 1;
}

/// Find the connection a datagram belongs to. The destination connection ID
/// is unprotected in both header forms (§17.2), so it can be read without the
/// keys: eight bytes after the first byte of a short header, or after the
/// version and its length byte in a long one.
fn route(self: *Socket, from: *const Io.net.IpAddress, data: []const u8) Routed {
    // RFC 9000 §§5.2.2 and 6.1: unknown versions have no v1 type bits,
    // fixed-bit rule or 20-byte ID limit. Only the invariant header applies.
    if (self.allow_accept and data.len != 0 and data[0] & 0x80 != 0) {
        const header = quic.packet.parseInvariant(data) catch return .drop;
        if (header.version == .negotiation) return .drop;
        if (std.mem.findScalar(quic.packet.Version, &server_versions, header.version) == null) {
            if (data.len < quic.packet.min_initial_datagram) return .drop;
            return .{ .negotiate = header };
        }
    }
    if (self.destinationId(data)) |id| {
        if (self.routes.get(keyOf(id))) |connection| {
            if (connection.phase == .closed) return .drop;
            // §9.3: an established server connection accepts datagrams from a
            // new peer address so `Driver` can authenticate them and run §8.2
            // path validation for NAT rebinding / passive migration. Clients
            // and handshaking connections still drop foreign sources.
            if (!from.eql(&connection.peer) and
                (!self.allow_accept or connection.phase != .established))
            {
                return .drop;
            }
            return .{ .deliver = connection };
        }
    }
    if (isInitial(data)) {
        const id = initialDestinationId(data) orelse return .drop;
        for (self.connections) |*connection| {
            switch (connection.phase) {
                .handshaking, .established => {},
                .listening, .closed => continue,
            }
            if (!std.mem.eql(u8, connection.initial_id, id)) continue;
            if (!from.eql(&connection.peer)) continue;
            return .{ .deliver = connection };
        }
        if (self.allow_accept and self.live < self.capacity) return .accept;
    }
    return .drop;
}

fn isInitial(data: []const u8) bool {
    return quic.packet.isInitial(data);
}

fn initialDestinationId(data: []const u8) ?[]const u8 {
    return quic.packet.initialDestinationConnectionId(data);
}

fn destinationId(self: *Socket, data: []const u8) ?[]const u8 {
    return quic.packet.destinationConnectionId(data, self.id_len);
}

/// Claim a pending wake of the send task without signaling yet, so the caller
/// can issue `wake.signal` after releasing `mutex`. `mutex` must be held.
pub fn takeSenderWake(self: *Socket) bool {
    if (!self.send_sleeping) return false;
    self.send_sleeping = false;
    return true;
}

/// Claim a pending wake of the send task only when `candidate` is strictly
/// earlier than its parked deadline. `mutex` must be held.
pub fn takeDeadlineWake(self: *Socket, candidate: Io.Timeout) bool {
    if (!self.send_sleeping or !isEarlier(candidate, self.next_wake)) return false;
    self.send_sleeping = false;
    return true;
}

/// Wake the send task when it is parked. `mutex` must be held.
pub fn wakeSender(self: *Socket) void {
    if (self.takeSenderWake()) self.wake.signal(self.io);
}

/// Wake the send task only when `candidate` is strictly earlier than the
/// deadline it is currently parked on. `mutex` must be held.
pub fn wakeForDeadline(self: *Socket, candidate: Io.Timeout) void {
    if (self.takeDeadlineWake(candidate)) self.wake.signal(self.io);
}

/// Fire every live connection's timers, send everything owed, and take the
/// earliest next deadline. With no live connections, park for the first accept.
fn sendTask(self: *Socket) Io.Cancelable!void {
    try self.mutex.lock(self.io);
    defer self.mutex.unlock(self.io);
    while (true) {
        if (self.failure != null) return;
        const due = try self.turn();
        self.next_wake = due;
        self.send_sleeping = true;
        self.wake.waitTimeout(self.io, &self.mutex, due) catch |err| switch (err) {
            error.Timeout => {},
            error.Canceled => {
                self.send_sleeping = false;
                self.next_wake = .none;
                return error.Canceled;
            },
        };
        self.send_sleeping = false;
        self.next_wake = .none;
    }
}

fn isEarlier(candidate: Io.Timeout, current: Io.Timeout) bool {
    const next = switch (candidate) {
        .none => return false,
        .deadline => |deadline| deadline,
        .duration => unreachable,
    };
    const existing = switch (current) {
        .none => return true,
        .deadline => |deadline| deadline,
        .duration => unreachable,
    };
    return next.raw.nanoseconds < existing.raw.nanoseconds;
}

fn turn(self: *Socket) Io.Cancelable!Io.Timeout {
    var next: ?Io.Timeout = null;
    for (self.connections) |*connection| {
        switch (connection.phase) {
            .handshaking, .established => {},
            .listening, .closed => continue,
        }
        const due = try connection.turn() orelse continue;
        next = earliest(next, due);
    }
    return next orelse .none;
}

fn earliest(current: ?Io.Timeout, candidate: Io.Timeout) Io.Timeout {
    const existing = current orelse return candidate;
    const right = switch (candidate) {
        .none => return existing,
        .deadline => |deadline| deadline,
        .duration => unreachable,
    };
    const left = switch (existing) {
        .none => return candidate,
        .deadline => |deadline| deadline,
        .duration => unreachable,
    };
    return if (left.raw.nanoseconds <= right.raw.nanoseconds) existing else candidate;
}

test "a datagram's destination connection ID is read from either header form" {
    const testing = std.testing;
    var socket: Socket = undefined;
    socket.id_len = 8;
    var short: [32]u8 = @splat(0);
    short[0] = 0x40; // short header, fixed bit set
    for (short[1..9], 0..) |*byte, i| byte.* = @intCast(i + 1);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5, 6, 7, 8 }, socket.destinationId(&short).?);

    var long: [32]u8 = @splat(0);
    long[0] = 0xc0; // long header
    long[5] = 8; // destination length
    for (long[6..14], 0..) |*byte, i| byte.* = @intCast(i + 9);
    try testing.expectEqualSlices(u8, &.{ 9, 10, 11, 12, 13, 14, 15, 16 }, socket.destinationId(&long).?);

    // A width this endpoint does not issue is not its packet.
    long[5] = 4;
    try testing.expect(socket.destinationId(&long) == null);
    try testing.expect(socket.destinationId(&.{}) == null);
    try testing.expect(socket.destinationId(&.{ 0x40, 1, 2 }) == null);
}

test "a connection ID is keyed by its bytes, low first, zero-padded" {
    const testing = std.testing;
    try testing.expectEqual(@as(u64, 0x0102), keyOf(&.{ 0x02, 0x01 }));
    try testing.expectEqual(@as(u64, 0x0807060504030201), keyOf(&.{ 1, 2, 3, 4, 5, 6, 7, 8 }));
    try testing.expectEqual(@as(u64, 0), keyOf(&.{}));
}

// RFC 9000 §§5.2.2 and 6.1: inspect the version before the type or route.
test "only a server negotiates an unsupported version, even with a full pool" {
    const testing = std.testing;
    const from: Io.net.IpAddress = .{ .ip4 = .loopback(12345) };
    var data: [Conn.min_initial_datagram]u8 = @splat(0);
    data[0..6].* = .{ 0xc3, 0xfa, 0xfa, 0xfa, 0xfa, 8 };
    var socket: Socket = undefined;
    socket.id_len = 8;
    socket.routes = .initContext(.{ .seed = 0 });
    socket.capacity = 1;
    socket.live = 0;
    var cores: [1]Core = undefined;
    socket.connections = &cores;
    const core = &cores[0];
    core.phase = .established;
    core.peer = from;
    core.initial_id = data[6..14];
    socket.register(core, core.initial_id);

    socket.allow_accept = false;
    try testing.expect(socket.route(&from, &data) != .negotiate);
    socket.allow_accept = true;
    try testing.expect(socket.route(&from, &data) == .negotiate);
    try testing.expect(socket.route(&from, data[0 .. data.len - 1]) == .drop);
    try testing.expect(socket.route(&from, data[0..10]) == .drop);
    data[1..5].* = @splat(0);
    try testing.expect(socket.route(&from, &data) == .drop);
    data[4] = 1;
    try testing.expect(socket.route(&from, &data).deliver == core);
    data[0] = 0x40;
    try testing.expect(socket.route(&from, &data) != .negotiate);
}

test "a client refuses an unknown Initial, and a duplicate reaches its first core" {
    const testing = std.testing;
    const from: Io.net.IpAddress = .{ .ip4 = .loopback(12345) };
    var data: [Conn.min_initial_datagram]u8 = @splat(0);
    data[0] = 0xc3;
    data[4] = 1;
    data[5] = 8;
    for (data[6..14], 0..) |*byte, index| byte.* = @intCast(index + 1);

    var socket: Socket = undefined;
    socket.id_len = 8;
    socket.connections = &.{};
    socket.capacity = 4;
    socket.allow_accept = false;
    socket.live = 0;
    socket.routes = .initContext(.{ .seed = 0 });
    switch (socket.route(&from, &data)) {
        .drop => {},
        else => return error.TestUnexpectedResult,
    }

    socket.allow_accept = true;
    switch (socket.route(&from, &data)) {
        .accept => {},
        else => return error.TestUnexpectedResult,
    }

    var core: Core = undefined;
    core.phase = .handshaking;
    core.peer = from;
    core.initial_id = data[6..14];
    var cores: [1]Core = .{core};
    socket.connections = &cores;
    socket.live = 1;
    switch (socket.route(&from, &data)) {
        .deliver => |connection| try testing.expect(connection == &cores[0]),
        else => return error.TestUnexpectedResult,
    }
    cores[0].phase = .established;
    switch (socket.route(&from, &data)) {
        .deliver => |connection| try testing.expect(connection == &cores[0]),
        else => return error.TestUnexpectedResult,
    }
}

test "a first Initial with the QUIC bit clear is still an Initial" {
    // RFC 9287 §3: a peer that negotiated the parameter may clear the bit, and
    // the machine judges it against that parameter. The socket's pre-filter
    // must not drop the datagram before the machine can.
    const testing = std.testing;
    const from: Io.net.IpAddress = .{ .ip4 = .loopback(9) };
    var data: [Conn.min_initial_datagram]u8 = @splat(0);
    data[0] = 0x83; // long header, QUIC bit clear, type Initial
    data[4] = 1;
    data[5] = 8;
    for (data[6..14], 0..) |*byte, index| byte.* = @intCast(index + 1);

    var socket: Socket = undefined;
    socket.id_len = 8;
    socket.connections = &.{};
    socket.capacity = 4;
    socket.allow_accept = true;
    socket.live = 0;
    socket.routes = .initContext(.{ .seed = 0 });
    switch (socket.route(&from, &data)) {
        .accept => {},
        else => return error.TestUnexpectedResult,
    }
    try testing.expect(isInitial(&data));
}

test "two connections share a socket, a duplicate reaches its own core, and a full pool refuses a third" {
    const testing = std.testing;
    const from: Io.net.IpAddress = .{ .ip4 = .loopback(12345) };

    // Two first Initials with different destination IDs, so the pool has to
    // tell them apart rather than take the first core that will listen.
    var first: [Conn.min_initial_datagram]u8 = @splat(0);
    first[0] = 0xc3;
    first[4] = 1;
    first[5] = 8;
    for (first[6..14], 0..) |*byte, index| byte.* = @intCast(index + 1);
    var second: [Conn.min_initial_datagram]u8 = @splat(0);
    second[0] = 0xc3;
    second[4] = 1;
    second[5] = 8;
    for (second[6..14], 0..) |*byte, index| byte.* = @intCast(index + 0x41);

    var socket: Socket = undefined;
    socket.id_len = 8;
    socket.routes = .initContext(.{ .seed = 0 });
    var cores: [2]Core = undefined;
    for (&cores) |*core| {
        core.phase = .listening;
        core.peer = from;
    }
    socket.connections = &cores;
    socket.capacity = 2;
    socket.allow_accept = true;
    socket.live = 0;

    // What the handler does with `.accept`: claim a listening core and key it.
    const open = struct {
        fn call(cores_: *[2]Core, live: *u16, from_: Io.net.IpAddress, data: []const u8) void {
            for (cores_) |*core| {
                if (core.phase != .listening) continue;
                core.phase = .handshaking;
                core.peer = from_;
                core.initial_id = data[6..14];
                live.* += 1;
                return;
            }
            unreachable;
        }
    }.call;

    switch (socket.route(&from, &first)) {
        .accept => {},
        else => return error.TestUnexpectedResult,
    }
    open(&cores, &socket.live, from, &first);

    switch (socket.route(&from, &second)) {
        .accept => {},
        else => return error.TestUnexpectedResult,
    }
    open(&cores, &socket.live, from, &second);
    try testing.expectEqual(@as(u16, 2), socket.live);

    // Each Initial now goes to the core that owns its destination ID, in
    // whichever slot that core sits.
    for ([_]struct { data: []const u8, core: usize }{
        .{ .data = &first, .core = 0 },
        .{ .data = &second, .core = 1 },
    }) |case| {
        switch (socket.route(&from, case.data)) {
            .deliver => |connection| try testing.expect(connection == &cores[case.core]),
            else => return error.TestUnexpectedResult,
        }
    }

    // A third first Initial has nowhere to go while both cores are live, and
    // it must not take one of them.
    var third: [Conn.min_initial_datagram]u8 = first;
    for (third[6..14], 0..) |*byte, index| byte.* = @intCast(index + 0x61);
    switch (socket.route(&from, &third)) {
        .drop => {},
        else => return error.TestUnexpectedResult,
    }
    try testing.expectEqual(@as(u16, 2), socket.live);
    try testing.expectEqualSlices(u8, first[6..14], cores[0].initial_id);
    try testing.expectEqualSlices(u8, second[6..14], cores[1].initial_id);

    // A retired core frees its slot for the next first Initial.
    cores[0].phase = .closed;
    socket.live -= 1;
    switch (socket.route(&from, &third)) {
        .accept => {},
        else => return error.TestUnexpectedResult,
    }
}
