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
//! The mutex and conditions belong to the socket. The connection record keeps
//! the machine and all protocol state that a pool must multiply later.

const std = @import("std");
const assert = std.debug.assert;

const quic = @import("quic");
const stdx = @import("stdx");

const Io = std.Io;
const Conn = quic.Conn;
const Recovery = quic.Recovery;
const frame = quic.frame;
const Core = @import("Core.zig");

const Socket = @This();

/// The most connections one socket routes between. `SizingLimits.connections`
/// is checked against it where the endpoint is built.
pub const max_connections = 64;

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

/// Destination connection ID to connection, for every live connection on this
/// socket. Capacity is twice the maximum, so probing stays under half full.
pub const Routes = stdx.bounded_array_hash_map.Custom(u64, *Core, CidContext, 2 * max_connections);

/// What the receive task does with one datagram.
pub const Routed = union(enum) {
    deliver: *Core,
    drop,
    stop,
};

/// The caller-owned buffers that the socket's tasks share.
pub const Storage = struct {
    /// The receiver's datagram, filled without the mutex held.
    datagram_in: []u8,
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
mutex: Io.Mutex = .init,
/// The handshake finished, a peer stream arrived, credit grew, or a connection
/// ended. This condition is per socket. It will move per connection when the
/// table lands, so a datagram does not wake waiters on every connection.
changed: Io.Condition = .init,
/// The sender has something to send.
wake: Io.Condition = .init,
group: Io.Group = .init,
/// The zero of every `Conn.Duration` on this socket.
origin: Io.Timestamp,
storage: Storage,
events: Recovery.Events,
/// The only connection. A connection-ID table replaces `route`'s body when the
/// pool grows.
connection: *Core,
/// The destination connection IDs this socket answers for, mutated only with
/// `mutex` held.
routes: Routes = undefined,
/// The width of every connection ID on this socket. `listen` and `connect`
/// issue `Core.id_len`; the test fixtures use one byte.
id_len: u8 = 0,
/// How many connections are in `routes`.
live: u16 = 0,

pub const Options = struct {
    io: Io,
    socket: Io.net.Socket,
    connection: *Core,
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
        .connection = options.connection,
        .storage = options.storage,
        .events = options.events,
        .origin = Io.Timestamp.now(options.io, .awake),
        .id_len = options.id_len,
    };
    self.routes = Routes.initContext(.{ .seed = options.seed });
}

/// Spawn the socket's receive and send tasks.
pub fn start(self: *Socket) Io.ConcurrentError!void {
    try self.group.concurrent(self.io, receiveTask, .{self});
    self.group.concurrent(self.io, sendTask, .{self}) catch |err| {
        self.group.cancel(self.io);
        return err;
    };
}

/// Cancel both tasks and return once neither runs. Idempotent.
pub fn stop(self: *Socket, io: Io) void {
    self.group.cancel(io);
}

/// Close the underlying socket.
pub fn close(self: *Socket, io: Io) void {
    self.socket.close(io);
}

/// Wait for datagrams and hand each one to its connection.
fn receiveTask(self: *Socket) Io.Cancelable!void {
    while (true) {
        // The only wait without the mutex: the sender works meanwhile.
        const message = self.socket.receive(self.io, self.storage.datagram_in) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => |e| {
                try self.mutex.lock(self.io);
                defer self.mutex.unlock(self.io);
                return self.connection.fail(e);
            },
        };
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        switch (self.route(&message.from, message.data)) {
            .deliver => |connection| connection.onDatagram(message.data),
            .drop => continue,
            .stop => return,
        }
    }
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
fn keyOf(id: []const u8) u64 {
    assert(id.len <= 8);
    var bytes: [8]u8 = @splat(0);
    @memcpy(bytes[0..id.len], id);
    return std.mem.readInt(u64, &bytes, .little);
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
    if (self.live == 0) return .stop;
    const id = self.destinationId(data) orelse return .drop;
    const connection = self.routes.get(keyOf(id)) orelse return .drop;
    if (connection.phase == .closed) return .drop;
    // §9: a datagram from another address starts a migration this layer cannot
    // validate, so it is dropped rather than followed.
    if (!from.eql(&connection.peer)) return .drop;
    return .{ .deliver = connection };
}

/// The destination connection ID a datagram names, when it is the width this
/// endpoint issues.
fn destinationId(self: *Socket, data: []const u8) ?[]const u8 {
    const width = self.id_len;
    if (data.len == 0 or width == 0) return null;
    if (data[0] & 0x80 != 0) {
        // Long header: first byte, version, destination-length, destination.
        if (data.len < 6) return null;
        if (data[5] != width or data.len < 6 + width) return null;
        return data[6..][0..width];
    }
    if (data.len < 1 + width) return null;
    return data[1..][0..width];
}

/// Fire the timers, send what is owed, and park until work or a timer wakes it.
fn sendTask(self: *Socket) Io.Cancelable!void {
    try self.mutex.lock(self.io);
    defer self.mutex.unlock(self.io);
    while (try self.connection.turn()) |due| {
        self.wake.waitTimeout(self.io, &self.mutex, due) catch |err| switch (err) {
            error.Timeout => {},
            error.Canceled => return error.Canceled,
        };
    }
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
