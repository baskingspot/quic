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

const Io = std.Io;
const Conn = quic.Conn;
const Recovery = quic.Recovery;
const frame = quic.frame;
const Core = @import("Core.zig");

const Socket = @This();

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

pub const Options = struct {
    io: Io,
    socket: Io.net.Socket,
    connection: *Core,
    storage: Storage,
    events: Recovery.Events,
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
    };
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

/// Find the connection for a datagram. One connection needs only its peer
/// check. A connection-ID table replaces this body when the pool grows.
fn route(self: *Socket, from: *const Io.net.IpAddress, data: []const u8) Routed {
    _ = data;
    const connection = self.connection;
    if (connection.phase == .closed) return .stop;
    // §9: a datagram from another address starts a migration this layer cannot
    // validate, so it is dropped rather than followed.
    if (!from.eql(&connection.peer)) return .drop;
    return .{ .deliver = connection };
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
