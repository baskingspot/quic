//! The receiving half of a stream, RFC 9000 §3.2, with §4 flow control.
//!
//! Data arrives out of order and is reassembled into a contiguous byte stream
//! in a ring buffer the caller owns. The stream knows three offsets: what has
//! been received, what is contiguous from the read point, and how much the peer
//! is allowed to send. The last is the one §4.1 makes a connection error:
//! "A receiver MUST close the connection with an error of type
//! FLOW_CONTROL_ERROR if the sender violates the advertised connection or
//! stream data limits."
//!
//! The ring is indexed by absolute offset modulo capacity, so a byte's position
//! never moves and reading does not shift anything.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const FlowControl = @import("FlowControl.zig");
const RangePool = @import("RangePool.zig");

const ReceiveStream = @This();

pub const State = enum {
    recv,
    /// A FIN has been seen, so the final size is known (§3.2).
    size_known,
    /// Every byte is here, waiting for the application.
    data_recvd,
    /// The application read to the final size. Terminal.
    data_read,
    /// A RESET_STREAM arrived.
    reset_recvd,
    /// The application consumed the reset. Terminal.
    reset_read,
};

pub const Error = error{
    /// FLOW_CONTROL_ERROR: the peer exceeded the stream limit (§4.1).
    FlowControl,
    /// FINAL_SIZE_ERROR: the final size changed, or data arrived past it (§4.5).
    FinalSize,
    /// STREAM_STATE_ERROR: the stream cannot accept this (§3.2).
    StreamState,
    /// More out-of-order runs are outstanding than the reassembly table holds.
    /// This is the table's limit, not the ring's: a frame that does not fit the
    /// ring is backpressure, see `Stored`.
    TooManyGaps,
};

/// The application-visible contents of a RESET_STREAM (§19.4).
pub const Reset = struct {
    error_code: u64,
    /// The exact final size from the wire, which is also the stream's
    /// flow-control charge (§4.5).
    final_size: u64,
};

/// What happened to a STREAM frame's payload.
pub const Stored = enum {
    /// The bytes are in the ring.
    accepted,
    /// The ring has no room. The stream is unchanged: nothing was stored and no
    /// range was recorded, so the caller can read, or widen its window, and
    /// offer the same frame again. A peer that respected the advertised window
    /// did nothing wrong, which is why this is not an error.
    backpressure,
};

const Range = RangePool.Range;

/// How many disjoint out-of-order runs are stored inline per stream before
/// spilling into the connection's shared `RangePool`.
pub const pending_capacity = RangePool.inline_capacity;

id: u64,
state: State,
/// The reassembly ring. Borrowed; the stream owns nothing.
buffer: []u8,
/// The first byte the application has not read.
read_offset: u64,
/// The end of the contiguous run that starts at `read_offset`.
contiguous_end: u64,
pending: [pending_capacity]Range,
pending_len: usize,
/// Optional connection-wide shared overflow pool attached by `Conn`.
range_pool: ?*RangePool,
overflow_head: u16,
/// The connection's receive credit candidates and cumulative read count.
credit: ?*std.bit_set.Integer(64),
credit_bit: u6,
consumed: ?*u64,
/// The flow-control charge: the highest data end, or the final size once
/// FIN or RESET_STREAM declares it, even if some bytes never arrive.
highest: u64,
/// §4.1: the limit we last advertised, as an absolute offset.
limit: u64,
/// §4.2: the size of the receive window this endpoint keeps ahead of
/// `read_offset`. It starts at the advertised limit's window and grows up to
/// `max_window` when the application consumes it quickly enough.
window_size: u64,
/// The largest window the caller's ring can hold. Autotuning never grows past
/// this; a ring larger than the initial limit is the caller's choice.
max_window: u64,
/// Monotonic time of the last organic MAX_STREAM_DATA raise, for the RTT
/// heuristic. Zero means no raise has been sent yet.
last_update: ?u64,
/// Whether receive flow-control autotuning wanted to grow past `max_window`
/// (cleared when `resize` replaces the ring with a larger buffer).
window_capped: bool,
/// The final size, once a FIN or a RESET_STREAM tells us (§4.5).
final_size: ?u64 = null,
reset_code: ?u64 = null,
stop_sending_code: ?u64 = null,

pub fn init(id: u64, buffer: []u8, limit: u64) ReceiveStream {
    assert(buffer.len > 0);
    return .{
        .id = id,
        .state = .recv,
        .buffer = buffer,
        .read_offset = 0,
        .contiguous_end = 0,
        .pending = undefined,
        .pending_len = 0,
        .range_pool = null,
        .overflow_head = RangePool.none,
        .credit = null,
        .credit_bit = 0,
        .consumed = null,
        .highest = 0,
        .limit = limit,
        .window_size = limit,
        // The ring bounds growth when it can hold the window. A ring smaller
        // than the initial limit cannot grow and keeps the stream's existing
        // backpressure behavior.
        .max_window = @max(limit, buffer.len),
        .last_update = null,
        .window_capped = false,
        .final_size = null,
        .reset_code = null,
        .stop_sending_code = null,
    };
}

pub fn isTerminal(self: *const ReceiveStream) bool {
    return self.state == .data_read or self.state == .reset_read;
}

/// Attach the connection's shared overflow pool so heavy burst reordering can
/// track up to `pending_capacity + RangePool.capacity` disjoint gaps.
pub fn attachPool(self: *ReceiveStream, pool: *RangePool) void {
    assert(self.overflow_head == RangePool.none);
    self.range_pool = pool;
}

/// Return any overflow nodes held by this stream back to the shared pool.
pub fn releasePool(self: *ReceiveStream) void {
    RangePool.release(self.range_pool, &self.overflow_head, &self.pending_len);
}

/// Track the quarter-window threshold. The target still depends on the RTT
/// at send time. Loss of an earlier limit is a separate reason to send.
pub fn track(self: *ReceiveStream, word: *std.bit_set.Integer(64), bit: u6, consumed: *u64) void {
    self.credit = word;
    self.credit_bit = bit;
    self.consumed = consumed;
    self.refreshCredit();
}

fn refreshCredit(self: *const ReceiveStream) void {
    const word = self.credit orelse return;
    // At windows below four bytes, the quarter rounds to zero. Keep a
    // candidate only if a larger target is possible, even with autotuning.
    const can_grow = self.window_size > 0 and self.read_offset + self.max_window > self.limit;
    word.setValue(self.credit_bit, self.state == .recv and can_grow and
        updateDue(self.limit, self.read_offset, self.window_size));
}

fn consume(self: *ReceiveStream, n: usize) void {
    self.read_offset += n;
    if (self.consumed) |total| total.* += n;
    self.refreshCredit();
}

/// Bytes the application may read now.
pub fn readable(self: *const ReceiveStream) u64 {
    return self.contiguous_end - self.read_offset;
}

/// §4.2: the limit this receiver is willing to enforce. Advertising less than
/// what the ring can hold is how a small initial window leaves room for
/// autotuning; advertising more cannot be buffered.
pub fn window(self: *const ReceiveStream) u64 {
    return self.read_offset + self.window_size;
}

/// §4.2: the limit to put in a MAX_STREAM_DATA frame, or null when the peer
/// already has enough credit.
///
/// The raise is held back until a quarter of the window has been consumed.
/// Sending on every read call would spend a frame per call, and waiting for the
/// peer to hit the limit would stall it: a quarter window is the point where
/// the peer still has room to send while the frame is in flight.
pub fn nextMaxStreamData(self: *const ReceiveStream) ?u64 {
    if (self.state != .recv) return null;

    // §4.1: the limit is an absolute offset, and it only ever grows, so the
    // read position can never be past it.
    assert(self.limit >= self.read_offset);

    if (!updateDue(self.limit, self.read_offset, self.window_size)) return null;
    const target = self.window();
    if (target <= self.limit) return null;
    return target;
}

/// `nextMaxStreamData` with the window autotune applied at send time. The
/// caller must commit the result with `commitMaxStreamData` once the frame is
/// sealed.
pub fn nextMaxStreamDataTuned(self: *const ReceiveStream, now: u64, rtt: u64) ?u64 {
    if (self.state != .recv) return null;
    assert(self.limit >= self.read_offset);
    if (!updateDue(self.limit, self.read_offset, self.window_size)) return null;
    const next_window = self.tunedWindow(now, rtt);
    const target = self.read_offset + next_window;
    if (target <= self.limit) return null;
    return target;
}

/// Record the start of the first autotuning epoch when bytes first arrive on
/// this stream so the first MAX_STREAM_DATA can double immediately instead of
/// spending an extra RTT at the initial window.
pub fn noteDataReceived(self: *ReceiveStream, now: u64) void {
    if (self.last_update == null) self.last_update = now;
}

/// The window target for an organic raise at `now`.
pub fn tunedWindow(self: *const ReceiveStream, now: u64, rtt: u64) u64 {
    return FlowControl.tuned(
        self.window_size,
        self.max_window,
        self.last_update,
        now,
        rtt,
    );
}

/// §4.2: a MAX_STREAM_DATA carrying `limit` was sealed at `now`.
pub fn commitMaxStreamData(self: *ReceiveStream, limit: u64, now: u64) void {
    if (limit <= self.limit) return;
    assert(limit >= self.read_offset);
    self.limit = limit;
    self.window_size = @min(limit - self.read_offset, self.max_window);
    self.last_update = now;
    self.refreshCredit();
}

/// Whether receive flow-control autotuning wants a larger ring buffer than
/// `max_window` (either a prior `MAX_STREAM_DATA` was capped at `max_window`,
/// or a quarter-window has already been consumed within two smoothed RTTs).
pub fn isAtWindowCeiling(self: *const ReceiveStream, now: u64, rtt: u64) bool {
    if (self.state != .recv) return false;
    if (self.window_size < self.max_window) return false;
    if (self.window_capped) return true;
    if (self.nextMaxStreamData() == null) return false;
    return FlowControl.tuned(
        self.window_size,
        self.max_window *| 2,
        self.last_update,
        now,
        rtt,
    ) > self.max_window;
}

/// Replace the backing receive ring with `new_buf`, re-indexing all unread
/// contiguous bytes and out-of-order reassembly ranges to their new modulo
/// positions, updating `max_window = new_buf.len`, and returning the previous
/// buffer. Enforces RFC 9000 §4.1 by returning `error.NoSpace` if `new_buf`
/// cannot hold the already-advertised receive window `limit - read_offset` (or
/// any buffered bytes up to `highest`). The caller must ensure no slice
/// borrowed via `peekContiguous` remains in use.
pub fn resize(self: *ReceiveStream, new_buf: []u8) error{NoSpace}![]u8 {
    assert(self.limit >= self.read_offset);
    assert(self.contiguous_end >= self.read_offset);
    const required: u64 = @max(self.limit, self.highest) - self.read_offset;
    if (new_buf.len == 0 or new_buf.len < required) return error.NoSpace;
    if (new_buf.ptr == self.buffer.ptr and new_buf.len == self.buffer.len) return self.buffer;
    assert(!slicesOverlap(new_buf, self.buffer));

    const contig_len: usize = @intCast(self.contiguous_end - self.read_offset);
    if (contig_len > 0) {
        copyRing(new_buf, self.buffer, self.read_offset, contig_len);
    }

    const inline_count = @min(self.pending_len, pending_capacity);
    for (self.pending[0..inline_count]) |run| {
        const len: usize = @intCast(run.end - run.start);
        copyRing(new_buf, self.buffer, run.start, len);
    }
    if (self.range_pool) |pool| {
        var cur = self.overflow_head;
        while (cur != RangePool.none) {
            const start = pool.starts[cur];
            const end = pool.ends[cur];
            const len: usize = @intCast(end - start);
            copyRing(new_buf, self.buffer, start, len);
            cur = pool.next[cur];
        }
    }

    const old = self.buffer;
    self.buffer = new_buf;
    self.max_window = new_buf.len;
    self.window_size = @min(self.window_size, self.max_window);
    self.window_capped = false;
    self.refreshCredit();
    return old;
}

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return a_start < b_start + b.len and b_start < a_start + a.len;
}

fn copyRing(dst: []u8, src: []const u8, start_offset: u64, len: usize) void {
    assert(len <= src.len);
    assert(len <= dst.len);
    var offset = start_offset;
    var remaining = len;
    while (remaining > 0) {
        const src_idx: usize = @intCast(offset % src.len);
        const dst_idx: usize = @intCast(offset % dst.len);
        const chunk = @min(remaining, @min(src.len - src_idx, dst.len - dst_idx));
        @memcpy(dst[dst_idx..][0..chunk], src[src_idx..][0..chunk]);
        offset += chunk;
        remaining -= chunk;
    }
}

fn updateDue(limit: u64, read_offset: u64, window_size: u64) bool {
    const available = limit - read_offset;
    const threshold = window_size - window_size / 4;
    return available <= threshold;
}

/// Take a STREAM frame's payload.
pub fn onData(self: *ReceiveStream, offset: u64, data: []const u8, fin: bool) Error!Stored {
    // §3.2 lets a receiver discard everything on a stream it has reset, and
    // §4.5 makes data past the final size a connection error a receiver MAY
    // raise. This one does not: once the application has read the stream, late
    // retransmissions are the peer catching up with its own acknowledgments,
    // not a violation worth closing over.
    if (self.state == .reset_recvd or self.state == .reset_read) return .accepted;
    if (self.state == .data_read) return .accepted;

    const end = offset + data.len;
    if (fin) {
        try self.checkFinalSize(end);
    } else if (self.final_size) |size| {
        if (end > size) return error.FinalSize;
    }

    // §4.1: the limit is an absolute offset, and the final size counts against
    // it whether or not every byte was sent.
    if (end > self.limit) return error.FlowControl;

    // A frame inside the advertised window always fits the ring, which is at
    // least as large as the maximum window. A caller that advertised more than
    // it can hold gets backpressure, not an error, and the stream stays exactly
    // as it was.
    if (data.len > 0 and end > self.read_offset and
        end - self.read_offset > self.buffer.len)
    {
        return .backpressure;
    }

    // Book the range before copying bytes or recording FIN so `TooManyGaps`
    // leaves the stream unchanged.
    if (data.len > 0) {
        try self.noteRange(offset, end);
        self.store(offset, data);
    }
    // §4.5: a bare FIN declares a final size. An empty non-FIN does not.
    if (data.len > 0 or fin) self.highest = @max(self.highest, end);

    if (fin and self.final_size == null) self.final_size = end;
    if (fin and self.state == .recv) {
        self.state = .size_known;
        self.refreshCredit();
    }
    if (self.final_size) |size| {
        if (self.contiguous_end >= size) {
            switch (self.state) {
                .recv, .size_known => self.state = .data_recvd,
                else => {},
            }
        }
    }
    return .accepted;
}

/// RFC 9000 §20.1: both ways to declare the final size must cover all
/// previously received data and agree with any earlier declaration.
fn checkFinalSize(self: *const ReceiveStream, size: u64) Error!void {
    if (size < self.highest) return error.FinalSize;
    if (self.final_size) |known| {
        if (size != known) return error.FinalSize;
    }
}

/// Check a RESET_STREAM without a state change. Return the extra credit
/// it needs, or null for a duplicate or a terminal stream. A first reset
/// can cost zero and still need an event.
pub fn resetDelta(self: *const ReceiveStream, final_size: u64) Error!?u64 {
    try self.checkFinalSize(final_size);
    if (final_size > self.limit) return error.FlowControl;
    if (self.state == .reset_recvd or self.isTerminal()) return null;
    return final_size - self.highest;
}

/// §3.2: a RESET_STREAM. Legal in Recv, Size Known, and after the data is in.
pub fn onReset(self: *ReceiveStream, error_code: u64, final_size: u64) Error!void {
    _ = (try self.resetDelta(final_size)) orelse return;
    self.highest = final_size;
    self.final_size = final_size;
    self.reset_code = error_code;
    self.state = .reset_recvd;
    self.refreshCredit();
}

/// §3.5: the application is no longer interested. Returns the error code to put
/// in a STOP_SENDING frame, or null when there is nothing to send.
///
/// The first call wins. A second one, such as `Stream.close` from a handler's
/// `defer` after it already stopped with a code, is a no-op: rewriting the
/// code would put 0 on the wire and lose the application's.
///
/// STREAM frames that arrive afterwards still count against flow control, so
/// this does not stop `onData` from accounting; it stops it from storing.
pub fn onStopSending(self: *ReceiveStream, error_code: u64) ?u64 {
    if (self.state != .recv and self.state != .size_known) return null;
    if (self.stop_sending_code != null) return null;
    self.stop_sending_code = error_code;
    return error_code;
}

/// Borrow the longest contiguous readable byte slice directly inside the
/// receive ring (up to the ring wrap boundary). Returns an empty slice when no
/// bytes are contiguous yet; call `advanceRead(n)` after consuming `n` bytes.
pub fn peekContiguous(self: *ReceiveStream) Error![]const u8 {
    if (self.state == .reset_recvd or self.state == .reset_read) return error.StreamState;
    const avail = self.readable();
    if (avail == 0) {
        self.settleRead();
        return &.{};
    }
    const start: usize = @intCast(self.read_offset % self.buffer.len);
    const count: usize = @intCast(@min(avail, self.buffer.len - start));
    return self.buffer[start..][0..count];
}

/// Consume `n` in-order bytes without storing them in `buffer`.
///
/// The caller must verify `.recv`, no unread or out-of-order bytes, and an
/// offset equal to `read_offset`. Advancing the read offset makes direct
/// consumption replenish stream and connection credit like `advanceRead`.
pub fn advanceInOrderDirect(self: *ReceiveStream, n: usize) void {
    assert(self.state == .recv);
    assert(self.readable() == 0);
    assert(self.pending_len == 0);
    const count: u64 = @intCast(n);
    const end = self.read_offset + count;
    assert(end <= self.limit);
    self.contiguous_end = end;
    self.highest = @max(self.highest, end);
    self.consume(n);
}

/// Advance the read offset after consuming `n` bytes borrowed from
/// `peekContiguous`, settling `.data_read` once `final_size` is reached.
pub fn advanceRead(self: *ReceiveStream, n: usize) Error!void {
    if (self.state == .reset_recvd or self.state == .reset_read) return error.StreamState;
    assert(n <= self.readable());
    self.consume(n);
    self.settleRead();
}

/// Copy up to `dest.len` contiguous bytes out and advance the read point.
pub fn readInto(self: *ReceiveStream, dest: []u8) Error!usize {
    if (self.state == .reset_recvd or self.state == .reset_read) return error.StreamState;
    const count: usize = @intCast(@min(self.readable(), dest.len));
    if (count == 0) {
        self.settleRead();
        return 0;
    }

    const start: usize = @intCast(self.read_offset % self.buffer.len);
    const first = @min(count, self.buffer.len - start);
    @memcpy(dest[0..first], self.buffer[start..][0..first]);
    if (first < count) {
        @memcpy(dest[first..count], self.buffer[0 .. count - first]);
    }
    self.consume(count);
    self.settleRead();
    return count;
}

/// §3.2: once the application has consumed a reset, the stream is done.
pub fn readReset(self: *ReceiveStream) Error!Reset {
    if (self.state != .reset_recvd) return error.StreamState;
    self.state = .reset_read;
    return .{
        .error_code = self.reset_code orelse unreachable,
        .final_size = self.final_size orelse unreachable,
    };
}

fn settleRead(self: *ReceiveStream) void {
    if (self.final_size) |size| {
        if (self.read_offset >= size and (self.state == .data_recvd or self.state == .size_known)) {
            self.state = .data_read;
        }
    }
}

fn store(self: *ReceiveStream, offset: u64, data: []const u8) void {
    const end = offset + data.len;
    if (end <= self.read_offset) return;
    const skip: usize = if (offset < self.read_offset) @intCast(self.read_offset - offset) else 0;
    const src = data[skip..];
    assert(src.len <= self.buffer.len);
    const start: usize = @intCast((offset + skip) % self.buffer.len);
    const first = @min(src.len, self.buffer.len - start);
    @memcpy(self.buffer[start..][0..first], src[0..first]);
    if (first < src.len) {
        @memcpy(self.buffer[0 .. src.len - first], src[first..]);
    }
}

fn noteRange(self: *ReceiveStream, start: u64, end: u64) Error!void {
    if (end <= self.contiguous_end) return;
    if (start <= self.contiguous_end) {
        self.contiguous_end = end;
        self.absorb();
        return;
    }
    RangePool.insert(
        self.range_pool,
        &self.pending,
        &self.overflow_head,
        &self.pending_len,
        start,
        end,
    ) catch return error.TooManyGaps;
}

fn absorb(self: *ReceiveStream) void {
    RangePool.absorb(
        self.range_pool,
        &self.pending,
        &self.overflow_head,
        &self.pending_len,
        &self.contiguous_end,
    );
}

test "RFC 9000 §3.2, in-order data is read and the stream ends cleanly" {
    var ring: [16]u8 = undefined;
    var stream: ReceiveStream = .init(0, &ring, 16);

    _ = try stream.onData(0, "hello", false);
    try testing.expectEqual(@as(u64, 5), stream.readable());
    try testing.expectEqual(State.recv, stream.state);

    _ = try stream.onData(5, " world", true);
    try testing.expectEqual(@as(u64, 11), stream.readable());
    // §3.2: the FIN tells us the final size, and with all the data here the
    // stream is Data Recvd.
    try testing.expectEqual(@as(?u64, 11), stream.final_size);
    try testing.expectEqual(State.data_recvd, stream.state);

    var out: [16]u8 = undefined;
    const read = try stream.readInto(&out);
    try testing.expectEqual(@as(usize, 11), read);
    try testing.expectEqualStrings("hello world", out[0..read]);
    try testing.expectEqual(State.data_read, stream.state);
    try testing.expect(stream.isTerminal());
}

test "RFC 9000 §2.2, out-of-order data reassembles into a contiguous stream" {
    var ring: [32]u8 = undefined;
    var stream: ReceiveStream = .init(4, &ring, 32);

    // The tail arrives first: nothing is readable yet.
    _ = try stream.onData(5, "fghij", false);
    try testing.expectEqual(@as(u64, 0), stream.readable());
    try testing.expectEqual(@as(u64, 10), stream.highest);

    // The head arrives and the run joins it.
    _ = try stream.onData(0, "abcde", false);
    try testing.expectEqual(@as(u64, 10), stream.readable());
    try testing.expectEqual(State.recv, stream.state);

    var out: [32]u8 = undefined;
    const read = try stream.readInto(&out);
    try testing.expectEqualStrings("abcdefghij", out[0..read]);
}

test "RFC 9000 §3.2 and §4.1, the stream limit is an absolute offset" {
    var ring: [64]u8 = undefined;
    var stream: ReceiveStream = .init(0, &ring, 10);

    _ = try stream.onData(0, "0123456789", false);
    try testing.expectEqual(@as(u64, 10), stream.readable());

    // One byte past the advertised limit is a connection error, not a dropped
    // byte (§4.1: FLOW_CONTROL_ERROR).
    try testing.expectError(error.FlowControl, stream.onData(10, "x", false));
    // A frame that starts past it is the same violation.
    try testing.expectError(error.FlowControl, stream.onData(20, "y", false));
    // A FIN at exactly the limit is legal: it sets no byte past it. One byte
    // further is a violation, because the final size consumes credit (§4.5).
    _ = try stream.onData(10, "", true);
    try testing.expectEqual(@as(?u64, 10), stream.final_size);
    var other: ReceiveStream = .init(0, &ring, 10);
    try testing.expectError(error.FlowControl, other.onData(11, "", true));
}

test "RFC 9000 §4.5, the final size cannot change" {
    var ring: [32]u8 = undefined;
    var stream: ReceiveStream = .init(0, &ring, 32);

    _ = try stream.onData(0, "abcd", true);
    try testing.expectEqual(@as(?u64, 4), stream.final_size);
    try testing.expectEqual(State.data_recvd, stream.state);

    // Data past the final size.
    try testing.expectError(error.FinalSize, stream.onData(4, "e", false));
    // A reset with another final size.
    try testing.expectError(error.FinalSize, stream.onReset(0, 6));
}

// RFC 9000 §§4.5 and 20.1: even a first final size must cover all data,
// including a range that the application cannot read across a gap.
test "RFC 9000 §4.5, neither RESET_STREAM nor FIN can set a final size below received data" {
    var ring: [16]u8 = undefined;
    var stream: ReceiveStream = .init(0, &ring, 16);
    _ = try stream.onData(8, "ij", false);
    try testing.expectError(error.FinalSize, stream.onReset(7, 9));
    try testing.expectError(error.FinalSize, stream.onData(0, "abc", true));
    try testing.expectError(error.FinalSize, stream.onData(9, "", true));
    try testing.expectError(error.FlowControl, stream.onReset(7, 17));
    try testing.expectEqual(State.recv, stream.state);
    try testing.expectEqual(@as(u64, 10), stream.highest);
    try testing.expectEqual(@as(u64, 0), stream.readable());
    try testing.expectEqual(@as(usize, 1), stream.pending_len);
    try testing.expectEqual(@as(?u64, null), stream.final_size);
    try testing.expectEqual(@as(?u64, null), stream.reset_code);

    _ = try stream.onData(0, "abcdefgh", false);
    try testing.expectEqualStrings("abcdefghij", try stream.peekContiguous());
    try stream.onReset(7, 10);
    try stream.onReset(8, 10);
    try testing.expectEqual(@as(u64, 7), (try stream.readReset()).error_code);
}

test "RFC 9000 §3.2, a reset ends the stream and the application collects the code" {
    var ring: [32]u8 = undefined;
    var stream: ReceiveStream = .init(0, &ring, 32);

    _ = try stream.onData(0, "abc", false);
    try stream.onReset(0x42, 3);
    try testing.expectEqual(State.reset_recvd, stream.state);
    try testing.expectEqual(@as(?u64, 0x42), stream.reset_code);

    // Reading data after a reset is an application error.
    var out: [8]u8 = undefined;
    try testing.expectError(error.StreamState, stream.readInto(&out));

    const reset = try stream.readReset();
    try testing.expectEqual(@as(u64, 0x42), reset.error_code);
    try testing.expectEqual(@as(u64, 3), reset.final_size);
    try testing.expectEqual(State.reset_read, stream.state);
    try testing.expect(stream.isTerminal());

    // A reset after a reset is not the application's business any more.
    try stream.onReset(1, 3);
    try testing.expectEqual(@as(?u64, 0x42), stream.reset_code);
}

test "RFC 9000 §4.2, the receiver owes a MAX_STREAM_DATA after the application reads" {
    var ring: [16]u8 = undefined;
    var stream: ReceiveStream = .init(0, &ring, 16);

    // With nothing read, the window is what we already advertised.
    try testing.expectEqual(@as(?u64, null), stream.nextMaxStreamData());

    _ = try stream.onData(0, "0123456789", false);
    var out: [16]u8 = undefined;
    _ = try stream.readInto(&out);

    // Ten bytes freed, so the new limit is ten bytes further on.
    try testing.expectEqual(@as(?u64, 10 + 16), stream.nextMaxStreamData());
    try testing.expectEqual(@as(u64, 26), stream.window());
}

test "RFC 9000 §4.2, the stream receive window autotunes within the ring" {
    var ring: [256]u8 = undefined;
    var stream: ReceiveStream = .init(0, &ring, 64);
    _ = try stream.onData(0, &@as([64]u8, @splat(0x61)), false);
    var out: [64]u8 = undefined;
    _ = try stream.readInto(out[0..16]);

    // The first organic raise only records the clock and keeps the window.
    const first = stream.nextMaxStreamDataTuned(1_000, 100) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 80), first);
    stream.commitMaxStreamData(first, 1_000);
    try testing.expectEqual(@as(u64, 64), stream.window_size);
    _ = try stream.onData(64, &@as([16]u8, @splat(0x62)), false);
    _ = try stream.readInto(out[0..16]);

    // Another raise within two RTTs doubles the window.
    const second = stream.nextMaxStreamDataTuned(1_050, 100) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 160), second);
    stream.commitMaxStreamData(second, 1_050);
    try testing.expectEqual(@as(u64, 128), stream.window_size);
    _ = try stream.onData(80, &@as([80]u8, @splat(0x63)), false);
    _ = try stream.readInto(out[0..32]);

    // The next quick raise doubles again, then stops at the ring capacity.
    const third = stream.nextMaxStreamDataTuned(1_100, 100) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 320), third);
    stream.commitMaxStreamData(third, 1_100);
    try testing.expectEqual(@as(u64, 256), stream.window_size);
    _ = try stream.onData(160, &@as([160]u8, @splat(0x64)), false);
    _ = try stream.readInto(out[0..64]);

    // A slow raise leaves the window at the ring maximum.
    const capped = stream.nextMaxStreamDataTuned(2_000, 100) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 384), capped);
    stream.commitMaxStreamData(capped, 2_000);
    try testing.expectEqual(@as(u64, 256), stream.window_size);
}

test "RFC 9000 §3.5, STOP_SENDING is answered once and only while receiving" {
    var ring: [16]u8 = undefined;
    var stream: ReceiveStream = .init(0, &ring, 16);
    try testing.expectEqual(@as(?u64, 7), stream.onStopSending(7));
    // The first code wins: a close after the stop must not rewrite it.
    try testing.expectEqual(@as(?u64, null), stream.onStopSending(9));
    try testing.expectEqual(@as(?u64, 7), stream.stop_sending_code);
    // Frames after the stop are still accounted for flow control.
    _ = try stream.onData(0, "abc", false);
    try testing.expectEqual(@as(u64, 3), stream.highest);

    // Once the stream is reset, there is nothing left to ask the peer to stop.
    try stream.onReset(1, 3);
    try testing.expectEqual(@as(?u64, null), stream.onStopSending(7));
}

/// A stream in the given state, over the caller's ring.
fn inState(state: State, ring: []u8) ReceiveStream {
    var stream: ReceiveStream = .init(0, ring, 16);
    switch (state) {
        .recv => {},
        .size_known => _ = stream.onData(0, "ab", true) catch unreachable,
        .data_recvd => {
            _ = stream.onData(0, "ab", true) catch unreachable;
        },
        .data_read => {
            _ = stream.onData(0, "ab", true) catch unreachable;
            var out: [4]u8 = undefined;
            _ = stream.readInto(&out) catch unreachable;
        },
        .reset_recvd => stream.onReset(1, 2) catch unreachable,
        .reset_read => {
            stream.onReset(1, 2) catch unreachable;
            _ = stream.readReset() catch unreachable;
        },
    }
    return stream;
}

test "RFC 9000 §3.2, every operation in every receiving state" {
    inline for (std.meta.tags(State)) |state| {
        var ring: [16]u8 = undefined;

        // onData: data is always accepted while the stream is live, and after a
        // reset or a full read it is ignored rather than refused.
        {
            var stream = inState(state, &ring);
            const stored = try stream.onData(0, "xy", false);
            switch (state) {
                .recv, .size_known => try testing.expectEqual(Stored.accepted, stored),
                else => try testing.expectEqual(Stored.accepted, stored),
            }
        }

        // onReset: legal until the application has finished with the stream.
        {
            var stream = inState(state, &ring);
            const result = stream.onReset(3, 2);
            switch (state) {
                .data_read, .reset_read => try result,
                else => try result,
            }
        }

        // readInto: reading a reset stream is the application's mistake.
        {
            var stream = inState(state, &ring);
            var out: [4]u8 = undefined;
            const result = stream.readInto(&out);
            switch (state) {
                .reset_recvd, .reset_read => try testing.expectError(error.StreamState, result),
                else => _ = try result,
            }
        }

        // readReset: only a reset stream has a code to collect.
        {
            var stream = inState(state, &ring);
            const result = stream.readReset();
            switch (state) {
                .reset_recvd => try testing.expectEqual(Reset{ .error_code = 1, .final_size = 2 }, try result),
                else => try testing.expectError(error.StreamState, result),
            }
        }
    }
}

test "RFC 9000 §2.2, overlapping and duplicate ranges are idempotent" {
    var ring: [32]u8 = undefined;
    var stream: ReceiveStream = .init(0, &ring, 32);

    _ = try stream.onData(0, "abcdef", false);
    // The same bytes again, and a range that overlaps both ends.
    _ = try stream.onData(0, "abcdef", false);
    _ = try stream.onData(2, "cdefgh", false);

    try testing.expectEqual(@as(u64, 8), stream.readable());
    var out: [16]u8 = undefined;
    const read = try stream.readInto(&out);
    try testing.expectEqualStrings("abcdefgh", out[0..read]);

    // A duplicate that arrives behind the read point is not an error.
    _ = try stream.onData(0, "ab", false);
    try testing.expectEqual(@as(u64, 0), stream.readable());
}

test "RFC 9000 §4.5, a FIN in the middle of the range and data past it" {
    var ring: [32]u8 = undefined;
    var stream: ReceiveStream = .init(0, &ring, 32);

    // A FIN with data: the final size is offset plus length.
    _ = try stream.onData(2, "cd", true);
    try testing.expectEqual(@as(?u64, 4), stream.final_size);
    try testing.expectEqual(State.size_known, stream.state);

    // Data past that final size is FINAL_SIZE_ERROR, even though the stream is
    // not complete.
    try testing.expectError(error.FinalSize, stream.onData(4, "e", false));

    // The gap closes and the stream completes.
    _ = try stream.onData(0, "ab", false);
    try testing.expectEqual(State.data_recvd, stream.state);

    // Exactly at the final size with no bytes is legal and changes nothing.
    _ = try stream.onData(4, "", false);
    try testing.expectEqual(State.data_recvd, stream.state);
}

test "the ring is the caller's limit, and a full one is backpressure" {
    var ring: [4]u8 = undefined;
    // A window larger than the ring: the caller advertised more than it holds.
    var stream: ReceiveStream = .init(0, &ring, 32);

    _ = try stream.onData(0, "abcd", false);
    try testing.expectEqual(@as(u64, 4), stream.readable());

    // The fifth byte does not fit. The stream is unchanged, and the caller can
    // read and offer it again.
    try testing.expectEqual(Stored.backpressure, try stream.onData(4, "e", false));
    try testing.expectEqual(@as(u64, 4), stream.readable());
    try testing.expectEqual(@as(u64, 4), stream.highest);

    var out: [4]u8 = undefined;
    _ = try stream.readInto(&out);
    try testing.expectEqual(Stored.accepted, try stream.onData(4, "e", false));
    try testing.expectEqual(@as(u64, 1), stream.readable());
}

test "RFC 9000 §2.2, ring wrap-around stores and reads across the buffer boundary" {
    var ring: [8]u8 = undefined;
    var stream: ReceiveStream = .init(0, &ring, 64);

    // Advance read_offset to 5 so the next 6-byte write wraps across index 8 -> 0.
    try testing.expectEqual(Stored.accepted, try stream.onData(0, "01234", false));
    var out: [8]u8 = undefined;
    try testing.expectEqual(@as(usize, 5), try stream.readInto(out[0..5]));
    try testing.expectEqualStrings("01234", out[0..5]);

    // Write 6 bytes starting at offset 5 (indices 5,6,7,0,1,2) with a 2-byte
    // duplicate prefix behind read_offset.
    try testing.expectEqual(Stored.accepted, try stream.onData(3, "34abcdef", false));
    try testing.expectEqual(@as(u64, 6), stream.readable());
    try testing.expectEqual(@as(usize, 6), try stream.readInto(out[0..6]));
    try testing.expectEqualStrings("abcdef", out[0..6]);
}

test "RFC 9000 §2.2, a full gap table coalesces abutting, duplicate, and bridging frames" {
    const ring_len = (pending_capacity + 4) * 4;
    var ring: [ring_len]u8 = @splat(0);
    var stream: ReceiveStream = .init(0, &ring, ring_len);

    // Fill every slot in `pending` with disjoint 2-byte runs starting at offset 4.
    var i: u64 = 0;
    while (i < pending_capacity) : (i += 1) {
        try testing.expectEqual(Stored.accepted, try stream.onData(4 + i * 4, "ab", false));
    }
    try testing.expectEqual(@as(usize, pending_capacity), stream.pending_len);

    // Extending the tail run, duplicating an existing run, and bridging two runs
    // must all coalesce before checking capacity.
    const tail_end = 4 + (pending_capacity - 1) * 4 + 2;
    try testing.expectEqual(Stored.accepted, try stream.onData(tail_end, "c", false));
    try testing.expectEqual(@as(usize, pending_capacity), stream.pending_len);
    try testing.expectEqual(Stored.accepted, try stream.onData(4, "ab", false));
    try testing.expectEqual(@as(usize, pending_capacity), stream.pending_len);

    // A genuinely new disjoint run fails with TooManyGaps and leaves the stream
    // untouched (highest, final_size, pending_len, and ring bytes).
    const before_highest = stream.highest;
    const extra_offset = tail_end + 3;
    try testing.expectError(error.TooManyGaps, stream.onData(extra_offset, "zz", true));
    try testing.expectEqual(before_highest, stream.highest);
    try testing.expectEqual(@as(?u64, null), stream.final_size);
    try testing.expectEqual(@as(usize, pending_capacity), stream.pending_len);
    try testing.expectEqual(@as(u8, 0), ring[@intCast(extra_offset % ring.len)]);

    // Bridging runs 0 and 1 reduces pending_len by one.
    try testing.expectEqual(Stored.accepted, try stream.onData(6, "xy", false));
    try testing.expectEqual(@as(usize, pending_capacity - 1), stream.pending_len);
}

test "RFC 9000 §2.2, burst reordering up to pending_capacity reassembles cleanly" {
    const total = (pending_capacity + 1) * 4;
    var ring: [total]u8 = undefined;
    var stream: ReceiveStream = .init(0, &ring, total);

    // Deliver all odd 2-byte chunks first (`pending_capacity` disjoint runs).
    var i: u64 = 0;
    while (i < pending_capacity) : (i += 1) {
        const off = 2 + i * 4;
        try testing.expectEqual(Stored.accepted, try stream.onData(off, "BB", false));
    }
    try testing.expectEqual(@as(usize, pending_capacity), stream.pending_len);
    try testing.expectEqual(@as(u64, 0), stream.readable());

    // Fill every missing even chunk; the entire stream becomes contiguous.
    i = 0;
    while (i < pending_capacity) : (i += 1) {
        const off = i * 4;
        try testing.expectEqual(Stored.accepted, try stream.onData(off, "AA", false));
    }
    try testing.expectEqual(@as(usize, 0), stream.pending_len);
    try testing.expectEqual(@as(u64, pending_capacity * 4), stream.readable());
}

test "ReceiveStream: attached RangePool handles 264 disjoint gaps and frees nodes on absorb" {
    var pool: RangePool = .init();
    const max_gaps = pending_capacity + RangePool.capacity;
    var ring: [(max_gaps + 1) * 4]u8 = undefined;
    var stream: ReceiveStream = .init(0, &ring, ring.len);
    stream.attachPool(&pool);

    for (0..max_gaps) |i| {
        const off: u64 = @as(u64, i) * 4 + 2;
        try testing.expect((try stream.onData(off, "bb", false)) == .accepted);
    }
    try testing.expectEqual(max_gaps, stream.pending_len);
    try testing.expectEqual(@as(u16, 0), pool.free_count);

    // 265th disjoint gap fails atomically with TooManyGaps.
    try testing.expectError(error.TooManyGaps, stream.onData(max_gaps * 4 + 2, "zz", false));
    try testing.expectEqual(max_gaps, stream.pending_len);

    // Filling the even gaps absorbs all 264 runs and returns every node to the pool.
    for (0..max_gaps) |i| {
        const off: u64 = @as(u64, i) * 4;
        try testing.expect((try stream.onData(off, "aa", false)) == .accepted);
    }
    try testing.expectEqual(@as(usize, 0), stream.pending_len);
    try testing.expectEqual(@as(u16, RangePool.capacity), pool.free_count);
    try testing.expectEqual(@as(u64, max_gaps * 4), stream.readable());
}

test "ReceiveStream: peekContiguous and advanceRead cross ring wrap and settle FIN" {
    var ring: [8]u8 = undefined;
    var stream: ReceiveStream = .init(0, &ring, 16);
    try testing.expect((try stream.onData(0, "abcdef", false)) == .accepted);
    try testing.expectEqualStrings("abcdef", try stream.peekContiguous());
    try stream.advanceRead(6);
    try testing.expectEqualStrings("", try stream.peekContiguous());

    // Next write wraps from ring index 6..8 into 0..4 with FIN.
    try testing.expect((try stream.onData(6, "ghijkl", true)) == .accepted);
    try testing.expectEqualStrings("gh", try stream.peekContiguous());
    try stream.advanceRead(2);
    try testing.expectEqualStrings("ijkl", try stream.peekContiguous());
    try stream.advanceRead(4);
    try testing.expectEqual(State.data_read, stream.state);
    try testing.expectEqualStrings("", try stream.peekContiguous());
}

test "ReceiveStream: resize preserves wrapped contiguous and out-of-order RangePool data" {
    var pool: RangePool = .init();
    var small: [32]u8 = undefined;
    var big: [128]u8 = undefined;
    var stream: ReceiveStream = .init(0, &small, 32);
    stream.attachPool(&pool);
    defer stream.releasePool();

    // Advance read_offset to 20 so the ring wraps around 32.
    try testing.expect((try stream.onData(0, "0123456789abcdefghij", false)) == .accepted);
    var scratch: [20]u8 = undefined;
    try testing.expectEqual(@as(usize, 20), try stream.readInto(&scratch));
    stream.commitMaxStreamData(52, 1_000);

    // Store contiguous bytes [20..24) plus 10 disjoint out-of-order gaps
    // (8 inline + 2 spilled into RangePool) spanning across the wrap at 32.
    try testing.expect((try stream.onData(20, "ABCD", false)) == .accepted);
    var gap: u64 = 0;
    while (gap < 10) : (gap += 1) {
        const off = 25 + gap * 2;
        const ch: u8 = @intCast('a' + gap);
        try testing.expect((try stream.onData(off, &.{ch}, false)) == .accepted);
    }
    try testing.expectEqual(@as(usize, 10), stream.pending_len);

    // Reject a buffer smaller than `limit - read_offset` (32 B).
    var tiny: [16]u8 = undefined;
    try testing.expectError(error.NoSpace, stream.resize(&tiny));

    // Grow 32 -> 128 and verify every contiguous and out-of-order byte survives.
    const old = try stream.resize(&big);
    try testing.expectEqual(@intFromPtr(&small), @intFromPtr(old.ptr));
    try testing.expectEqual(@as(u64, 128), stream.max_window);
    try testing.expect(!stream.window_capped);

    // Fill the missing 1-byte gaps so all 25 bytes [20..45) become contiguous.
    try testing.expect((try stream.onData(24, "_", false)) == .accepted);
    gap = 0;
    while (gap < 9) : (gap += 1) {
        try testing.expect((try stream.onData(26 + gap * 2, "_", false)) == .accepted);
    }
    var out: [24]u8 = undefined;
    try testing.expectEqual(@as(usize, 24), try stream.readInto(&out));
    try testing.expectEqualStrings("ABCD_a_b_c_d_e_f_g_h_i_j", &out);
}

test "ReceiveStream: isAtWindowCeiling fires only when bulk consumption beats 2*RTT" {
    var small: [64]u8 = undefined;
    var big: [256]u8 = undefined;
    var stream: ReceiveStream = .init(0, &small, 64);

    // Fresh stream with no reads is NOT at ceiling even though window_size == max_window.
    try testing.expect(!stream.isAtWindowCeiling(1_000, 100));

    // Small 8-byte query (< quarter window) does not trigger ceiling.
    stream.noteDataReceived(1_000);
    try testing.expect((try stream.onData(0, "SELECT 1", false)) == .accepted);
    try stream.advanceRead(8);
    try testing.expect(!stream.isAtWindowCeiling(1_050, 100));

    // Quarter-window (16 B) consumed slowly (> 2*RTT) does NOT trigger ceiling.
    try testing.expect((try stream.onData(8, "0123456789abcdef", false)) == .accepted);
    try stream.advanceRead(16);
    try testing.expect(!stream.isAtWindowCeiling(2_000, 100));

    // Same consumption within 2*RTT DOES trigger ceiling.
    try testing.expect(stream.isAtWindowCeiling(1_150, 100));

    // Resizing to 256 B clears ceiling immediately.
    _ = try stream.resize(&big);
    try testing.expect(!stream.isAtWindowCeiling(1_150, 100));
}
