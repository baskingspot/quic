//! The sending half of a stream, RFC 9000 §3.1, with §4.1 flow control.
//!
//! The application writes into a ring it owns, and asks for segments to
//! packetize. Each segment is the next run of unsent bytes that the peer's
//! limit allows. Acknowledged bytes leave the retransmission window, so their
//! ring storage can carry later offsets.
//!
//! The state machine is §3.1's: Ready, Send, Data Sent, Data Recvd, Reset Sent,
//! Reset Recvd. Transitions happen on what is actually sent and acknowledged,
//! not on what the application asked for, because the peer can only observe the
//! former.
//!
//! A loss is a range marked unsent again, not a copy (§13.3). The bytes never
//! leave the application's buffer, so `onLost` records which offsets have to go
//! out again and `nextSegment` hands them out first, at the offsets they had.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const RangePool = @import("RangePool.zig");
const varint = @import("varint.zig");

const SendStream = @This();

pub const State = enum {
    /// The application may write; nothing has been sent.
    ready,
    /// Data has been sent and more may follow.
    send,
    /// The FIN has been sent; only retransmission remains.
    data_sent,
    /// Every byte and the FIN are acknowledged. Terminal.
    data_recvd,
    /// RESET_STREAM has been sent.
    reset_sent,
    /// RESET_STREAM is acknowledged. Terminal.
    reset_recvd,
};

pub const Error = error{
    /// STREAM_STATE_ERROR (§3.1, §19.8): the stream cannot accept this.
    StreamState,
    /// The caller's buffer is full, or its out-of-order acknowledgment table is.
    NoSpace,
    /// The stream already ended or was reset; the application cannot write.
    Closed,
    /// More bytes than the stream holds were written at an offset, or one
    /// contiguous slice was requested across the ring's physical end.
    OutOfBounds,
    /// An application error code exceeds RFC 9000 §16's 62-bit varint range.
    Overflow,
};

/// Selects the application error code for the RESET_STREAM that answers a
/// STOP_SENDING. The synchronous call closes the feed/event/transmit race: no
/// default peer code can reach the wire before the application has answered.
pub const StopSendingMapper = struct {
    ctx: ?*anyopaque,
    map: *const fn (ctx: ?*anyopaque, stream_id: u64, peer_code: u64) u64,
};

/// One run of bytes to put in a STREAM frame.
pub const Segment = struct {
    offset: u64,
    data: []const u8,
    /// §19.8: the FIN bit belongs on the segment that reaches the final size.
    fin: bool,
    /// These bytes were sent before and declared lost (§13.3). The peer's
    /// credit for them was spent the first time (§4.1), so a sender counts only
    /// segments that are not retransmissions against the connection's window.
    retransmit: bool,
};

const Range = RangePool.Range;

/// How many out-of-order acknowledged runs are stored inline per stream before
/// spilling into the connection's shared `RangePool`.
pub const pending_capacity = RangePool.inline_capacity;

/// How many separate lost runs are tracked. Beyond it the runs collapse into
/// one, from the lowest lost offset to the highest: bytes the peer may already
/// have go again, which §2.2 allows because they are the same bytes at the same
/// offsets, and nothing lost is ever forgotten.
pub const lost_capacity = 32;

id: u64,
state: State,
/// The unacknowledged bytes, indexed by absolute offset modulo the length.
/// Borrowed; the stream owns nothing.
buffer: []u8,
/// How many bytes the application has written, from offset 0.
written: u64,
/// The highest offset handed out by `nextSegment`.
sent: u64,
/// The highest contiguous acknowledged offset.
acked: u64,
pending: [pending_capacity]Range,
pending_len: usize,
/// Optional connection-wide shared overflow pool attached by `Conn`.
range_pool: ?*RangePool,
overflow_head: u16,
/// The connection's send candidates. Standalone streams have no index.
sendable: ?*std.bit_set.Integer(64),
sendable_bit: u6,
/// §4.1: the peer's limit for this stream, in absolute bytes.
limit: u64,
/// Set by `finish`, which is what makes the last byte carry FIN.
final_size: ?u64 = null,
/// The application error code to put in RESET_STREAM, once the stream is reset.
reset_code: ?u64 = null,
/// §3.5: a STOP_SENDING the peer sent, waiting for the caller to send a reset.
stop_sending_code: ?u64 = null,
/// Runs below `sent` that went out in a packet declared lost, ascending and
/// disjoint, waiting to be sent again (§13.3).
lost: [lost_capacity]Range,
lost_len: usize,
/// The FIN went out in a packet declared lost and has not gone out since.
fin_lost: bool,
/// A frame carrying the FIN was acknowledged. Data Recvd needs this as well as
/// every byte (§3.1): a FIN sent on its own, in a zero-length frame (§19.8), can
/// be lost after the bytes before it arrive, and a peer that never receives it
/// never learns the stream ended.
fin_acked: bool,

pub fn init(id: u64, buffer: []u8, limit: u64) SendStream {
    return .{
        .id = id,
        .state = .ready,
        .buffer = buffer,
        .written = 0,
        .sent = 0,
        .acked = 0,
        .pending = undefined,
        .pending_len = 0,
        .range_pool = null,
        .overflow_head = RangePool.none,
        .sendable = null,
        .sendable_bit = 0,
        .limit = limit,
        .final_size = null,
        .reset_code = null,
        .stop_sending_code = null,
        .lost = undefined,
        .lost_len = 0,
        .fin_lost = false,
        .fin_acked = false,
    };
}

/// Attach the connection's shared overflow pool so heavy out-of-order ACKs can
/// track up to `pending_capacity + RangePool.capacity` disjoint runs.
pub fn attachPool(self: *SendStream, pool: *RangePool) void {
    assert(self.overflow_head == RangePool.none);
    self.range_pool = pool;
}

/// Return any overflow nodes held by this stream back to the shared pool.
pub fn releasePool(self: *SendStream) void {
    RangePool.release(self.range_pool, &self.overflow_head, &self.pending_len);
}

/// Track changes at the stream itself: callers can write without a Driver.
pub fn track(self: *SendStream, word: *std.bit_set.Integer(64), bit: u6) void {
    self.sendable = word;
    self.sendable_bit = bit;
    self.refreshSendable();
}

fn refreshSendable(self: *const SendStream) void {
    const word = self.sendable orelse return;
    word.setValue(self.sendable_bit, self.peekSegment(1) != null);
}

pub fn isTerminal(self: *const SendStream) bool {
    return self.state == .data_recvd or self.state == .reset_recvd;
}

/// Append the application's bytes: all of them, or `error.NoSpace` and nothing
/// written.
///
/// There is no partial write, because a count that can be short is a caller's
/// check against a silent truncation: a 21-byte write into a buffer too small
/// for it used to become a zero-length FIN, and the peer saw a closed stream
/// with no data.
pub fn write(self: *SendStream, bytes: []const u8) Error!void {
    if (self.final_size != null) return error.Closed;
    if (self.reset_code != null) return error.Closed;
    if (self.state == .data_recvd or self.state == .reset_recvd) return error.Closed;
    if (bytes.len == 0) return;

    assert(self.acked <= self.written);
    assert(self.written - self.acked <= self.buffer.len);
    const space = self.buffer.len - @as(usize, @intCast(self.written - self.acked));
    if (bytes.len > space) return error.NoSpace;

    const start: usize = @intCast(self.written % self.buffer.len);
    const first = @min(bytes.len, self.buffer.len - start);
    @memcpy(self.buffer[start..][0..first], bytes[0..first]);
    @memcpy(self.buffer[0 .. bytes.len - first], bytes[first..]);
    self.written += bytes.len;
    self.refreshSendable();
}

/// Borrow the longest contiguous writable byte slice directly inside the send
/// ring (up to the ring wrap boundary). Returns an empty slice when the ring
/// is full; call `commitWrite(n)` after writing `n` bytes into the returned
/// slice.
pub fn writableContiguous(self: *SendStream) Error![]u8 {
    if (self.final_size != null) return error.Closed;
    if (self.reset_code != null) return error.Closed;
    if (self.state == .data_recvd or self.state == .reset_recvd) return error.Closed;

    assert(self.acked <= self.written);
    assert(self.written - self.acked <= self.buffer.len);
    const space = self.buffer.len - @as(usize, @intCast(self.written - self.acked));
    if (space == 0) return &.{};

    const start: usize = @intCast(self.written % self.buffer.len);
    const count = @min(space, self.buffer.len - start);
    return self.buffer[start..][0..count];
}

/// Advance the write offset after filling `n` bytes into the slice previously
/// borrowed via `writableContiguous`, publishing them for packetization.
pub fn commitWrite(self: *SendStream, n: usize) Error!void {
    if (self.final_size != null) return error.Closed;
    if (self.reset_code != null) return error.Closed;
    if (self.state == .data_recvd or self.state == .reset_recvd) return error.Closed;
    if (n == 0) return;

    assert(self.acked <= self.written);
    assert(self.written - self.acked <= self.buffer.len);
    const space = self.buffer.len - @as(usize, @intCast(self.written - self.acked));
    const start: usize = @intCast(self.written % self.buffer.len);
    const max_contiguous = @min(space, self.buffer.len - start);
    assert(n <= max_contiguous);
    self.written += n;
    self.refreshSendable();
}

/// Replace the backing send ring with `new_buf`, re-indexing all unacknowledged
/// bytes `[acked .. written)` to their new modulo positions, and return the
/// previous buffer. Returns `error.NoSpace` without modifying the stream when
/// `new_buf` cannot hold the unacknowledged bytes (or is empty). The caller
/// must ensure no slices borrowed from `writableContiguous` or `peekSegment`
/// remain in use.
pub fn resize(self: *SendStream, new_buf: []u8) error{NoSpace}![]u8 {
    assert(self.acked <= self.written);
    assert(self.written - self.acked <= self.buffer.len);
    const live: usize = @intCast(self.written - self.acked);
    if (new_buf.len == 0 or new_buf.len < live) return error.NoSpace;
    if (new_buf.ptr == self.buffer.ptr and new_buf.len == self.buffer.len) return self.buffer;
    assert(!slicesOverlap(new_buf, self.buffer));

    if (live > 0) copyRing(new_buf, self.buffer, self.acked, live);
    const old = self.buffer;
    self.buffer = new_buf;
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

/// Record that the application has no more data.
///
/// This does not end the stream on its own: §3.1 waits for a STREAM frame with
/// the FIN bit, which `nextSegment` produces once the data is out, as a segment
/// of length zero at the final size. The final size is exactly what `write`
/// accepted, and `write` accepts all of it or none, so this cannot publish a
/// stream shorter than the application asked for.
pub fn finish(self: *SendStream) Error!void {
    if (self.final_size != null) return error.Closed;
    if (self.reset_code != null) return error.Closed;
    if (self.isTerminal()) return error.Closed;
    self.final_size = self.written;
    self.refreshSendable();
}

/// §3.1: abandon sending. Legal from Ready, Send, and Data Sent.
pub fn reset(self: *SendStream, error_code: u64) Error!void {
    switch (self.state) {
        .ready, .send, .data_sent => {},
        .reset_sent, .reset_recvd, .data_recvd => return error.StreamState,
    }
    self.reset_code = error_code;
    self.state = .reset_sent;
    // §13.3: "Once an endpoint sends a RESET_STREAM for that stream, no further
    // STREAM frames are needed."
    self.lost_len = 0;
    self.fin_lost = false;
    self.refreshSendable();
}

/// The next run to packetize, bounded by `max_len` and by the peer's limit.
///
/// Lost runs come first, lowest offset first, because §13.3 asks a sender to
/// prioritize retransmission over new data; then bytes that were never sent.
pub fn nextSegment(self: *SendStream, max_len: u32) ?Segment {
    const segment = self.peekSegment(max_len) orelse return null;
    defer self.refreshSendable();
    if (segment.retransmit) {
        self.takeLost(segment);
        return segment;
    }

    // A packetizer has to know a frame's size before it decides to write it, so
    // the decision and the taking are separate: `peekSegment` says what would go
    // and this is what moves the cursor.
    if (segment.data.len != 0) self.sent += segment.data.len;
    // §3.1: sending the first STREAM frame is what opens the stream, and sending
    // the one with FIN ends it. The FIN-only segment is zero bytes at the final
    // size, where `sent` already is, so the state is the only thing that stops it
    // being offered again.
    self.state = if (segment.fin) .data_sent else .send;
    return segment;
}

/// What `nextSegment(max_len)` would return, without consuming it.
///
/// A caller that packs several streams into one packet has to size each frame
/// before it commits to it; taking a segment it then cannot write would lose the
/// bytes, because `nextSegment` moves the stream's cursor.
pub fn peekSegment(self: *const SendStream, max_len: u32) ?Segment {
    if (self.peekLost(max_len)) |segment| return segment;
    if (self.state != .ready and self.state != .send) return null;

    // §19.8: FIN sets the final size, and a frame of length zero at that offset
    // is how a stream whose data is already out ends. It consumes no flow
    // control credit, so the limit does not bound it.
    if (self.final_size) |size| {
        if (self.sent == size) return .{ .offset = size, .data = &.{}, .fin = true, .retransmit = false };
    }

    if (self.sent >= self.limit) return null;
    if (self.sent == self.written) return null;

    const available = @min(self.limit, self.written) - self.sent;
    const length: u64 = @min(available, max_len);
    const offset = self.sent;
    const bytes = self.slice(offset, @intCast(length));
    const fin = if (self.final_size) |size| offset + bytes.len == size else false;

    return .{
        .offset = offset,
        .data = bytes,
        .fin = fin,
        .retransmit = false,
    };
}

/// Oldest unacknowledged in-flight run starting at or after `from` (bounded by
/// `sent`, the next pending out-of-order ACK run, and `max_len`), or an
/// unacknowledged FIN at `final_size`. Used by RFC 9002 §6.2.4 PTO probes to
/// retransmit tail STREAM data directly without advancing `sent` or consuming
/// flow-control credit.
pub fn peekUnackedFrom(self: *const SendStream, from: u64, max_len: u32) ?Segment {
    if (self.reset_code != null or self.isTerminal()) return null;
    var start = @max(from, self.acked);

    // Skip pending out-of-order ACK runs covering `start`, then stop at the
    // next one past it. Pending runs can spill into the shared RangePool, so
    // walk them through `pendingRun` rather than indexing `pending` directly.
    var pending_index: usize = 0;
    while (pending_index < self.pending_len) : (pending_index += 1) {
        const run = self.pendingRun(pending_index);
        if (run.end <= start) continue;
        if (run.start > start) break;
        start = run.end;
    }

    if (start < self.sent and max_len > 0) {
        const stop = if (pending_index < self.pending_len)
            @min(self.sent, self.pendingRun(pending_index).start)
        else
            self.sent;
        if (start < stop) {
            const length: u64 = @min(stop - start, max_len);
            const bytes = self.slice(start, @intCast(length));
            const fin = self.state == .data_sent and !self.fin_acked and
                start + bytes.len == self.final_size.?;
            return .{
                .offset = start,
                .data = bytes,
                .fin = fin,
                .retransmit = true,
            };
        }
    }
    if (self.state == .data_sent and !self.fin_acked) {
        const size = self.final_size.?;
        if (start <= size) {
            return .{ .offset = size, .data = &.{}, .fin = true, .retransmit = true };
        }
    }
    return null;
}

/// The `index`th pending acknowledged run, inline storage first and then the
/// shared RangePool overflow chain in ascending offset order.
fn pendingRun(self: *const SendStream, index: usize) Range {
    assert(index < self.pending_len);
    if (index < pending_capacity) return self.pending[index];
    const pool = self.range_pool.?;
    var node = self.overflow_head;
    var remaining = index - pending_capacity;
    while (remaining > 0) : (remaining -= 1) {
        assert(node != RangePool.none);
        node = pool.next[node];
    }
    assert(node != RangePool.none);
    return .{ .start = pool.starts[node], .end = pool.ends[node] };
}

/// The front of the first lost run, or the lost FIN on its own.
fn peekLost(self: *const SendStream, max_len: u32) ?Segment {
    if (self.lost_len == 0) {
        if (!self.fin_lost) return null;
        // The data before the FIN arrived or is still in flight; only the
        // final size has to be said again (§19.8).
        const size = self.final_size.?;
        return .{ .offset = size, .data = &.{}, .fin = true, .retransmit = true };
    }
    const run = self.lost[0];
    assert(run.start < run.end);
    assert(run.end <= self.sent);
    const length = @min(run.end - run.start, max_len);
    const bytes = self.slice(run.start, @intCast(length));
    const fin = self.fin_lost and run.start + bytes.len == self.final_size.?;
    return .{
        .offset = run.start,
        .data = bytes,
        .fin = fin,
        .retransmit = true,
    };
}

/// Mark a retransmitted segment as sent: it was the front of the first run.
fn takeLost(self: *SendStream, segment: Segment) void {
    if (segment.fin) self.fin_lost = false;
    if (segment.data.len == 0) return;
    assert(self.lost_len > 0);
    assert(self.lost[0].start == segment.offset);
    self.lost[0].start += segment.data.len;
    assert(self.lost[0].start <= self.lost[0].end);
    if (self.lost[0].start == self.lost[0].end) removeRange(&self.lost, &self.lost_len, 0);
}

/// §13.3: the packet that carried `[offset, offset + length)`, and the FIN when
/// `fin` is set, was declared lost, so the range is unsent again.
///
/// Nothing is copied: the bytes are still in the application's buffer, and the
/// next `nextSegment` hands them out at the same offsets. A reset stream needs
/// no STREAM frames at all, a terminal one has nothing left to say, and bytes
/// the peer already acknowledged are not sent again.
pub fn onLost(self: *SendStream, offset: u64, length: u32, fin: bool) void {
    if (self.reset_code != null or self.isTerminal()) return;
    const end = offset + length;
    // Only what was handed out can have been in a packet.
    assert(end <= self.sent);
    if (fin) {
        // A FIN that left is the state's own record that it left.
        assert(self.state == .data_sent);
        assert(end == self.final_size.?);
        // Another copy may already have been acknowledged.
        if (!self.fin_acked) self.fin_lost = true;
    }
    const start = @max(offset, self.acked);
    if (start < end) self.insertLost(start, end);
    self.refreshSendable();
}

/// Merge `[start, stop)` into `ranges[0..len.*]` in ascending order, coalescing
/// abutting or overlapping runs. Returns `null` when more than `cap` disjoint
/// runs remain, leaving `ranges` and `len` untouched.
fn mergeRanges(
    comptime cap: usize,
    ranges: *[cap]Range,
    len: *usize,
    start: u64,
    stop: u64,
) ?Range {
    assert(start < stop);
    var merged: [cap + 1]Range = undefined;
    var count: usize = 0;
    var inserted = false;
    for (ranges[0..len.*]) |range| {
        if (!inserted and range.start >= start) {
            merged[count] = .{ .start = start, .end = stop };
            count += 1;
            inserted = true;
        }
        merged[count] = range;
        count += 1;
    }
    if (!inserted) {
        merged[count] = .{ .start = start, .end = stop };
        count += 1;
    }

    var kept: usize = 0;
    for (merged[0..count]) |range| {
        if (kept > 0 and range.start <= merged[kept - 1].end) {
            merged[kept - 1].end = @max(merged[kept - 1].end, range.end);
        } else {
            merged[kept] = range;
            kept += 1;
        }
    }
    if (kept > cap) return .{ .start = merged[0].start, .end = merged[kept - 1].end };
    @memcpy(ranges[0..kept], merged[0..kept]);
    len.* = kept;
    return null;
}

/// Merge `[start, stop)` into the lost runs, coalescing neighbours first and
/// collapsing only when more than `lost_capacity` disjoint runs remain.
fn insertLost(self: *SendStream, start: u64, stop: u64) void {
    if (mergeRanges(lost_capacity, &self.lost, &self.lost_len, start, stop)) |span| {
        // Full: one run from the lowest lost byte to the highest. Bounded, and
        // it can only send a byte twice, never forget one.
        self.lost[0] = span;
        self.lost_len = 1;
    }
}

/// Subtract `[start, stop)` from the pending lost runs so bytes acknowledged
/// out of order are not needlessly retransmitted while an earlier hole remains.
fn removeLostRange(self: *SendStream, start: u64, stop: u64) void {
    if (self.lost_len == 0 or start >= stop) return;
    var index: usize = 0;
    while (index < self.lost_len) {
        const r = self.lost[index];
        if (r.end <= start) {
            index += 1;
            continue;
        }
        if (r.start >= stop) break;
        if (r.start >= start and r.end <= stop) {
            removeRange(&self.lost, &self.lost_len, index);
            continue;
        }
        if (r.start < start and r.end > stop) {
            // Interior hole: split into [r.start, start) and [stop, r.end)
            // when a slot is free; if full, keep the covering range intact.
            if (self.lost_len >= lost_capacity) return;
            var j = self.lost_len;
            while (j > index + 1) : (j -= 1) {
                self.lost[j] = self.lost[j - 1];
            }
            self.lost[index] = .{ .start = r.start, .end = start };
            self.lost[index + 1] = .{ .start = stop, .end = r.end };
            self.lost_len += 1;
            return;
        }
        if (r.start < start) {
            self.lost[index].end = start;
            index += 1;
        } else {
            self.lost[index].start = stop;
            break;
        }
    }
}

/// Drop the parts of the lost runs the peer has now acknowledged.
fn trimLost(self: *SendStream) void {
    while (self.lost_len > 0 and self.lost[0].end <= self.acked) {
        removeRange(&self.lost, &self.lost_len, 0);
    }
    if (self.lost_len > 0 and self.lost[0].start < self.acked) self.lost[0].start = self.acked;
}

/// One contiguous run in the ring, shorter at its physical end.
fn slice(self: *const SendStream, offset: u64, length: u32) []const u8 {
    assert(offset >= self.acked);
    assert(offset + length <= self.written);
    const start: usize = @intCast(offset % self.buffer.len);
    return self.buffer[start..][0..@min(length, self.buffer.len - start)];
}

/// The bytes to put in a retransmission of `[offset, offset + length)`.
/// A range that crosses the ring's physical end is `error.OutOfBounds`; ask
/// for its two contiguous runs instead.
pub fn data(self: *const SendStream, offset: u64, length: u32) Error![]const u8 {
    if (offset < self.acked or offset + length > self.written) return error.OutOfBounds;
    const bytes = self.slice(offset, length);
    if (bytes.len != length) return error.OutOfBounds;
    return bytes;
}

/// §4.1: a MAX_STREAM_DATA frame. A limit that does not increase is ignored.
pub fn onMaxStreamData(self: *SendStream, limit: u64) void {
    if (limit <= self.limit) return;
    self.limit = limit;
    self.refreshSendable();
}

/// §3.1: a frame the peer acknowledged, possibly out of order: its bytes, and
/// its FIN when `fin` is set.
///
/// The FIN is acknowledged on its own account, not inferred from the bytes. A
/// zero-length FIN-only frame (§19.8) moves no offset, and the bytes before it
/// can all be acknowledged while it is still in flight or lost; only its own
/// acknowledgment, or one of a frame that carried it with the last bytes, ends
/// the stream.
pub fn onAck(self: *SendStream, offset: u64, length: u32, fin: bool) Error!void {
    const stop = offset + length;
    if (length > 0 and stop > self.acked) {
        if (offset <= self.acked) {
            self.acked = stop;
            self.absorb();
            self.trimLost();
        } else {
            try self.insertPending(offset, stop);
            self.removeLostRange(offset, stop);
        }
    }
    if (fin) {
        // Only a frame this stream sent comes back, and the one with the FIN
        // ends at the final size.
        assert(stop == self.final_size.?);
        self.fin_acked = true;
        // §13.3: "sending ceases when a packet containing that information is
        // acknowledged".
        self.fin_lost = false;
    }

    // §3.1: Data Sent moves to Data Recvd once every byte and the FIN are
    // acknowledged.
    if (self.state == .data_sent and self.fin_acked) {
        if (self.acked >= self.final_size.?) self.state = .data_recvd;
    }
    // §13.3: "sending ceases when a packet containing that information is
    // acknowledged", and in Data Recvd all of it has been.
    if (self.state == .data_recvd) {
        self.lost_len = 0;
        self.fin_lost = false;
    }
    self.refreshSendable();
}

/// §3.1: the RESET_STREAM was acknowledged.
pub fn onResetAcked(self: *SendStream) Error!void {
    if (self.state != .reset_sent) return error.StreamState;
    self.state = .reset_recvd;
}

/// §3.5: the peer asked us to stop. Returns whether a RESET_STREAM must be sent.
/// The default response copies the peer's code, as existing callers expect.
pub fn onStopSending(self: *SendStream, error_code: u64) Error!bool {
    return self.onStopSendingMapped(error_code, null);
}

/// §3.5: answer with the application's mapped code in Ready, Send, or Data Sent.
/// Data Sent may defer the reset, but sending it immediately is legal and lets
/// the caller's code selection apply uniformly. Terminal and already-reset
/// streams neither invoke the mapper nor queue another reset.
pub fn onStopSendingMapped(
    self: *SendStream,
    peer_code: u64,
    mapper: ?StopSendingMapper,
) Error!bool {
    if (self.isTerminal() or self.state == .reset_sent) return false;
    const response_code = if (mapper) |selected|
        selected.map(selected.ctx, self.id, peer_code)
    else
        peer_code;
    // Reject before mutation: an unencodable reset must not strand the send half.
    if (response_code > varint.max) return error.Overflow;
    self.stop_sending_code = peer_code;
    try self.reset(response_code);
    return true;
}

/// Bytes the application wrote that the peer has not acknowledged.
pub fn unacknowledged(self: *const SendStream) u64 {
    return self.written - self.acked;
}

/// Whether there is data to send that the peer's limit forbids. A stream that
/// has ended but is waiting for credit is blocked too: §3.1 only excuses the
/// Data Sent state, where there is no data left to send.
pub fn isBlocked(self: *const SendStream) bool {
    return self.sent == self.limit and self.written > self.limit;
}

fn insertPending(self: *SendStream, start: u64, stop: u64) Error!void {
    RangePool.insert(
        self.range_pool,
        &self.pending,
        &self.overflow_head,
        &self.pending_len,
        start,
        stop,
    ) catch return error.NoSpace;
}

/// Remove the run at `index`, moving the ones after it down.
fn removeRange(ranges: []Range, len: *usize, index: usize) void {
    assert(index < len.*);
    var move = index;
    while (move + 1 < len.*) : (move += 1) ranges[move] = ranges[move + 1];
    len.* -= 1;
}

/// Extend the contiguous offset through whatever pending runs now touch it.
fn absorb(self: *SendStream) void {
    RangePool.absorb(
        self.range_pool,
        &self.pending,
        &self.overflow_head,
        &self.pending_len,
        &self.acked,
    );
}

test "RFC 9000 §3.1, the sending state machine" {
    var buffer: [64]u8 = undefined;
    var stream: SendStream = .init(4, &buffer, 1000);
    try testing.expectEqual(State.ready, stream.state);

    try stream.write("hello");
    try stream.write("-world....");

    // The first segment opens the stream: Ready to Send.
    const first = stream.nextSegment(8).?;
    try testing.expectEqual(@as(u64, 0), first.offset);
    try testing.expectEqualStrings("hello-wo", first.data);
    try testing.expect(!first.fin);
    try testing.expectEqual(State.send, stream.state);

    // The rest of the data goes without FIN, because the application has not
    // ended the stream yet.
    const rest = stream.nextSegment(100).?;
    try testing.expectEqual(@as(u64, 8), rest.offset);
    try testing.expectEqualStrings("rld....", rest.data);
    try testing.expect(!rest.fin);
    try testing.expectEqual(State.send, stream.state);

    // Nothing left to send, and not ended: no segment.
    try testing.expectEqual(@as(?Segment, null), stream.nextSegment(100));

    // Finishing produces the zero-length FIN at the final size, which is the
    // frame that moves the stream to Data Sent.
    try stream.finish();
    const fin = stream.nextSegment(100).?;
    try testing.expectEqual(@as(u64, 15), fin.offset);
    try testing.expectEqual(@as(usize, 0), fin.data.len);
    try testing.expect(fin.fin);
    try testing.expectEqual(State.data_sent, stream.state);

    // Every byte acknowledged is not yet the end: the FIN went in a frame of
    // its own, and only its acknowledgment reaches the terminal state.
    try stream.onAck(0, 8, false);
    try testing.expectEqual(State.data_sent, stream.state);
    try stream.onAck(8, 7, false);
    try testing.expectEqual(State.data_sent, stream.state);
    try stream.onAck(15, 0, true);
    try testing.expectEqual(State.data_recvd, stream.state);
    try testing.expect(stream.isTerminal());
}

test "RFC 9000 §3.1, a write that does not fit is refused whole" {
    var buffer: [4]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 1000);
    try stream.write("abc");

    // One byte of room and two offered: an error, not a count the caller has to
    // compare, and the stream is still exactly where it was.
    try testing.expectError(error.NoSpace, stream.write("de"));
    try testing.expectEqual(@as(u64, 3), stream.written);
    try testing.expectEqualStrings("abc", try stream.data(0, 3));

    // The empty buffer the example hit: before this contract a 21-byte write
    // took nothing, and the FIN that followed published a stream whose data the
    // peer never received. The refusal is the only way to say so.
    var empty: [0]u8 = .{};
    var starved: SendStream = .init(0, &empty, 1000);
    try testing.expectError(error.NoSpace, starved.write("hello from the client"));
    try testing.expectEqual(@as(u64, 0), starved.written);
    try testing.expectEqual(@as(?Segment, null), starved.nextSegment(16));

    // An empty write is always fine: it appends nothing and cannot be short.
    try stream.write("");
    try testing.expectEqual(@as(u64, 3), stream.written);
}

test "RFC 9000 §13.3, acknowledged ring storage wraps without losing a retransmission" {
    var buffer: [8]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 1000);
    try stream.write("abcdefgh");
    try testing.expectEqualStrings("abcde", stream.nextSegment(5).?.data);
    try stream.onAck(0, 5, false);

    // The five acknowledged bytes are the only storage the next write reuses.
    try stream.write("ijklm");
    try testing.expectError(error.NoSpace, stream.write("n"));
    try testing.expectEqual(@as(u64, 13), stream.written);
    try testing.expectEqualStrings("fgh", stream.nextSegment(16).?.data);
    try testing.expectEqualStrings("ijklm", stream.nextSegment(16).?.data);

    // This lost range crosses the ring's end. It goes again as two contiguous
    // segments with their absolute wire offsets unchanged.
    stream.onLost(5, 8, false);
    const old = stream.nextSegment(16).?;
    try testing.expectEqual(@as(u64, 5), old.offset);
    try testing.expectEqualStrings("fgh", old.data);
    const wrapped = stream.nextSegment(16).?;
    try testing.expectEqual(@as(u64, 8), wrapped.offset);
    try testing.expectEqualStrings("ijklm", wrapped.data);
    try testing.expectError(error.OutOfBounds, stream.data(5, 8));
    try testing.expectEqualStrings("ijklm", try stream.data(8, 5));

    try stream.onAck(5, 8, false);
    try stream.write("nopqr");
    try stream.finish();
    const before_end = stream.nextSegment(16).?;
    try testing.expectEqualStrings("nop", before_end.data);
    try testing.expect(!before_end.fin);
    const last = stream.nextSegment(16).?;
    try testing.expectEqualStrings("qr", last.data);
    try testing.expect(last.fin);
}

test "RFC 9000 §3.1, Data Sent is reached by finishing, not by writing" {
    var buffer: [16]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 1000);

    try stream.write("abcd");
    _ = stream.nextSegment(4).?;
    try testing.expectEqual(State.send, stream.state);

    // Finishing with nothing left to send still needs a FIN segment, so the state
    // does not move until one is handed out.
    try stream.finish();
    try testing.expectEqual(State.send, stream.state);
    const fin = stream.nextSegment(1).?;
    try testing.expect(fin.fin);
    try testing.expectEqual(@as(usize, 0), fin.data.len);
    try testing.expectEqual(State.data_sent, stream.state);

    // Writing after the end is the application's mistake, not a wire event.
    try testing.expectError(error.Closed, stream.write("e"));
    try testing.expectError(error.Closed, stream.finish());
}

test "RFC 9000 §3.1, reset is legal before the end and refused after" {
    var buffer: [16]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 1000);

    // From Ready.
    try stream.reset(0x100);
    try testing.expectEqual(State.reset_sent, stream.state);
    try stream.onResetAcked();
    try testing.expectEqual(State.reset_recvd, stream.state);
    try testing.expectError(error.StreamState, stream.reset(1));
    try testing.expectError(error.StreamState, stream.onResetAcked());

    // From Send.
    var second: SendStream = .init(0, &buffer, 1000);
    try second.write("abc");
    _ = second.nextSegment(3).?;
    try second.reset(0x200);
    try testing.expectEqual(State.reset_sent, second.state);

    // A stream that reached Data Recvd cannot be reset either.
    var third: SendStream = .init(0, &buffer, 1000);
    try third.write("ab");
    try third.finish();
    _ = third.nextSegment(2).?;
    try third.onAck(0, 2, true);
    try testing.expectEqual(State.data_recvd, third.state);
    try testing.expectError(error.StreamState, third.reset(3));
}

test "RFC 9000 §4.1, segments stop at the peer's limit and resume when it moves" {
    var buffer: [32]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 4);
    try stream.write("0123456789");
    try stream.finish();

    const allowed = stream.nextSegment(16).?;
    try testing.expectEqualStrings("0123", allowed.data);
    try testing.expect(stream.isBlocked());

    // Nothing more until the limit moves.
    try testing.expectEqual(@as(?Segment, null), stream.nextSegment(16));

    // §4.1: a smaller limit has no effect.
    stream.onMaxStreamData(2);
    try testing.expectEqual(@as(?Segment, null), stream.nextSegment(16));

    stream.onMaxStreamData(10);
    const resumed = stream.nextSegment(16).?;
    try testing.expectEqual(@as(u64, 4), resumed.offset);
    try testing.expectEqualStrings("456789", resumed.data);
    try testing.expect(resumed.fin);
    try testing.expectEqual(State.data_sent, stream.state);
}

test "RFC 9000 §3.1, acknowledgments arrive out of order and the count is honest" {
    var buffer: [32]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 1000);
    try stream.write("0123456789");
    try stream.finish();
    _ = stream.nextSegment(10).?;

    // The back half, which carried the FIN, lands first: nothing is
    // contiguous yet.
    try stream.onAck(5, 5, true);
    try testing.expectEqual(@as(u64, 0), stream.acked);
    try testing.expectEqual(@as(u64, 10), stream.unacknowledged());
    try testing.expectEqual(State.data_sent, stream.state);

    // The front arrives and the run joins it.
    try stream.onAck(0, 5, false);
    try testing.expectEqual(@as(u64, 10), stream.acked);
    try testing.expectEqual(@as(u64, 0), stream.unacknowledged());
    try testing.expectEqual(State.data_recvd, stream.state);

    // A duplicate acknowledgment changes nothing.
    try stream.onAck(0, 5, false);
    try testing.expectEqual(@as(u64, 10), stream.acked);
}

test "RFC 9000 §3.5, STOP_SENDING demands a reset while data is still sendable" {
    var buffer: [16]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 1000);
    try stream.write("abc");

    // In Send, the reset must go now and carries the peer's code.
    try testing.expect(try stream.onStopSending(0x99));
    try testing.expectEqual(State.reset_sent, stream.state);
    try testing.expectEqual(@as(?u64, 0x99), stream.reset_code);

    // Data Sent may defer the reset, but this sender answers immediately.
    var finished: SendStream = .init(0, &buffer, 1000);
    try finished.write("ab");
    try finished.finish();
    _ = finished.nextSegment(2).?;
    try testing.expectEqual(State.data_sent, finished.state);
    try testing.expect(try finished.onStopSending(0x10));
    try testing.expectEqual(State.reset_sent, finished.state);
    try testing.expectEqual(@as(?u64, 0x10), finished.reset_code);
}

/// A stream in the given state, over the caller's buffer.
fn inState(state: State, buffer: []u8) SendStream {
    var stream: SendStream = .init(0, buffer, 1000);
    switch (state) {
        .ready => {},
        .send => {
            stream.write("abcd") catch unreachable;
            _ = stream.nextSegment(2);
        },
        .data_sent, .data_recvd => {
            stream.write("abcd") catch unreachable;
            stream.finish() catch unreachable;
            _ = stream.nextSegment(4);
            if (state == .data_recvd) stream.onAck(0, 4, true) catch unreachable;
        },
        .reset_sent => stream.reset(1) catch unreachable,
        .reset_recvd => {
            stream.reset(1) catch unreachable;
            stream.onResetAcked() catch unreachable;
        },
    }
    return stream;
}

test "RFC 9000 §16 and §3.5, an unencodable mapped reset code changes nothing" {
    const Mapper = struct {
        fn map(_: ?*anyopaque, _: u64, _: u64) u64 {
            return (1 << 62);
        }
    };
    var buffer: [16]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 1000);
    try stream.write("abc");
    const mapper: StopSendingMapper = .{ .ctx = null, .map = Mapper.map };

    try testing.expectError(error.Overflow, stream.onStopSendingMapped(0x104, mapper));
    try testing.expectEqual(State.ready, stream.state);
    try testing.expectEqual(@as(?u64, null), stream.stop_sending_code);
    try testing.expectEqual(@as(?u64, null), stream.reset_code);
    try testing.expectEqual(@as(u64, 3), stream.written);
    _ = stream.nextSegment(3).?;
    try testing.expectEqual(State.send, stream.state);
}

test "RFC 9000 §3.1, every operation in every sending state" {
    inline for (std.meta.tags(State)) |state| {
        var buffer: [16]u8 = undefined;

        // write: legal until the application ends or the stream dies.
        {
            var stream = inState(state, &buffer);
            const result = stream.write("x");
            switch (state) {
                .ready, .send => try result,
                else => try testing.expectError(error.Closed, result),
            }
        }

        // finish: the same rule, and idempotence is not allowed either.
        {
            var stream = inState(state, &buffer);
            const result = stream.finish();
            switch (state) {
                .ready, .send => try result,
                else => try testing.expectError(error.Closed, result),
            }
        }

        // reset: legal from the three live states only.
        {
            var stream = inState(state, &buffer);
            const result = stream.reset(9);
            switch (state) {
                .ready, .send, .data_sent => try result,
                else => try testing.expectError(error.StreamState, result),
            }
        }

        // nextSegment: data only while there is data to hand out.
        {
            var stream = inState(state, &buffer);
            const segment = stream.nextSegment(2);
            switch (state) {
                // Ready has nothing queued: this stream was created and never
                // written to. Send always has something left.
                .ready => try testing.expect(segment == null),
                .send => try testing.expect(segment != null),
                else => try testing.expect(segment == null),
            }
        }

        // onAck: a valid acknowledgment is never an error, in any state.
        {
            var stream = inState(state, &buffer);
            try stream.onAck(0, 1, false);
        }

        // onResetAcked: only a reset stream can have one acknowledged.
        {
            var stream = inState(state, &buffer);
            const result = stream.onResetAcked();
            switch (state) {
                .reset_sent => try result,
                else => try testing.expectError(error.StreamState, result),
            }
        }

        // onStopSending: a demand for a reset in the live states, and nothing
        // at all once the stream is over or already reset.
        {
            var stream = inState(state, &buffer);
            const must_reset = try stream.onStopSending(5);
            switch (state) {
                .ready, .send, .data_sent => try testing.expect(must_reset),
                .reset_sent, .reset_recvd, .data_recvd => try testing.expect(!must_reset),
            }
        }
    }
}

test "RFC 9000 §3.1, an acknowledgment beyond the final size is still an acknowledgment" {
    // The stream does not police what the peer acknowledges; it only tracks the
    // contiguous prefix, which is capped by what it sent.
    var buffer: [8]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 1000);
    try stream.write("ab");
    try stream.finish();
    _ = stream.nextSegment(2).?;
    try stream.onAck(0, 2, true);
    try testing.expectEqual(State.data_recvd, stream.state);
    try testing.expectEqual(@as(u64, 2), stream.acked);
}

test "RFC 9000 §3.1, a FIN sent on its own is acknowledged on its own" {
    // The data goes out and is acknowledged first; the application finishes
    // later, so the FIN rides a zero-length frame (§19.8). Its acknowledgment
    // carries no bytes and is still what ends the stream.
    var buffer: [8]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 1000);
    try stream.write("ab");
    _ = stream.nextSegment(8).?;
    try stream.onAck(0, 2, false);
    try testing.expectEqual(State.send, stream.state);

    try stream.finish();
    const fin = stream.nextSegment(8).?;
    try testing.expect(fin.fin);
    try testing.expectEqual(@as(usize, 0), fin.data.len);
    try testing.expectEqual(State.data_sent, stream.state);

    try stream.onAck(fin.offset, 0, true);
    try testing.expectEqual(State.data_recvd, stream.state);
}

test "RFC 9000 §13.3, a lost range goes again at its own offset, before new data" {
    var buffer: [32]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 1000);
    try stream.write("0123456789");
    _ = stream.nextSegment(4).?;
    _ = stream.nextSegment(4).?;
    try stream.write("abcd");

    // The packet with [4, 8) is lost: the bytes are still in the buffer, so the
    // range is unsent again and nothing is copied.
    stream.onLost(4, 4, false);
    const again = stream.nextSegment(16).?;
    try testing.expect(again.retransmit);
    try testing.expectEqual(@as(u64, 4), again.offset);
    try testing.expectEqualStrings("4567", again.data);
    try testing.expect(!again.fin);
    // §13.3 puts the retransmission ahead of the bytes never sent, which come
    // next and are not marked as a retransmission.
    const fresh = stream.nextSegment(16).?;
    try testing.expect(!fresh.retransmit);
    try testing.expectEqual(@as(u64, 8), fresh.offset);
    try testing.expectEqualStrings("89abcd", fresh.data);
    try testing.expectEqual(@as(?Segment, null), stream.nextSegment(16));
}

test "RFC 9000 §13.3, a lost range is cut to the packet and to what was acknowledged" {
    var buffer: [32]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 1000);
    try stream.write("0123456789");
    _ = stream.nextSegment(10).?;

    // A later copy of [0, 3) was acknowledged, so only [3, 10) goes again.
    try stream.onAck(0, 3, false);
    stream.onLost(0, 10, false);
    const first = stream.nextSegment(4).?;
    try testing.expectEqual(@as(u64, 3), first.offset);
    try testing.expectEqualStrings("3456", first.data);
    // An acknowledgment that arrives while the rest waits trims it too.
    try stream.onAck(3, 5, false);
    const rest = stream.nextSegment(16).?;
    try testing.expectEqual(@as(u64, 8), rest.offset);
    try testing.expectEqualStrings("89", rest.data);
    try testing.expectEqual(@as(?Segment, null), stream.nextSegment(16));
}

test "RFC 9000 §13.3, a lost FIN goes again, alone or on the last bytes" {
    var buffer: [16]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 1000);
    try stream.write("abcd");
    try stream.finish();
    const all = stream.nextSegment(16).?;
    try testing.expect(all.fin);
    try testing.expectEqual(State.data_sent, stream.state);

    // The whole frame is lost: the bytes and the FIN go together again.
    stream.onLost(0, 4, true);
    const again = stream.nextSegment(16).?;
    try testing.expectEqualStrings("abcd", again.data);
    try testing.expect(again.fin);
    try testing.expectEqual(State.data_sent, stream.state);

    try stream.onAck(0, 4, true);
    try testing.expectEqual(State.data_recvd, stream.state);

    // The data went and was acknowledged before the application finished, so
    // the FIN rode a frame of its own, and that frame is lost: §19.8's
    // zero-length frame at the final size says it again.
    var late: SendStream = .init(0, &buffer, 1000);
    try late.write("ab");
    _ = late.nextSegment(16).?;
    try late.onAck(0, 2, false);
    try late.finish();
    _ = late.nextSegment(16).?;
    late.onLost(2, 0, true);
    const fin = late.nextSegment(16).?;
    try testing.expect(fin.fin and fin.retransmit);
    try testing.expectEqual(@as(u64, 2), fin.offset);
    try testing.expectEqual(@as(usize, 0), fin.data.len);
    try testing.expectEqual(@as(?Segment, null), late.nextSegment(16));
    try late.onAck(2, 0, true);
    try testing.expectEqual(State.data_recvd, late.state);
}

test "RFC 9000 §3.1, bytes acknowledged ahead of their lone FIN leave the FIN owed" {
    // The bytes leave, then the application finishes, so the FIN rides a
    // zero-length frame in a packet of its own (§19.8), and that packet is
    // lost while the bytes' packet is acknowledged. Every byte is acknowledged
    // and the stream is still not over: the peer has not heard the FIN.
    var buffer: [8]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 1000);
    try stream.write("ab");
    _ = stream.nextSegment(8).?;
    try stream.finish();
    const fin = stream.nextSegment(8).?;
    try testing.expect(fin.fin);
    try testing.expectEqual(@as(usize, 0), fin.data.len);

    try stream.onAck(0, 2, false);
    try testing.expectEqual(State.data_sent, stream.state);
    try testing.expect(!stream.isTerminal());

    // §13.3: so the FIN's loss is still owed, and it goes again on its own.
    stream.onLost(fin.offset, 0, true);
    const again = stream.nextSegment(8).?;
    try testing.expect(again.fin and again.retransmit);
    try testing.expectEqual(@as(u64, 2), again.offset);
    try testing.expectEqual(@as(usize, 0), again.data.len);
    try stream.onAck(again.offset, 0, true);
    try testing.expectEqual(State.data_recvd, stream.state);

    // A copy of the FIN acknowledged first makes a later loss of another copy
    // owe nothing.
    var acked: SendStream = .init(0, &buffer, 1000);
    try acked.write("ab");
    _ = acked.nextSegment(8).?;
    try acked.finish();
    const lone = acked.nextSegment(8).?;
    try acked.onAck(lone.offset, 0, true);
    try testing.expectEqual(State.data_sent, acked.state);
    acked.onLost(lone.offset, 0, true);
    try testing.expectEqual(@as(?Segment, null), acked.nextSegment(8));
}

test "RFC 9000 §13.3, a reset stream sends no lost STREAM data" {
    var buffer: [16]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 1000);
    try stream.write("abcd");
    _ = stream.nextSegment(16).?;
    stream.onLost(0, 4, false);
    try stream.reset(7);
    try testing.expectEqual(@as(?Segment, null), stream.nextSegment(16));
    // A loss reported after the reset is not owed either.
    stream.onLost(0, 4, false);
    try testing.expectEqual(@as(?Segment, null), stream.nextSegment(16));
}

test "RFC 9000 §13.3, more lost runs than the table holds collapse and lose nothing" {
    const total = (lost_capacity + 1) * 4;
    var buffer: [total]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, total * 2);
    try stream.write(&@as([total]u8, @splat('x')));
    _ = stream.nextSegment(total).?;

    // Every other two-byte run, one more than `lost_capacity`.
    var run: u64 = 0;
    while (run <= lost_capacity) : (run += 1) stream.onLost(run * 4, 2, false);
    try testing.expectEqual(@as(usize, 1), stream.lost_len);
    // One run from the first lost byte to the last: bounded, and nothing lost
    // is forgotten, which is the trade §2.2 allows.
    const again = stream.nextSegment(total).?;
    try testing.expectEqual(@as(u64, 0), again.offset);
    try testing.expectEqual(@as(usize, lost_capacity * 4 + 2), again.data.len);
    try testing.expectEqual(@as(?Segment, null), stream.nextSegment(total));
}

test "RFC 9000 §3.1, a full out-of-order ACK table coalesces abutting and bridging ACKs" {
    const total = (pending_capacity + 4) * 4;
    var buffer: [total]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, total * 2);
    try stream.write(&@as([total]u8, @splat('x')));
    _ = stream.nextSegment(total).?;

    // Fill all `pending_capacity` out-of-order ACK slots starting at offset 4.
    var i: u64 = 0;
    while (i < pending_capacity) : (i += 1) {
        try stream.onAck(4 + i * 4, 2, false);
    }
    try testing.expectEqual(@as(usize, pending_capacity), stream.pending_len);

    // Extending the last ACK run and bridging two runs must succeed on a full table.
    const tail_end = 4 + (pending_capacity - 1) * 4 + 2;
    try stream.onAck(tail_end, 1, false);
    try testing.expectEqual(@as(usize, pending_capacity), stream.pending_len);

    // A genuinely disjoint (pending_capacity + 1)th run still returns NoSpace.
    try testing.expectError(error.NoSpace, stream.onAck(tail_end + 3, 2, false));
    try testing.expectEqual(@as(usize, pending_capacity), stream.pending_len);

    // Bridging runs 0 and 1 reduces pending_len.
    try stream.onAck(6, 2, false);
    try testing.expectEqual(@as(usize, pending_capacity - 1), stream.pending_len);
}

test "SendStream: attached RangePool handles 264 out-of-order ACKs and frees nodes on absorb" {
    var pool: RangePool = .init();
    const max_gaps = pending_capacity + RangePool.capacity;
    const total = (max_gaps + 4) * 4;
    var buffer: [total]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, total);
    stream.attachPool(&pool);
    try stream.write(&@as([total]u8, @splat('x')));
    _ = stream.nextSegment(total).?;

    for (0..max_gaps) |i| {
        try stream.onAck(4 + @as(u64, i) * 4, 2, false);
    }
    try testing.expectEqual(max_gaps, stream.pending_len);
    try testing.expectEqual(@as(u16, 0), pool.free_count);

    try testing.expectError(error.NoSpace, stream.onAck(4 + max_gaps * 4, 2, false));
    try testing.expectEqual(max_gaps, stream.pending_len);

    // Acknowledging the contiguous prefix absorbs everything and returns all nodes.
    try stream.onAck(0, 4 + max_gaps * 4, false);
    try testing.expectEqual(@as(usize, 0), stream.pending_len);
    try testing.expectEqual(@as(u16, RangePool.capacity), pool.free_count);
}

test "RFC 9000 §13.3, a full lost table coalesces abutting losses before collapsing" {
    const total = (lost_capacity + 4) * 4;
    var buffer: [total]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, total * 2);
    try stream.write(&@as([total]u8, @splat('x')));
    _ = stream.nextSegment(total).?;

    var i: u64 = 0;
    while (i < lost_capacity) : (i += 1) stream.onLost(i * 4, 2, false);
    try testing.expectEqual(@as(usize, lost_capacity), stream.lost_len);

    // An abutting loss extends the tail run without collapsing the whole table.
    const tail_end = (lost_capacity - 1) * 4 + 2;
    stream.onLost(tail_end, 1, false);
    try testing.expectEqual(@as(usize, lost_capacity), stream.lost_len);
}

test "RFC 9000 §13.3, out-of-order ACK subtracts covered bytes from lost runs" {
    var buffer: [512]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 512);
    try stream.write(&@as([300]u8, @splat('a')));
    _ = stream.nextSegment(300).?;

    // Mark [0, 300) lost, then ACK [100, 200) out of order while [0, 100) is still missing.
    stream.onLost(0, 300, false);
    try stream.onAck(100, 100, false);
    try testing.expectEqual(@as(u64, 0), stream.acked);
    try testing.expectEqual(@as(usize, 2), stream.lost_len);
    try testing.expectEqual(@as(u64, 0), stream.lost[0].start);
    try testing.expectEqual(@as(u64, 100), stream.lost[0].end);
    try testing.expectEqual(@as(u64, 200), stream.lost[1].start);
    try testing.expectEqual(@as(u64, 300), stream.lost[1].end);

    // Out-of-order ACK covering the entire second lost run removes it completely.
    try stream.onAck(200, 100, false);
    try testing.expectEqual(@as(usize, 1), stream.lost_len);
    const seg = stream.nextSegment(300).?;
    try testing.expect(seg.retransmit);
    try testing.expectEqual(@as(u64, 0), seg.offset);
    try testing.expectEqual(@as(usize, 100), seg.data.len);
    try testing.expect(stream.nextSegment(300) == null);
}

test "RFC 9002 §6.2.4, peekUnackedFrom returns oldest unacked run across ring wrap and FIN" {
    var buffer: [16]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 64);

    // Advance ring to offset 12 so the next 8 bytes wrap [12..16) + [0..4).
    try stream.write("0123456789ab");
    _ = stream.nextSegment(12).?;
    try stream.onAck(0, 12, false);
    try testing.expectEqual(@as(u64, 12), stream.acked);

    try stream.write("CDEFghij");
    try stream.finish();
    const s1 = stream.nextSegment(16).?;
    const s2 = stream.nextSegment(16).?;
    try testing.expectEqualStrings("CDEF", s1.data);
    try testing.expectEqualStrings("ghij", s2.data);
    try testing.expect(s2.fin);
    try testing.expectEqual(@as(u64, 20), stream.sent);

    // First slice stops at ring wrap [12..16), second covers [16..20) with FIN.
    const seg1 = stream.peekUnackedFrom(stream.acked, 64).?;
    try testing.expectEqual(@as(u64, 12), seg1.offset);
    try testing.expectEqualStrings("CDEF", seg1.data);
    try testing.expect(!seg1.fin);
    try testing.expect(seg1.retransmit);

    const seg2 = stream.peekUnackedFrom(seg1.offset + seg1.data.len, 64).?;
    try testing.expectEqual(@as(u64, 16), seg2.offset);
    try testing.expectEqualStrings("ghij", seg2.data);
    try testing.expect(seg2.fin);

    // Out-of-order ACK for [16..20) leaves [12..16) bounded by pending[0].start.
    try stream.onAck(16, 4, true);
    const u_gap = stream.peekUnackedFrom(stream.acked, 64).?;
    try testing.expectEqual(@as(u64, 12), u_gap.offset);
    try testing.expectEqualStrings("CDEF", u_gap.data);
    try testing.expect(!u_gap.fin);

    // Once [12..16) is acked, everything including FIN is acknowledged -> null.
    try stream.onAck(12, 4, false);
    try testing.expect(stream.peekUnackedFrom(stream.acked, 64) == null);

    // An unacknowledged FIN on its own is offered at the final size.
    var fin_buffer: [8]u8 = undefined;
    var fin_stream: SendStream = .init(4, &fin_buffer, 64);
    try fin_stream.write("ab");
    _ = fin_stream.nextSegment(2).?;
    try fin_stream.finish();
    const fin_sent = fin_stream.nextSegment(1).?;
    try testing.expectEqual(@as(u64, 2), fin_sent.offset);
    try testing.expect(fin_sent.fin);
    try fin_stream.onAck(0, 2, false);
    const fin_probe = fin_stream.peekUnackedFrom(fin_stream.acked, 16).?;
    try testing.expectEqual(@as(u64, 2), fin_probe.offset);
    try testing.expectEqual(@as(usize, 0), fin_probe.data.len);
    try testing.expect(fin_probe.fin);
}

test "RFC 9002 §6.2.4, peekUnackedFrom skips pending runs that spill into RangePool" {
    var pool: RangePool = .init();
    var buffer: [256]u8 = undefined;
    var stream: SendStream = .init(0, &buffer, 256);
    stream.attachPool(&pool);
    try stream.write(&@as([200]u8, @splat('p')));
    _ = stream.nextSegment(200).?;

    // 12 disjoint out-of-order ACK runs: 8 inline plus 4 in the shared pool.
    var i: u64 = 0;
    while (i < 12) : (i += 1) {
        try stream.onAck(4 + i * 4, 2, false);
    }
    try testing.expectEqual(@as(usize, 12), stream.pending_len);

    // Oldest unacked run stops at the first pending range [4,6).
    const first = stream.peekUnackedFrom(0, 64).?;
    try testing.expectEqual(@as(u64, 0), first.offset);
    try testing.expectEqual(@as(usize, 4), first.data.len);

    // A `from` inside a pending range skips it and the next one to [6,8).
    const skipped = stream.peekUnackedFrom(4, 64).?;
    try testing.expectEqual(@as(u64, 6), skipped.offset);
    try testing.expectEqual(@as(usize, 2), skipped.data.len);

    // Past every pending run but below `sent`, the remainder is contiguous.
    try stream.onAck(199, 1, false);
    const tail = stream.peekUnackedFrom(198, 64).?;
    try testing.expectEqual(@as(u64, 198), tail.offset);
    try testing.expectEqual(@as(usize, 1), tail.data.len);

    stream.releasePool();
    try testing.expectEqual(@as(u16, RangePool.capacity), pool.free_count);
}

test "SendStream: writableContiguous and commitWrite cross ring wrap and respect bounds" {
    var ring: [8]u8 = undefined;
    var stream: SendStream = .init(0, &ring, 32);

    // Fill 6 bytes directly into the ring.
    const w0 = try stream.writableContiguous();
    try testing.expectEqual(@as(usize, 8), w0.len);
    @memcpy(w0[0..6], "abcdef");
    try stream.commitWrite(6);

    // Send and acknowledge the first 6 bytes so the free region wraps around 8.
    const s0 = stream.nextSegment(6).?;
    try testing.expectEqualStrings("abcdef", s0.data);
    try stream.onAck(0, 6, false);

    // Contiguous writable slice stops at the physical ring end (indices 6..8).
    const w1 = try stream.writableContiguous();
    try testing.expectEqual(@as(usize, 2), w1.len);
    @memcpy(w1, "gh");
    try stream.commitWrite(2);

    // After wrapping to index 0, the remaining 6 free bytes are contiguous.
    const w2 = try stream.writableContiguous();
    try testing.expectEqual(@as(usize, 6), w2.len);
    @memcpy(w2, "ijklmn");
    try stream.commitWrite(6);

    // Ring is now full: writableContiguous returns empty.
    try testing.expectEqual(@as(usize, 0), (try stream.writableContiguous()).len);

    // Segments match what `write` would have produced across the wrap.
    const s1 = stream.nextSegment(16).?;
    try testing.expectEqual(@as(u64, 6), s1.offset);
    try testing.expectEqualStrings("gh", s1.data);
    const s2 = stream.nextSegment(16).?;
    try testing.expectEqual(@as(u64, 8), s2.offset);
    try testing.expectEqualStrings("ijklmn", s2.data);

    // Closed stream rejects further direct writes.
    try stream.finish();
    try testing.expectError(error.Closed, stream.writableContiguous());
    try testing.expectError(error.Closed, stream.commitWrite(1));
}

test "SendStream: resize grows across ring wrap, shrinks when drained, and rejects under-sized buffers" {
    var small: [8]u8 = undefined;
    var big: [16]u8 = undefined;
    var stream: SendStream = .init(0, &small, 64);

    // Advance and ack 5 bytes so the next 6 bytes wrap around index 8.
    try stream.write("01234");
    _ = stream.nextSegment(5).?;
    try stream.onAck(0, 5, false);
    try stream.write("abcdef");

    // Too small to hold the 6 unacked bytes -> error.NoSpace, stream unchanged.
    var tiny: [4]u8 = undefined;
    try testing.expectError(error.NoSpace, stream.resize(&tiny));
    try testing.expectEqual(@as(usize, 8), stream.buffer.len);

    // Grow 8 -> 16 with wrapped live bytes.
    const old = try stream.resize(&big);
    try testing.expectEqual(@intFromPtr(&small), @intFromPtr(old.ptr));
    try testing.expectEqual(@as(usize, 16), stream.buffer.len);

    // Write more bytes and verify every segment matches across the resize.
    try stream.write("ghijkl");
    var collected: [12]u8 = undefined;
    var got: usize = 0;
    while (stream.nextSegment(16)) |seg| {
        @memcpy(collected[got..][0..seg.data.len], seg.data);
        got += seg.data.len;
    }
    try testing.expectEqualStrings("abcdefghijkl", &collected);

    // Ack all 12 bytes, then shrink back to 8 bytes.
    try stream.onAck(5, 12, false);
    const old_big = try stream.resize(&small);
    try testing.expectEqual(@intFromPtr(&big), @intFromPtr(old_big.ptr));
    try testing.expectEqual(@as(usize, 8), stream.buffer.len);
}
