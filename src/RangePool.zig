//! Shared fixed-capacity pool of out-of-order stream byte ranges.
//!
//! Each `ReceiveStream` and `SendStream` keeps a small inline table
//! (`inline_capacity` runs) for typical reordering and spills into the
//! connection's shared `RangePool` only during heavy burst reordering. That
//! gives a single active bulk stream up to `inline_capacity + capacity`
//! simultaneous disjoint gaps while keeping idle stream slots small and
//! allocation-free.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const RangePool = @This();

/// One half-open byte range `[start, end)`.
pub const Range = struct {
    start: u64,
    end: u64,
};

/// Disjoint runs stored inline in each stream before spilling into the pool.
pub const inline_capacity: usize = 8;

/// Shared overflow nodes per connection (1024 * 18 B = 18,432 B per connection).
pub const capacity: usize = 1024;

/// Sentinel index for the end of an intrusive free or overflow list.
pub const none: u16 = std.math.maxInt(u16);

pub const Error = error{
    /// Neither inline storage nor the attached shared pool has room for another
    /// disjoint run after coalescing.
    Overflow,
};

starts: [capacity]u64,
ends: [capacity]u64,
next: [capacity]u16,
free_head: u16,
free_count: u16,

/// Initialize a pool with all `capacity` nodes on the free list.
pub fn init() RangePool {
    var pool: RangePool = .{
        .starts = undefined,
        .ends = undefined,
        .next = undefined,
        .free_head = 0,
        .free_count = @intCast(capacity),
    };
    for (0..capacity - 1) |i| {
        pool.next[i] = @intCast(i + 1);
    }
    pool.next[capacity - 1] = none;
    return pool;
}

fn allocNode(self: *RangePool) u16 {
    assert(self.free_count > 0);
    assert(self.free_head != none);
    const idx = self.free_head;
    self.free_head = self.next[idx];
    self.next[idx] = none;
    self.free_count -= 1;
    return idx;
}

fn freeNode(self: *RangePool, idx: u16) void {
    assert(idx < capacity);
    assert(self.free_count < capacity);
    self.next[idx] = self.free_head;
    self.free_head = idx;
    self.free_count += 1;
}

/// Insert `[start, end)` into a stream's sorted, disjoint run list (inline
/// prefix plus optional pooled overflow chain), coalescing abutting or
/// overlapping runs before checking capacity. Atomic on `error.Overflow`.
pub fn insert(
    pool_opt: ?*RangePool,
    inline_buf: *[inline_capacity]Range,
    overflow_head: *u16,
    total_len: *usize,
    start: u64,
    end: u64,
) Error!void {
    assert(start < end);
    const len = total_len.*;
    assert(len <= inline_capacity + capacity);

    // Fast path: empty list.
    if (len == 0) {
        assert(overflow_head.* == none);
        inline_buf[0] = .{ .start = start, .end = end };
        total_len.* = 1;
        return;
    }

    // Fast path: fits entirely in inline storage with no overflow chain.
    if (len <= inline_capacity and overflow_head.* == none) {
        var merged: [inline_capacity + 1]Range = undefined;
        var count: usize = 0;
        var inserted = false;
        for (inline_buf[0..len]) |range| {
            if (!inserted and range.start >= start) {
                merged[count] = .{ .start = start, .end = end };
                count += 1;
                inserted = true;
            }
            merged[count] = range;
            count += 1;
        }
        if (!inserted) {
            merged[count] = .{ .start = start, .end = end };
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
        if (kept <= inline_capacity) {
            @memcpy(inline_buf[0..kept], merged[0..kept]);
            total_len.* = kept;
            return;
        }
        const pool = pool_opt orelse return error.Overflow;
        if (pool.free_count == 0) return error.Overflow;
        @memcpy(inline_buf[0..inline_capacity], merged[0..inline_capacity]);
        const node = pool.allocNode();
        pool.starts[node] = merged[inline_capacity].start;
        pool.ends[node] = merged[inline_capacity].end;
        pool.next[node] = none;
        overflow_head.* = node;
        total_len.* = kept;
        return;
    }

    // General path: stream already has pooled overflow nodes.
    const pool = pool_opt.?;
    var merged: [inline_capacity + capacity + 1]Range = undefined;
    var count: usize = 0;
    var inserted = false;

    for (inline_buf[0..inline_capacity]) |range| {
        if (!inserted and range.start >= start) {
            merged[count] = .{ .start = start, .end = end };
            count += 1;
            inserted = true;
        }
        merged[count] = range;
        count += 1;
    }
    var cur = overflow_head.*;
    while (cur != none) {
        const range: Range = .{ .start = pool.starts[cur], .end = pool.ends[cur] };
        if (!inserted and range.start >= start) {
            merged[count] = .{ .start = start, .end = end };
            count += 1;
            inserted = true;
        }
        merged[count] = range;
        count += 1;
        cur = pool.next[cur];
    }
    if (!inserted) {
        merged[count] = .{ .start = start, .end = end };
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

    const have = len - inline_capacity;
    const need = kept -| inline_capacity;
    if (need > have and pool.free_count < need - have) return error.Overflow;

    const inline_kept = @min(kept, inline_capacity);
    @memcpy(inline_buf[0..inline_kept], merged[0..inline_kept]);

    // Rewrite existing overflow nodes in place, then allocate or trim the tail.
    var prev: u16 = none;
    var node = overflow_head.*;
    var written: usize = 0;
    while (written < need and node != none) : (written += 1) {
        pool.starts[node] = merged[inline_capacity + written].start;
        pool.ends[node] = merged[inline_capacity + written].end;
        prev = node;
        node = pool.next[node];
    }

    // Trim excess nodes if coalescing reduced overflow count.
    if (node != none) {
        if (prev == none) {
            overflow_head.* = none;
        } else {
            pool.next[prev] = none;
        }
        while (node != none) {
            const nxt = pool.next[node];
            pool.freeNode(node);
            node = nxt;
        }
    }

    // Allocate any additional nodes needed.
    while (written < need) : (written += 1) {
        const fresh = pool.allocNode();
        pool.starts[fresh] = merged[inline_capacity + written].start;
        pool.ends[fresh] = merged[inline_capacity + written].end;
        pool.next[fresh] = none;
        if (prev == none) {
            overflow_head.* = fresh;
        } else {
            pool.next[prev] = fresh;
        }
        prev = fresh;
    }

    total_len.* = kept;
}

/// Advance `contiguous` across any leading runs whose `start <= contiguous.*`,
/// shifting remaining runs down and returning freed overflow nodes to `pool`.
pub fn absorb(
    pool_opt: ?*RangePool,
    inline_buf: *[inline_capacity]Range,
    overflow_head: *u16,
    total_len: *usize,
    contiguous: *u64,
) void {
    const len = total_len.*;
    if (len == 0) return;

    const inline_len = @min(len, inline_capacity);
    var consumed: usize = 0;
    while (consumed < inline_len and inline_buf[consumed].start <= contiguous.*) : (consumed += 1) {
        if (inline_buf[consumed].end > contiguous.*) {
            contiguous.* = inline_buf[consumed].end;
        }
    }
    if (consumed == 0) return;

    // Shift remaining inline runs down.
    const rem_inline = inline_len - consumed;
    if (rem_inline > 0) {
        @memmove(inline_buf[0..rem_inline], inline_buf[consumed..inline_len]);
    }

    if (overflow_head.* == none) {
        total_len.* = rem_inline;
        return;
    }

    const pool = pool_opt.?;
    var cur = overflow_head.*;
    var filled = rem_inline;

    // If all inline runs were consumed, keep advancing `contiguous` into overflow.
    if (filled == 0) {
        while (cur != none and pool.starts[cur] <= contiguous.*) {
            if (pool.ends[cur] > contiguous.*) contiguous.* = pool.ends[cur];
            const nxt = pool.next[cur];
            pool.freeNode(cur);
            cur = nxt;
            consumed += 1;
        }
    }

    // Promote leading overflow nodes back into inline storage so `inline_buf`
    // always stays packed first.
    while (filled < inline_capacity and cur != none) {
        inline_buf[filled] = .{ .start = pool.starts[cur], .end = pool.ends[cur] };
        filled += 1;
        const nxt = pool.next[cur];
        pool.freeNode(cur);
        cur = nxt;
    }

    overflow_head.* = cur;
    total_len.* = len - consumed;
}

/// Return every overflow node held by this stream back to `pool` and clear the
/// run count. Safe to call repeatedly or when no pool is attached.
pub fn release(
    pool_opt: ?*RangePool,
    overflow_head: *u16,
    total_len: *usize,
) void {
    if (overflow_head.* != none) {
        const pool = pool_opt.?;
        var cur = overflow_head.*;
        while (cur != none) {
            const nxt = pool.next[cur];
            pool.freeNode(cur);
            cur = nxt;
        }
        overflow_head.* = none;
    }
    total_len.* = 0;
}

test "RangePool spills past inline_capacity, coalesces, absorbs, and returns all nodes" {
    var pool: RangePool = .init();
    var buf: [inline_capacity]Range = undefined;
    var head: u16 = none;
    var len: usize = 0;

    // Fill inline + full pool (8 + 256 = 264 disjoint 2-byte runs).
    const max_runs = inline_capacity + capacity;
    for (0..max_runs) |i| {
        const off: u64 = 4 + @as(u64, i) * 4;
        try insert(&pool, &buf, &head, &len, off, off + 2);
    }
    try testing.expectEqual(max_runs, len);
    try testing.expectEqual(@as(u16, 0), pool.free_count);

    // Extending an existing run succeeds even when full.
    const last_end: u64 = 4 + @as(u64, max_runs - 1) * 4 + 2;
    try insert(&pool, &buf, &head, &len, last_end, last_end + 2);
    try testing.expectEqual(max_runs, len);

    // A genuinely disjoint run fails atomically with error.Overflow.
    try testing.expectError(error.Overflow, insert(&pool, &buf, &head, &len, last_end + 10, last_end + 12));
    try testing.expectEqual(max_runs, len);
    try testing.expectEqual(@as(u16, 0), pool.free_count);

    // Bridging two runs frees one pool node.
    try insert(&pool, &buf, &head, &len, 6, 8);
    try testing.expectEqual(max_runs - 1, len);
    try testing.expectEqual(@as(u16, 1), pool.free_count);

    // Absorbing all gaps restores every node to the pool.
    var contig: u64 = last_end + 2;
    absorb(&pool, &buf, &head, &len, &contig);
    try testing.expectEqual(@as(usize, 0), len);
    try testing.expectEqual(none, head);
    try testing.expectEqual(@as(u16, capacity), pool.free_count);
}

test "RangePool shares capacity across two streams and release returns nodes cleanly" {
    var pool: RangePool = .init();
    var buf_a: [inline_capacity]Range = undefined;
    var head_a: u16 = none;
    var len_a: usize = 0;

    var buf_b: [inline_capacity]Range = undefined;
    var head_b: u16 = none;
    var len_b: usize = 0;

    for (0..100) |i| {
        const off: u64 = 4 + @as(u64, i) * 4;
        try insert(&pool, &buf_a, &head_a, &len_a, off, off + 2);
        try insert(&pool, &buf_b, &head_b, &len_b, off, off + 2);
    }
    try testing.expectEqual(@as(u16, capacity - 2 * (100 - inline_capacity)), pool.free_count);

    release(&pool, &head_a, &len_a);
    release(&pool, &head_b, &len_b);
    try testing.expectEqual(@as(u16, capacity), pool.free_count);
}
