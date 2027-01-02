//! A fixed table of open streams, RFC 9000 §2.1.
//!
//! Stream IDs are sparse and monotonic: client bidirectional streams are 0, 4,
//! 8, server unidirectional are 3, 7, 11, and so on. Any caller holding more
//! than one stream needs the same id-to-slot lookup, so it lives here once.
//!
//! The table owns the slots and nothing else. The streams themselves, and every
//! buffer inside them, are the caller's, exactly as they would be without a
//! table. It never evicts: a full table is an error the caller sees, because
//! silently dropping a stream's state is the one failure that cannot be
//! recovered from. When the caller is done with a stream it says so and the
//! slot is free.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const ReceiveStream = @import("ReceiveStream.zig");
const SendStream = @import("SendStream.zig");

const StreamTable = @This();

pub const Error = error{
    /// Every slot is taken. `capacity` is the limit; the table does not evict.
    TableFull,
    /// A stream with this ID is already open.
    AlreadyOpen,
    /// No stream with this ID is open.
    NotOpen,
};

/// The end of a hash chain, and the head of an empty bucket.
const none: u32 = std.math.maxInt(u32);

/// One stream: a sending half, a receiving half, or both.
///
/// `head` and `next` are the table's hash index, kept inside the slot so the
/// caller's one slice is all the storage there is. `head` is the first entry of
/// bucket `i` for the slot at index `i`, and `next` links the entry at index `i`
/// to the following entry in its own bucket. They are two unrelated chains that
/// happen to share a cache line, and neither is the caller's to touch.
pub const Slot = struct {
    id: u64,
    send: ?*SendStream,
    recv: ?*ReceiveStream,
    head: u32,
    next: u32,
    /// Like `head`, these words belong to the index, not the stream here.
    /// Word i describes dense slots [64*i, 64*i + 64).
    sendable: Word,
    credit: Word,
    tracked: Word,

    /// A slot that names no stream: what a caller resets its storage to.
    pub const empty: Slot = .{
        .id = 0,
        .send = null,
        .recv = null,
        .head = none,
        .next = none,
        .sendable = .empty,
        .credit = .empty,
        .tracked = .empty,
    };
};

slots: []Slot,
len: usize,

/// The table over the caller's storage. `storage.len` is the capacity and never
/// changes. The slots need not be initialized: `init` writes every index link.
pub fn init(storage: []Slot) StreamTable {
    // Indexes are `u32` and `none` is reserved for the end of a chain.
    assert(storage.len < none);
    @memset(storage, Slot.empty);
    return .{ .slots = storage, .len = 0 };
}

pub fn capacity(self: *const StreamTable) usize {
    return self.slots.len;
}

pub fn count(self: *const StreamTable) usize {
    return self.len;
}

/// The bucket for `id`: splitmix64's finalizer, so the sparse low-bit pattern of
/// stream IDs (kind in the bottom two bits, ordinal above) spreads evenly, then
/// a multiply-shift into `[0, slots.len)` with no division.
fn bucket(self: *const StreamTable, id: u64) usize {
    assert(self.slots.len > 0);
    var h = id +% 0x9e3779b97f4a7c15;
    h = (h ^ (h >> 30)) *% 0xbf58476d1ce4e5b9;
    h = (h ^ (h >> 27)) *% 0x94d049bb133111eb;
    h ^= h >> 31;
    const index: usize = @intCast((@as(u128, h) * self.slots.len) >> 64);
    assert(index < self.slots.len);
    return index;
}

/// The link, in bucket `b`'s chain, that holds `index`: the bucket's `head` or
/// the previous entry's `next`. The entry must be on the chain.
fn linkTo(self: *StreamTable, b: usize, index: usize) *u32 {
    var link: *u32 = &self.slots[b].head;
    while (link.* != index) {
        assert(link.* != none);
        link = &self.slots[link.*].next;
    }
    return link;
}

/// The slot for `id`, or null: a walk down one hash chain, constant time on
/// average because there are as many buckets as slots.
pub fn get(self: *StreamTable, id: u64) ?*Slot {
    if (self.slots.len == 0) return null;
    var index = self.slots[self.bucket(id)].head;
    while (index != none) {
        const slot = &self.slots[index];
        if (slot.id == id) return slot;
        index = slot.next;
    }
    return null;
}

/// Open a slot for `id`, with either or both halves. The halves are the
/// caller's; the table only points at them.
pub fn open(
    self: *StreamTable,
    id: u64,
    send: ?*SendStream,
    recv: ?*ReceiveStream,
) Error!*Slot {
    if (self.get(id) != null) return error.AlreadyOpen;
    if (self.len == self.slots.len) return error.TableFull;

    const index = self.len;
    const b = self.bucket(id);
    // Field by field: `head` belongs to bucket `index`, whose chain may be
    // populated already, and must survive.
    const slot = &self.slots[index];
    slot.id = id;
    slot.send = send;
    slot.recv = recv;
    slot.next = self.slots[b].head;
    self.slots[b].head = @intCast(index);
    self.len += 1;
    return slot;
}

const Word = std.bit_set.Integer(64);

pub fn indexOf(self: *const StreamTable, slot: *const Slot) usize {
    const index = (@intFromPtr(slot) - @intFromPtr(self.slots.ptr)) / @sizeOf(Slot);
    assert(index < self.len);
    return index;
}

/// A `Conn` binds both halves here after open, join or swap removal. Standalone
/// tables do not bind: two of their slots can refer to the same stream.
pub fn track(self: *StreamTable, slot: *Slot, consumed: *u64, tracked: bool) void {
    const index = self.indexOf(slot);
    const word = &self.slots[index / 64];
    const bit: u6 = @truncate(index);
    word.sendable.unset(bit);
    word.credit.unset(bit);
    word.tracked.setValue(bit, tracked);
    if (slot.send) |send| send.track(&word.sendable, bit);
    if (slot.recv) |recv| recv.track(&word.credit, bit, consumed);
}

/// Keep the newest MAX_STREAM_DATA visible until ACK, even between reads.
pub fn trackMaxStreamData(self: *StreamTable, slot: *Slot, value: bool) void {
    const index = self.indexOf(slot);
    self.slots[index / 64].tracked.setValue(index % 64, value);
}

pub const Work = enum { send, flow, tracked };

/// The full scan's order, in two spans for round robin. Skip a word at a
/// time, without chasing a pointer into any idle stream.
pub fn pending(self: *StreamTable, work: Work, cursor: usize) Pending {
    const start = if (self.len == 0) 0 else cursor % self.len;
    return .{ .slots = self.iterator(), .work = work, .index = start, .end = self.len, .wrap = start };
}

pub const Pending = struct {
    slots: []Slot,
    work: Work,
    index: usize,
    end: usize,
    wrap: usize,

    pub fn next(self: *Pending) ?*Slot {
        for (0..2) |_| {
            while (self.index < self.end) {
                const word = &self.slots[self.index / 64];
                const mask = switch (self.work) {
                    .send => word.sendable.mask,
                    .flow => word.credit.mask | word.tracked.mask,
                    .tracked => word.tracked.mask,
                };
                const bit: u6 = @truncate(self.index);
                const bits = mask >> bit;
                if (bits == 0) {
                    self.index += 64 - @as(usize, bit);
                    continue;
                }
                const index = self.index + @ctz(bits);
                if (index >= self.end) break;
                self.index = index + 1;
                return &self.slots[index];
            }
            self.index = 0;
            self.end = self.wrap;
            self.wrap = 0;
        }
        return null;
    }
};

/// Free the slot for `id`. The caller does this when it is finished; the table
/// never decides that on its own.
///
/// The last live slot moves into the hole so the live slots stay dense, which
/// is why a `*Slot` from `get` or `open` is good only until the next `close`.
pub fn close(self: *StreamTable, id: u64) Error!void {
    const slot = self.get(id) orelse return error.NotOpen;
    const index = self.indexOf(slot);

    self.linkTo(self.bucket(id), index).* = slot.next;

    const last = self.len - 1;
    if (index != last) {
        const moved = &self.slots[last];
        // Unlinking `index` came first, so this walk cannot meet it. `head`
        // stays put in both slots: it belongs to the bucket, not the entry.
        const link = self.linkTo(self.bucket(moved.id), last);
        slot.id = moved.id;
        slot.send = moved.send;
        slot.recv = moved.recv;
        slot.next = moved.next;
        link.* = @intCast(index);
    }
    self.len -= 1;
}

/// The live slots, for a caller that wants to walk every stream. Dense and in
/// no particular order: closing a stream moves the last one into its place.
pub fn iterator(self: *StreamTable) []Slot {
    return self.slots[0..self.len];
}

test "RFC 9000 §2.1, sparse IDs look up by hash" {
    var storage: [4]Slot = undefined;
    var table: StreamTable = init(&storage);

    var sent: [8]u8 = undefined;
    var ring: [8]u8 = undefined;
    var send: SendStream = .init(0, &sent, 100);
    var recv: ReceiveStream = .init(0, &ring, 8);

    _ = try table.open(0, &send, &recv);
    _ = try table.open(8, &send, null);
    _ = try table.open(3, null, &recv);

    // Dense but unordered: every open ID is visited exactly once.
    var seen: [3]bool = @splat(false);
    for (table.iterator()) |slot| {
        const i: usize = switch (slot.id) {
            0 => 0,
            3 => 1,
            8 => 2,
            else => return error.TestUnexpectedResult,
        };
        try testing.expect(!seen[i]);
        seen[i] = true;
    }
    try testing.expectEqualSlices(bool, &.{ true, true, true }, &seen);

    try testing.expect(table.get(0) != null);
    try testing.expect(table.get(3) != null);
    try testing.expect(table.get(8) != null);
    try testing.expect(table.get(4) == null);
    try testing.expect(table.get(0).?.recv != null);
    try testing.expect(table.get(8).?.recv == null);
}

test "a full table refuses rather than evicting" {
    var storage: [2]Slot = undefined;
    var table: StreamTable = init(&storage);

    _ = try table.open(0, null, null);
    _ = try table.open(4, null, null);
    try testing.expectEqual(@as(usize, 2), table.capacity());

    // The third is refused and the first two are untouched.
    try testing.expectError(error.TableFull, table.open(8, null, null));
    try testing.expectEqual(@as(usize, 2), table.count());
    try testing.expect(table.get(0) != null);
    try testing.expect(table.get(4) != null);

    // Closing one makes room.
    try table.close(0);
    _ = try table.open(8, null, null);
    try testing.expect(table.get(0) == null);
    try testing.expect(table.get(4) != null);
    try testing.expect(table.get(8) != null);
    try testing.expectEqual(@as(usize, 2), table.iterator().len);
}

test "opening the same ID twice is refused, and closing what is not open is too" {
    var storage: [2]Slot = undefined;
    var table: StreamTable = init(&storage);
    _ = try table.open(4, null, null);
    try testing.expectError(error.AlreadyOpen, table.open(4, null, null));
    try testing.expectError(error.NotOpen, table.close(0));
}

// RFC 9000 §2.1: IDs are sparse, and a connection may open and retire streams
// without bound. Swap-removal relinks hash chains, so churn at a full table is
// where a broken chain would lose a stream.
test "RFC 9000 §2.1, 4096 streams open, look up, and churn with intact chains" {
    const n = 4096;
    var storage: [n]Slot = undefined;
    var table: StreamTable = init(&storage);
    try testing.expectEqual(@as(usize, 0), table.count());

    // Client bidirectional IDs: 0, 4, 8, ...
    for (0..n) |i| _ = try table.open(@as(u64, i) * 4, null, null);
    try testing.expectEqual(@as(usize, n), table.count());
    try testing.expectError(error.TableFull, table.open(n * 4, null, null));
    for (0..n) |i| try testing.expectEqual(@as(u64, i) * 4, table.get(@as(u64, i) * 4).?.id);
    try testing.expect(table.get(2) == null);

    // Close two of every three in a scattered order, so most closes swap the
    // last slot into the hole.
    var closed: usize = 0;
    var i: usize = 0;
    while (i < n) : (i += 1) {
        const k = (i * 2749) % n;
        if (k % 3 == 0) continue;
        try table.close(@as(u64, k) * 4);
        closed += 1;
    }
    try testing.expectEqual(@as(usize, n - closed), table.count());
    for (0..n) |k| {
        const slot = table.get(@as(u64, k) * 4);
        try testing.expectEqual(k % 3 == 0, slot != null);
    }
    for (table.iterator()) |*slot| try testing.expect(table.get(slot.id) == slot);

    // Reopen into the freed room with fresh IDs, then retire and reopen the
    // whole table again.
    for (0..closed) |k| _ = try table.open((@as(u64, n) + k) * 4 + 1, null, null);
    try testing.expectEqual(@as(usize, n), table.count());
    for (0..3) |_| {
        const ids = try testing.allocator.alloc(u64, n);
        defer testing.allocator.free(ids);
        for (table.iterator(), ids) |slot, *id| id.* = slot.id;
        for (ids) |id| try table.close(id);
        try testing.expectEqual(@as(usize, 0), table.count());
        for (ids) |id| {
            try testing.expect(table.get(id) == null);
            _ = try table.open(id + 2, null, null);
        }
        for (ids) |id| try testing.expectEqual(id + 2, table.get(id + 2).?.id);
        for (ids) |id| try table.close(id + 2);
        for (ids) |id| _ = try table.open(id, null, null);
        try testing.expectEqual(@as(usize, n), table.count());
    }
    for (table.iterator()) |*slot| try testing.expect(table.get(slot.id) == slot);
}

test "a zero-capacity table opens nothing and finds nothing" {
    var table: StreamTable = init(&.{});
    try testing.expect(table.get(0) == null);
    try testing.expectError(error.TableFull, table.open(0, null, null));
    try testing.expectError(error.NotOpen, table.close(0));
}
