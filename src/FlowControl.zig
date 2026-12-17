//! Connection-level flow control, RFC 9000 §4.1 and §4.2.
//!
//! Two counters and a limit. §4.1 makes flow control limit-based: a receiver
//! advertises a maximum, and a sender may not exceed it. The stream-level limit
//! lives with the stream; this is the connection-wide one, which counts the
//! highest offset reached on every stream rather than the bytes delivered.
//!
//! §4.2: a limit never decreases, and a frame that does not increase it has no
//! effect.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const FlowControl = @This();

/// The limit this endpoint has advertised to its peer.
limit: u64,
/// The sum of the highest offsets received across all streams, which is what
/// §4.1 says the limit is compared against.
used: u64,
/// §4.2: the window this receiver keeps open ahead of what the application has
/// consumed. A raise moves the advertised limit; this is the size of the
/// credit the next raise keeps open.
window: u64,
/// The upper bound autotuning may grow `window` to.
max_window: u64,
/// Monotonic time of the last organic MAX_DATA raise, for the RTT heuristic.
last_update: ?u64,

/// A receiver's controller, starting from the limit it sends in its transport
/// parameters. `limit` is also the maximum window, so no autotuning runs.
pub fn init(limit: u64) FlowControl {
    return initTuned(limit, limit);
}

/// A controller whose connection window may grow from `limit` to
/// `max_window`. The caller owns the receive capacity behind `max_window`.
pub fn initTuned(limit: u64, max_window: u64) FlowControl {
    // §16: a MAX_DATA value is a variable-length integer, so a window that does
    // not fit one could never be advertised.
    assert(limit <= (1 << 62) - 1);
    assert(max_window >= limit);
    assert(max_window <= (1 << 62) - 1);
    return .{
        .limit = limit,
        .used = 0,
        .window = limit,
        .max_window = max_window,
        .last_update = null,
    };
}

pub const Error = error{
    /// §4.1: "A receiver MUST close the connection with an error of type
    /// FLOW_CONTROL_ERROR if the sender violates the advertised connection or
    /// stream data limits."
    FlowControl,
};

/// Account for a stream's highest offset moving forward by `delta` bytes.
pub fn onStreamProgress(self: *FlowControl, delta: u64) Error!void {
    const next = self.used + delta;
    if (next > self.limit) return error.FlowControl;
    self.used = next;
}

/// §4.2: the limit to put in a MAX_DATA frame, or null when the peer already
/// has enough credit.
///
/// `consumed` is how many bytes the application has taken out of its receive
/// rings, which is the only thing that may open a window: advertising credit
/// the ring cannot back is how a receiver talks itself into `error.NoSpace`.
/// The target keeps `window` bytes ahead of consumption, and a raise is worth a
/// frame once a quarter of the window has been consumed. Sending that early
/// keeps credit ahead of a slow-start sender; waiting for half can leave the
/// peer flow-control blocked for an RTT. The quarter window is the hysteresis:
/// without it, every read call that consumed a byte would owe a frame.
pub fn nextLimit(self: *const FlowControl, consumed: u64) ?u64 {
    // The application cannot have read what never arrived.
    assert(consumed <= self.used);
    assert(self.limit >= consumed);

    const target = consumed + self.window;
    if (target <= self.limit) return null;
    if (!updateDue(self.limit, consumed, self.window)) return null;
    return target;
}

/// The window target for an organic raise at `now`, doubling when the previous
/// raise happened within two smoothed RTTs. Growth is bounded by `max_window`
/// and never shrinks.
pub fn tunedWindow(self: *const FlowControl, now: u64, rtt: u64) u64 {
    return tuned(self.window, self.max_window, self.last_update, now, rtt);
}

/// Record the start of the first autotuning epoch when data first arrives, so
/// the first organic MAX_DATA update can double immediately when the initial
/// window is consumed quickly.
pub fn noteDataReceived(self: *FlowControl, now: u64) void {
    if (self.last_update == null) self.last_update = now;
}

/// `nextLimit` with the window autotune applied at send time. The caller must
/// commit the result with `commitLimit` once the frame is sealed.
pub fn nextLimitTuned(self: *const FlowControl, consumed: u64, now: u64, rtt: u64) ?u64 {
    return self.nextLimitTunedWithFloor(consumed, now, rtt, 0);
}

/// Like `nextLimitTuned`, also honoring a lower bound `min_window` (such as
/// 1.5x a stream window growing in the same flight) so MAX_DATA can coalesce
/// with the MAX_STREAM_DATA that triggered the growth.
pub fn nextLimitTunedWithFloor(
    self: *const FlowControl,
    consumed: u64,
    now: u64,
    rtt: u64,
    min_window: u64,
) ?u64 {
    assert(consumed <= self.used);
    assert(self.limit >= consumed);
    const effective = @min(@max(self.window, min_window), self.max_window);
    if (!updateDue(self.limit, consumed, effective)) return null;
    const tuned_win = tuned(self.window, self.max_window, self.last_update, now, rtt);
    const next_window = @max(tuned_win, effective);
    const target = consumed + next_window;
    if (target <= self.limit) return null;
    return target;
}

/// §4.2: a MAX_DATA carrying `limit` was sealed at `now`. A retransmission of
/// the same limit is not a new raise and does not advance the autotune clock.
pub fn commitLimit(self: *FlowControl, limit: u64, consumed: u64, now: u64) void {
    if (limit <= self.limit) return;
    assert(limit >= consumed);
    self.limit = limit;
    self.window = @min(limit - consumed, self.max_window);
    self.last_update = now;
}

fn updateDue(limit: u64, consumed: u64, window: u64) bool {
    const available = limit - consumed;
    const threshold = window - window / 4;
    return available <= threshold;
}

/// Shared by the connection and stream controllers: double the window when
/// an update lands within two smoothed RTTs of the previous one, capped by
/// `max_window`. A zero RTT means no sample yet and no growth.
pub fn tuned(window: u64, max_window: u64, last: ?u64, now: u64, rtt: u64) u64 {
    const previous = last orelse return window;
    if (rtt == 0) return window;
    const elapsed = now -| previous;
    if (elapsed / rtt >= 2) return window;
    if (window >= max_window) return max_window;
    return @min(window * 2, max_window);
}

/// Keep the connection window at least `min_window`, capped by `max_window`.
/// A growing stream window may otherwise outrun the connection window and
/// leave the peer unable to spend the stream credit. This changes the target
/// window, not the advertised limit; the next MAX_DATA raise carries it.
pub fn ensureWindowLowerBound(self: *FlowControl, min_window: u64) void {
    if (min_window > self.window) self.window = @min(min_window, self.max_window);
}

/// §4.2: apply a limit the peer advertised. A smaller limit is ignored.
pub fn raise(self: *FlowControl, limit: u64) void {
    if (limit > self.limit) self.limit = limit;
}

/// The sender's view of the peer's connection-wide limit.
pub const Sender = struct {
    limit: u64,
    sent: u64,

    pub fn init(limit: u64) Sender {
        return .{ .limit = limit, .sent = 0 };
    }

    /// Whether `bytes` more may be sent on any stream.
    pub fn allows(self: *const Sender, bytes: u64) bool {
        return self.sent + bytes <= self.limit;
    }

    /// How many more bytes may be sent before the connection is blocked.
    pub fn available(self: *const Sender) u64 {
        return self.limit - self.sent;
    }

    pub fn onSent(self: *Sender, bytes: u64) Error!void {
        if (!self.allows(bytes)) return error.FlowControl;
        self.sent += bytes;
    }

    /// §4.1: "A sender MUST ignore any MAX_STREAM_DATA or MAX_DATA frames that
    /// do not increase flow control limits."
    pub fn onMaxData(self: *Sender, limit: u64) void {
        if (limit > self.limit) self.limit = limit;
    }
};

test "RFC 9000 §4.1, a receiver permits exactly the advertised total" {
    var flow: FlowControl = .init(1000);
    try flow.onStreamProgress(600);
    try flow.onStreamProgress(400);
    try testing.expectError(error.FlowControl, flow.onStreamProgress(1));
    try testing.expectEqual(@as(u64, 1000), flow.used);
}

test "RFC 9000 §4.2, a receiver raises the limit once a quarter of the window is consumed" {
    const window: u64 = 40_000;
    var flow: FlowControl = .init(window);
    try flow.onStreamProgress(window);

    // Nothing has been read, so nothing is due.
    try testing.expectEqual(@as(?u64, null), flow.nextLimit(0));

    // One byte short of a quarter consumed still has enough credit; at the
    // quarter mark the raise is due.
    try testing.expectEqual(@as(?u64, null), flow.nextLimit(window / 4 - 1));
    const consumed = window / 4;
    try testing.expectEqual(@as(?u64, consumed + window), flow.nextLimit(consumed));
    flow.commitLimit(consumed + window, consumed, 10);

    // The window slid, so the next raise is another quarter window of reading
    // later, not the next read call.
    try flow.onStreamProgress(window / 4);
    const next_due = consumed + window / 4;
    try testing.expectEqual(@as(?u64, null), flow.nextLimit(next_due - 1));
    try testing.expectEqual(@as(?u64, next_due + window), flow.nextLimit(next_due));

    // A smaller limit is not a decrease (§4.2).
    flow.raise(10);
    try testing.expectEqual(consumed + window, flow.limit);
}

test "RFC 9000 §4.2, the receive window doubles when updates arrive within two RTTs" {
    var flow: FlowControl = .initTuned(1000, 8000);
    try flow.onStreamProgress(1000);

    // The first organic raise only records the clock.
    const first_consumed = 250;
    const first = flow.nextLimitTuned(first_consumed, 1_000, 100) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 1_250), first);
    flow.commitLimit(first, first_consumed, 1_000);
    try testing.expectEqual(@as(u64, 1_000), flow.window);
    try flow.onStreamProgress(250);

    // Another raise within two RTTs doubles the window and the new limit.
    const second_consumed = 500;
    const second = flow.nextLimitTuned(second_consumed, 1_100, 100) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 2_500), second);
    flow.commitLimit(second, second_consumed, 1_100);
    try testing.expectEqual(@as(u64, 2_000), flow.window);
    try testing.expectEqual(@as(u64, 2_500), flow.limit);
    try flow.onStreamProgress(1_250);

    // A slow update does not grow the window.
    const third_consumed = 1_000;
    const third = flow.nextLimitTuned(third_consumed, 1_500, 100) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 3_000), third);
    flow.commitLimit(third, third_consumed, 1_500);
    try testing.expectEqual(@as(u64, 2_000), flow.window);
    try flow.onStreamProgress(500);

    // A quick update doubles again.
    const fourth_consumed = 1_500;
    const fourth = flow.nextLimitTuned(fourth_consumed, 1_600, 100) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 5_500), fourth);
    flow.commitLimit(fourth, fourth_consumed, 1_600);
    try testing.expectEqual(@as(u64, 4_000), flow.window);
    try flow.onStreamProgress(2_500);

    // Growth stays clamped to max_window.
    const capped_consumed = 2_500;
    const capped = flow.nextLimitTuned(capped_consumed, 1_700, 100) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 10_500), capped);
    flow.commitLimit(capped, capped_consumed, 1_700);
    try testing.expectEqual(@as(u64, 8_000), flow.window);
}

test "RFC 9000 §4.2, a stream window raise keeps the connection window above 1.5x" {
    var flow: FlowControl = .initTuned(1000, 8000);
    flow.ensureWindowLowerBound(1500);
    try testing.expectEqual(@as(u64, 1500), flow.window);
    flow.ensureWindowLowerBound(900);
    try testing.expectEqual(@as(u64, 1500), flow.window);
    flow.ensureWindowLowerBound(10_000);
    try testing.expectEqual(@as(u64, 8000), flow.window);
}

test "RFC 9000 §4.2, noteDataReceived and nextLimitTunedWithFloor double on first raise and coalesce 1.5x floor" {
    var flow: FlowControl = .initTuned(1000, 8000);
    flow.noteDataReceived(1_000);
    try flow.onStreamProgress(1000);

    // With epoch started on first data, consuming a quarter window within 2 RTTs
    // doubles immediately on the first organic raise.
    const doubled = flow.nextLimitTuned(250, 1_050, 100) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 2_250), doubled);

    // Even before a quarter of the old window is consumed, a larger stream floor
    // (min_window = 3000) makes MAX_DATA due immediately so it coalesces with
    // the growing MAX_STREAM_DATA.
    const coalesced = flow.nextLimitTunedWithFloor(100, 1_050, 100, 3_000) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 3_100), coalesced);
}

test "RFC 9000 §4.1, a sender stops at the connection limit and ignores a smaller one" {
    var sender: Sender = .init(2000);
    try sender.onSent(1200);
    try testing.expectEqual(@as(u64, 800), sender.available());
    try testing.expectError(error.FlowControl, sender.onSent(900));
    try testing.expectEqual(@as(u64, 1200), sender.sent);

    // §4.1: an increase applies, a decrease does not.
    sender.onMaxData(1000);
    try testing.expectEqual(@as(u64, 2000), sender.limit);
    sender.onMaxData(3000);
    try testing.expectEqual(@as(u64, 3000), sender.limit);
    try sender.onSent(800);
    try testing.expectEqual(@as(u64, 1000), sender.available());
}
