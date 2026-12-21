//! Congestion control: RFC 9002 §7 NewReno and RFC 9438 CUBIC.
//!
//! Nothing here reads a clock. The caller passes send, acknowledgment, and loss
//! detection timestamps along with the path RTT for CUBIC's elapsed-time curve.
//!
//! The controller does not own the sent packets: `Recovery.Space` does. It owns
//! the byte count, because that is the number the window is compared against,
//! and the caller says which packets are in flight when it reports them.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const Recovery = @import("Recovery.zig");

pub const Duration = Recovery.Duration;

const Congestion = @This();

/// Congestion-control algorithm.
pub const Algorithm = enum {
    /// RFC 9002 §7 NewReno (0.5x decrease, +1 datagram per window).
    reno,
    /// RFC 9438 CUBIC (0.7x decrease, cubic window growth with fast convergence
    /// and Reno-friendly lower bound).
    cubic,
};

/// RFC 9438 §4.5: multiplicative decrease factor beta_cubic = 0.7 (7/10).
const cubic_beta_num: u64 = 7;
const cubic_beta_den: u64 = 10;
/// RFC 9438 §4.6: fast convergence factor (1 + beta_cubic) / 2 = 0.85 (17/20).
const cubic_fast_conv_num: u64 = 17;
const cubic_fast_conv_den: u64 = 20;
/// RFC 9438 §4.3: alpha_cubic = 3 * (1 - beta) / (1 + beta) = 9/17.
const cubic_alpha_num: u64 = 9;
const cubic_alpha_den: u64 = 17;
/// RFC 9438 §4.5: cubic scaling constant C = 0.4.
const cubic_c: f64 = 0.4;

/// RFC 9002 §7.2: the initial window is ten maximum datagram sizes.
pub const initial_window_packets: u64 = 10;

/// RFC 9002 §7.2: "limiting the window to the larger of 14,720 bytes or twice
/// the maximum datagram size".
pub const initial_window_bytes: u64 = 14_720;

/// RFC 9002 §7.2: "The RECOMMENDED value is 2 * max_datagram_size."
pub const minimum_window_packets: u64 = 2;

/// The largest datagram we will be told about. the wire limit is 65527 (§14.1 of
/// RFC 9000), and the field exists to catch a caller passing a bogus value.
pub const max_datagram_size_limit: u32 = 65527;

/// What a loss report changed.
pub const Loss = struct {
    /// Whether this report started a new recovery period and reduced the
    /// window. A loss inside the current period still leaves `false`, which is
    /// the property a test can assert without inferring it from the window.
    reduced: bool,
    /// The recovery period's start after this report: the detection time of the
    /// loss that began it. A packet whose send time is at or before it is inside
    /// the period. Null when no loss has been reported.
    recovery_start: ?Duration = null,
    /// Identifier of the undoable cutback episode these lost packets belong to,
    /// or `0` when the loss is not undoable (such as persistent congestion).
    episode_id: u32,
};

/// Depth of saved recent loss-cutback episodes so back-to-back spurious loss
/// episodes within one RTT do not overwrite an earlier episode's undo state
/// before its delayed ACKs arrive.
const undo_capacity: usize = 5;

/// Saved window state from a recent loss cutback so spurious losses discovered
/// later can restore the window and slow-start state.
const UndoState = struct {
    episode_id: u32 = 0,
    window: u64 = 0,
    ssthresh: u64 = 0,
    residue: u64 = 0,
    w_max: u64 = 0,
    w_last_max: u64 = 0,
    w_est: u64 = 0,
    w_est_residue: u64 = 0,
    epoch_start: ?Duration = null,
    k_ns: Duration = 0,
    prev_recovery_start: ?Duration = null,
    cutback_at: Duration = 0,
    lost_packets: u32 = 0,
};

algorithm: Algorithm,
max_datagram_size: u32,
/// Bytes in flight, as reported by `onPacketSent`, `onPacketAcked` and
/// `onPacketsLost`.
bytes_in_flight: u64,
/// The congestion window in bytes (§7.1: "the controller's congestion window in
/// bytes").
window: u64,
/// Slow start while `window < ssthresh`; §7.3.1 starts it at infinity.
ssthresh: u64,
/// §7.3.2: "The recovery period aims to limit congestion window reduction to
/// once per round trip."
recovery_start: ?Duration,
/// §7.3.3's increase carries its remainder so the window grows by exactly one
/// datagram per window, rather than drifting low.
residue: u64,
/// RFC 9438 CUBIC state (unused when `algorithm == .reno`).
w_max: u64,
w_last_max: u64,
w_est: u64,
w_est_residue: u64,
epoch_start: ?Duration,
k_ns: Duration,
last_active: Duration,
/// Retained after recovery ends because spurious-loss ACKs may arrive later,
/// and multiple episodes can overlap within one RTT under heavy reordering.
undo_stack: [undo_capacity]UndoState,
undo_len: u8,
next_episode_id: u32,

/// A NewReno controller for a path with this maximum datagram size.
pub fn init(max_datagram_size: u32) Congestion {
    return initWith(max_datagram_size, .reno);
}

/// An RFC 9438 CUBIC controller for a path with this maximum datagram size.
pub fn initCubic(max_datagram_size: u32) Congestion {
    return initWith(max_datagram_size, .cubic);
}

/// A controller for a path with this maximum datagram size and algorithm.
pub fn initWith(max_datagram_size: u32, algorithm: Algorithm) Congestion {
    assert(max_datagram_size > 0);
    assert(max_datagram_size <= max_datagram_size_limit);
    return .{
        .algorithm = algorithm,
        .max_datagram_size = max_datagram_size,
        .bytes_in_flight = 0,
        .window = initialWindow(max_datagram_size),
        .ssthresh = std.math.maxInt(u64),
        .recovery_start = null,
        .residue = 0,
        .w_max = 0,
        .w_last_max = 0,
        .w_est = 0,
        .w_est_residue = 0,
        .epoch_start = null,
        .k_ns = 0,
        .last_active = 0,
        .undo_stack = @splat(.{}),
        .undo_len = 0,
        .next_episode_id = 1,
    };
}

/// §7.2: the initial window for a path with this maximum datagram size.
fn initialWindow(max_datagram_size: u32) u64 {
    const mds: u64 = max_datagram_size;
    return @min(
        initial_window_packets * mds,
        @max(initial_window_bytes, minimum_window_packets * mds),
    );
}

/// Lower the maximum datagram size once the peer's `max_udp_payload_size`
/// (RFC 9000 §18.2) is known. A window still at its initial value follows the
/// new initial window, bytes in flight and all, because it has not been shaped
/// by the path yet; any other window is only lifted to the new floor. Bytes in
/// flight are never touched: they were sent and are owed an acknowledgment.
pub fn setMaxDatagramSize(self: *Congestion, max_datagram_size: u32) void {
    assert(max_datagram_size > 0);
    assert(max_datagram_size <= max_datagram_size_limit);
    if (self.window == initialWindow(self.max_datagram_size)) {
        self.window = initialWindow(max_datagram_size);
    }
    self.max_datagram_size = max_datagram_size;
    self.window = @max(self.window, self.minimumWindow());
}

/// Detection time of the most recent pending undoable cutback, or null.
pub fn pendingUndoAt(self: *const Congestion) ?Duration {
    if (self.undo_len == 0) return null;
    const top = self.undo_stack[self.undo_len - 1];
    return if (top.lost_packets > 0) top.cutback_at else null;
}

/// §7.2: the floor the window may be reduced to.
pub fn minimumWindow(self: *const Congestion) u64 {
    return minimum_window_packets * self.max_datagram_size;
}

/// §7.3.1: a sender is in slow start while the window is below the threshold.
pub fn inSlowStart(self: *const Congestion) bool {
    return self.window < self.ssthresh;
}

pub fn inRecovery(self: *const Congestion) bool {
    return self.recovery_start != null;
}

/// §7.1: "An endpoint MUST NOT send a packet if it would cause bytes_in_flight
/// to be larger than the congestion window". The two exceptions in the same
/// paragraph, a PTO probe and the packet that enters recovery, are the caller's
/// to apply: this only answers the arithmetic question.
pub fn canSend(self: *const Congestion, bytes: u32) bool {
    return self.bytes_in_flight + bytes <= self.window;
}

/// Note a packet that was sent. `in_flight` is false for a packet that carries
/// only frames that are not congestion controlled (§7).
pub fn onPacketSent(self: *Congestion, bytes: u32, in_flight: bool) void {
    if (in_flight) self.bytes_in_flight += bytes;
}

/// Like `onPacketSent`, shifting CUBIC's epoch start across idle pauses
/// (RFC 9438 §5.8) so application-idle periods do not inflate `(t - K)^3`.
pub fn onPacketSentAt(self: *Congestion, bytes: u32, in_flight: bool, now: Duration) void {
    if (in_flight and self.bytes_in_flight == 0 and self.algorithm == .cubic) {
        if (self.epoch_start) |start| {
            if (self.last_active > 0 and now > self.last_active) {
                self.epoch_start = start +| (now - self.last_active);
            }
        }
    }
    if (in_flight) {
        self.bytes_in_flight += bytes;
        self.last_active = now;
    }
}

/// §7.3.1 and §7.3.3. `sent_time` is when the acknowledged packet was sent: a
/// packet sent inside the recovery period does not grow the window (§7.3.2).
pub fn onPacketAcked(self: *Congestion, bytes: u32, in_flight: bool, sent_time: Duration) void {
    self.onPacketAckedWithTime(bytes, in_flight, sent_time, sent_time, 0);
}

/// Like `onPacketAcked`, supplying the current monotonic clock `now` and path
/// `rtt` for RFC 9438 CUBIC congestion avoidance.
pub fn onPacketAckedWithTime(
    self: *Congestion,
    bytes: u32,
    in_flight: bool,
    sent_time: Duration,
    now: Duration,
    rtt: Duration,
) void {
    if (in_flight) self.bytes_in_flight -|= bytes;
    if (now > self.last_active) self.last_active = now;

    if (self.recovery_start) |start| {
        if (sent_time <= start) return;
        // §7.3.2: "A recovery period ends and the sender enters congestion
        // avoidance when a packet sent during the recovery period is
        // acknowledged."
        self.recovery_start = null;
    }

    if (self.inSlowStart()) {
        // §7.3.1: "the congestion window increases by the number of bytes
        // acknowledged".
        self.window += bytes;
        return;
    }

    switch (self.algorithm) {
        .reno => {
            // §7.3.3: at most one datagram per window acknowledged. The
            // multiplication and the remainder are the RFC 3465 form, which is
            // exact over many acknowledgments where adding a fraction per
            // packet would drift.
            const mds: u64 = self.max_datagram_size;
            const increase = mds * bytes + self.residue;
            self.residue = increase % self.window;
            self.window += increase / self.window;
        },
        .cubic => self.cubicOnAck(bytes, now, rtt),
    }
}

fn cubicOnAck(self: *Congestion, bytes: u32, now: Duration, rtt: Duration) void {
    const mds: u64 = self.max_datagram_size;
    if (self.epoch_start == null) {
        self.epoch_start = now;
        self.w_est = self.window;
        self.w_est_residue = 0;
        self.residue = 0;
        if (self.window < self.w_max) {
            const delta_segs: f64 = @as(f64, @floatFromInt(self.w_max - self.window)) /
                @as(f64, @floatFromInt(mds));
            const k_sec = std.math.cbrt(delta_segs / cubic_c);
            self.k_ns = @intFromFloat(@min(k_sec * 1e9, 1e15));
        } else {
            self.k_ns = 0;
            self.w_max = self.window;
        }
    }

    // RFC 9438 §4.3: Reno-friendly estimate grows by alpha_cubic * mds per window.
    const est_num: u128 = @as(u128, cubic_alpha_num) * mds * bytes + self.w_est_residue;
    const est_den: u128 = @as(u128, cubic_alpha_den) * self.window;
    self.w_est += @intCast(est_num / est_den);
    self.w_est_residue = @intCast(est_num % est_den);

    // RFC 9438 §4.2: W_cubic(t + RTT) = C * (t + RTT - K)^3 + W_max (in segments).
    const elapsed_ns = (now -| self.epoch_start.?) +| rtt;
    const dt_sec = (@as(f64, @floatFromInt(elapsed_ns)) - @as(f64, @floatFromInt(self.k_ns))) * 1e-9;
    const cubic_delta_bytes = cubic_c * dt_sec * dt_sec * dt_sec * @as(f64, @floatFromInt(mds));
    const w_max_f: f64 = @floatFromInt(self.w_max);
    const raw_cubic_f = w_max_f + cubic_delta_bytes;
    const min_w = self.minimumWindow();
    const w_cubic: u64 = if (raw_cubic_f <= @as(f64, @floatFromInt(min_w)))
        min_w
    else if (raw_cubic_f >= 1e15)
        @as(u64, 1_000_000_000_000_000)
    else
        @intFromFloat(raw_cubic_f);

    if (w_cubic < self.w_est) {
        // Reno-friendly region (RFC 9438 §4.3).
        if (self.w_est > self.window) self.window = self.w_est;
        return;
    }

    // Concave / convex CUBIC region (RFC 9438 §4.2 & §4.4): cap target at 1.5 * cwnd.
    const target = @min(w_cubic, self.window + self.window / 2);
    if (target <= self.window) return;
    const delta = target - self.window;
    const inc_num: u128 = @as(u128, delta) * bytes + self.residue;
    self.residue = @intCast(inc_num % self.window);
    self.window += @intCast(inc_num / self.window);
}

/// §7.3 and §7.6: report packets declared lost.
///
/// `largest_lost_sent_time` is the send time of the largest lost packet, which
/// decides whether this loss is inside the current recovery period. `now` is
/// when the loss was detected, and becomes the period's start. `persistent` is
/// §7.6.2's verdict, computed by `Recovery`.
pub fn onPacketsLost(
    self: *Congestion,
    lost_bytes: u32,
    largest_lost_sent_time: Duration,
    now: Duration,
    persistent: bool,
) Loss {
    return self.onPacketsLostCounted(lost_bytes, 1, largest_lost_sent_time, now, persistent);
}

/// Like `onPacketsLost`, recording how many in-flight packets were declared
/// lost so `onSpuriousLoss` only undoes the cutback when every packet in the
/// episode turns out to be spurious.
pub fn onPacketsLostCounted(
    self: *Congestion,
    lost_bytes: u32,
    lost_packets: u32,
    largest_lost_sent_time: Duration,
    now: Duration,
    persistent: bool,
) Loss {
    self.bytes_in_flight -|= lost_bytes;

    if (self.recovery_start) |start| {
        if (largest_lost_sent_time <= start) {
            var ep_id: u32 = 0;
            if (self.undo_len > 0) {
                const top = &self.undo_stack[self.undo_len - 1];
                const after_prev = top.prev_recovery_start == null or
                    largest_lost_sent_time > top.prev_recovery_start.?;
                if (after_prev) {
                    top.lost_packets +|= lost_packets;
                    ep_id = top.episode_id;
                }
            }
            // §7.3.2: during a recovery period the window does not change in
            // response to new losses.
            return .{ .reduced = false, .recovery_start = start, .episode_id = ep_id };
        }
    }

    var ep_id: u32 = 0;
    if (persistent) {
        self.undo_len = 0;
    } else {
        ep_id = self.next_episode_id;
        self.next_episode_id +%= 1;
        if (self.next_episode_id == 0) self.next_episode_id = 1;
        if (self.undo_len == undo_capacity) {
            @memmove(self.undo_stack[0 .. undo_capacity - 1], self.undo_stack[1..undo_capacity]);
            self.undo_len = undo_capacity - 1;
        }
        self.undo_stack[self.undo_len] = .{
            .episode_id = ep_id,
            .window = self.window,
            .ssthresh = self.ssthresh,
            .residue = self.residue,
            .w_max = self.w_max,
            .w_last_max = self.w_last_max,
            .w_est = self.w_est,
            .w_est_residue = self.w_est_residue,
            .epoch_start = self.epoch_start,
            .k_ns = self.k_ns,
            .prev_recovery_start = self.recovery_start,
            .cutback_at = now,
            .lost_packets = lost_packets,
        };
        self.undo_len += 1;
    }

    switch (self.algorithm) {
        .reno => {
            // §7.3.2: "set the slow start threshold to half the value of the
            // congestion window when loss is detected" and reduce the window to
            // it. The floor is the minimum window from §7.2.
            self.ssthresh = @max(self.window / 2, self.minimumWindow());
            self.window = self.ssthresh;
        },
        .cubic => {
            // RFC 9438 §4.6: fast convergence when congestion occurs below the
            // previous W_max.
            if (self.window < self.w_last_max) {
                self.w_last_max = self.window;
                self.w_max = (self.window * cubic_fast_conv_num) / cubic_fast_conv_den;
            } else {
                self.w_last_max = self.window;
                self.w_max = self.window;
            }
            // RFC 9438 §4.5: multiplicative decrease by beta_cubic = 0.7.
            self.ssthresh = @max((self.window * cubic_beta_num) / cubic_beta_den, self.minimumWindow());
            self.window = self.ssthresh;
            self.w_est = self.window;
            self.w_est_residue = 0;
            self.epoch_start = null;
            self.k_ns = 0;
        },
    }
    self.residue = 0;
    self.recovery_start = now;

    if (persistent) {
        // §7.6.2: "the congestion window MUST be reduced to the minimum
        // congestion window". The threshold keeps the reduced value, so the
        // window is now below it and §7.3.1 puts the sender back in slow start.
        self.window = self.minimumWindow();
        if (self.algorithm == .cubic) {
            self.w_max = 0;
            self.w_last_max = 0;
            self.w_est = self.window;
            self.w_est_residue = 0;
            self.epoch_start = null;
            self.k_ns = 0;
        }
    }

    return .{ .reduced = true, .recovery_start = self.recovery_start, .episode_id = ep_id };
}

/// Report that a previously declared-lost packet was acknowledged late
/// (reordered, not lost). Restores the pre-cutback window once every packet
/// lost in that cutback episode has been accounted for as spurious.
pub fn onSpuriousLoss(self: *Congestion, sent_time: Duration) bool {
    return self.onSpuriousLossEpisode(0, sent_time, 1);
}

/// Like `onSpuriousLoss`, accounting for a coalesced batch of `count` spurious
/// packets matched by exact `episode_id` (falling back to `sent_time` when
/// `episode_id == 0`) and cascading undo across contiguous cleared episodes on
/// top of `undo_stack`.
pub fn onSpuriousLossEpisode(
    self: *Congestion,
    episode_id: u32,
    sent_time: Duration,
    count: u32,
) bool {
    if (self.undo_len == 0 or count == 0) return false;
    var idx: usize = self.undo_len;
    var matched = false;
    while (idx > 0) {
        idx -= 1;
        const slot = &self.undo_stack[idx];
        if (episode_id != 0) {
            if (slot.episode_id != episode_id) continue;
        } else {
            if (sent_time > slot.cutback_at) break;
            if (slot.prev_recovery_start) |prev| {
                if (sent_time <= prev) continue;
            }
        }
        slot.lost_packets -|= count;
        matched = true;
        break;
    }
    if (!matched) return false;

    // Cascade-pop cleared episodes from the top of the stack. Any uncleared
    // episode above an earlier cleared one blocks unwinding past a real loss.
    var restored = false;
    while (self.undo_len > 0 and self.undo_stack[self.undo_len - 1].lost_packets == 0) {
        self.undo_len -= 1;
        const saved = self.undo_stack[self.undo_len];
        if (self.window <= saved.window or self.ssthresh < saved.ssthresh) {
            if (self.window < saved.window) self.window = saved.window;
            self.ssthresh = saved.ssthresh;
            self.residue = saved.residue;
            self.w_max = saved.w_max;
            self.w_last_max = saved.w_last_max;
            self.w_est = saved.w_est;
            self.w_est_residue = saved.w_est_residue;
            self.epoch_start = saved.epoch_start;
            self.k_ns = saved.k_ns;
            self.recovery_start = saved.prev_recovery_start;
            restored = true;
        }
    }
    return restored;
}

test "RFC 9002 §7.2, the initial window and the floor" {
    // 10 * 1200 = 12000, under the 14720 byte limit.
    const small: Congestion = .init(1200);
    try testing.expectEqual(@as(u64, 12_000), small.window);
    try testing.expectEqual(@as(u64, 2400), small.minimumWindow());

    // 10 * 1500 = 15000 is above it, so the limit binds at 14720.
    const large: Congestion = .init(1500);
    try testing.expectEqual(@as(u64, 14_720), large.window);

    // A datagram size where twice the size beats 14720: 8000 * 10 = 80000 over
    // the limit, and 2 * 8000 = 16000 is the larger of the two, so it binds.
    const huge: Congestion = .init(8000);
    try testing.expectEqual(@as(u64, 16_000), huge.window);

    try testing.expect(small.inSlowStart());
    try testing.expect(!small.inRecovery());
}

test "RFC 9002 §7.3.1, slow start adds the bytes acknowledged" {
    var cc: Congestion = .init(1200);
    const start = cc.window;

    cc.onPacketSent(1200, true);
    cc.onPacketAcked(1200, true, 1);
    try testing.expectEqual(start + 1200, cc.window);
    try testing.expectEqual(@as(u64, 0), cc.bytes_in_flight);

    // Four at once, as one ACK would deliver them.
    var i: u32 = 0;
    while (i < 4) : (i += 1) {
        cc.onPacketSent(1200, true);
        cc.onPacketAcked(1200, true, 2);
    }
    try testing.expectEqual(start + 5 * 1200, cc.window);
    try testing.expect(cc.inSlowStart());
}

test "RFC 9002 §7.3.3, congestion avoidance grows by one datagram per window, exactly" {
    var cc: Congestion = .init(1200);
    // Drive it into congestion avoidance with a loss: 12000 -> 6000.
    cc.onPacketSent(1200, true);
    const loss = cc.onPacketsLost(1200, 100, 110, false);
    try testing.expect(loss.reduced);
    try testing.expectEqual(@as(u64, 6000), cc.window);
    try testing.expectEqual(@as(u64, 6000), cc.ssthresh);
    try testing.expect(!cc.inSlowStart());

    // One acknowledgment of 1200 bytes: 1200 * 1200 = 1,440,000, and
    // 1,440,000 / 6000 is exactly 240, so the window becomes 6240 and nothing
    // is left over.
    cc.onPacketSent(1200, true);
    cc.onPacketAcked(1200, true, 200);
    try testing.expectEqual(@as(u64, 6240), cc.window);
    try testing.expectEqual(@as(u64, 0), cc.residue);

    // The next one divides by the new window: 1,440,000 % 6240 = 4800 is
    // carried, and 1,440,000 / 6240 = 230 is added, so the window is 6470 with
    // 4800 waiting. That is the residue the RFC's "one datagram per window"
    // leaves to the implementer.
    cc.onPacketSent(1200, true);
    cc.onPacketAcked(1200, true, 210);
    try testing.expectEqual(@as(u64, 6470), cc.window);
    try testing.expectEqual(@as(u64, 4800), cc.residue);
}

test "RFC 9002 §7.3.2, one loss episode halves the window once" {
    var cc: Congestion = .init(1200);
    cc.window = 20_000;

    // The first loss is detected at t=110 and was sent at t=100.
    const first = cc.onPacketsLost(1200, 100, 110, false);
    try testing.expect(first.reduced);
    try testing.expectEqual(@as(?Duration, 110), first.recovery_start);
    try testing.expectEqual(@as(u64, 10_000), cc.window);

    // A second loss in the same episode does not halve again.
    const second = cc.onPacketsLost(1200, 105, 115, false);
    try testing.expect(!second.reduced);
    try testing.expectEqual(@as(?Duration, 110), second.recovery_start);
    try testing.expectEqual(@as(u64, 10_000), cc.window);

    // A packet sent after the period started, acked, ends the period, and its
    // acknowledgment grows the window because the window is now at the
    // threshold: 1200 * 1200 = 1,440,000, and 1,440,000 / 10,000 = 144 exactly.
    cc.onPacketSent(1200, true);
    cc.onPacketAcked(1200, true, 120);
    try testing.expect(cc.recovery_start == null);
    try testing.expectEqual(@as(u64, 10_144), cc.window);

    // Now a later loss is a new episode and halves that window again.
    const third = cc.onPacketsLost(1200, 130, 140, false);
    try testing.expect(third.reduced);
    try testing.expectEqual(@as(?Duration, 140), third.recovery_start);
    try testing.expectEqual(@as(u64, 5072), cc.window);
}

test "RFC 9002 §7.2, the window never goes below twice the datagram size" {
    var cc: Congestion = .init(1200);
    cc.window = 3000;
    const loss = cc.onPacketsLost(1200, 0, 10, false);
    try testing.expect(loss.reduced);
    // Half of 3000 is 1500, under the 2400 floor.
    try testing.expectEqual(@as(u64, 2400), cc.window);
    try testing.expectEqual(@as(u64, 2400), cc.ssthresh);
}

test "RFC 9002 §7.6.2, persistent congestion drops the window to the floor" {
    var cc: Congestion = .init(1200);
    cc.window = 12_000;

    const loss = cc.onPacketsLost(1200, 100, 110, true);
    try testing.expect(loss.reduced);
    try testing.expectEqual(@as(u64, 2400), cc.window);
    try testing.expectEqual(@as(u64, 6000), cc.ssthresh);
    // §7.3.1: the window is now below the threshold, so slow start resumes.
    try testing.expect(cc.inSlowStart());
}

test "RFC 9002 §7, bytes in flight follow what the caller says is in flight" {
    var cc: Congestion = .init(1200);
    cc.onPacketSent(1000, true);
    cc.onPacketSent(200, false); // an ACK-only packet is not congestion controlled
    try testing.expectEqual(@as(u64, 1000), cc.bytes_in_flight);

    cc.onPacketAcked(200, false, 1);
    try testing.expectEqual(@as(u64, 1000), cc.bytes_in_flight);

    _ = cc.onPacketsLost(1000, 1, 2, false);
    try testing.expectEqual(@as(u64, 0), cc.bytes_in_flight);
    try testing.expect(!cc.canSend(13_000));
    try testing.expect(cc.canSend(1200));
}

test "RFC 9002 §7.3.2, Recovery's loss event halves the window exactly once" {
    const frame = @import("frame.zig");
    const ms = Recovery.ms;

    var estimate: Recovery = Recovery.init();
    var sent: [16]Recovery.SentPacket = undefined;
    var space = estimate.space(&sent);
    var cc: Congestion = .init(1200);

    var pn: u64 = 0;
    while (pn < 6) : (pn += 1) {
        try space.onPacketSent(pn, ms(10), true, true, 1200);
        cc.onPacketSent(1200, true);
    }

    // Acknowledge only packet 5. The packet threshold makes 0, 1 and 2 lost.
    const ack: frame.Ack = .{
        .largest = 5,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    var events_acked: [64]Recovery.SentPacket = undefined;
    var events_lost: [64]Recovery.SentPacket = undefined;
    var events: Recovery.Events = .init(&events_acked, &events_lost);
    try space.onAckReceived(&ack, ms(30), .{}, &events);
    try testing.expectEqual(@as(usize, 3), events.lostPackets().len);
    try testing.expectEqual(@as(u32, 3600), events.lost_bytes);

    // The acknowledgment grows the window in slow start, then the loss halves
    // it: 12000 + 1200 = 13200, and 13200 / 2 = 6600.
    cc.onPacketAcked(events.acked_bytes, true, ms(10));
    const loss = cc.onPacketsLost(
        events.lost_bytes,
        events.largest_lost_sent_time,
        ms(30),
        events.persistent_congestion,
    );
    try testing.expect(loss.reduced);
    try testing.expectEqual(@as(?Duration, ms(30)), loss.recovery_start);
    try testing.expectEqual(@as(u64, 6600), cc.window);

    // A second loss of a packet sent inside that period does not halve again.
    const second = cc.onPacketsLost(1200, ms(10), ms(40), false);
    try testing.expect(!second.reduced);
    try testing.expectEqual(@as(?Duration, ms(30)), second.recovery_start);
    try testing.expectEqual(@as(u64, 6600), cc.window);

    // A packet sent after the period began, acknowledged, ends it: the window
    // is at the threshold, so this is congestion avoidance, and 1440000 / 6600
    // is 218 with 1200 carried.
    cc.onPacketSent(1200, true);
    cc.onPacketAcked(1200, true, ms(50));
    try testing.expect(cc.recovery_start == null);
    try testing.expectEqual(@as(u64, 6818), cc.window);
    try testing.expectEqual(@as(u64, 1200), cc.residue);
}

test "RFC 9002 §7.3, spurious loss undoes a false cutback only when all episode losses clear" {
    const ms = Recovery.ms;
    var cc: Congestion = .init(1200);
    cc.window = 20_000;

    // Two packets declared lost in one episode: window halves and exits slow start.
    const loss = cc.onPacketsLostCounted(2400, 2, ms(10), ms(30), false);
    try testing.expect(loss.reduced);
    try testing.expectEqual(@as(u64, 10_000), cc.window);
    try testing.expect(!cc.inSlowStart());

    // First spurious loss leaves one packet still unrecovered: no undo yet.
    try testing.expect(!cc.onSpuriousLoss(ms(10)));
    try testing.expectEqual(@as(u64, 10_000), cc.window);

    // Second spurious loss accounts for the entire episode: window and slow start restore.
    try testing.expect(cc.onSpuriousLoss(ms(10)));
    try testing.expectEqual(@as(u64, 20_000), cc.window);
    try testing.expect(cc.inSlowStart());
    try testing.expect(!cc.inRecovery());

    // Persistent congestion cutbacks are never undone.
    _ = cc.onPacketsLostCounted(1200, 1, ms(50), ms(100), true);
    try testing.expect(!cc.onSpuriousLoss(ms(50)));
    try testing.expectEqual(@as(u64, 2400), cc.window);
}

test "RFC 9438 CUBIC, 0.7x decrease, fast convergence, cubic/Reno growth, idle shift, and undo" {
    const ms = Recovery.ms;
    var cc: Congestion = .initCubic(1200);
    cc.window = 100_000;

    // First loss reduces by beta_cubic = 0.7 (70_000) and saves W_max = 100_000.
    const loss1 = cc.onPacketsLostCounted(1200, 1, ms(10), ms(30), false);
    try testing.expect(loss1.reduced);
    try testing.expectEqual(@as(u64, 70_000), cc.window);
    try testing.expectEqual(@as(u64, 70_000), cc.ssthresh);
    try testing.expectEqual(@as(u64, 100_000), cc.w_max);
    try testing.expectEqual(@as(u64, 100_000), cc.w_last_max);
    try testing.expect(!cc.inSlowStart());

    // Spurious loss restores full pre-cutback CUBIC state including slow start.
    try testing.expect(cc.onSpuriousLoss(ms(10)));
    try testing.expectEqual(@as(u64, 100_000), cc.window);
    try testing.expectEqual(@as(u64, 0), cc.w_max);
    try testing.expect(cc.inSlowStart());

    // Re-apply real loss and exit recovery into CUBIC congestion avoidance.
    _ = cc.onPacketsLostCounted(1200, 1, ms(10), ms(30), false);
    cc.onPacketSentAt(1200, true, ms(40));
    cc.onPacketAckedWithTime(1200, true, ms(40), ms(60), ms(20));
    try testing.expect(!cc.inRecovery());
    try testing.expect(cc.epoch_start != null);
    try testing.expect(cc.k_ns > 0);
    const w_after_exit = cc.window;
    try testing.expect(w_after_exit >= 70_000);

    // Idle pause (bytes_in_flight == 0) shifts epoch_start forward so elapsed
    // time does not explode on resume (RFC 9438 §5.8).
    const epoch_before_idle = cc.epoch_start.?;
    cc.onPacketSentAt(1200, true, ms(50_060));
    try testing.expectEqual(epoch_before_idle + ms(50_000), cc.epoch_start.?);
    cc.onPacketAckedWithTime(1200, true, ms(50_060), ms(50_080), ms(20));
    try testing.expect(cc.window < w_after_exit + 4 * 1200);

    // Advance continuously (keeping bytes in flight) past K (~3.97 s) into the
    // convex probing region -> window grows past W_max (100_000).
    var t: Duration = ms(50_080);
    cc.onPacketSentAt(1200, true, t);
    for (0..260) |_| {
        cc.onPacketSentAt(1200 * 10, true, t);
        t += ms(20);
        cc.onPacketAckedWithTime(1200 * 10, true, t - ms(20), t, ms(20));
    }
    cc.onPacketAckedWithTime(1200, true, ms(50_080), t, ms(20));
    try testing.expect(cc.window > 100_000);

    // Fast convergence (RFC 9438 §4.6): loss below w_last_max scales W_max by 0.85.
    cc.w_last_max = 200_000;
    cc.window = 120_000;
    _ = cc.onPacketsLostCounted(1200, 1, t + ms(50), t + ms(70), false);
    try testing.expectEqual(@as(u64, 120_000), cc.w_last_max);
    try testing.expectEqual(@as(u64, 102_000), cc.w_max);
    try testing.expectEqual(@as(u64, 84_000), cc.window);

    // Persistent congestion resets W_max and drops to minimumWindow.
    _ = cc.onPacketsLostCounted(1200, 1, t + ms(200), t + ms(300), true);
    try testing.expectEqual(cc.minimumWindow(), cc.window);
    try testing.expectEqual(@as(u64, 0), cc.w_max);
}

test "Congestion: stacked undo restores slow start across back-to-back spurious episodes" {
    const ms = Recovery.ms;
    var cc: Congestion = .initCubic(1200);
    cc.window = 20_000;

    // Episode 1 at t=126 cuts cwnd 20_000 -> 14_000 and exits slow start.
    const ep1 = cc.onPacketsLostCounted(5 * 1200, 5, ms(110), ms(126), false);
    try testing.expect(ep1.reduced);
    try testing.expect(ep1.episode_id != 0);
    try testing.expect(!cc.inSlowStart());

    // Episode 2 at t=144 (before ep1's delayed ACKs arrive) cuts 14_000 -> 9_800.
    const ep2 = cc.onPacketsLostCounted(3 * 1200, 3, ms(130), ms(144), false);
    try testing.expect(ep2.reduced);
    try testing.expect(ep2.episode_id != ep1.episode_id);
    const ep2_more = cc.onPacketsLostCounted(2 * 1200, 2, ms(131), ms(145), false);
    try testing.expect(!ep2_more.reduced);
    try testing.expectEqual(ep2.episode_id, ep2_more.episode_id);
    try testing.expectEqual(@as(u8, 2), cc.undo_len);

    // If ep1 clears first while ep2 is still pending, ep1 stays stacked and
    // does not unwind past ep2.
    try testing.expect(!cc.onSpuriousLossEpisode(ep1.episode_id, ms(110), 5));
    try testing.expectEqual(@as(u64, 9_800), cc.window);
    try testing.expectEqual(@as(u8, 2), cc.undo_len);

    // Once ep2 clears, both episodes cascade-pop and slow start restores fully.
    try testing.expect(cc.onSpuriousLossEpisode(ep2.episode_id, ms(131), 5));
    try testing.expectEqual(@as(u64, 20_000), cc.window);
    try testing.expect(cc.inSlowStart());
    try testing.expectEqual(@as(u8, 0), cc.undo_len);

    // Verify a real loss in a newer episode blocks unwinding an earlier spurious one.
    const e_a = cc.onPacketsLostCounted(1200, 1, ms(200), ms(220), false);
    const e_b = cc.onPacketsLostCounted(2400, 2, ms(230), ms(250), false);
    try testing.expect(!cc.onSpuriousLossEpisode(e_a.episode_id, ms(200), 1));
    try testing.expect(!cc.onSpuriousLossEpisode(e_b.episode_id, ms(230), 1)); // 1 real loss remains
    try testing.expect(!cc.inSlowStart());
}

// RFC 9000 §18.2 with RFC 9002 §7.2: a window still at its initial value follows
// a lowered datagram size, a shaped window is only held at the new floor, and
// bytes in flight are untouched.
test "RFC 9002 §7.2, a lowered datagram size resizes only an unshaped window" {
    var fresh: Congestion = .init(1452);
    fresh.onPacketSent(1452, true);
    fresh.setMaxDatagramSize(1280);
    try testing.expectEqual(@as(u32, 1280), fresh.max_datagram_size);
    try testing.expectEqual(@as(u64, 10 * 1280), fresh.window);
    try testing.expectEqual(@as(u64, 1452), fresh.bytes_in_flight);

    var shaped: Congestion = .init(1452);
    shaped.window = 5 * 1452;
    shaped.setMaxDatagramSize(1280);
    try testing.expectEqual(@as(u64, 5 * 1452), shaped.window);
    shaped.window = 1;
    shaped.setMaxDatagramSize(1200);
    try testing.expectEqual(@as(u64, 2 * 1200), shaped.window);
}
