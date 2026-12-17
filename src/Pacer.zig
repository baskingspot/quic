//! Send pacing for QUIC packets, RFC 9002 §7.7.
//!
//! Smooths congestion-controlled packet transmission into bounded bursts
//! spaced by `cwnd / max(smoothed_rtt, granularity)` (with RFC 9002 §7.7's
//! 1.25x gain factor to absorb timer jitter). Prevents large congestion windows
//! from releasing megabyte bursts that overflow default UDP receive buffers.
//!
//! No `std.Io`, no clock, and no allocator. The caller passes monotonic
//! timestamps (`Duration` in nanoseconds) and current `cwnd` and `smoothed_rtt`
//! values from `Congestion` and `Recovery`.

const std = @import("std");
const assert = std.debug.assert;
const math = std.math;
const testing = std.testing;

const Congestion = @import("Congestion.zig");
const Recovery = @import("Recovery.zig");

pub const Duration = Recovery.Duration;

const Pacer = @This();

/// RFC 9002 §7.7: maximum packets allowed in a single unpaced burst.
pub const max_burst_packets: u64 = Congestion.initial_window_packets;

/// RFC 9002 §7.7: pacing rate gain (N = 1.25 = 5/4) so timer granularity does
/// not under-utilize the congestion window.
pub const rate_gain_num: u64 = 5;
pub const rate_gain_den: u64 = 4;

max_datagram_size: u32,
started: bool,
/// Upper bound on burst credit in bytes, matching RFC 9002 §7.2's initial
/// window ceiling so a newly opened or newly woken sender never emits a
/// giant burst.
max_burst: u64,
/// Available burst bytes ready to send immediately (`0 .. max_burst`).
tokens: u64,
/// Bytes sent past zero tokens on the previous packet; paid off before
/// `tokens` refills.
debt: u64,
/// Monotonic timestamp of the last token refill or send (valid when `started`).
last_send: Duration,

/// Initialize a pacer for a path with `max_datagram_size`.
pub fn init(max_datagram_size: u32) Pacer {
    assert(max_datagram_size > 0);
    assert(max_datagram_size <= Congestion.max_datagram_size_limit);
    const mds: u64 = max_datagram_size;
    const burst = @min(
        max_burst_packets * mds,
        @max(Congestion.initial_window_bytes, Congestion.minimum_window_packets * mds),
    );
    return .{
        .max_datagram_size = max_datagram_size,
        .started = false,
        .max_burst = burst,
        .tokens = burst,
        .debt = 0,
        .last_send = 0,
    };
}

/// Effective burst ceiling for the current congestion window.
pub fn burstCap(self: *const Pacer, cwnd: u64) u64 {
    return @min(self.max_burst, @max(cwnd, self.max_datagram_size));
}

/// Nanoseconds required to pace `bytes` at `1.25 * cwnd / max(srtt, granularity)`.
/// Uses ceiling division so waiting until `last_send + packetInterval(...)` is
/// guaranteed to earn at least `bytes` on refill.
pub fn packetInterval(bytes: u64, cwnd: u64, srtt: Duration) Duration {
    if (bytes == 0) return 0;
    const rtt: u128 = @max(srtt, Recovery.granularity);
    const rate_bytes: u128 = @max((@as(u128, cwnd) * rate_gain_num) / rate_gain_den, 1);
    const ns: u128 = (@as(u128, bytes) * rtt + rate_bytes - 1) / rate_bytes;
    return @intCast(@min(ns, math.maxInt(Duration)));
}

/// Refill burst tokens up to `now` without losing sub-byte fractional time.
pub fn refill(self: *Pacer, now: Duration, cwnd: u64, srtt: Duration) void {
    const cap = self.burstCap(cwnd);
    if (!self.started) {
        self.tokens = @min(self.tokens, cap);
        return;
    }
    if (now <= self.last_send) return;

    const elapsed: u128 = now - self.last_send;
    const rtt: u128 = @max(srtt, Recovery.granularity);
    const rate_bytes: u128 = @max((@as(u128, cwnd) * rate_gain_num) / rate_gain_den, 1);
    const earned: u128 = (elapsed * rate_bytes) / rtt;
    if (earned == 0) return;

    const consumed_ns: Duration = @intCast(@min((earned * rtt) / rate_bytes, elapsed));
    if (earned <= self.debt) {
        self.debt -= @intCast(earned);
        self.last_send += consumed_ns;
        return;
    }

    const net: u128 = earned - self.debt;
    self.debt = 0;
    if (@as(u128, self.tokens) + net >= cap) {
        self.tokens = cap;
        self.last_send = now;
    } else {
        self.tokens += @intCast(net);
        self.last_send += consumed_ns;
    }
}

/// Earliest monotonic timestamp at which the next congestion-controlled packet
/// may leave, given current time `now`. Returns null when at least one
/// datagram of burst credit is available immediately.
pub fn nextSendAt(self: *const Pacer, now: Duration, cwnd: u64, srtt: Duration) ?Duration {
    var probe = self.*;
    probe.refill(now, cwnd, srtt);
    const min_send = probe.minSendBytes(cwnd);
    if (probe.tokens >= min_send) return null;
    return probe.rawDeadline(cwnd, srtt);
}

/// Pending pacing deadline without consulting a current timestamp, for
/// `Driver.nextDeadline()`. Returns null when at least one datagram of burst
/// credit is currently available.
pub fn deadline(self: *const Pacer, cwnd: u64, srtt: Duration) ?Duration {
    if (self.tokens >= self.minSendBytes(cwnd)) return null;
    return self.rawDeadline(cwnd, srtt);
}

fn minSendBytes(self: *const Pacer, cwnd: u64) u64 {
    return @min(@as(u64, self.max_datagram_size), self.burstCap(cwnd));
}

fn rawDeadline(self: *const Pacer, cwnd: u64, srtt: Duration) ?Duration {
    if (!self.started) return null;
    const min_send = self.minSendBytes(cwnd);
    const needed = self.debt +| (min_send -| self.tokens);
    return self.last_send +| packetInterval(needed, cwnd, srtt);
}

/// Record a congestion-controlled packet of `bytes` sent at `now`.
pub fn onPacketSent(self: *Pacer, now: Duration, bytes: u32, cwnd: u64, srtt: Duration) void {
    if (bytes == 0) return;
    if (!self.started) {
        self.started = true;
        self.last_send = now;
        self.tokens = @min(self.tokens, self.burstCap(cwnd));
    } else {
        self.refill(now, cwnd, srtt);
    }

    if (bytes <= self.tokens) {
        self.tokens -= bytes;
        self.last_send = now;
    } else {
        const overspend = @as(u64, bytes) - self.tokens;
        self.tokens = 0;
        self.debt +|= overspend;
        self.last_send = now;
    }
}

// -- Tests -----------------------------------------------------------------

// RFC 9002 §7.7 — burst ceiling stays bounded at 10 datagrams (capped by the
// initial window ceiling) even when cwnd grows to 1 MiB.
test "RFC 9002 §7.7, burst ceiling prevents giant bursts at large cwnd" {
    var pacer: Pacer = .init(1280);
    const large_cwnd: u64 = 1024 * 1024;
    const srtt = Recovery.ms(10);
    const t0: Duration = 1_000_000_000;

    try testing.expectEqual(@as(u64, 12_800), pacer.burstCap(large_cwnd));
    try testing.expectEqual(@as(?Duration, null), pacer.nextSendAt(t0, large_cwnd, srtt));

    // Exactly 10 full 1,280-byte packets leave in the initial burst.
    for (0..10) |_| {
        try testing.expectEqual(@as(?Duration, null), pacer.nextSendAt(t0, large_cwnd, srtt));
        pacer.onPacketSent(t0, 1280, large_cwnd, srtt);
    }

    // 11th packet must wait for one packet interval.
    const due = pacer.nextSendAt(t0, large_cwnd, srtt) orelse return error.TestUnexpectedResult;
    try testing.expect(due > t0);
    try testing.expectEqual(t0 + packetInterval(1280, large_cwnd, srtt), due);

    // One nanosecond before the deadline is still blocked; at the exact
    // deadline nanosecond, refill yields tokens and nextSendAt is null.
    try testing.expect(pacer.nextSendAt(due - 1, large_cwnd, srtt) != null);
    try testing.expectEqual(@as(?Duration, null), pacer.nextSendAt(due, large_cwnd, srtt));

    // After a long idle period, tokens clamp at burstCap and never grow unbounded.
    pacer.refill(due + Recovery.ms(5000), large_cwnd, srtt);
    try testing.expectEqual(@as(u64, 12_800), pacer.tokens);
}

// RFC 9002 §7.7 — sub-byte refill intervals preserve elapsed time without drift,
// and an RTT drop shrinks a pending deadline immediately.
test "RFC 9002 §7.7, sub-byte refill preserves time and RTT drop shrinks deadline" {
    var pacer: Pacer = .init(1280);
    const cwnd: u64 = 12_800;
    const t0: Duration = 5_000_000_000;

    // Drain initial burst at initial_rtt (333 ms).
    for (0..10) |_| pacer.onPacketSent(t0, 1280, cwnd, Recovery.initial_rtt);
    const slow_due = pacer.deadline(cwnd, Recovery.initial_rtt).?;
    const fast_due = pacer.deadline(cwnd, Recovery.ms(1)).?;
    try testing.expect(fast_due < slow_due);
    try testing.expectEqual(t0 + packetInterval(1280, cwnd, Recovery.ms(1)), fast_due);

    // Repeated 100 ns polls before the deadline must not lose fractional time.
    var now = t0;
    while (now < fast_due) : (now += 100) {
        pacer.refill(now, cwnd, Recovery.ms(1));
    }
    try testing.expectEqual(@as(?Duration, null), pacer.nextSendAt(fast_due, cwnd, Recovery.ms(1)));
}

// RFC 9002 §7.7 — overspending remaining tokens carries debt into the next
// pacing interval rather than granting free burst bytes.
test "RFC 9002 §7.7, overspend carries debt into next send interval" {
    var pacer: Pacer = .init(1280);
    const cwnd: u64 = 64_000;
    const srtt = Recovery.ms(10);
    const t0: Duration = 2_000_000_000;

    pacer.tokens = 500;
    pacer.onPacketSent(t0, 1280, cwnd, srtt);
    try testing.expectEqual(@as(u64, 0), pacer.tokens);
    try testing.expectEqual(@as(u64, 780), pacer.debt);

    const due = pacer.nextSendAt(t0, cwnd, srtt).?;
    try testing.expectEqual(t0 + packetInterval(1280 + 780, cwnd, srtt), due);
    try testing.expectEqual(@as(?Duration, null), pacer.nextSendAt(due, cwnd, srtt));
}
