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

/// RFC 9002 §7.7: pacing rate gain (N = 1.25 = 5/4) in congestion avoidance so
/// timer granularity does not under-utilize the congestion window.
pub const rate_gain_num: u64 = 5;
pub const rate_gain_den: u64 = 4;

/// Slow-start pacing gain (N = 2.0) to match window doubling each RTT without
/// lagging behind ACKs while keeping bursts bounded by `max_burst`.
pub const slow_start_gain_num: u64 = 2;
pub const slow_start_gain_den: u64 = 1;

/// Floor on `srtt` used only to prevent division by zero on sub-microsecond
/// loopback paths without throttling sub-millisecond LAN RTTs to 1 ms.
pub const min_rtt: Duration = 10 * std.time.ns_per_us;

/// Minimum packets accumulated before waking from an empty pacer on WAN paths
/// (`srtt >= min_burst_rtt`), preserving GSO and receiver `recvmmsg` batching
/// when congestion windows shrink under loss.
pub const min_burst_packets: u64 = 8;

/// Minimum per-packet pacing interval before micro-burst accumulation engages:
/// fast lossless links (`< 100 us/pkt`) already drain back-to-back in full
/// batches, while loss-shrunk windows (`>= 100 us/pkt`) group into 4-packet
/// micro-bursts to preserve GSO and receiver `recvmmsg` batching.
pub const min_burst_packet_interval: Duration = 100 * std.time.ns_per_us;

max_datagram_size: u32,
started: bool,
/// True after a burst drains `tokens` below one datagram until `tokens`
/// refills to `refillTarget`, creating bounded micro-bursts on WAN paths.
refilling: bool,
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
        .refilling = false,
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

fn effectiveRtt(srtt: Duration) Duration {
    return @max(srtt, min_rtt);
}

fn rateBytes(cwnd: u64, slow_start: bool) u64 {
    if (slow_start) {
        return @max(cwnd *| slow_start_gain_num / slow_start_gain_den, 1);
    }
    const mul = @mulWithOverflow(cwnd, rate_gain_num);
    if (mul[1] == 0) {
        return @max(mul[0] / rate_gain_den, 1);
    }
    const wide: u128 = (@as(u128, cwnd) * rate_gain_num) / rate_gain_den;
    return @intCast(@max(@min(wide, math.maxInt(u64)), 1));
}

/// Nanoseconds required to pace `bytes` at `1.25 * cwnd / max(srtt, min_rtt)`.
/// Uses ceiling division so waiting until `last_send + packetInterval(...)` is
/// guaranteed to earn at least `bytes` on refill.
pub fn packetInterval(bytes: u64, cwnd: u64, srtt: Duration) Duration {
    return packetIntervalWithGain(bytes, cwnd, srtt, false);
}

pub fn packetIntervalWithGain(bytes: u64, cwnd: u64, srtt: Duration, slow_start: bool) Duration {
    if (bytes == 0) return 0;
    const rtt = effectiveRtt(srtt);
    const rate = rateBytes(cwnd, slow_start);
    const prod = @mulWithOverflow(bytes, rtt);
    if (prod[1] == 0) {
        const sum = @addWithOverflow(prod[0], rate - 1);
        if (sum[1] == 0) return sum[0] / rate;
    }
    const ns: u128 = (@as(u128, bytes) * @as(u128, rtt) + @as(u128, rate) - 1) / @as(u128, rate);
    return @intCast(@min(ns, math.maxInt(Duration)));
}

/// Refill burst tokens up to `now` without losing sub-byte fractional time.
pub fn refill(self: *Pacer, now: Duration, cwnd: u64, srtt: Duration) void {
    self.refillWithGain(now, cwnd, srtt, false);
}

pub fn refillWithGain(self: *Pacer, now: Duration, cwnd: u64, srtt: Duration, slow_start: bool) void {
    const cap = self.burstCap(cwnd);
    if (!self.started) {
        self.tokens = @min(self.tokens, cap);
        return;
    }
    if (now <= self.last_send) return;
    if (self.tokens >= cap and self.debt == 0) {
        self.last_send = now;
        return;
    }

    const elapsed = now - self.last_send;
    const rtt = effectiveRtt(srtt);
    if (self.debt == 0 and elapsed >= rtt) {
        self.tokens = cap;
        self.refilling = false;
        self.last_send = now;
        return;
    }

    const rate = rateBytes(cwnd, slow_start);
    var earned: u64 = 0;
    var consumed_ns: Duration = 0;
    const prod = @mulWithOverflow(elapsed, rate);
    if (prod[1] == 0) {
        earned = prod[0] / rtt;
        if (earned == 0) return;
        const back = @mulWithOverflow(earned, rtt);
        consumed_ns = if (back[1] == 0)
            @min(back[0] / rate, elapsed)
        else
            @intCast(@min((@as(u128, earned) * @as(u128, rtt)) / @as(u128, rate), elapsed));
    } else {
        const wide_earned: u128 = (@as(u128, elapsed) * @as(u128, rate)) / @as(u128, rtt);
        if (wide_earned == 0) return;
        if (wide_earned >= @as(u128, self.debt) + @as(u128, cap)) {
            self.debt = 0;
            self.tokens = cap;
            self.refilling = false;
            self.last_send = now;
            return;
        }
        earned = @intCast(wide_earned);
        consumed_ns = @intCast(@min((wide_earned * @as(u128, rtt)) / @as(u128, rate), elapsed));
    }

    if (earned <= self.debt) {
        self.debt -= earned;
        self.last_send += consumed_ns;
        return;
    }

    const net = earned - self.debt;
    self.debt = 0;
    if (self.tokens +| net >= cap) {
        self.tokens = cap;
        self.refilling = false;
        self.last_send = now;
    } else {
        self.tokens += net;
        self.last_send += consumed_ns;
        if (self.refilling and self.tokens >= self.refillTarget(cwnd, srtt, slow_start)) {
            self.refilling = false;
        }
    }
}

/// Earliest monotonic timestamp at which the next congestion-controlled packet
/// may leave, given current time `now`. Returns null when ready to send now.
pub fn nextSendAt(self: *const Pacer, now: Duration, cwnd: u64, srtt: Duration) ?Duration {
    return self.nextSendAtWithGain(now, cwnd, srtt, false);
}

pub fn nextSendAtWithGain(
    self: *const Pacer,
    now: Duration,
    cwnd: u64,
    srtt: Duration,
    slow_start: bool,
) ?Duration {
    var probe = self.*;
    probe.refillWithGain(now, cwnd, srtt, slow_start);
    const threshold = probe.sendThreshold(cwnd, srtt, slow_start);
    if (probe.tokens >= threshold) return null;
    return probe.rawDeadline(cwnd, srtt, slow_start, threshold);
}

/// Pending pacing deadline without consulting a current timestamp, for
/// `Driver.nextDeadline()`. Returns null when ready to send immediately.
pub fn deadline(self: *const Pacer, cwnd: u64, srtt: Duration) ?Duration {
    return self.deadlineWithGain(cwnd, srtt, false);
}

pub fn deadlineWithGain(self: *const Pacer, cwnd: u64, srtt: Duration, slow_start: bool) ?Duration {
    const threshold = self.sendThreshold(cwnd, srtt, slow_start);
    if (self.tokens >= threshold) return null;
    return self.rawDeadline(cwnd, srtt, slow_start, threshold);
}

fn minSendBytes(self: *const Pacer, cwnd: u64) u64 {
    return @min(@as(u64, self.max_datagram_size), self.burstCap(cwnd));
}

fn refillTarget(self: *const Pacer, cwnd: u64, srtt: Duration, slow_start: bool) u64 {
    const min_send = self.minSendBytes(cwnd);
    if (slow_start or srtt < 2 * std.time.ns_per_ms) return min_send;
    if (packetIntervalWithGain(min_send, cwnd, srtt, false) < min_burst_packet_interval) {
        return min_send;
    }
    const target = min_burst_packets * @as(u64, self.max_datagram_size);
    const cwnd_share = @max(cwnd / 4, min_send);
    return @max(min_send, @min(target, @min(self.burstCap(cwnd), cwnd_share)));
}

fn sendThreshold(self: *const Pacer, cwnd: u64, srtt: Duration, slow_start: bool) u64 {
    return if (self.refilling) self.refillTarget(cwnd, srtt, slow_start) else self.minSendBytes(cwnd);
}

fn rawDeadline(
    self: *const Pacer,
    cwnd: u64,
    srtt: Duration,
    slow_start: bool,
    threshold: u64,
) ?Duration {
    if (!self.started) return null;
    const needed = self.debt +| (threshold -| self.tokens);
    return self.last_send +| packetIntervalWithGain(needed, cwnd, srtt, slow_start);
}

/// Record a congestion-controlled packet of `bytes` sent at `now`.
pub fn onPacketSent(self: *Pacer, now: Duration, bytes: u32, cwnd: u64, srtt: Duration) void {
    self.onPacketSentWithGain(now, bytes, cwnd, srtt, false);
}

pub fn onPacketSentWithGain(
    self: *Pacer,
    now: Duration,
    bytes: u32,
    cwnd: u64,
    srtt: Duration,
    slow_start: bool,
) void {
    if (bytes == 0) return;
    if (!self.started) {
        self.started = true;
        self.last_send = now;
        self.tokens = @min(self.tokens, self.burstCap(cwnd));
    } else {
        self.refillWithGain(now, cwnd, srtt, slow_start);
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
    if (self.tokens < self.minSendBytes(cwnd)) {
        self.refilling = true;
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

    // At 64 KB cwnd and 10 ms RTT (160 us/pkt >= 100 us), micro-burst refill
    // accumulates min(8 * mds, cwnd / 4) = 8 datagrams plus the 780-byte debt.
    const due = pacer.nextSendAt(t0, cwnd, srtt).?;
    try testing.expectEqual(t0 + packetInterval(8 * 1280 + 780, cwnd, srtt), due);
    try testing.expectEqual(@as(?Duration, null), pacer.nextSendAt(due, cwnd, srtt));
}

test "RFC 9002 §7.7, WAN micro-burst refill drains 8 packets and skips LAN/fast/slow-start paths" {
    var pacer: Pacer = .init(1280);
    const cwnd: u64 = 64_000;
    const wan_rtt = Recovery.ms(20);
    const t0: Duration = 2_000_000_000;

    // Drain initial burst (10 packets) -> enters refilling hysteresis.
    for (0..10) |_| pacer.onPacketSent(t0, 1280, cwnd, wan_rtt);
    try testing.expect(pacer.refilling);

    // Slow-start and sub-2ms LAN RTT still refill 1 packet at a time.
    const ss_due = pacer.nextSendAtWithGain(t0, cwnd, wan_rtt, true).?;
    try testing.expectEqual(t0 + packetIntervalWithGain(1280, cwnd, wan_rtt, true), ss_due);
    const lan_due = pacer.nextSendAt(t0, cwnd, Recovery.ms(1)).?;
    try testing.expectEqual(t0 + packetInterval(1280, cwnd, Recovery.ms(1)), lan_due);

    // In WAN congestion avoidance (320 us/pkt >= 100 us), refills 8 datagrams
    // (capped by cwnd / 4 = 16,000 B >= 10,240 B).
    const due = pacer.nextSendAt(t0, cwnd, wan_rtt).?;
    try testing.expectEqual(t0 + packetInterval(8 * 1280, cwnd, wan_rtt), due);
    try testing.expect(pacer.nextSendAt(due - 1, cwnd, wan_rtt) != null);
    try testing.expectEqual(@as(?Duration, null), pacer.nextSendAt(due, cwnd, wan_rtt));

    // All 8 packets drain back-to-back at `due`, then the 9th waits for the next burst.
    pacer.refill(due, cwnd, wan_rtt);
    try testing.expect(!pacer.refilling);
    for (0..8) |_| {
        try testing.expectEqual(@as(?Duration, null), pacer.nextSendAt(due, cwnd, wan_rtt));
        pacer.onPacketSent(due, 1280, cwnd, wan_rtt);
    }
    try testing.expect(pacer.refilling);
    try testing.expect(pacer.nextSendAt(due, cwnd, wan_rtt) != null);
}

// RFC 9002 §7.7 — sub-millisecond RTTs pace at the measured RTT (down to
// `min_rtt`) rather than clamping to the 1 ms loss-detection granularity, and
// slow start uses the 2.0x pacing gain.
test "RFC 9002 §7.7, sub-millisecond RTT and slow-start gain pace faster without overflow" {
    const cwnd: u64 = 128_000;
    const lan_rtt: Duration = 300 * std.time.ns_per_us;
    const ca_interval = packetIntervalWithGain(1280, cwnd, lan_rtt, false);
    const ss_interval = packetIntervalWithGain(1280, cwnd, lan_rtt, true);
    // At 300 us RTT and 128 KB cwnd: CA rate = 160 KB / 300 us -> 2.4 us/pkt;
    // slow start rate = 256 KB / 300 us -> 1.5 us/pkt.
    try testing.expectEqual(@as(Duration, 2_400), ca_interval);
    try testing.expectEqual(@as(Duration, 1_500), ss_interval);

    // Zero RTT floors at `min_rtt` rather than dividing by zero.
    const zero_interval = packetIntervalWithGain(1280, cwnd, 0, false);
    try testing.expectEqual(packetIntervalWithGain(1280, cwnd, min_rtt, false), zero_interval);

    // Slow-start refill earns tokens at 2.0x and reaches ready at the exact deadline.
    var pacer: Pacer = .init(1280);
    const t0: Duration = 10_000_000_000;
    for (0..10) |_| pacer.onPacketSentWithGain(t0, 1280, cwnd, lan_rtt, true);
    const due = pacer.nextSendAtWithGain(t0, cwnd, lan_rtt, true).?;
    try testing.expectEqual(t0 + ss_interval, due);
    try testing.expect(pacer.nextSendAtWithGain(due - 1, cwnd, lan_rtt, true) != null);
    try testing.expectEqual(@as(?Duration, null), pacer.nextSendAtWithGain(due, cwnd, lan_rtt, true));
}
