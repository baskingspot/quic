//! The timer side of recovery: when to wake up, and what to do when you do.
//!
//! `Recovery.Space` knows its own deadline and how to react to it firing. A
//! connection has several spaces and one timer, so something has to arbitrate:
//! this is that thing, and it is deliberately the smallest piece in the package.
//!
//! There is no clock. The caller passes the current time in nanoseconds, the
//! driver answers with a deadline and, when that deadline has passed, the event
//! that the caller must service. Two calls at the same time cannot both fire:
//! firing changes the state the deadline is computed from, so the second call
//! sees a deadline in the future. That property is the whole reason the driver
//! recomputes instead of caching an armed flag.

const std = @import("std");
const testing = std.testing;

const frame = @import("frame.zig");
const Recovery = @import("Recovery.zig");

pub const Duration = Recovery.Duration;
pub const Options = Recovery.Options;

const RecoveryDriver = @This();

/// One timer for every space: the earliest loss time, or failing that the
/// earliest probe timeout (§6.2.1: with ack-eliciting packets in several
/// spaces, the earliest value wins).
pub const Deadline = struct {
    kind: Recovery.TimerKind,
    at: Duration,
    /// Which space the deadline belongs to.
    space: usize,

    /// Nothing is armed: no space has a loss timer or a probe timeout.
    pub const unarmed: Deadline = .{ .kind = .none, .at = 0, .space = 0 };
};

/// What the caller must do when the deadline passes.
pub const Fired = struct {
    kind: Recovery.TimeoutKind,
    space: usize,
    /// Probe packets to send, for a probe timeout; zero for a loss timeout,
    /// whose packets are in the events.
    probes: u8,
};

shared: *Recovery,
/// A full set follows RFC 9002 Appendix A.2: Initial, Handshake, Application Data.
/// A discarded space stays in the slice and reports no timer.
spaces: []const *Recovery.Space,

pub fn init(shared: *Recovery, spaces: []const *Recovery.Space) RecoveryDriver {
    return .{ .shared = shared, .spaces = spaces };
}

/// The next deadline, or unarmed when nothing is armed.
///
/// Follows RFC 9002 Appendix A.8 (`GetLossTimeAndSpace` and
/// `GetPtoTimeAndSpace`):
/// 1. Any space with a loss timer wins over PTO.
/// 2. Otherwise, the earliest PTO among spaces that currently have
///    ack-eliciting packets in flight wins; Application Data (index 2 when
///    three spaces are present) is skipped until `handshake_confirmed` and
///    includes `max_ack_delay` once confirmed (§6.2.1).
/// 3. Only when no space has ack-eliciting packets in flight and
///    `!peer_address_validated` (an unconfirmed client, §6.2.2.1) is an
///    anti-deadlock PTO armed — on Handshake if `has_handshake_keys` and not
///    discarded, else Initial if not discarded, anchored at the latest
///    ack-eliciting send time across spaces so an unused space never fires at
///    timestamp zero.
pub fn deadline(self: *const RecoveryDriver, options: Options) Deadline {
    var best: Deadline = .unarmed;

    for (self.spaces, 0..) |space, index| {
        if (space.loss_time == 0) continue;
        if (best.kind != .loss or space.loss_time < best.at) {
            best = .{ .kind = .loss, .at = space.loss_time, .space = index };
        }
    }
    if (best.kind == .loss) return best;

    var any_in_flight = false;
    var latest_send: Duration = 0;
    for (self.spaces, 0..) |space, index| {
        latest_send = @max(latest_send, space.last_ack_eliciting);
        if (space.discarded) continue;
        if (!space.hasAckElicitingInFlight()) continue;
        any_in_flight = true;
        const is_app = self.spaces.len >= 3 and index == 2;
        if (is_app and !options.handshake_confirmed) continue;
        const extra = if (is_app) options.max_ack_delay else 0;
        const at = space.last_ack_eliciting +| space.ptoDuration(extra);
        if (best.kind == .none or at < best.at) {
            best = .{ .kind = .probe, .at = at, .space = index };
        }
    }
    if (any_in_flight) return best;

    if (options.peer_address_validated) return .unarmed;

    // RFC 9002 A.8 anti-deadlock PTO when no ack-eliciting packets are in flight.
    if (self.spaces.len >= 2 and options.has_handshake_keys and !self.spaces[1].discarded) {
        const at = latest_send +| self.spaces[1].ptoDuration(0);
        return .{ .kind = .probe, .at = at, .space = 1 };
    }
    if (self.spaces.len >= 1 and !self.spaces[0].discarded) {
        const at = latest_send +| self.spaces[0].ptoDuration(0);
        return .{ .kind = .probe, .at = at, .space = 0 };
    }
    return .unarmed;
}

/// Fire the deadline if `now` has reached it.
///
/// `events` receives the loss set for a loss timeout, over storage the caller
/// sized with `Recovery.Events.init`. A connection never sees this call, so its
/// caller hands those packets to `Conn.onPacketsLost` to have what they carried
/// sent again (§13.3 of RFC 9000). Returns null when there is nothing to
/// do: no deadline, a deadline still in the future, or a deadline
/// that passed while the state moved on (everything acknowledged, keys
/// discarded), in which case the driver simply forgets it.
pub fn poll(
    self: *RecoveryDriver,
    now: Duration,
    options: Options,
    side: Recovery.Side,
    events: *Recovery.Events,
) Recovery.Error!?Fired {
    var due = self.deadline(options);
    if (due.kind == .none) return null;
    if (now < due.at) return null;

    // The deadline may have been computed before the state changed; ask again
    // with the current state rather than trusting a stale time.
    due = self.deadline(options);
    if (due.kind == .none) return null;
    if (now < due.at) return null;

    const space = self.spaces[due.space];
    const fired = try space.onTimeout(side, now, options, events);
    return .{ .kind = fired.kind, .space = due.space, .probes = fired.probes };
}

/// §6.4: a space's keys were discarded. The caller says which space; the driver
/// forgets it and the next deadline is computed without it.
pub fn onKeysDiscarded(self: *RecoveryDriver, space: *Recovery.Space) void {
    // `Recovery.space` defaults to Initial outside `Conn`. In a full set,
    // index 2 is Application Data, just as it is in `deadline`.
    if (self.spaces.len >= 3 and self.spaces[2] == space) space.space_tag = 2;
    space.discard();
}

const Harness = struct {
    shared: Recovery = .init,
    sent_a: [16]Recovery.SentPacket = undefined,
    sent_b: [16]Recovery.SentPacket = undefined,
    space_a: Recovery.Space = undefined,
    space_b: Recovery.Space = undefined,
    pointers: [2]*Recovery.Space = undefined,
    driver: RecoveryDriver = undefined,

    fn init(self: *Harness) void {
        self.space_a = self.shared.space(&self.sent_a);
        self.space_b = self.shared.space(&self.sent_b);
        self.pointers = .{ &self.space_a, &self.space_b };
        self.driver = .init(&self.shared, &self.pointers);
    }
};

test "RFC 9002 §6.2.1, a probe timeout fires once per arm and backs off" {
    var h: Harness = .{};
    h.init();
    const ms = Recovery.ms;
    h.shared.rtt.onSample(0, ms(80), 0, .{}); // smoothed 80, variance 40
    try h.space_a.onPacketSent(0, ms(10), true, true, 1200);

    // 80 + 4*40 = 240ms after the packet was sent.
    const first = h.driver.deadline(.{});
    try testing.expectEqual(Recovery.TimerKind.probe, first.kind);
    try testing.expectEqual(ms(10) + ms(240), first.at);

    // Before the deadline: nothing.
    var events_acked: [64]Recovery.SentPacket = undefined;
    var events_lost: [64]Recovery.SentPacket = undefined;
    var events: Recovery.Events = .init(&events_acked, &events_lost);
    try testing.expect((try h.driver.poll(ms(10) + ms(239), .{}, .client, &events)) == null);

    // At the deadline: one probe, and the backoff doubled the next arm.
    const fired = (try h.driver.poll(ms(10) + ms(240), .{}, .client, &events)).?;
    try testing.expectEqual(Recovery.TimeoutKind.probe, fired.kind);
    try testing.expectEqual(@as(usize, 0), fired.space);
    try testing.expectEqual(@as(u8, 2), fired.probes);

    const second = h.driver.deadline(.{});
    try testing.expectEqual(ms(10) + ms(480), second.at);

    // The same instant again: already fired, nothing to do.
    try testing.expect((try h.driver.poll(ms(10) + ms(240), .{}, .client, &events)) == null);

    // The next deadline fires once more, and doubles again.
    const again = (try h.driver.poll(ms(10) + ms(480), .{}, .client, &events)).?;
    try testing.expectEqual(Recovery.TimeoutKind.probe, again.kind);
    try testing.expectEqual(ms(10) + ms(960), h.driver.deadline(.{}).at);
}

test "RFC 9002 §6.1.2, a loss deadline fires once" {
    var h: Harness = .{};
    h.init();
    const ms = Recovery.ms;
    try h.space_a.onPacketSent(0, 0, true, true, 1200);
    try h.space_a.onPacketSent(1, 0, true, true, 1200);

    const ack: frame.Ack = .{
        .largest = 1,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    var events_acked: [64]Recovery.SentPacket = undefined;
    var events_lost: [64]Recovery.SentPacket = undefined;
    var events: Recovery.Events = .init(&events_acked, &events_lost);
    try h.space_a.onAckReceived(&ack, ms(100), .{}, &events);

    const due = h.driver.deadline(.{});
    try testing.expectEqual(Recovery.TimerKind.loss, due.kind);
    try testing.expectEqual(ms(112) + 500_000, due.at);

    const fired = (try h.driver.poll(due.at, .{}, .client, &events)).?;
    try testing.expectEqual(Recovery.TimeoutKind.loss, fired.kind);
    try testing.expectEqual(@as(usize, 1), events.lostPackets().len);

    // Idempotent at the same instant, and nothing left to arm.
    try testing.expect((try h.driver.poll(due.at, .{}, .client, &events)) == null);
    try testing.expectEqual(Recovery.TimerKind.none, h.driver.deadline(.{}).kind);
}

test "RFC 9002 Appendix A.8, a deadline that passes with nothing in flight does nothing" {
    var h: Harness = .{};
    h.init();
    const ms = Recovery.ms;
    try h.space_a.onPacketSent(0, ms(10), true, true, 1200);

    const armed = h.driver.deadline(.{});
    try testing.expectEqual(Recovery.TimerKind.probe, armed.kind);

    // Everything is acknowledged before the timer fires.
    const ack: frame.Ack = .{
        .largest = 0,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    var events_acked: [64]Recovery.SentPacket = undefined;
    var events_lost: [64]Recovery.SentPacket = undefined;
    var events: Recovery.Events = .init(&events_acked, &events_lost);
    try h.space_a.onAckReceived(&ack, ms(20), .{}, &events);
    try testing.expectEqual(Recovery.TimerKind.none, h.driver.deadline(.{}).kind);

    // The old deadline passes with nothing in flight: no event.
    try testing.expect((try h.driver.poll(armed.at, .{}, .client, &events)) == null);
}

test "RFC 9002 Appendix A.8, a due loss timer beats a probe that would fire sooner" {
    var h: Harness = .{};
    h.init();
    const ms = Recovery.ms;
    h.shared.rtt.onSample(0, ms(100), 0, .{});

    // Space B has a PTO soon after its packet.
    try h.space_b.onPacketSent(0, ms(10), true, true, 1200);
    const probe = h.driver.deadline(.{});
    try testing.expectEqual(Recovery.TimerKind.probe, probe.kind);
    try testing.expectEqual(@as(usize, 1), probe.space);
    try testing.expectEqual(ms(10) + ms(300), probe.at);

    // Space A acquires a loss time further out. A.8 makes the loss timer win
    // even though the probe would fire first.
    h.space_a.loss_time = ms(10) + ms(400);
    const chosen = h.driver.deadline(.{});
    try testing.expectEqual(Recovery.TimerKind.loss, chosen.kind);
    try testing.expectEqual(@as(usize, 0), chosen.space);
}

// RFC 9002 §§6.2.2 and 6.4. Initial key discard also resets the shared PTO.
test "RFC 9002 §6.4, discarding a space removes its timer and keeps the RTT" {
    var h: Harness = .{};
    h.init();
    const ms = Recovery.ms;
    h.shared.rtt.onSample(0, ms(80), 0, .{});
    try h.space_a.onPacketSent(0, ms(10), true, true, 1200);
    try testing.expectEqual(@as(usize, 0), h.driver.deadline(.{}).space);
    var events_acked: [64]Recovery.SentPacket = undefined;
    var events_lost: [64]Recovery.SentPacket = undefined;
    var events: Recovery.Events = .init(&events_acked, &events_lost);
    _ = (try h.driver.poll(ms(250), .{}, .client, &events)).?;
    try testing.expectEqual(@as(u5, 1), h.shared.pto_count);

    h.driver.onKeysDiscarded(&h.space_a);
    try testing.expectEqual(@as(u5, 0), h.shared.pto_count);
    try testing.expectEqual(Recovery.TimerKind.none, h.driver.deadline(.{}).kind);
    try testing.expectEqual(@as(usize, 0), h.space_a.sent_len);

    // §6.2.2.1 arms an anti-deadlock probe with nothing in flight for a client
    // that has not seen its address validated, and a discarded space must not
    // answer that. Space B is untouched and still does, so the deadline names
    // it rather than the space whose keys went.
    const armed = h.driver.deadline(.{ .peer_address_validated = false });
    try testing.expectEqual(Recovery.TimerKind.probe, armed.kind);
    try testing.expectEqual(@as(usize, 1), armed.space);

    // §6.4 removes the packets and the timers, not the path's estimate (A.3).
    try testing.expectEqual(ms(80), h.shared.rtt.smoothed);

    // A poll after the discard still does nothing.
    try testing.expect((try h.driver.poll(ms(1000), .{}, .client, &events)) == null);
}

// RFC 9002 §§6.2.1, 6.2.2 and A.11. HANDSHAKE_DONE can arrive without
// an ACK for the client's Handshake flight. The first 1-RTT probe cannot
// inherit the six timeouts from that flight.
test "RFC 9002 §6.2.2, Handshake key discard resets PTO backoff exactly once" {
    const ms = Recovery.ms;
    var shared: Recovery = .init;
    var sent: [3][8]Recovery.SentPacket = undefined;
    var initial = shared.space(&sent[0]);
    var handshake = shared.space(&sent[1]);
    handshake.space_tag = 1;
    var app = shared.space(&sent[2]);
    const spaces = [_]*Recovery.Space{ &initial, &handshake, &app };
    var driver: RecoveryDriver = .init(&shared, &spaces);
    var acked: [8]Recovery.SentPacket = undefined;
    var lost: [8]Recovery.SentPacket = undefined;
    var events: Recovery.Events = .init(&acked, &lost);
    const pending: Options = .{ .peer_address_validated = false };
    const confirmed: Options = .{ .handshake_confirmed = true, .max_ack_delay = ms(25) };

    shared.rtt.onSample(ms(1), ms(1), 0, pending);
    const path_rtt = shared.rtt;
    initial.discard();
    var now = ms(1);
    try handshake.onPacketSent(0, now, true, true, 60);
    for (1..7) |number| {
        now = driver.deadline(pending).at;
        const fired = (try driver.poll(now, pending, .client, &events)).?;
        try testing.expectEqual(@as(usize, 1), fired.space);
        try handshake.onPacketSent(number, now, true, true, 60);
    }
    try testing.expectEqual(@as(u5, 6), shared.pto_count);
    try app.onPacketSent(0, now, true, true, 46);
    driver.onKeysDiscarded(&handshake);
    try testing.expectEqual(path_rtt, shared.rtt);

    // 1 ms RTT + 4 × 0.5 ms variance + 25 ms ACK delay, not 64 × 28 ms.
    const first = driver.deadline(confirmed);
    try testing.expectEqual(Deadline{ .kind = .probe, .space = 2, .at = now + ms(28) }, first);
    _ = (try driver.poll(first.at, confirmed, .client, &events)).?;
    try app.onPacketSent(1, first.at, true, true, 46);
    handshake.discard();
    try testing.expectEqual(first.at + ms(56), driver.deadline(confirmed).at);

    // Application Data is not one of the two spaces in Appendix A.11.
    driver.onKeysDiscarded(&app);
    try testing.expectEqual(@as(u5, 1), shared.pto_count);
}

// RFC 9002 Appendix A.8 — empty/uninstalled spaces never steal PTO from spaces
// with ack-eliciting packets in flight, Application Data skips PTO until
// handshake confirmation, and client anti-deadlock anchors on latest_send and
// respects `has_handshake_keys`.
test "RFC 9002 A.8, three-space PTO arbitration skips empty spaces and unconfirmed app space" {
    var shared: Recovery = .init;
    var sent_i: [8]Recovery.SentPacket = undefined;
    var sent_h: [8]Recovery.SentPacket = undefined;
    var sent_a: [8]Recovery.SentPacket = undefined;
    var sp_i = shared.space(&sent_i);
    var sp_h = shared.space(&sent_h);
    var sp_a = shared.space(&sent_a);
    const spaces = [_]*Recovery.Space{ &sp_i, &sp_h, &sp_a };
    const drv: RecoveryDriver = .init(&shared, &spaces);
    const ms = Recovery.ms;

    shared.rtt.onSample(0, ms(10), 0, .{});
    const t0 = ms(10_000);
    try sp_h.onPacketSent(0, t0, true, true, 1200);

    // Server (peer_address_validated = true): empty Initial and empty App (both
    // with last_ack_eliciting = 0) must not beat Handshake at t0.
    const srv_due = drv.deadline(.{
        .peer_address_validated = true,
        .handshake_confirmed = false,
        .has_handshake_keys = true,
    });
    try testing.expectEqual(Recovery.TimerKind.probe, srv_due.kind);
    try testing.expectEqual(@as(usize, 1), srv_due.space);
    try testing.expectEqual(t0 + shared.rtt.ptoBase(), srv_due.at);

    // Even when App has packets in flight, App PTO is skipped until confirmed.
    try sp_a.onPacketSent(0, t0 - ms(5), true, true, 1200);
    const unconfirmed = drv.deadline(.{
        .peer_address_validated = true,
        .handshake_confirmed = false,
    });
    try testing.expectEqual(@as(usize, 1), unconfirmed.space);

    // Once confirmed, App PTO includes max_ack_delay (§6.2.1).
    sp_h.discard();
    const confirmed = drv.deadline(.{
        .peer_address_validated = true,
        .handshake_confirmed = true,
        .max_ack_delay = ms(25),
    });
    try testing.expectEqual(@as(usize, 2), confirmed.space);
    try testing.expectEqual((t0 - ms(5)) + shared.rtt.ptoBase() + ms(25), confirmed.at);

    // Client anti-deadlock with nothing in flight: anchors on latest_send (not 0),
    // picks Initial when Handshake keys are absent, Handshake when installed.
    sp_a.discard();
    var sp_h2 = shared.space(&sent_h);
    const spaces2 = [_]*Recovery.Space{ &sp_i, &sp_h2, &sp_a };
    const drv2: RecoveryDriver = .init(&shared, &spaces2);
    sp_i.last_ack_eliciting = t0;
    const no_hs = drv2.deadline(.{
        .peer_address_validated = false,
        .has_handshake_keys = false,
    });
    try testing.expectEqual(Recovery.TimerKind.probe, no_hs.kind);
    try testing.expectEqual(@as(usize, 0), no_hs.space);
    try testing.expectEqual(t0 + shared.rtt.ptoBase(), no_hs.at);

    const with_hs = drv2.deadline(.{
        .peer_address_validated = false,
        .has_handshake_keys = true,
    });
    try testing.expectEqual(Recovery.TimerKind.probe, with_hs.kind);
    try testing.expectEqual(@as(usize, 1), with_hs.space);
    try testing.expectEqual(t0 + shared.rtt.ptoBase(), with_hs.at);
}
