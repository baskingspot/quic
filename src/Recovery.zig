//! Loss detection and round-trip estimation, RFC 9002 §5 and §6.
//!
//! Two levels of state, because the RFC has two: `Recovery` holds what belongs
//! to the connection, and `Space` holds what belongs to one packet number sp.
//!
//! - The RTT estimator is a property of the path, not of a space: Appendix A.2
//!   lists `latest_rtt`, `smoothed_rtt` and `rttvar` as connection variables.
//!   It lives in `Recovery`.
//! - `pto_count` is also connection-wide. A.8 doubles the timeout on every
//!   expiry and says the exponential increase "occurs across all spaces", so two
//!   spaces sharing a connection share one backoff, not two.
//! - Sent packets, `largest_acked`, the time threshold and the time of the last
//!   ack-eliciting packet are per space (A.1, A.8).
//!
//! The sent-packet storage is the caller's. `Space` keeps a slice the caller
//! supplies at `Recovery.space`, so the capacity is the connection's decision
//! and a full table is an error the caller sees, not a packet silently forgotten.
//!
//! The order of operations follows the pseudocode in Appendix A, which is the
//! normative form: A.7 for an acknowledgment, A.8 for the timer, A.9 for a
//! timeout, A.10 for the loss set. Where §5.3 lists the smoothed-RTT update
//! before the variance update and A.7 lists it after, this follows A.7, so the
//! variance is computed from the previous smoothed RTT. That is also what
//! RFC 6298 does.
//!
//! Durations are nanoseconds in a `u64`. The RTT smoothing divides by 8 and the
//! variance by 4, so a measurement that is not a multiple of those loses
//! sub-nanosecond precision, once. The time threshold divides by 8 too, and
//! rounds up: §6.1.2 says the threshold must not be too small, and rounding a
//! loss timer down is how a sender retransmits a packet that was merely late.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const frame = @import("frame.zig");
const varint = @import("varint.zig");
const Writer = @import("Writer.zig");

const Recovery = @This();

pub const Duration = u64;

/// Convert milliseconds to the internal unit.
pub fn ms(milliseconds: u64) Duration {
    return milliseconds * std.time.ns_per_ms;
}

/// RFC 9002 §6.1.1: "The RECOMMENDED initial value for the packet reordering
/// threshold (kPacketThreshold) is 3".
pub const packet_threshold: u64 = 3;

/// RFC 9002 §6.1.2: "The RECOMMENDED time threshold (kTimeThreshold) ...
/// is 9/8", as a numerator and denominator so the multiplication stays integer.
pub const time_threshold_numerator: u64 = 9;
pub const time_threshold_denominator: u64 = 8;

/// Maximum adaptive time-threshold numerator in eighths (24/8 = 3 * RTT).
pub const max_time_threshold_eighths: u8 = 24;

/// Coalesced lost-packet ranges retained to detect spurious losses across
/// arbitrarily large false-loss waves without per-packet history overflow.
pub const lost_history_capacity: usize = 64;

const LostRange = struct {
    first_pn: u64,
    last_pn: u64,
    min_sent: Duration,
    max_sent: Duration,
    episode_id: u32,
    space: u8,
};

/// A coalesced batch of previously declared-lost packets confirmed spurious by
/// a late ACK (all belonging to the same loss-detection episode).
pub const SpuriousLoss = struct {
    episode_id: u32,
    time_sent: Duration,
    count: u32,
};

/// RFC 9002 §6.1.2: "The RECOMMENDED value of the timer granularity
/// (kGranularity) is 1 millisecond."
pub const granularity: Duration = ms(1);

/// RFC 9002 §6.2.2: "When no previous RTT is available, the initial RTT SHOULD
/// be set to 333 milliseconds."
pub const initial_rtt: Duration = ms(333);

/// Which endpoint is asking, for the two places §6.2 treats them differently.
pub const Side = enum { client, server };

// ast-grep-ignore: public-struct-field-default -- options bag: a caller passes it to every call
pub const Options = struct {
    /// The peer's `max_ack_delay`. §6.2.1 sets it to zero for the Initial and
    /// Handshake spaces, so a space's PTO ignores it; the RTT estimator uses it
    /// after handshake confirmation.
    max_ack_delay: Duration = 0,
    /// §5.3: the peer's `max_ack_delay` limits a reported delay only after the
    /// handshake is confirmed.
    handshake_confirmed: bool = false,
    /// §6.2.1: a client that is not yet certain the server validated its
    /// address does not reset the PTO backoff on an acknowledgment.
    peer_address_validated: bool = true,
    /// RFC 9002 Appendix A.8: whether Handshake keys are currently installed
    /// (for choosing Handshake vs Initial on client anti-deadlock PTO).
    has_handshake_keys: bool = true,
};

pub const Error = error{
    /// The caller's storage has no room: either the sent table cannot take
    /// another packet, or the event report cannot describe every packet the call
    /// would report. The caller owns both and sizes them for the connection.
    NoSpace,
    /// §19.3.1 of RFC 9000: the ACK's ranges do not describe packet numbers.
    InvalidAckRange,
};

pub const TimerKind = enum { none, loss, probe };
pub const TimeoutKind = enum { loss, probe };

/// A timer the caller should set, or the absence of one.
pub const Timer = struct {
    kind: TimerKind,
    /// When it should fire. Zero when `kind` is `.none`.
    at: Duration,

    /// No timer is armed.
    pub const unarmed: Timer = .{ .kind = .none, .at = 0 };
};

/// What a timeout asked for.
pub const Timeout = struct {
    kind: TimeoutKind,
    /// How many ack-eliciting packets to send for a probe (§6.2.4). Zero for a
    /// loss timeout, whose packets are in `Events.lost`.
    probes: u8,

    /// The time threshold declared packets lost: nothing to probe.
    pub const loss: Timeout = .{ .kind = .loss, .probes = 0 };
};

/// The sent packets a call reported. The records carry what a congestion
/// controller needs, because the packets are gone from the space by the time the
/// caller sees them.
///
/// The storage is the caller's, like the sent table itself: one record per
/// packet in flight, `acked` for what an acknowledgment cleared and `lost` for
/// what a timer did. A call that cannot describe every packet in the table
/// refuses to start rather than reporting part of an event, so the two arrays
/// must be at least as long as that table.
pub const Events = struct {
    acked: []SentPacket,
    acked_len: usize,
    acked_bytes: u32,
    lost: []SentPacket,
    lost_len: usize,
    lost_bytes: u32,
    /// The send time of the largest lost packet, which is what a controller
    /// compares against its recovery period (§7.3.2).
    largest_lost_sent_time: Duration,
    /// §7.6.2: this acknowledgment established persistent congestion. The
    /// controller sets its window to the floor when it sees this.
    persistent_congestion: bool,
    /// Coalesced batches of previously declared-lost packets acknowledged by
    /// this ACK (spurious losses due to reordering).
    spurious_losses: [lost_history_capacity]SpuriousLoss,
    spurious_loss_len: u16,

    /// A report over the caller's storage.
    pub fn init(acked: []SentPacket, lost: []SentPacket) Events {
        assert(acked.len > 0);
        assert(lost.len > 0);
        return .{
            .acked = acked,
            .acked_len = 0,
            .acked_bytes = 0,
            .lost = lost,
            .lost_len = 0,
            .lost_bytes = 0,
            .largest_lost_sent_time = 0,
            .persistent_congestion = false,
            .spurious_losses = undefined,
            .spurious_loss_len = 0,
        };
    }

    /// Whether this report has a place for every record a table of `capacity`
    /// packets could produce. A call checks this before it looks at anything, so
    /// a report that is too small leaves the space untouched.
    pub fn fits(self: *const Events, capacity: usize) bool {
        return self.acked.len >= capacity and self.lost.len >= capacity;
    }

    pub fn ackedPackets(self: *const Events) []const SentPacket {
        return self.acked[0..self.acked_len];
    }

    pub fn lostPackets(self: *const Events) []const SentPacket {
        return self.lost[0..self.lost_len];
    }

    pub fn spuriousLosses(self: *const Events) []const SpuriousLoss {
        return self.spurious_losses[0..self.spurious_loss_len];
    }

    pub fn spuriousLossCount(self: *const Events) u32 {
        var total: u32 = 0;
        for (self.spurious_losses[0..self.spurious_loss_len]) |sp| total +|= sp.count;
        return total;
    }

    /// Start a new report. The machine calls this once per packet it parses, so
    /// a report describes the call the caller just made and never the one
    /// before it.
    pub fn clear(self: *Events) void {
        self.acked_len = 0;
        self.acked_bytes = 0;
        self.lost_len = 0;
        self.lost_bytes = 0;
        self.largest_lost_sent_time = 0;
        self.persistent_congestion = false;
        self.spurious_loss_len = 0;
    }

    fn pushSpurious(self: *Events, episode_id: u32, time_sent: Duration, count: u32) void {
        if (count == 0) return;
        if (self.spurious_loss_len > 0) {
            const prev = &self.spurious_losses[self.spurious_loss_len - 1];
            if (prev.episode_id == episode_id and prev.time_sent == time_sent) {
                prev.count +|= count;
                return;
            }
        }
        if (self.spurious_loss_len < lost_history_capacity) {
            self.spurious_losses[self.spurious_loss_len] = .{
                .episode_id = episode_id,
                .time_sent = time_sent,
                .count = count,
            };
            self.spurious_loss_len += 1;
        }
    }

    fn pushAcked(self: *Events, packet: SentPacket) void {
        assert(self.acked_len < self.acked.len);
        self.acked[self.acked_len] = packet;
        self.acked_len += 1;
        self.acked_bytes += packet.sent_bytes;
    }

    fn pushLost(self: *Events, packet: SentPacket) void {
        assert(self.lost_len < self.lost.len);
        self.lost[self.lost_len] = packet;
        self.lost_len += 1;
        self.lost_bytes += packet.sent_bytes;
        self.largest_lost_sent_time = packet.time_sent;
    }
};

/// One packet that was sent and is not accounted for yet.
pub const SentPacket = struct {
    packet_number: u64,
    time_sent: Duration,
    ack_eliciting: bool,
    in_flight: bool,
    /// §7.1 counts bytes in flight, and a congestion controller needs the size
    /// of the packet it is being told about.
    sent_bytes: u32,
};

/// The RTT estimator of §5.
pub const Rtt = struct {
    /// §5.1: the time from sending the largest acknowledged packet to acking it.
    latest: Duration,
    /// §5.3: initialized to kInitialRtt before the first sample.
    smoothed: Duration,
    /// §5.3: initialized to kInitialRtt / 2.
    variance: Duration,
    /// §5.2: the smallest sample seen. `first` says whether one exists.
    min_rtt: Duration,
    first: bool,
    /// When the first sample was taken. §7.6.2 requires a prior RTT sample to
    /// have existed when the packets that established persistent congestion
    /// were sent, so the time is needed, not only the fact.
    first_sample_time: Duration,

    /// §5.3's initial state: no sample, and the estimator at kInitialRtt with
    /// a variance of half of it.
    pub fn init() Rtt {
        return .{
            .latest = 0,
            .smoothed = initial_rtt,
            .variance = initial_rtt / 2,
            .min_rtt = 0,
            .first = false,
            .first_sample_time = 0,
        };
    }

    /// §5.3 read through A.7's pseudocode. `ack_delay` is already scaled by the
    /// peer's `ack_delay_exponent`; the caller decodes it from the ACK frame.
    pub fn onSample(
        self: *Rtt,
        now: Duration,
        latest: Duration,
        ack_delay: Duration,
        options: Options,
    ) void {
        if (!self.first) {
            // §5.3: "On the first RTT sample after initialization, the
            // estimator is reset using that sample", and the acknowledgment
            // delay plays no part in it.
            self.latest = latest;
            self.min_rtt = latest;
            self.smoothed = latest;
            self.variance = latest / 2;
            self.first = true;
            self.first_sample_time = now;
            return;
        }

        self.latest = latest;
        // §5.2: min_rtt ignores the acknowledgment delay.
        self.min_rtt = @min(self.min_rtt, latest);

        // A.7: limit the delay by max_ack_delay only once the handshake is
        // confirmed.
        const delay = if (options.handshake_confirmed)
            @min(ack_delay, options.max_ack_delay)
        else
            ack_delay;

        // §5.3: never subtract if that would take the sample below min_rtt.
        const adjusted = if (latest >= self.min_rtt + delay) latest - delay else latest;

        // A.7 computes the variance from the smoothed RTT it is about to
        // replace; §5.3's prose lists the two lines the other way round.
        const difference = if (self.smoothed > adjusted)
            self.smoothed - adjusted
        else
            adjusted - self.smoothed;
        self.variance = (3 * self.variance + difference) / 4;
        self.smoothed = (7 * self.smoothed + adjusted) / 8;
    }

    /// §6.1.2: `max(kTimeThreshold * max(smoothed_rtt, latest_rtt),
    /// kGranularity)`. The 9/8 multiplies up and rounds up, so a threshold
    /// never fires a fraction early.
    pub fn lossDelay(self: *const Rtt) Duration {
        return self.lossDelayWith(@intCast(time_threshold_numerator));
    }

    /// Loss delay with an adaptive numerator in eighths (`9..=16`).
    pub fn lossDelayWith(self: *const Rtt, numerator_eighths: u8) Duration {
        const base = @max(self.smoothed, self.latest);
        const num: u64 = numerator_eighths;
        const scaled = (base * num + time_threshold_denominator - 1) /
            time_threshold_denominator;
        return @max(scaled, granularity);
    }

    /// §6.2.1: `smoothed_rtt + max(4*rttvar, kGranularity)`, which the Initial
    /// space uses as is because its `max_ack_delay` is zero.
    pub fn ptoBase(self: *const Rtt) Duration {
        return self.smoothed + @max(4 * self.variance, granularity);
    }
};

/// §7.6.1: `(smoothed_rtt + max(4*rttvar, kGranularity) + max_ack_delay) *
/// kPersistentCongestionThreshold`, with the threshold fixed at 3 by the
/// recommendation in the same section.
///
/// Unlike the PTO period, this always includes `max_ack_delay`, whatever space
/// the loss was established in, which is why it is computed here rather than
/// from the PTO.
pub fn persistentPeriod(rtt: *const Rtt, max_ack_delay: Duration) Duration {
    const threshold: u64 = 3;
    return (rtt.smoothed + @max(4 * rtt.variance, granularity) + max_ack_delay) * threshold;
}

/// The connection-wide half of loss recovery: everything the RFC measures per
/// path rather than per packet number space (A.2, A.8).
rtt: Rtt,
/// §6.2.1: doubles the PTO period on each timeout, across every space, and
/// resets on an acknowledgment that validates the peer's address.
pto_count: u5,
/// Recently declared-lost Handshake/1-RTT packet ranges for spurious-loss detection.
lost_history: [lost_history_capacity]LostRange,
lost_history_len: u16,
/// RFC 9002 §6.1.1: once reordering triggers a spurious packet-threshold loss
/// on 1-RTT traffic, switch to time-threshold-only loss detection.
packet_threshold_disabled: bool,
/// Adaptive time-threshold numerator in eighths (starts at 9/8, caps at 24/8).
time_threshold_eighths: u8,
/// Absolute reordering-delay floor observed from confirmed spurious losses
/// (bounded by `ptoBase()`), preventing short-RTT reordered spikes from
/// shrinking `lossDelay` below the normal path delay.
reordering_delay_floor: Duration,
/// First packet number eligible to relax `time_threshold_eighths` again, so
/// one reordered burst relaxes the threshold at most once per flight.
min_pn_to_relax: ?u64,

/// A connection's loss recovery with nothing measured and no timeout taken.
pub fn init() Recovery {
    return .{
        .rtt = Rtt.init(),
        .pto_count = 0,
        .lost_history = undefined,
        .lost_history_len = 0,
        .packet_threshold_disabled = false,
        .time_threshold_eighths = @intCast(time_threshold_numerator),
        .reordering_delay_floor = 0,
        .min_pn_to_relax = null,
    };
}

fn recordLost(
    self: *Recovery,
    space_id: u8,
    packet_number: u64,
    time_sent: Duration,
    episode_start_idx: *usize,
) void {
    if (self.lost_history_len > episode_start_idx.*) {
        const prev = &self.lost_history[self.lost_history_len - 1];
        if (prev.space == space_id and prev.last_pn + 1 == packet_number) {
            prev.last_pn = packet_number;
            if (time_sent < prev.min_sent) prev.min_sent = time_sent;
            if (time_sent > prev.max_sent) prev.max_sent = time_sent;
            return;
        }
    }
    if (self.lost_history_len == lost_history_capacity) {
        @memmove(
            self.lost_history[0 .. lost_history_capacity - 1],
            self.lost_history[1..lost_history_capacity],
        );
        self.lost_history_len = lost_history_capacity - 1;
        if (episode_start_idx.* > 0) episode_start_idx.* -= 1;
    }
    self.lost_history[self.lost_history_len] = .{
        .first_pn = packet_number,
        .last_pn = packet_number,
        .min_sent = time_sent,
        .max_sent = time_sent,
        .episode_id = 0,
        .space = space_id,
    };
    self.lost_history_len += 1;
}

/// Tag untagged `LostRange` entries (`episode_id == 0`) with the congestion
/// episode `episode_id` and coalesce any adjacent ranges that share the same
/// `space` and `episode_id`. Prevents single-packet loss-timer ticks inside
/// one recovery episode from exhausting `lost_history_capacity`.
pub fn tagLostEpisode(self: *Recovery, episode_id: u32) void {
    if (episode_id == 0 or self.lost_history_len == 0) return;
    const len: usize = self.lost_history_len;
    var write: usize = 0;
    for (self.lost_history[0..len]) |raw| {
        var entry = raw;
        if (entry.episode_id == 0) entry.episode_id = episode_id;
        if (write > 0) {
            const prev = &self.lost_history[write - 1];
            if (prev.space == entry.space and
                prev.episode_id == entry.episode_id and
                prev.last_pn + 1 == entry.first_pn)
            {
                prev.last_pn = entry.last_pn;
                if (entry.min_sent < prev.min_sent) prev.min_sent = entry.min_sent;
                if (entry.max_sent > prev.max_sent) prev.max_sent = entry.max_sent;
                continue;
            }
        }
        self.lost_history[write] = entry;
        write += 1;
    }
    self.lost_history_len = @intCast(write);
}

/// Stamp every `LostRange` created in one `detectLost` call with that call's
/// `largest_lost_sent_time` so `Congestion.onSpuriousLossEpisode` maps all
/// packets from the episode to the exact same `UndoState` slot.
fn finalizeLostEpisode(self: *Recovery, start_idx: usize, episode_sent_time: Duration) void {
    const end: usize = self.lost_history_len;
    if (start_idx >= end) return;
    for (self.lost_history[start_idx..end]) |*entry| {
        entry.max_sent = episode_sent_time;
    }
}

/// When the peer completes the handshake faster than one `min_rtt` after a
/// Handshake packet was declared lost, the peer must have received the
/// original flight (reordered, not lost). Emit those handshake entries as
/// spurious losses and switch 1-RTT loss detection off packet-threshold mode.
pub fn resolveSpuriousHandshake(self: *Recovery, events: *Events) void {
    var write: usize = 0;
    const len: usize = self.lost_history_len;
    for (self.lost_history[0..len]) |entry| {
        if (entry.space == 1) {
            self.packet_threshold_disabled = true;
            const span_count: u32 = @intCast(@min(entry.last_pn - entry.first_pn + 1, std.math.maxInt(u32)));
            events.pushSpurious(entry.episode_id, entry.max_sent, span_count);
            continue;
        }
        self.lost_history[write] = entry;
        write += 1;
    }
    self.lost_history_len = @intCast(write);
}

/// A per-space loss detector over caller-owned sent-packet storage.
///
/// `sent` must outlive the space. Size it for the connection: a packet that
/// cannot be recorded is a packet whose frames are never retransmitted, so
/// `onPacketSent` returns `error.NoSpace` rather than dropping one. The report
/// the caller passes to `onAckReceived` or `onTimeout` must hold as many
/// records as this table, or the call refuses with `error.NoSpace`.
pub fn space(self: *Recovery, sent: []SentPacket) Space {
    assert(sent.len > 0);
    return .{
        .shared = self,
        .sent = sent,
        .sent_head = 0,
        .sent_len = 0,
        .ack_eliciting_in_flight = 0,
        .largest_acked = null,
        .loss_time = 0,
        .last_ack_eliciting = 0,
        .run_start = 0,
        .run_last = 0,
        .run_eliciting = 0,
        .discarded = false,
        .adapt_reordering = false,
        .space_tag = 0,
    };
}

/// The per-space half of loss recovery: the sent packets, the largest number
/// acknowledged, and the timers that depend on them.
pub const Space = struct {
    shared: *Recovery,
    sent: []SentPacket,
    /// Offset of the oldest in-flight packet inside `sent`. Advancing on
    /// contiguous prefix acknowledgments avoids shifting the tail on every ACK;
    /// `onPacketSent` compacts once when `sent_head + sent_len == sent.len`.
    sent_head: usize,
    sent_len: usize,
    /// Number of packets in `inFlight()` with `ack_eliciting and in_flight`.
    ack_eliciting_in_flight: usize,
    largest_acked: ?u64,
    /// §6.1.2: the earliest time an unacknowledged packet becomes lost, once a
    /// later packet is acknowledged. Zero means none.
    loss_time: Duration,
    /// When the last ack-eliciting packet in flight in this space was sent
    /// (§6.2.1).
    last_ack_eliciting: Duration,
    /// The run of consecutive lost ack-eliciting packets, for §7.6.2.
    run_start: Duration,
    run_last: u64,
    run_eliciting: u32,
    /// §6.4: the keys this space was using are gone, and the loss state goes
    /// with them. A discarded space cannot send, so it must contribute no
    /// timer: the anti-deadlock probe of §6.2.2.1 is what would otherwise arm
    /// itself forever for a client that still doubts the peer's address.
    discarded: bool,
    /// Enabled on Handshake and 1-RTT spaces to detect spurious losses and
    /// adapt reordering thresholds (RFC 9002 §6.1.1).
    adapt_reordering: bool,
    /// Identifies which packet-number space owns recorded lost entries.
    space_tag: u8,

    pub fn rtt(self: *const Space) *const Rtt {
        return &self.shared.rtt;
    }

    /// The packet numbers this space is still accounting for.
    pub fn inFlight(self: *const Space) []const SentPacket {
        assert(self.sentValid());
        return self.sent[self.sent_head .. self.sent_head + self.sent_len];
    }

    /// The sent table's own invariant: the count never runs past the caller's
    /// storage. Both places that move the count assert it, so an index that
    /// goes one too far, or a decrement that never happened, fails where it
    /// happened instead of at the next read.
    pub fn sentValid(self: *const Space) bool {
        return self.sent_len <= self.sent.len and
            self.sent_head + self.sent_len <= self.sent.len;
    }

    /// Note a packet that was sent. `in_flight` is false for a packet that
    /// carries only frames congestion control does not count; this driver still
    /// tracks it for loss detection, because §6.1 only exempts it from the loss
    /// set when it is not in flight.
    pub fn onPacketSent(
        self: *Space,
        packet_number: u64,
        now: Duration,
        ack_eliciting: bool,
        in_flight: bool,
        sent_bytes: u32,
    ) Error!void {
        assert(self.sentValid());
        if (!self.hasRoom()) return error.NoSpace;
        if (self.sent_head + self.sent_len == self.sent.len) {
            assert(self.sent_head > 0);
            @memmove(
                self.sent[0..self.sent_len],
                self.sent[self.sent_head .. self.sent_head + self.sent_len],
            );
            self.sent_head = 0;
        }
        const tail = self.sent_head + self.sent_len;
        assert(self.sent_len == 0 or self.sent[tail - 1].packet_number < packet_number);
        self.sent[tail] = .{
            .packet_number = packet_number,
            .time_sent = now,
            .ack_eliciting = ack_eliciting,
            .in_flight = in_flight,
            .sent_bytes = sent_bytes,
        };
        self.sent_len += 1;
        if (ack_eliciting and in_flight) {
            self.ack_eliciting_in_flight += 1;
            self.last_ack_eliciting = now;
            if (self.adapt_reordering and
                self.shared.packet_threshold_disabled and
                self.shared.min_pn_to_relax == null)
            {
                self.shared.min_pn_to_relax = packet_number;
            }
        }
        assert(self.sentValid());
    }

    /// Handle an acknowledgment: the RTT sample, the newly acknowledged
    /// packets, and the packets the acknowledgment declares lost (§6.1, A.7).
    ///
    /// The caller has already refused an ACK that names a packet never sent, and
    /// has scaled the ACK's delay field by its own `ack_delay_exponent`.
    pub fn onAckReceived(
        self: *Space,
        ack: *const frame.Ack,
        now: Duration,
        options: Options,
        events: *Events,
    ) Error!void {
        // One record per packet in the table, so an acknowledgment covering all
        // of them fits. Refusing here, before anything moves, is what keeps a
        // small report from truncating an event halfway through.
        if (!events.fits(self.sent_len)) return error.NoSpace;

        events.clear();

        const prev_largest = self.largest_acked;
        self.largest_acked = if (prev_largest) |largest|
            @max(largest, ack.largest)
        else
            ack.largest;

        const end = self.sent_head + self.sent_len;
        const single_range = ack.range_count == 0;
        const first_smallest = ack.largest - ack.first_range;
        var parsed_ranges: AckRanges = undefined;
        if (!single_range) parsed_ranges = AckRanges.decode(ack);

        var index = self.sent_head;
        var acked_largest_eliciting = false;
        var largest_was_new = false;
        var largest_send_time: Duration = 0;
        var max_acked_pn: ?u64 = null;
        var max_acked_send_time: Duration = 0;

        // Fast prefix strip: in-order ACKs remove a contiguous prefix from
        // `sent_head` without shifting any remaining in-flight packets.
        while (index < end) {
            const packet = self.sent[index];
            if (packet.packet_number > ack.largest) break;
            const is_acked = if (single_range)
                packet.packet_number >= first_smallest
            else
                parsed_ranges.contains(packet.packet_number);
            if (!is_acked) break;
            index += 1;
            if (packet.ack_eliciting) {
                acked_largest_eliciting = true;
                if (packet.in_flight) self.ack_eliciting_in_flight -= 1;
            }
            if (max_acked_pn == null or packet.packet_number > max_acked_pn.?) {
                max_acked_pn = packet.packet_number;
                max_acked_send_time = packet.time_sent;
            }
            if (packet.packet_number == ack.largest) {
                largest_was_new = true;
                largest_send_time = packet.time_sent;
            }
            events.pushAcked(packet);
        }
        self.sent_head = index;

        // If any packet below `ack.largest` was left unacked (gap/reordering),
        // compact only the span up to `ack.largest`, then shift the tail once.
        if (index < end and self.sent[index].packet_number <= ack.largest) {
            var write = index;
            while (index < end) {
                const packet = self.sent[index];
                if (packet.packet_number > ack.largest) {
                    const remaining = end - index;
                    if (write != index) {
                        @memmove(
                            self.sent[write .. write + remaining],
                            self.sent[index .. index + remaining],
                        );
                    }
                    write += remaining;
                    index = end;
                    break;
                }
                index += 1;
                const is_acked = if (single_range)
                    packet.packet_number >= first_smallest
                else
                    parsed_ranges.contains(packet.packet_number);
                if (!is_acked) {
                    if (write != index - 1) self.sent[write] = packet;
                    write += 1;
                    continue;
                }
                if (packet.ack_eliciting) {
                    acked_largest_eliciting = true;
                    if (packet.in_flight) self.ack_eliciting_in_flight -= 1;
                }
                if (max_acked_pn == null or packet.packet_number > max_acked_pn.?) {
                    max_acked_pn = packet.packet_number;
                    max_acked_send_time = packet.time_sent;
                }
                if (packet.packet_number == ack.largest) {
                    largest_was_new = true;
                    largest_send_time = packet.time_sent;
                }
                events.pushAcked(packet);
            }
            self.sent_len = write - self.sent_head;
        } else {
            self.sent_len = end - self.sent_head;
        }
        if (self.sent_len == 0) self.sent_head = 0;

        // Detect spurious losses even if no in-flight packets were newly
        // acknowledged (a delayed ACK may only acknowledge packets already
        // declared lost).
        if (self.adapt_reordering and self.shared.lost_history_len > 0) {
            self.detectSpuriousLosses(
                ack,
                if (single_range) null else &parsed_ranges,
                now,
                options,
                events,
            );
        }

        if (events.acked_len == 0) return;

        // §5.1: if `ack.largest` advanced past the previous `largest_acked`
        // while naming an untracked packet (such as a standalone ACK sent after
        // data) and at least one ack-eliciting packet was newly acknowledged,
        // anchor the RTT sample on the newest newly-acknowledged tracked packet
        // so the estimator does not stall at `initial_rtt`.
        if (!largest_was_new and acked_largest_eliciting) {
            const ack_advanced = prev_largest == null or ack.largest > prev_largest.?;
            if (ack_advanced and max_acked_pn != null) {
                largest_was_new = true;
                largest_send_time = max_acked_send_time;
            }
        }

        // §5.1: a sample only from a newly acknowledged largest packet, and only
        // when at least one newly acknowledged packet was ack-eliciting.
        if (largest_was_new and acked_largest_eliciting) {
            const latest = if (now >= largest_send_time) now - largest_send_time else 0;
            self.shared.rtt.onSample(now, latest, ack.delay, options);
        }

        self.detectLost(now, events, options);

        // §6.2.1: an acknowledgment resets the PTO backoff, unless this is a
        // client that does not know the server has validated its address.
        if (options.peer_address_validated) self.shared.pto_count = 0;
    }

    fn detectSpuriousLosses(
        self: *Space,
        ack: *const frame.Ack,
        parsed: ?*const AckRanges,
        now: Duration,
        options: Options,
        events: *Events,
    ) void {
        const pto_cap = self.shared.rtt.ptoBase() +| options.max_ack_delay;
        const current_delay = @max(
            self.shared.rtt.lossDelayWith(self.shared.time_threshold_eighths),
            @min(self.shared.reordering_delay_floor, pto_cap),
        );
        const prune_age = @max(
            @max(self.shared.rtt.ptoBase() *| 3, self.shared.rtt.smoothed *| 4),
            @max(self.shared.reordering_delay_floor *| 4, initial_rtt),
        );
        const single_ack_range = [1]AckRange{.{
            .smallest = ack.largest - ack.first_range,
            .largest = ack.largest,
        }};
        const ack_ranges: []const AckRange = if (parsed) |p|
            p.items[0..p.len]
        else
            &single_ack_range;

        var max_reordering_delay: Duration = 0;
        var next_buf: [lost_history_capacity]LostRange = undefined;
        var next_len: usize = 0;
        const len: usize = self.shared.lost_history_len;

        for (self.shared.lost_history[0..len]) |entry| {
            if (entry.space != self.space_tag or entry.first_pn > ack.largest) {
                if (now < entry.max_sent +| prune_age and next_len < lost_history_capacity) {
                    next_buf[next_len] = entry;
                    next_len += 1;
                }
                continue;
            }

            // Subtract ACK ranges (which are descending) from `entry` `[first_pn, last_pn]`.
            // Walk ACK ranges in ascending order (reverse of descending `ack_ranges`).
            var cur_lo = entry.first_pn;
            var matched_total: u64 = 0;
            var matched_hi: u64 = 0;
            var ri: usize = ack_ranges.len;
            while (ri > 0 and cur_lo <= entry.last_pn) {
                ri -= 1;
                const ar = ack_ranges[ri];
                if (ar.largest < cur_lo) continue;
                if (ar.smallest > entry.last_pn) break;

                // Unacked left remainder before `ar.smallest`.
                if (ar.smallest > cur_lo and now < entry.max_sent +| prune_age) {
                    if (next_len < lost_history_capacity) {
                        next_buf[next_len] = .{
                            .first_pn = cur_lo,
                            .last_pn = ar.smallest - 1,
                            .min_sent = entry.min_sent,
                            .max_sent = entry.max_sent,
                            .episode_id = entry.episode_id,
                            .space = entry.space,
                        };
                        next_len += 1;
                    }
                }
                const ov_lo = @max(cur_lo, ar.smallest);
                const ov_hi = @min(entry.last_pn, ar.largest);
                matched_total += ov_hi - ov_lo + 1;
                matched_hi = ov_hi;
                if (ov_hi == std.math.maxInt(u64)) {
                    cur_lo = entry.last_pn + 1;
                    break;
                }
                cur_lo = ov_hi + 1;
            }
            // Unacked right remainder after last overlapping ACK range.
            if (cur_lo <= entry.last_pn and now < entry.max_sent +| prune_age) {
                if (next_len < lost_history_capacity) {
                    next_buf[next_len] = .{
                        .first_pn = cur_lo,
                        .last_pn = entry.last_pn,
                        .min_sent = entry.min_sent,
                        .max_sent = entry.max_sent,
                        .episode_id = entry.episode_id,
                        .space = entry.space,
                    };
                    next_len += 1;
                }
            }

            if (matched_total > 0) {
                if (self.space_tag == 2) self.shared.packet_threshold_disabled = true;
                events.pushSpurious(
                    entry.episode_id,
                    entry.max_sent,
                    @intCast(@min(matched_total, std.math.maxInt(u32))),
                );
                const delay = now -| entry.min_sent;
                if (self.space_tag == 2) {
                    if (self.shared.min_pn_to_relax) |min_pn| {
                        if (matched_hi >= min_pn and delay > max_reordering_delay) {
                            max_reordering_delay = delay;
                        }
                    } else if (delay > max_reordering_delay) {
                        max_reordering_delay = delay;
                    }
                }
            }
        }

        @memcpy(self.shared.lost_history[0..next_len], next_buf[0..next_len]);
        self.shared.lost_history_len = @intCast(next_len);

        if (max_reordering_delay > 0 and self.shared.rtt.first) {
            const floored = max_reordering_delay +| granularity;
            if (floored > self.shared.reordering_delay_floor) {
                self.shared.reordering_delay_floor = floored;
            }
        }
        if (max_reordering_delay > current_delay) {
            if (self.shared.time_threshold_eighths < max_time_threshold_eighths) {
                const base = @max(self.shared.rtt.smoothed, self.shared.rtt.latest);
                const needed: u8 = if (base > 0) blk: {
                    const raw = (max_reordering_delay *| time_threshold_denominator +| base - 1) / base;
                    break :blk @intCast(@min(raw +| 1, max_time_threshold_eighths));
                } else max_time_threshold_eighths;
                self.shared.time_threshold_eighths = @max(
                    self.shared.time_threshold_eighths + 1,
                    needed,
                );
                self.shared.min_pn_to_relax = null;
            }
        }
    }

    /// §6.1 and A.10: the packets this space now calls lost, and the time the
    /// rest become lost if nothing else is acknowledged.
    fn detectLost(self: *Space, now: Duration, events: *Events, options: Options) void {
        self.loss_time = 0;
        const largest = self.largest_acked orelse return;

        const pto_cap = self.shared.rtt.ptoBase() +| options.max_ack_delay;
        const delay = if (self.adapt_reordering and self.space_tag == 2)
            @max(
                self.shared.rtt.lossDelayWith(self.shared.time_threshold_eighths),
                @min(self.shared.reordering_delay_floor, pto_cap),
            )
        else
            self.shared.rtt.lossDelay();
        // A.10: "Packets sent before this time are deemed lost."
        const lost_send_time = if (now > delay) now - delay else 0;
        const use_packet_threshold = !(self.adapt_reordering and self.space_tag == 2) or
            !self.shared.packet_threshold_disabled;

        var episode_start_idx: usize = self.shared.lost_history_len;
        const lost_before = events.lost_len;

        // Sent packets are in send order, so packet numbers increase. Once a
        // packet is past `largest`, every remaining packet is too: stop
        // scanning and keep the tail without touching it when nothing before
        // it was lost.
        const end = self.sent_head + self.sent_len;
        var index = self.sent_head;
        while (index < end) {
            const packet = self.sent[index];
            if (packet.packet_number > largest) break;
            const lost_by_time = packet.time_sent <= lost_send_time and now >= delay;
            const lost_by_packet = use_packet_threshold and
                largest >= packet.packet_number + packet_threshold;
            if (!lost_by_time and !lost_by_packet) break;
            index += 1;
            if (packet.ack_eliciting and packet.in_flight) {
                self.ack_eliciting_in_flight -= 1;
                if (self.adapt_reordering) {
                    self.shared.recordLost(
                        self.space_tag,
                        packet.packet_number,
                        packet.time_sent,
                        &episode_start_idx,
                    );
                }
            }
            self.noteLost(packet, events, options);
            events.pushLost(packet);
        }
        self.sent_head = index;

        var write = index;
        while (index < end) {
            const packet = self.sent[index];
            if (packet.packet_number > largest) {
                const remaining = end - index;
                if (write != index) {
                    @memmove(
                        self.sent[write .. write + remaining],
                        self.sent[index .. index + remaining],
                    );
                }
                write += remaining;
                index = end;
                break;
            }
            index += 1;
            // A.10: the time threshold, or three packets newer already acked.
            const lost_by_time = packet.time_sent <= lost_send_time and now >= delay;
            const lost_by_packet = use_packet_threshold and
                largest >= packet.packet_number + packet_threshold;
            if (lost_by_time or lost_by_packet) {
                if (packet.ack_eliciting and packet.in_flight) {
                    self.ack_eliciting_in_flight -= 1;
                    if (self.adapt_reordering) {
                        self.shared.recordLost(
                            self.space_tag,
                            packet.packet_number,
                            packet.time_sent,
                            &episode_start_idx,
                        );
                    }
                }
                self.noteLost(packet, events, options);
                events.pushLost(packet);
                continue;
            }
            if (write != index - 1) self.sent[write] = packet;
            write += 1;
            const candidate = packet.time_sent + delay;
            if (self.loss_time == 0 or candidate < self.loss_time) self.loss_time = candidate;
        }
        self.sent_len = write - self.sent_head;
        if (self.sent_len == 0) self.sent_head = 0;

        if (self.adapt_reordering and events.lost_len > lost_before) {
            self.shared.finalizeLostEpisode(episode_start_idx, events.largest_lost_sent_time);
        }
    }

    /// §7.6.2: persistent congestion needs two ack-eliciting packets declared
    /// lost, no acknowledged packet between them, a duration between their send
    /// times above the §7.6.1 threshold, and a prior RTT sample when they were
    /// sent.
    ///
    /// The run is tracked over packets lost in this one event, in packet number
    /// order, and it breaks when the packet numbers are not consecutive. That is
    /// stricter than the RFC: a packet that is still in flight between two lost
    /// ones is not an acknowledged packet, but treating it as a break can only
    /// miss a declaration, never invent one.
    fn noteLost(self: *Space, packet: SentPacket, events: *Events, options: Options) void {
        // RFC 9002 §7.6.2: non-in-flight packets (such as DPLPMTUD probes) are
        // not congestion-controlled and must never contribute to persistent
        // congestion.
        if (!packet.in_flight) return;
        if (!packet.ack_eliciting) {
            self.run_start = 0;
            self.run_last = 0;
            self.run_eliciting = 0;
            return;
        }
        const continues = self.run_last != 0 and packet.packet_number == self.run_last + 1;
        if (!continues) {
            self.run_start = packet.time_sent;
            self.run_eliciting = 0;
        }
        self.run_last = packet.packet_number;
        self.run_eliciting += 1;
        if (self.run_eliciting < 2) return;

        // §7.6.2: a prior RTT sample must have existed when the run was sent.
        const estimate = &self.shared.rtt;
        if (!estimate.first or self.run_start < estimate.first_sample_time) return;

        const period = persistentPeriod(estimate, options.max_ack_delay);
        if (packet.time_sent - self.run_start > period) events.persistent_congestion = true;
    }

    /// §6.4: when the keys for this space are discarded, its sent packets, its
    /// loss timer, and its claim on the next PTO go with them. The connection's
    /// RTT estimate does not: it belongs to the path (A.2).
    pub fn discard(self: *Space) void {
        self.sent_head = 0;
        self.sent_len = 0;
        self.ack_eliciting_in_flight = 0;
        self.largest_acked = null;
        self.loss_time = 0;
        self.last_ack_eliciting = 0;
        self.run_start = 0;
        self.run_last = 0;
        self.run_eliciting = 0;
        self.discarded = true;
    }

    /// The timer the caller should set after any event (§6.1.2 and §6.2.1, A.8).
    pub fn nextTimer(self: *Space, options: Options) Timer {
        // §6.4: the timers of a discarded space are reset, and nothing below
        // may re-arm one. Without this the anti-deadlock branch at the end
        // returns a probe at every call, forever.
        if (self.discarded) return .unarmed;
        if (self.loss_time != 0) return .{ .kind = .loss, .at = self.loss_time };

        // A.8: with nothing ack-eliciting in flight, and a peer whose address is
        // validated, there is nothing to time out.
        if (!self.ackElicitingInFlight() and options.peer_address_validated) {
            return .unarmed;
        }

        // §6.2.1: the period doubles with each timeout. The count is the
        // connection's, so a timeout in one space lengthens the next in every
        // other one.
        return .{ .kind = .probe, .at = self.last_ack_eliciting +| self.ptoDuration(0) };
    }

    /// §6.2.1: the PTO backoff duration for this space, adding `extra_delay`
    /// (`max_ack_delay` for the Application Data space once confirmed).
    pub fn ptoDuration(self: *const Space, extra_delay: Duration) Duration {
        const backoff: u64 = @as(u64, 1) << self.shared.pto_count;
        return (self.shared.rtt.ptoBase() +| extra_delay) *| backoff;
    }

    /// Whether this space currently has an ack-eliciting packet in flight.
    pub fn hasAckElicitingInFlight(self: *const Space) bool {
        return self.ackElicitingInFlight();
    }

    /// Handle the timer firing (§6.2, A.9). Either the time threshold declared
    /// packets lost, or this is a probe timeout.
    pub fn onTimeout(
        self: *Space,
        side: Side,
        now: Duration,
        options: Options,
        events: *Events,
    ) Error!Timeout {
        // A loss timeout can declare every packet in the table lost at once.
        if (!events.fits(self.sent_len)) return error.NoSpace;

        events.clear();

        if (self.loss_time != 0) {
            self.detectLost(now, events, options);
            return .loss;
        }

        // A.9: a client with nothing in flight arms a probe anyway, to unblock a
        // server that may be waiting on its address validation.
        const anti_deadlock = !self.ackElicitingInFlight() and !options.peer_address_validated;

        // §6.2.4: two ack-eliciting packets are allowed, and a client that has
        // not confirmed the handshake sends two to survive one more loss.
        const probes: u8 = if (anti_deadlock)
            1
        else if (side == .client and !options.handshake_confirmed)
            2
        else
            1;

        self.shared.pto_count +|= 1;
        return .{ .kind = .probe, .probes = probes };
    }

    fn ackElicitingInFlight(self: *const Space) bool {
        return self.ack_eliciting_in_flight > 0;
    }

    /// Whether one more packet fits. Asking first is what lets a writer refuse
    /// a full table before it seals anything, so the caller's output buffer and
    /// the packet number counter are untouched on the way out.
    pub fn hasRoom(self: *const Space) bool {
        assert(self.sentValid());
        return self.sent_len < self.sent.len;
    }

    /// Remove every in-flight packet whose `sent_bytes > max_bytes` (up to
    /// `out.len`), writing the removed entries into `out` and updating
    /// `ack_eliciting_in_flight` and `last_ack_eliciting`. Used when a path
    /// MTU shrink (`EMSGSIZE`) requires immediate re-segmentation of oversized
    /// packets without counting them as congestion loss.
    pub fn popOversized(self: *Space, max_bytes: u32, out: []SentPacket) []const SentPacket {
        assert(self.sentValid());
        if (self.sent_len == 0 or out.len == 0) return out[0..0];

        var removed: usize = 0;
        var write_idx: usize = self.sent_head;
        var last_ae: Duration = 0;
        const end = self.sent_head + self.sent_len;

        for (self.sent[self.sent_head..end]) |pkt| {
            if (pkt.sent_bytes > max_bytes and removed < out.len) {
                out[removed] = pkt;
                removed += 1;
                if (pkt.ack_eliciting and pkt.in_flight) {
                    self.ack_eliciting_in_flight -= 1;
                }
            } else {
                self.sent[write_idx] = pkt;
                write_idx += 1;
                if (pkt.ack_eliciting and pkt.in_flight) {
                    last_ae = pkt.time_sent;
                }
            }
        }

        self.sent_len = write_idx - self.sent_head;
        self.last_ack_eliciting = last_ae;
        if (self.sent_len == 0) {
            self.sent_head = 0;
            self.loss_time = 0;
        }
        return out[0..removed];
    }
};

const AckRange = struct {
    smallest: u64,
    largest: u64,
};

/// Decoded ACK frame ranges (descending) for O(log R) membership checks across
/// every in-flight packet without re-parsing `ack.bytes` per packet. Ranges
/// beyond `cap` are capped to bound per-ACK work at O(cap + sent * log(cap))
/// and prevent O(sent * ranges) CPU amplification on adversarial ACK frames.
const AckRanges = struct {
    const cap = 256;
    items: [cap]AckRange,
    len: u16,

    fn decode(ack: *const frame.Ack) AckRanges {
        var out: AckRanges = .{
            .items = undefined,
            .len = 1,
        };
        var smallest = ack.largest - ack.first_range;
        out.items[0] = .{ .smallest = smallest, .largest = ack.largest };

        var iter = ack.ranges();
        while (iter.next() catch null) |range| {
            if (smallest < range.gap + 2) break;
            const range_largest = smallest - range.gap - 2;
            const range_smallest = range_largest - range.length;
            if (out.len == cap) break;
            out.items[out.len] = .{ .smallest = range_smallest, .largest = range_largest };
            out.len += 1;
            smallest = range_smallest;
        }
        return out;
    }

    fn contains(self: *const AckRanges, pn: u64) bool {
        if (pn > self.items[0].largest) return false;
        if (pn >= self.items[0].smallest) return true;
        if (self.len == 1) return false;
        if (pn < self.items[self.len - 1].smallest) return false;
        // Binary search descending disjoint ranges.
        var lo: usize = 1;
        var hi: usize = self.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const r = self.items[mid];
            if (pn > r.largest) {
                hi = mid;
            } else if (pn < r.smallest) {
                lo = mid + 1;
            } else {
                return true;
            }
        }
        return false;
    }
};

fn expectNumbers(records: []const SentPacket, expected: []const u64) !void {
    try testing.expectEqual(expected.len, records.len);
    for (records, expected) |record, number| try testing.expectEqual(number, record.packet_number);
}

const Harness = struct {
    conn: Recovery = Recovery.init(),
    sent: [64]SentPacket = undefined,

    fn space(self: *Harness) Space {
        return self.conn.space(&self.sent);
    }
};

test "RFC 9002 §5.3, one sample initializes the estimator and ignores the delay" {
    var rtt: Rtt = Rtt.init();
    try testing.expectEqual(initial_rtt, rtt.smoothed);
    try testing.expectEqual(initial_rtt / 2, rtt.variance);

    // A first sample of 80ms with a reported delay of 20ms: the delay plays no
    // part in the reset.
    rtt.onSample(0, ms(80), ms(20), .{ .max_ack_delay = ms(25), .handshake_confirmed = true });
    try testing.expectEqual(ms(80), rtt.smoothed);
    try testing.expectEqual(ms(40), rtt.variance);
    try testing.expectEqual(ms(80), rtt.min_rtt);
    try testing.expectEqual(ms(80), rtt.latest);
}

test "RFC 9002 Appendix A.7, three samples move the average and the variance" {
    var rtt: Rtt = Rtt.init();

    // First sample 80ms: smoothed 80, variance 40, min 80.
    rtt.onSample(0, ms(80), 0, .{});
    // Second sample 96ms, no delay: variance = (3*40 + |80-96|)/4 = 34,
    // smoothed = (7*80 + 96)/8 = 82.
    rtt.onSample(0, ms(96), 0, .{});
    try testing.expectEqual(ms(34), rtt.variance);
    try testing.expectEqual(ms(82), rtt.smoothed);
    try testing.expectEqual(ms(80), rtt.min_rtt);
    // Third sample 64ms: variance = (3*34 + |82-64|)/4 = 30,
    // smoothed = (7*82 + 64)/8 = 79.75.
    rtt.onSample(0, ms(64), 0, .{});
    try testing.expectEqual(ms(30), rtt.variance);
    try testing.expectEqual(ms(79) + 750_000, rtt.smoothed);
    try testing.expectEqual(ms(64), rtt.min_rtt);
}

test "RFC 9002 §5.3, a delay is subtracted only when it is plausible" {
    var rtt: Rtt = Rtt.init();
    rtt.onSample(0, ms(80), 0, .{});

    // 100ms with a 10ms delay, handshake confirmed and max_ack_delay 25ms: the
    // delay is subtracted from an adjusted sample of 90ms. Variance becomes
    // (3*40 + |80-90|)/4 = 32.5ms, smoothed (7*80 + 90)/8 = 81.25ms.
    rtt.onSample(0, ms(100), ms(10), .{ .max_ack_delay = ms(25), .handshake_confirmed = true });
    try testing.expectEqual(ms(32) + 500_000, rtt.variance);
    try testing.expectEqual(ms(81) + 250_000, rtt.smoothed);

    // A delay that would take the sample below min_rtt is not subtracted:
    // 60ms with a 50ms delay stays 60ms.
    var second: Rtt = Rtt.init();
    second.onSample(0, ms(80), 0, .{});
    second.onSample(0, ms(60), ms(50), .{ .max_ack_delay = ms(25), .handshake_confirmed = true });
    try testing.expectEqual(ms(60), second.min_rtt);
    try testing.expectEqual((7 * ms(80) + ms(60)) / 8, second.smoothed);

    // Before the handshake is confirmed, max_ack_delay does not clamp the
    // delay, so a 200ms delay on a 300ms sample is subtracted in full.
    var unconfirmed: Rtt = Rtt.init();
    unconfirmed.onSample(0, ms(80), 0, .{});
    unconfirmed.onSample(0, ms(300), ms(200), .{ .max_ack_delay = ms(25) });
    try testing.expectEqual((7 * ms(80) + ms(100)) / 8, unconfirmed.smoothed);
}

test "RFC 9002 §6.1.2, the loss delay is 9/8 of the larger RTT and never rounds down" {
    var rtt: Rtt = Rtt.init();
    rtt.onSample(0, ms(80), 0, .{});
    // smoothed 80, latest 80, so 9/8 of 80 is 90.
    try testing.expectEqual(ms(90), rtt.lossDelay());

    rtt.onSample(0, ms(96), 0, .{});
    // max(82, 96) = 96, 9/8 of it is 108.
    try testing.expectEqual(ms(108), rtt.lossDelay());

    // A 1ns RTT scales to 1.125ns, which rounds up to 2, but the threshold
    // never goes below the 1ms timer granularity (§6.1.2).
    var tiny: Rtt = Rtt.init();
    tiny.onSample(0, 1, 0, .{});
    try testing.expectEqual(granularity, tiny.lossDelay());

    // 1_000_003ns scales to 1_125_003.375ns. Truncating gives 1_125_003, which
    // would let a loss timer fire early; rounding up gives 1_125_004.
    var awkward: Rtt = Rtt.init();
    awkward.onSample(0, 1_000_003, 0, .{});
    try testing.expectEqual(@as(Duration, 1_125_004), awkward.lossDelay());
}

test "RFC 9002 §6.1.1, the packet threshold declares three older packets lost" {
    var h: Harness = .{};
    var sp = h.space();

    var i: u64 = 0;
    while (i < 6) : (i += 1) try sp.onPacketSent(i, ms(10), true, true, 1200);

    // Acknowledge nothing but packet 5, one RTT later.
    const ack: frame.Ack = .{
        .largest = 5,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    var events_acked: [64]SentPacket = undefined;
    var events_lost: [64]SentPacket = undefined;
    var events: Events = .init(&events_acked, &events_lost);
    try sp.onAckReceived(&ack, ms(20), .{}, &events);

    try expectNumbers(events.ackedPackets(), &.{5});
    // 5 >= 0+3, 5 >= 1+3, 5 >= 2+3; but 5 < 3+3 and 5 < 4+3.
    try expectNumbers(events.lostPackets(), &.{ 0, 1, 2 });
    // §7.1: the lost bytes are what a congestion controller reacts to.
    try testing.expectEqual(@as(u32, 3 * 1200), events.lost_bytes);
    try testing.expectEqual(@as(u32, 1200), events.acked_bytes);
    try testing.expectEqual(@as(usize, 2), sp.sent_len);
    // §6.1.2: the rest become lost a loss delay after they were sent, and the
    // timer carries the earliest of them.
    try testing.expectEqual(ms(10) + h.conn.rtt.lossDelay(), sp.loss_time);
}

test "RFC 9002 §6.1, an acknowledgment covering a full table reports every packet" {
    // The report is the caller's resend queue input: a packet that is acked but
    // left out of it stays in the queue forever. So a report as large as the
    // table must fill exactly, and a smaller one must be refused rather than
    // truncate.
    var h: Harness = .{};
    var sp = h.space();
    try testing.expect(sp.sentValid());

    var number: u64 = 0;
    while (number < h.sent.len) : (number += 1) {
        try sp.onPacketSent(number, ms(10), true, true, 1200);
    }
    try testing.expectEqual(h.sent.len, sp.inFlight().len);

    const last: u64 = @intCast(h.sent.len - 1);
    const all: frame.Ack = .{
        .largest = last,
        .delay = 0,
        .first_range = last,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };

    // One record short of the table: refused before anything moves.
    var short_acked: [63]SentPacket = undefined;
    var short_lost: [64]SentPacket = undefined;
    var short: Events = .init(&short_acked, &short_lost);
    try testing.expectError(error.NoSpace, sp.onAckReceived(&all, ms(20), .{}, &short));
    try testing.expectEqual(h.sent.len, sp.inFlight().len);

    var events_acked: [64]SentPacket = undefined;
    var events_lost: [64]SentPacket = undefined;
    var events: Events = .init(&events_acked, &events_lost);
    try sp.onAckReceived(&all, ms(20), .{}, &events);

    try testing.expectEqual(h.sent.len, events.ackedPackets().len);
    try testing.expectEqual(@as(usize, 0), events.lostPackets().len);
    try testing.expectEqual(@as(usize, 0), sp.inFlight().len);
    try testing.expect(sp.sentValid());
}

test "RFC 9002 §6.1.2, a gap is lost only by time" {
    var h: Harness = .{};
    var sp = h.space();
    try sp.onPacketSent(0, 0, true, true, 1200);
    try sp.onPacketSent(1, 0, true, true, 1200);

    const only_one: frame.Ack = .{
        .largest = 1,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };

    // Acknowledged 100ms after it was sent: the first sample sets smoothed to
    // 100ms and the variance to 50ms, so the loss delay is 9/8 of 100ms.
    var events_acked: [64]SentPacket = undefined;
    var events_lost: [64]SentPacket = undefined;
    var events: Events = .init(&events_acked, &events_lost);
    try sp.onAckReceived(&only_one, ms(100), .{}, &events);
    try expectNumbers(events.ackedPackets(), &.{1});
    // One packet newer is acked, but the packet threshold needs three, and too
    // little time has passed for the time threshold.
    try testing.expectEqual(@as(usize, 0), events.lost_len);
    try testing.expectEqual(ms(112) + 500_000, sp.loss_time);

    // The timer carries that time, and firing it declares the gap lost.
    const timer = sp.nextTimer(.{});
    try testing.expectEqual(TimerKind.loss, timer.kind);
    try testing.expectEqual(sp.loss_time, timer.at);

    var timeout_events_acked: [64]SentPacket = undefined;
    var timeout_events_lost: [64]SentPacket = undefined;
    var timeout_events: Events = .init(&timeout_events_acked, &timeout_events_lost);
    const fired = try sp.onTimeout(.client, timer.at, .{}, &timeout_events);
    try testing.expectEqual(TimeoutKind.loss, fired.kind);
    try expectNumbers(timeout_events.lostPackets(), &.{0});
    try testing.expectEqual(@as(usize, 0), sp.sent_len);
    try testing.expectEqual(TimerKind.none, sp.nextTimer(.{}).kind);
}

test "RFC 9002 §6.1, a reordered ACK supersedes nothing and samples nothing" {
    var h: Harness = .{};
    var sp = h.space();
    try sp.onPacketSent(0, ms(10), true, true, 1200);
    try sp.onPacketSent(1, ms(10), true, true, 1200);
    try sp.onPacketSent(2, ms(10), true, true, 1200);

    const ack2: frame.Ack = .{
        .largest = 2,
        .delay = 0,
        .first_range = 2,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    var events_acked: [64]SentPacket = undefined;
    var events_lost: [64]SentPacket = undefined;
    var events: Events = .init(&events_acked, &events_lost);
    try sp.onAckReceived(&ack2, ms(200), .{}, &events);
    try expectNumbers(events.ackedPackets(), &.{ 0, 1, 2 });
    try testing.expectEqual(@as(u64, 2), sp.largest_acked.?);
    try testing.expectEqual(ms(190), h.conn.rtt.latest);

    // An ACK that arrives later and acknowledges less is not new information:
    // it must not move largest_acked and must not produce an RTT sample.
    const late: frame.Ack = .{
        .largest = 1,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    var late_events_acked: [64]SentPacket = undefined;
    var late_events_lost: [64]SentPacket = undefined;
    var late_events: Events = .init(&late_events_acked, &late_events_lost);
    try sp.onAckReceived(&late, ms(500), .{}, &late_events);
    try testing.expectEqual(@as(usize, 0), late_events.acked_len);
    try testing.expectEqual(@as(u64, 2), sp.largest_acked.?);
    try testing.expectEqual(ms(190), h.conn.rtt.latest);
}

test "RFC 9002 §6.2.1, the PTO period, its backoff, and its reset" {
    var h: Harness = .{};
    var sp = h.space();
    h.conn.rtt.onSample(0, ms(80), 0, .{}); // smoothed 80, variance 40
    try sp.onPacketSent(0, ms(10), true, true, 1200);

    // 80 + max(4*40, 1) = 240ms after the packet was sent.
    var timer = sp.nextTimer(.{});
    try testing.expectEqual(TimerKind.probe, timer.kind);
    try testing.expectEqual(ms(10) + ms(240), timer.at);

    // A timeout doubles it.
    var events_acked: [64]SentPacket = undefined;
    var events_lost: [64]SentPacket = undefined;
    var events: Events = .init(&events_acked, &events_lost);
    const probe = try sp.onTimeout(.client, timer.at, .{}, &events);
    try testing.expectEqual(TimeoutKind.probe, probe.kind);
    try testing.expectEqual(@as(u8, 2), probe.probes);
    timer = sp.nextTimer(.{});
    try testing.expectEqual(ms(10) + ms(480), timer.at);

    // An acknowledgment resets the backoff, and with everything acknowledged
    // there is no timer at all.
    const ack: frame.Ack = .{
        .largest = 0,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack, ms(300), .{}, &events);
    try testing.expectEqual(@as(u5, 0), h.conn.pto_count);
    try testing.expectEqual(TimerKind.none, sp.nextTimer(.{}).kind);
}

test "RFC 9002 Appendix A.2 and A.8, two spaces share one estimator and one backoff" {
    var h: Harness = .{};
    var sent_initial: [8]SentPacket = undefined;
    var sent_handshake: [8]SentPacket = undefined;
    var initial = h.conn.space(&sent_initial);
    var handshake = h.conn.space(&sent_handshake);

    try initial.onPacketSent(0, ms(10), true, true, 1200);
    try handshake.onPacketSent(0, ms(20), true, true, 1200);

    // A sample from one space is the connection's sample.
    const ack: frame.Ack = .{
        .largest = 0,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    var events_acked: [64]SentPacket = undefined;
    var events_lost: [64]SentPacket = undefined;
    var events: Events = .init(&events_acked, &events_lost);
    try initial.onAckReceived(&ack, ms(110), .{}, &events);
    try testing.expectEqual(ms(100), h.conn.rtt.latest);
    try testing.expectEqual(ms(100), handshake.rtt().latest);

    // A PTO in the handshake space doubles the period in the initial space too,
    // because the backoff is the connection's.
    try handshake.onPacketSent(1, ms(120), true, true, 1200);
    _ = try handshake.onTimeout(.server, ms(400), .{}, &events);
    try testing.expectEqual(@as(u5, 1), h.conn.pto_count);

    try initial.onPacketSent(1, ms(500), true, true, 1200);
    const timer = initial.nextTimer(.{});
    try testing.expectEqual(ms(500) + 2 * h.conn.rtt.ptoBase(), timer.at);
}

test "RFC 9002 §6.2.1, a client keeps its backoff while it doubts the address" {
    var h: Harness = .{};
    var sp = h.space();
    try sp.onPacketSent(0, 0, true, true, 1200);

    var events_acked: [64]SentPacket = undefined;
    var events_lost: [64]SentPacket = undefined;
    var events: Events = .init(&events_acked, &events_lost);
    _ = try sp.onTimeout(.client, ms(1000), .{}, &events);
    try testing.expectEqual(@as(u5, 1), h.conn.pto_count);

    // An ACK that cannot be honoured does not reset the backoff for a client
    // that has not seen the server validate its address.
    const ack: frame.Ack = .{
        .largest = 0,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack, ms(2000), .{ .peer_address_validated = false }, &events);
    try testing.expectEqual(@as(u5, 1), h.conn.pto_count);
}

test "RFC 9002 §6.4, a discarded space arms no timer even for a client that doubts the address" {
    var h: Harness = .{};
    var sp = h.space();

    // §6.2.2.1: with nothing in flight and an address it has not seen
    // validated, a client arms a probe it will never otherwise cancel.
    const unvalidated: Options = .{ .peer_address_validated = false };
    try testing.expectEqual(TimerKind.probe, sp.nextTimer(unvalidated).kind);

    // §6.4: the keys went, and the probe with them.
    sp.discard();
    try testing.expectEqual(TimerKind.none, sp.nextTimer(unvalidated).kind);
    // The path's estimate is not the space's to lose (A.2).
    try testing.expectEqual(initial_rtt, h.conn.rtt.smoothed);
}

test "RFC 9002 §6.2.2.1, a client with nothing in flight still arms a probe" {
    var h: Harness = .{};
    var sp = h.space();

    const timer = sp.nextTimer(.{ .peer_address_validated = false });
    try testing.expectEqual(TimerKind.probe, timer.kind);
    // §6.2.1 with no sample yet: smoothed 333ms and variance 166.5ms, so the
    // period is 333 + 4*166.5 = 999ms, and nothing was sent, so it starts now.
    try testing.expectEqual(h.conn.rtt.ptoBase(), timer.at);
    try testing.expectEqual(ms(999), timer.at);

    var events_acked: [64]SentPacket = undefined;
    var events_lost: [64]SentPacket = undefined;
    var events: Events = .init(&events_acked, &events_lost);
    const probe = try sp.onTimeout(.client, timer.at, .{ .peer_address_validated = false }, &events);
    try testing.expectEqual(TimeoutKind.probe, probe.kind);
    // One anti-deadlock packet, not the two of a real PTO.
    try testing.expectEqual(@as(u8, 1), probe.probes);

    // A server never arms it: it has nothing to unblock.
    var server_harness: Harness = .{};
    var server_space = server_harness.space();
    try testing.expectEqual(
        TimerKind.none,
        server_space.nextTimer(.{ .peer_address_validated = true }).kind,
    );
}

test "a fixed event sequence produces exactly one loss set" {
    // The sequence: six packets, then an ACK for 5 alone one RTT later, then an
    // ACK for 3 and 4 (a reordered pair), then silence.
    var h: Harness = .{};
    var sp = h.space();
    var i: u64 = 0;
    while (i < 6) : (i += 1) try sp.onPacketSent(i, ms(10), true, true, 1000 + @as(u32, @intCast(i)));

    const ack5: frame.Ack = .{
        .largest = 5,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    var events_acked: [64]SentPacket = undefined;
    var events_lost: [64]SentPacket = undefined;
    var events: Events = .init(&events_acked, &events_lost);
    try sp.onAckReceived(&ack5, ms(110), .{}, &events);
    try expectNumbers(events.ackedPackets(), &.{5});
    try expectNumbers(events.lostPackets(), &.{ 0, 1, 2 });
    try testing.expectEqual(@as(u32, 1000 + 1001 + 1002), events.lost_bytes);

    // A reordered ACK for 3 and 4 arrives: one range covering both.
    const ack34: frame.Ack = .{
        .largest = 4,
        .delay = 0,
        .first_range = 1,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    var second_acked: [64]SentPacket = undefined;
    var second_lost: [64]SentPacket = undefined;
    var second: Events = .init(&second_acked, &second_lost);
    try sp.onAckReceived(&ack34, ms(150), .{}, &second);
    try expectNumbers(second.ackedPackets(), &.{ 3, 4 });
    try testing.expectEqual(@as(usize, 0), second.lost_len);
    try testing.expectEqual(@as(usize, 0), sp.sent_len);

    // Nothing is left to lose.
    try testing.expectEqual(TimerKind.none, sp.nextTimer(.{}).kind);
}

test "the sent table is the caller's, and a full one is an error" {
    var h: Harness = .{};
    var small: [2]SentPacket = undefined;
    var sp = h.conn.space(&small);

    try sp.onPacketSent(0, 0, true, true, 1200);
    try sp.onPacketSent(1, 0, true, true, 1200);
    // The third is refused. A silently forgotten packet would be a packet whose
    // frames are never retransmitted, with no signal to the caller.
    try testing.expectError(error.NoSpace, sp.onPacketSent(2, 0, true, true, 1200));
    try testing.expectEqual(@as(usize, 2), sp.sent_len);
}

test "RFC 9000 §19.3.1, an ACK is read through its ranges" {
    // Two ranges: 10, and 5 through 6.
    var scratch: [8]u8 = undefined;
    var writer: Writer = .init(&scratch);
    // gap 2 (7..9 unacknowledged, three numbers encoded as two) and length 1.
    try varint.write(&writer, 2);
    try varint.write(&writer, 1);

    const ack: frame.Ack = .{
        .largest = 10,
        .delay = 0,
        .first_range = 0,
        .range_count = 1,
        .bytes = writer.written(),
        .ecn = null,
    };

    const parsed: AckRanges = .decode(&ack);
    try testing.expect(parsed.contains(10));
    try testing.expect(!parsed.contains(9));
    try testing.expect(!parsed.contains(8));
    try testing.expect(!parsed.contains(7));
    try testing.expect(parsed.contains(6));
    try testing.expect(parsed.contains(5));
    try testing.expect(!parsed.contains(4));
    try testing.expect(!parsed.contains(11));
}

test "RFC 9002 §7.6.1, the persistent congestion duration always includes max_ack_delay" {
    var rtt: Rtt = Rtt.init();
    rtt.smoothed = ms(1);
    rtt.variance = 0;
    // 1ms + max(0, 1ms granularity) + 1ms, times the threshold of 3.
    try testing.expectEqual(ms(9), persistentPeriod(&rtt, ms(1)));
    // With no delay it is the PTO base without the space's own max_ack_delay
    // exemption: 2ms * 3.
    try testing.expectEqual(ms(6), persistentPeriod(&rtt, 0));
}

test "RFC 9002 §7.6.3, the worked example declares persistent congestion" {
    var h: Harness = .{};
    var sp = h.space();

    // The example assumes smoothed_rtt + max(4*rttvar, kGranularity) +
    // max_ack_delay = 2ms. Pin that: smoothed 1ms, no variance, and the 1ms
    // granularity fills the rest.
    h.conn.rtt.smoothed = ms(1);
    h.conn.rtt.variance = 0;
    h.conn.rtt.latest = ms(1);
    h.conn.rtt.first = true;
    h.conn.rtt.first_sample_time = 0;

    // Packets #1 through #9 at the table's send times.
    const times = [_]u64{ 0, 1, 2, 3, 4, 5, 6, 8, 12 };
    for (times, 0..) |time, i| try sp.onPacketSent(i, ms(time), true, true, 1200);

    // t=1.2: #1 is acknowledged.
    const ack1: frame.Ack = .{
        .largest = 0,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    var events_acked: [64]SentPacket = undefined;
    var events_lost: [64]SentPacket = undefined;
    var events: Events = .init(&events_acked, &events_lost);
    try sp.onAckReceived(&ack1, ms(1) + 200_000, .{}, &events);
    try testing.expect(!events.persistent_congestion);

    // t=12.2: #9 is acknowledged, and #2 through #8 are declared lost.
    const ack9: frame.Ack = .{
        .largest = 8,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack9, ms(12) + 200_000, .{}, &events);
    try expectNumbers(events.ackedPackets(), &.{8});
    try expectNumbers(events.lostPackets(), &.{ 1, 2, 3, 4, 5, 6, 7 });
    // The period is 8 - 1 = 7ms, and the §7.6.1 duration is 6ms at most.
    try testing.expect(events.persistent_congestion);
}

test "RFC 9002 §7.6.2, a run that is too quick is not persistent congestion" {
    var h: Harness = .{};
    var sp = h.space();
    h.conn.rtt.smoothed = ms(1);
    h.conn.rtt.variance = 0;
    h.conn.rtt.latest = ms(1);
    h.conn.rtt.first = true;
    h.conn.rtt.first_sample_time = 0;

    // Four packets a millisecond apart. The acknowledgment arrives one
    // millisecond after the newest was sent, so the estimator is a fixed point
    // at 1ms, the loss delay is 1.125ms, and the ack at 4ms declares the first
    // three lost by time. Their span is 2ms; the duration is
    // (1 + 1 + 0) * 3 = 6ms.
    var i: u64 = 0;
    while (i < 4) : (i += 1) try sp.onPacketSent(i, ms(i), true, true, 1200);

    const ack: frame.Ack = .{
        .largest = 3,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    var events_acked: [64]SentPacket = undefined;
    var events_lost: [64]SentPacket = undefined;
    var events: Events = .init(&events_acked, &events_lost);
    try sp.onAckReceived(&ack, ms(4), .{}, &events);
    try expectNumbers(events.lostPackets(), &.{ 0, 1, 2 });
    try testing.expect(!events.persistent_congestion);
}

// RFC 9002 §5.1 — when a standalone (untracked) ACK was sent after a tracked
// ack-eliciting packet and the peer acknowledges both in one ACK frame, the
// newly acknowledged ack-eliciting packet still seeds the RTT estimate.
test "RFC 9002 §5.1, RTT sample succeeds when largest acknowledged is an untracked packet" {
    var h: Harness = .{};
    var sp = h.space();
    try sp.onPacketSent(1, ms(100), true, true, 1200);
    // Packet 2 was a standalone ACK (untracked); peer ACKs 1..2 with largest=2.
    const ack: frame.Ack = .{
        .largest = 2,
        .delay = 0,
        .first_range = 1,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    var events_acked: [8]SentPacket = undefined;
    var events_lost: [8]SentPacket = undefined;
    var events: Events = .init(&events_acked, &events_lost);
    try sp.onAckReceived(&ack, ms(104), .{}, &events);
    try testing.expect(h.conn.rtt.first);
    try testing.expectEqual(ms(4), h.conn.rtt.smoothed);
}

test "RFC 9002 §6.1, sliding-window prefix strip compacts on capacity and keeps ack-eliciting count exact" {
    var conn: Recovery = .init();
    var sent_buf: [8]SentPacket = undefined;
    var sp = conn.space(&sent_buf);
    var acked_buf: [8]SentPacket = undefined;
    var lost_buf: [8]SentPacket = undefined;
    var events: Events = .init(&acked_buf, &lost_buf);

    // Send 6 packets (one non-ack-eliciting) and acknowledge the first 4 in
    // order: `sent_head` advances without copying the tail.
    for (0..6) |i| {
        try sp.onPacketSent(i, ms(i + 1), i != 2, true, 1200);
    }
    try testing.expectEqual(@as(usize, 5), sp.ack_eliciting_in_flight);

    const ack0: frame.Ack = .{
        .largest = 3,
        .delay = 0,
        .first_range = 3,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack0, ms(10), .{}, &events);
    try testing.expectEqual(@as(usize, 4), sp.sent_head);
    try testing.expectEqual(@as(usize, 2), sp.sent_len);
    try testing.expectEqual(@as(usize, 2), sp.ack_eliciting_in_flight);
    try testing.expectEqual(@as(u64, 4), sp.inFlight()[0].packet_number);
    try testing.expectEqual(@as(u64, 5), sp.inFlight()[1].packet_number);

    // Sending 6 more packets fills the 8-slot slice and triggers one compaction
    // back to index 0 while preserving every in-flight packet in order.
    for (6..12) |i| {
        try sp.onPacketSent(i, ms(i + 10), true, true, 1200);
    }
    try testing.expectEqual(@as(usize, 0), sp.sent_head);
    try testing.expectEqual(@as(usize, 8), sp.sent_len);
    try testing.expectEqual(@as(usize, 8), sp.ack_eliciting_in_flight);
    for (0..8) |i| {
        try testing.expectEqual(@as(u64, i + 4), sp.inFlight()[i].packet_number);
    }

    // Acknowledge a higher packet to trigger packet-threshold loss on earlier
    // entries; both acked and lost packets must decrement the count cleanly.
    const ack_hi: frame.Ack = .{
        .largest = 11,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack_hi, ms(30), .{}, &events);
    try testing.expectEqual(@as(usize, 1), events.ackedPackets().len);
    try testing.expectEqual(@as(usize, 6), events.lostPackets().len);
    try testing.expectEqual(@as(usize, 1), sp.sent_len);
    try testing.expectEqual(@as(usize, 1), sp.ack_eliciting_in_flight);
    try testing.expect(sp.hasAckElicitingInFlight());

    sp.discard();
    try testing.expectEqual(@as(usize, 0), sp.sent_head);
    try testing.expectEqual(@as(usize, 0), sp.sent_len);
    try testing.expect(!sp.hasAckElicitingInFlight());
}

test "RFC 9002 §6.1.1, spurious loss disables packet threshold and relaxes time threshold" {
    var h: Harness = .{};
    var sp = h.space();
    sp.adapt_reordering = true;
    sp.space_tag = 2;
    h.conn.rtt.onSample(0, ms(20), 0, .{});

    var i: u64 = 0;
    while (i < 5) : (i += 1) try sp.onPacketSent(i, ms(10), true, true, 1200);

    var events_acked: [64]SentPacket = undefined;
    var events_lost: [64]SentPacket = undefined;
    var events: Events = .init(&events_acked, &events_lost);

    // Packet 4 arrives first (reordered), declaring 0 and 1 lost by packet threshold.
    const ack_hi: frame.Ack = .{
        .largest = 4,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack_hi, ms(30), .{}, &events);
    try expectNumbers(events.lostPackets(), &.{ 0, 1 });
    try testing.expect(!h.conn.packet_threshold_disabled);

    // A delayed ACK covers 0..4 (no new in-flight acked beyond 2,3; 0 and 1 are spurious).
    const ack_all: frame.Ack = .{
        .largest = 4,
        .delay = 0,
        .first_range = 4,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack_all, ms(36), .{}, &events);
    try testing.expectEqual(@as(u32, 2), events.spuriousLossCount());
    try testing.expect(h.conn.packet_threshold_disabled);
    // 26 ms reordering delay exceeded 9/8 * 20 ms = 22.5 ms -> time threshold relaxed.
    try testing.expect(h.conn.time_threshold_eighths > time_threshold_numerator);

    // Subsequent reordering past kPacketThreshold no longer declares immediate packet loss.
    var j: u64 = 5;
    while (j < 10) : (j += 1) try sp.onPacketSent(j, ms(40), true, true, 1200);
    const ack_9: frame.Ack = .{
        .largest = 9,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack_9, ms(55), .{}, &events);
    try testing.expectEqual(@as(usize, 0), events.lostPackets().len);
    try testing.expect(sp.loss_time > ms(55));

    // Observed reordering delay floor keeps lossDelay above the normal path
    // delay even if a short-RTT reordered sample dips `smoothed`/`latest`,
    // while re-capping against current `ptoBase()` so a stale floor from an
    // earlier RTT spike never pushes `loss_time` past PTO.
    try testing.expect(h.conn.reordering_delay_floor >= ms(26));
    h.conn.rtt.smoothed = ms(5);
    h.conn.rtt.variance = ms(10); // ptoBase = 45 ms >= 26 ms
    h.conn.rtt.latest = ms(1);
    const ack_9_dup: frame.Ack = .{
        .largest = 9,
        .delay = 0,
        .first_range = 1, // acks 8..9, leaving 5..7 unacked at age 20 ms (< 26 ms floor)
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack_9_dup, ms(60), .{}, &events);
    try testing.expectEqual(@as(usize, 0), events.lostPackets().len);

    // If a large floor (200 ms) was latched earlier and RTT later settles to
    // 20 ms (ptoBase = 24 ms), detectLost caps loss_time at sent + ptoBase().
    h.conn.reordering_delay_floor = ms(200);
    h.conn.rtt.smoothed = ms(20);
    h.conn.rtt.variance = ms(1);
    h.conn.rtt.latest = ms(20);
    try sp.onPacketSent(10, ms(100), true, true, 1200);
    try sp.onPacketSent(11, ms(100), true, true, 1200);
    const ack_11: frame.Ack = .{
        .largest = 11,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack_11, ms(110), .{}, &events);
    try testing.expect(sp.loss_time <= ms(100) + h.conn.rtt.ptoBase());
}

test "Recovery: >128-packet false-loss wave coalesces into one LostRange and splits on partial ACK" {
    var conn = Recovery.init();
    var sent_buf: [256]SentPacket = undefined;
    var sp = conn.space(&sent_buf);
    sp.adapt_reordering = true;
    sp.space_tag = 2;
    conn.rtt.onSample(0, ms(20), 0, .{});

    // Send 201 packets (0..200) before any spurious loss has armed the floor.
    for (0..201) |i| try sp.onPacketSent(i, ms(10), true, true, 1200);

    var acked_buf: [256]SentPacket = undefined;
    var lost_buf: [256]SentPacket = undefined;
    var events: Events = .init(&acked_buf, &lost_buf);

    // Packet 200 arrives first (reordered), declaring a 198-packet (>128) false-loss wave.
    const ack_hi: frame.Ack = .{
        .largest = 200,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack_hi, ms(30), .{}, &events);
    try testing.expectEqual(@as(usize, 198), events.lostPackets().len);
    conn.tagLostEpisode(7);
    try testing.expectEqual(@as(u16, 1), conn.lost_history_len);

    // Partial late ACK missing pn 100 (first_range=99 -> 101..200; gap=0, len=99 (0x40, 0x63) -> 0..99).
    const split_bytes = [_]u8{ 0, 0x40, 99 };
    const ack_missing_100: frame.Ack = .{
        .largest = 200,
        .delay = 0,
        .first_range = 99,
        .range_count = 1,
        .bytes = &split_bytes,
        .ecn = null,
    };
    try sp.onAckReceived(&ack_missing_100, ms(36), .{}, &events);
    try testing.expectEqual(@as(u32, 197), events.spuriousLossCount());
    try testing.expectEqual(@as(u32, 7), events.spuriousLosses()[0].episode_id);
    // pn 100 remains tracked so an unacked real loss cannot trigger undo.
    try testing.expectEqual(@as(u16, 1), conn.lost_history_len);
    try testing.expectEqual(@as(u64, 100), conn.lost_history[0].first_pn);
    try testing.expectEqual(@as(u64, 100), conn.lost_history[0].last_pn);

    // Once pn 100 arrives, the final spurious packet clears lost_history completely.
    const ack_all: frame.Ack = .{
        .largest = 200,
        .delay = 0,
        .first_range = 200,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack_all, ms(37), .{}, &events);
    try testing.expectEqual(@as(u32, 1), events.spuriousLossCount());
    try testing.expectEqual(@as(u16, 0), conn.lost_history_len);
    try testing.expect(conn.packet_threshold_disabled);
    try testing.expect(conn.reordering_delay_floor >= ms(26));
}

test "Recovery: 200 single-packet loss ticks in one episode coalesce via tagLostEpisode" {
    var conn = Recovery.init();
    var sent_buf: [256]SentPacket = undefined;
    var sp = conn.space(&sent_buf);
    sp.adapt_reordering = true;
    sp.space_tag = 2;
    conn.rtt.onSample(0, ms(20), 0, .{});

    // Stagger 200 packets by 1 ms each so loss_time expires them one packet per call.
    for (0..201) |i| try sp.onPacketSent(i, ms(10 + i), true, true, 1200);
    conn.packet_threshold_disabled = true;

    var acked_buf: [256]SentPacket = undefined;
    var lost_buf: [256]SentPacket = undefined;
    var events: Events = .init(&acked_buf, &lost_buf);
    const ack_hi: frame.Ack = .{
        .largest = 200,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack_hi, ms(30), .{}, &events);

    var total_lost: usize = events.lostPackets().len;
    conn.tagLostEpisode(11);
    for (0..200) |step| {
        const now = ms(35 + step);
        _ = try sp.onTimeout(.server, now, .{}, &events);
        total_lost += events.lostPackets().len;
        conn.tagLostEpisode(11);
    }
    try testing.expectEqual(@as(usize, 200), total_lost);
    // All 200 single-packet timer ticks coalesced into a single LostRange slot.
    try testing.expectEqual(@as(u16, 1), conn.lost_history_len);
    try testing.expectEqual(@as(u64, 0), conn.lost_history[0].first_pn);
    try testing.expectEqual(@as(u64, 199), conn.lost_history[0].last_pn);
}

test "Recovery: collapsed shortcut RTT does not prune lost_history before normal-path packets arrive" {
    var conn = Recovery.init();
    var sent_buf: [64]SentPacket = undefined;
    var sp = conn.space(&sent_buf);
    sp.adapt_reordering = true;
    sp.space_tag = 2;

    // Shortcut packet collapses srtt to 1.5 ms (3 * ptoBase = 13.5 ms < 20 ms path RTT).
    conn.rtt.onSample(ms(40), ms(1) + 500_000, 0, .{});

    for (0..12) |i| try sp.onPacketSent(i, ms(50), true, true, 1200);

    var acked_buf: [64]SentPacket = undefined;
    var lost_buf: [64]SentPacket = undefined;
    var events: Events = .init(&acked_buf, &lost_buf);

    // Shortcut pn 10 arrives at t=50.2ms, declaring pn 0..7 lost by packet threshold.
    const ack_10: frame.Ack = .{
        .largest = 10,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack_10, ms(50) + 200_000, .{}, &events);
    try testing.expectEqual(@as(usize, 8), events.lostPackets().len);
    conn.tagLostEpisode(1);
    try testing.expectEqual(@as(u16, 1), conn.lost_history_len);

    // Another shortcut ACK arrives at t=68ms (18ms after send, > 3 * ptoBase = 13.5ms)
    // without covering pn 0..7 yet. lost_history MUST NOT prune pn 0..7 prematurely.
    const ack_11: frame.Ack = .{
        .largest = 11,
        .delay = 0,
        .first_range = 1,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack_11, ms(68), .{}, &events);
    try testing.expect(conn.lost_history_len >= 1);
    try testing.expectEqual(@as(u64, 0), conn.lost_history[0].first_pn);

    // Normal 20ms packets arrive at t=70ms -> all 9 spurious losses (0..7 + 8) clear and floor latches >= 20ms.
    const ack_all: frame.Ack = .{
        .largest = 11,
        .delay = 0,
        .first_range = 11,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack_all, ms(70), .{}, &events);
    try testing.expectEqual(@as(u32, 9), events.spuriousLossCount());
    try testing.expectEqual(@as(u16, 0), conn.lost_history_len);
    try testing.expect(conn.reordering_delay_floor >= ms(20));
}

test "Recovery: multi-range ACK decodes once and matches all ranges in O(log R)" {
    var h: Harness = .{};
    var sent_buf: [128]SentPacket = undefined;
    var sp = h.conn.space(&sent_buf);

    // Send 100 packets; build an ACK acknowledging every even packet (50 ranges).
    // Each additional range encodes gap = 0, len = 0 (two 0x00 varint bytes).
    for (0..100) |i| try sp.onPacketSent(i, ms(10), true, true, 1200);
    const range_bytes: [98]u8 = @splat(0);
    const ack: frame.Ack = .{
        .largest = 98,
        .delay = 0,
        .first_range = 0,
        .range_count = 49,
        .bytes = &range_bytes,
        .ecn = null,
    };
    var events_acked: [128]SentPacket = undefined;
    var events_lost: [128]SentPacket = undefined;
    var events: Events = .init(&events_acked, &events_lost);
    try sp.onAckReceived(&ack, ms(30), .{}, &events);
    try testing.expectEqual(@as(usize, 50), events.ackedPackets().len);
    for (events.ackedPackets(), 0..) |pkt, idx| {
        try testing.expectEqual(@as(u64, idx * 2), pkt.packet_number);
    }
}

test "Recovery.Space.popOversized removes only oversized packets and keeps counters consistent" {
    var h: Harness = .{};
    var sent_buf: [8]SentPacket = undefined;
    var sp = h.conn.space(&sent_buf);

    try sp.onPacketSent(0, ms(10), true, true, 1400);
    try sp.onPacketSent(1, ms(11), true, true, 8952);
    try sp.onPacketSent(2, ms(12), false, false, 8952);
    try sp.onPacketSent(3, ms(13), true, true, 1200);
    try sp.onPacketSent(4, ms(14), true, true, 4096);

    var out: [8]SentPacket = undefined;
    const popped = sp.popOversized(1452, &out);
    try testing.expectEqual(@as(usize, 3), popped.len);
    try testing.expectEqual(@as(u64, 1), popped[0].packet_number);
    try testing.expectEqual(@as(u64, 2), popped[1].packet_number);
    try testing.expectEqual(@as(u64, 4), popped[2].packet_number);

    try testing.expectEqual(@as(usize, 2), sp.inFlight().len);
    try testing.expectEqual(@as(u64, 0), sp.inFlight()[0].packet_number);
    try testing.expectEqual(@as(u64, 3), sp.inFlight()[1].packet_number);
    try testing.expectEqual(@as(usize, 2), sp.ack_eliciting_in_flight);
    try testing.expectEqual(ms(13), sp.last_ack_eliciting);
}

test "RFC 9002 §7.6.2, lost non-in-flight probes never trigger persistent congestion" {
    var h: Harness = .{};
    var sp = h.space();
    var acked: [16]SentPacket = undefined;
    var lost: [16]SentPacket = undefined;
    var events: Events = .init(&acked, &lost);

    // Establish an initial RTT sample (10 ms) at t=20 ms.
    try sp.onPacketSent(0, ms(10), true, true, 1200);
    const ack0: frame.Ack = .{
        .largest = 0,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack0, ms(20), .{}, &events);

    // Send two consecutive non-in-flight probes spaced well past persistentPeriod.
    try sp.onPacketSent(1, ms(30), true, false, 4096);
    try sp.onPacketSent(2, ms(500), true, false, 4096);
    // Acknowledge a much later packet so both probes are declared lost.
    try sp.onPacketSent(6, ms(510), true, true, 1200);
    const ack6: frame.Ack = .{
        .largest = 6,
        .delay = 0,
        .first_range = 0,
        .range_count = 0,
        .bytes = &.{},
        .ecn = null,
    };
    try sp.onAckReceived(&ack6, ms(520), .{}, &events);
    try testing.expectEqual(@as(usize, 2), events.lostPackets().len);
    try testing.expect(!events.persistent_congestion);
}

test "Recovery.AckRanges caps decode at AckRanges.cap without falling back past cap" {
    // 300 additional ranges (each gap=0, length=0 -> two 0x00 bytes), covering
    // even packet numbers down from 600.
    const range_bytes: [600]u8 = @splat(0);
    const ack: frame.Ack = .{
        .largest = 600,
        .delay = 0,
        .first_range = 0,
        .range_count = 300,
        .bytes = &range_bytes,
        .ecn = null,
    };
    const parsed: AckRanges = .decode(&ack);
    try testing.expectEqual(@as(u16, AckRanges.cap), parsed.len);
    try testing.expect(parsed.contains(600));
    try testing.expect(parsed.contains(600 - (AckRanges.cap - 1) * 2));
    try testing.expect(!parsed.contains(0));
}
