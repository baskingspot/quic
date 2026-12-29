//! Opt-in ACK measurement counters, owned by the caller.
//!
//! A caller passes one `*Measure` in `Driver.Options.measure`; `Driver.begin`
//! hands the same caller-owned pointer to `Conn`. When the pointer is null no
//! counter is written, and `Conn` never points into `Driver` storage.
//!
//! Packet counters use the wire classification of RFC 9000 §13.2.1 amended for
//! measurement: an ACK-only packet carries only ACK and PADDING frames. A
//! packet with an ACK frame and any other frame (STREAM, control, or close) is
//! a piggyback ACK packet. A packet with no ACK frame is counted in neither.
//! TX counters increment once at the `Driver` output boundary, after a packet
//! is actually returned by `pollTransmit` or `pollTransmitBatch`; a failed
//! write or a stashed-then-discarded packet is not counted here. RX counters
//! increment once per opened packet after its frames parse, so coalesced
//! packets in one datagram count individually.

const Measure = @This();

/// Packet class carried from `Conn` to the `Driver` output boundary.
pub const TxKind = enum {
    /// No ACK frame, or a packet that is not ACK-only/piggyback.
    other,
    /// ACK plus PADDING only, in Initial or Handshake space.
    ack_only,
    /// ACK plus PADDING only, in the 1-RTT application space.
    ack_only_app,
    /// ACK plus at least one non-PADDING, non-ACK frame.
    piggyback_ack,
};

/// Packets returned by `Driver.pollTransmit`/`pollTransmitBatch` that carried
/// only ACK and PADDING frames, all spaces.
tx_ack_only_packets: u64,
/// The 1-RTT subset of `tx_ack_only_packets`.
tx_ack_only_app_packets: u64,
/// Packets returned with an ACK frame plus any non-ACK, non-PADDING frame.
tx_piggyback_ack_packets: u64,
/// ACK frames carried in those piggyback packets. One per packet today.
tx_ack_frames_piggybacked: u64,
/// Opened RX packets carrying only ACK and PADDING frames, all spaces.
rx_ack_only_packets: u64,
/// The 1-RTT subset of `rx_ack_only_packets`.
rx_ack_only_app_packets: u64,
/// Opened RX packets carrying an ACK frame plus any non-ACK, non-PADDING frame.
rx_piggyback_ack_packets: u64,
/// ACK frames parsed from opened RX packets.
rx_ack_frames: u64,
/// STREAM payload bytes made contiguous and readable in a receive stream
/// (`contiguous_end` growth). Gap fill counts when bytes become contiguous,
/// duplicates and out-of-order holes do not. Bytes later discarded by a reset
/// before the application reads them still count as made readable; reconcile
/// with consumer goodput when the two can differ.
rx_stream_readable_bytes: u64,

/// Every counter at zero.
pub const empty: Measure = .{
    .tx_ack_only_packets = 0,
    .tx_ack_only_app_packets = 0,
    .tx_piggyback_ack_packets = 0,
    .tx_ack_frames_piggybacked = 0,
    .rx_ack_only_packets = 0,
    .rx_ack_only_app_packets = 0,
    .rx_piggyback_ack_packets = 0,
    .rx_ack_frames = 0,
    .rx_stream_readable_bytes = 0,
};

/// A fresh zeroed counter block.
pub fn init() Measure {
    return empty;
}
