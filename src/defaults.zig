//! Shared throughput-grade QUIC sizing and transport defaults.
//!
//! Endpoints (pgz, handoff, exosphere) share these constants rather than
//! duplicating per-repo sizing choices.

const std = @import("std");
const testing = std.testing;

/// Default UDP payload size for standard 1500-byte MTU paths.
pub const standard_datagram: u16 = 1452;
/// Minimum legal QUIC UDP payload size (RFC 9000 §18.2).
pub const min_datagram: u16 = 1200;
/// Jumbo UDP payload size for 9001-byte intra-VPC MTU paths (fits IPv4 and
/// IPv6 headers under 9001 B and packs 7 segments per 64 KiB GSO call).
pub const jumbo_datagram: u16 = 8952;
/// Maximum single IPv4 UDP payload (GSO ceiling: 65,535 - 20 IP - 8 UDP).
pub const udp_payload_max: u32 = 65507;
/// Maximum inbound datagram payload accepted by jumbo-capable endpoints.
pub const rx_payload_max: u32 = 9000;
/// Initial per-stream ring capacity for dynamically grown streams (64 KiB).
pub const initial_stream_ring_size: u32 = 64 * 1024;
/// Maximum per-stream send/receive ring capacity for autotuned bulk transfers (4 MiB).
pub const stream_ring_size: u32 = 4 * 1024 * 1024;
/// Initial per-stream flow-control window before autotuning ramps up (64 KiB,
/// matching `initial_stream_ring_size` so streams can start on 64 KiB rings).
pub const initial_stream_window: u32 = initial_stream_ring_size;
/// Initial connection-wide receive window (2 MiB).
pub const initial_conn_window: u64 = 2 * 1024 * 1024;
/// Maximum autotuned connection-wide receive window (16 MiB).
pub const max_conn_window: u64 = 16 * 1024 * 1024;
/// Initial and Handshake sent-packet table capacity.
pub const handshake_sent_cap: u16 = 64;
/// 1-RTT application sent-packet table capacity (covers > 4 MiB in flight at
/// 1452 B and > 35 MiB at 8952 B).
pub const app_sent_cap: u16 = 4096;
/// Best-effort SO_RCVBUF / SO_SNDBUF request for high-rate QUIC UDP sockets.
pub const udp_socket_buffer: u32 = 8 * 1024 * 1024;
/// Idle timeout (30 s) and low-tail max ACK delay (5 ms).
pub const idle_timeout_ms: u64 = 30_000;
pub const max_ack_delay_ms: u64 = 5;
/// Default client keepalive interval (15 s, half of idle_timeout_ms).
pub const keepalive_ms: u64 = 15_000;
/// Default Linux UDP_SEGMENT GSO batch limits.
pub const gso_max_segments: u16 = 64;
pub const gso_min_segment: u32 = 64;

test "Defaults invariants" {
    try testing.expect(min_datagram <= standard_datagram);
    try testing.expect(standard_datagram < jumbo_datagram);
    try testing.expect(jumbo_datagram <= rx_payload_max);
    try testing.expect(7 * @as(u32, jumbo_datagram) <= udp_payload_max);
    try testing.expect(initial_stream_window <= initial_stream_ring_size);
    try testing.expect(initial_stream_ring_size <= stream_ring_size);
    try testing.expect(initial_conn_window <= max_conn_window);
    try testing.expect(handshake_sent_cap < app_sent_cap);
}
