# quic

QUIC in Zig: packet and frame codecs, a sans-I/O connection machine, and loss recovery, with a std.Io driver on top.

This project is incubating. It is unstable, its API will change, and it is not ready to depend on.

The package is three modules. `quic` holds the machine: packets, frames, streams, flow control, transport parameters, congestion, and recovery, with no socket, clock, or allocator in the core. `quic-tls` drives the handshake over [baskingspot/tls](https://github.com/baskingspot/tls) and produces the traffic secrets. `quic-io` puts `std.Io.net` in front of it: an `Endpoint` that listens or connects, a multiplexed `Connection`, and a `Stream`.

This is RFC 9000 and the RFC 9001 packet protection around it. HTTP/3 and QPACK are not here.

## Stream throughput in `quic-io`

At a round-trip time of 50 ms, the [default `SizingLimits`](src/io.zig) cap one stream at about 82 kB/s. The larger values in `quic.Defaults` do not set these two limits:

- `stream_ring` sets the size of each send and receive ring and the initial receive window per stream. The send ring holds bytes until the peer acknowledges them. The default allows 4 KiB per round trip (`4096 / 0.050 = 81,920` bytes/s).
- `sent_packets` sets the number of packets the sender can track in each packet number space. All streams on a connection share the 32 slots for 1-RTT packets. Even with larger rings, 32 packets at the default datagram size of 1,280 bytes carry less than 40 KiB of stream data.

For one stream, multiply the target rate in bytes per second by the round-trip time in seconds. Set `stream_ring` at both ends to at least that many bytes. For `sent_packets`, divide the total across streams by the stream payload per packet. Allow extra slots for control packets.

The small defaults save memory. Each pool slot reserves 8 KiB for both rings, even when idle. With `quic_io.Sizing(.{ .stream_ring = 1024 * 1024, .sent_packets = 1024 })`, each slot reserves 2 MiB and the packet tables grow for every connection. The peer's flow control and the driver's CUBIC congestion window can further limit throughput.

## Work on it

Direnv loads the dev shell, and `just ci` runs what CI runs.

## License

MIT. See `LICENSE`.
