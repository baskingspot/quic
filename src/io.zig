//! `std.Io.net` with QUIC underneath: an `Endpoint` that accepts or connects,
//! a `Connection` that multiplexes, and a `Stream` you read, write, shut down,
//! and close. docs/slop/api-sketch.md is the contract.
//!
//! `Io` owns concurrency, so nothing here is a loop, a pump, or a flush. A
//! socket runs two tasks (see `io/Socket.zig` for why two, and why
//! `Io.concurrent` rather than `Io.async`): one receives datagrams and feeds the
//! connection, the other sends what is owed and fires the loss, probe, and idle
//! timers. A `Stream` call takes the socket's mutex, does its part, and
//! either returns or parks on its stream's `Io.Condition`, cancelable like any
//! other `Io` wait.
//!
//! `Endpoint(Sizing(limits))` holds the socket buffers and each connection's
//! storage. It is built in place because the machines inside refuse to move.
//! Streams are what a connection may or may not use, so their buffers come from
//! a pool over the allocator `listen` or `connect` is handed, and only while a
//! stream is live or the peer may open one. A `FixedBufferAllocator` and a
//! preheated pool (`SizingLimits.preheat`) keep the whole of it bounded and off
//! the heap; see `Endpoint.listen`.
//!
//! TLS is part of QUIC, so an endpoint builds its own handshake: a server is
//! handed a certificate and key (PEM) and its ALPN names, a client the server's
//! name, its ALPN names, and how far to trust the certificate. The driver and
//! what the limits fix before any certificate exists (`quic-tls`'s `Fixed`)
//! are in the `Sizing`, sized by `SizingLimits.tls`. The handshake's flights,
//! and a server's certificate chain, come from the same allocator as the
//! streams, in `listen` or `connect`, sized from the certificate actually
//! loaded. The machine in `quic` stays crypto-free; this module is where it
//! meets TLS.
//!
//! `quic.Driver` uses CUBIC congestion control by default. The congestion
//! window and the peer's flow control can limit throughput below the caps
//! that `SizingLimits.stream_ring` and `SizingLimits.sent_packets` impose.
//! A client handles Version Negotiation and Retry packets. A server sends
//! stateless Version Negotiation replies but does not issue Retry.
//!
//! §8.1's anti-amplification limit is enforced here rather than in the machine:
//! `Conn.amplificationBudget` reports what a server may send before the peer's
//! address is validated, and every packet is built under a payload cap of that
//! budget less the packet's own framing. A packet the cap cannot hold is not
//! sent, and nothing that would have gone in it is consumed, so the budget
//! bounds the bytes on the wire and never the caller's buffer.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const quic = @import("quic");
const Conn = quic.Conn;
const frame = quic.frame;
const Recovery = quic.Recovery;
const StreamTable = quic.StreamTable;
const TransportParameters = quic.TransportParameters;
const driver = @import("quic-tls");

const Core = @import("io/Core.zig");
const Socket = @import("io/Socket.zig");

pub const IpAddress = Io.net.IpAddress;
pub const ShutdownHow = Io.net.ShutdownHow;

pub const Direction = quic.stream_id.Direction;
/// RFC 10024 hybrid key-exchange policy for a client handshake.
pub const HybridPolicy = driver.HybridPolicy;
/// Optional NSS Key Log callback (`SSLKEYLOGFILE` format for Wireshark).
pub const KeyLog = driver.KeyLog;
/// TLS 1.3 named key-exchange group (RFC 8446 §4.2.7, RFC 10024).
pub const NamedGroup = driver.NamedGroup;
/// How a client decides whether to believe a server's certificate.
pub const Trust = driver.Trust;

/// Why a connection ended, which every operation on it returns from then on:
/// `error.ConnectionClosed` and `error.IdleTimeout`, the socket's errors, and
/// the machine's transport errors by name (`error.HandshakeFailed`,
/// `error.FlowControl`, `error.StreamLimit`, ...).
pub const ConnectionError = Core.Failure;

/// What `Endpoint.listen` can refuse: a certificate or key that does not load
/// (`error.InvalidCertificate`, `error.InvalidKey`), anything that exceeds
/// `SizingLimits.tls` (`error.NoSpace`), such as a certificate chain longer
/// than `tls.chain` DER bytes, and an allocator that cannot supply the
/// handshake's buffers, the stream table, and the pool (`error.OutOfMemory`).
pub const ListenError = driver.LoadError || driver.Error || Allocator.Error || Io.ConcurrentError ||
    error{TooManyConnections};
pub const AcceptError = ConnectionError || Io.ConcurrentError;
pub const ConnectError = ConnectionError || Io.ConcurrentError || TransportParameters.Error ||
    driver.Error || Allocator.Error || error{TooManyConnections};

/// The numbers a caller chooses. Every other length follows from them.
// ast-grep-ignore: public-struct-field-default -- options bag: passed to `Sizing(limits)`
pub const SizingLimits = struct {
    /// The most connections one endpoint serves at once. It multiplies each
    /// connection's machine, core, crypto, connection-ID, parameter, record,
    /// and stream-table storage. Socket buffers and the stream pool stay shared.
    /// Values above `Socket.max_connections` return `error.TooManyConnections`.
    connections: u16 = 1,
    /// The most streams live at once, both directions and both initiators: the
    /// length of the machine's stream table, which `listen` and `connect`
    /// allocate whole. The pool supplies buffers for open streams and reserves
    /// slots for streams the peer can open before the application accepts them.
    streams: u16 = 4,
    /// Bytes in each of the two rings per pool slot. The receive ring sets
    /// the initial window per stream (RFC 9000 §4.1). The send ring holds
    /// bytes until the peer acknowledges them. At 50 ms per round trip,
    /// the 4 KiB default caps one stream at about 82 kB/s (4096 / 0.050).
    stream_ring: u32 = 4096,
    /// Slots for sent packets per connection in each packet number space.
    /// All streams share the 1-RTT slots. Even with a larger `stream_ring`,
    /// the default lets the sender track only 32 such packets at once.
    sent_packets: u16 = 32,
    /// Ack-eliciting 1-RTT packets that trigger an ACK before the delayed-ACK
    /// timer. Larger values cut ACK traffic for bulk receipts.
    ack_eliciting_threshold: u8 = 2,
    /// CRYPTO reassembly and replay at the Initial and Handshake levels, each
    /// way. The application level is smaller: it receives post-handshake
    /// messages into `tls.post_handshake` bytes, and a peer's bytes further
    /// ahead of what arrived in order than that, which includes any one
    /// message longer, end the connection with `error.NoSpace`. It sends
    /// nothing, because nothing this package runs sends CRYPTO there (no
    /// 0-RTT, no tickets, no post-handshake authentication), so a message the
    /// driver queues there is `error.NoSpace` before any of it is framed.
    crypto: u32 = 4096,
    /// One datagram, in and out, and the max_udp_payload_size advertised.
    /// Defaults to 1280 bytes so pre-PMTU-discovery Initial packets (RFC 9000
    /// §14.1), including hybrid post-quantum ClientHellos, stay within IPv6
    /// 1500-MTU and peer receive-buffer ceilings.
    datagram: u16 = 1280,
    /// What the handshake may carry: certificate chain, ALPN name, transport
    /// parameters, and post-handshake messages. Four numbers of their own,
    /// each a bound on what the peer decides, and the chain one on this
    /// endpoint's own certificate too.
    tls: driver.Limits = .{},
    /// Stream slots (`StreamSlot`, one stream's two buffers) the pool takes from
    /// the allocator in `listen` or `connect`, before anything runs. With
    /// enough of them no stream ever allocates; with fewer the pool grows on
    /// demand.
    preheat: u16 = 0,
    /// §4.6: the streams the peer may open before the application accepts
    /// any, advertised as initial_max_streams_bidi when the caller's parameters
    /// name no stream count. Each one is a slot taken from the pool in `listen`
    /// or `connect`, because a peer's first frame lands in its buffers, and
    /// each stream the application accepts lets the peer open one more.
    peer_initial: u16 = 1,
};

/// The most frames one packet may carry that the machine hands back rather
/// than acts on (PING, NEW_CONNECTION_ID, ...). A packet with more is closed
/// with INTERNAL_ERROR, because the machine reports `error.NoSpace`.
const frames_per_packet = 64;

/// §17.2: a version 1 connection ID is at most 20 bytes.
const max_connection_id = 20;

/// This endpoint's own connection IDs, and the one a client invents for the
/// server: §7.2 asks for at least 8 bytes there, and §5.1 for unpredictable
/// ones everywhere.
const own_id_len = Core.id_len;

/// Room for this endpoint's encoded transport parameters.
const parameter_capacity = 256;

/// §17.2.5: a Retry's token and the Source Connection ID it names, copied out of
/// the datagram because the caller reuses that buffer. A token is opaque and
/// unbounded on the wire, so this is the largest one this endpoint will accept:
/// a Retry that does not fit is `error.NoSpace`, the same answer a caller gets
/// from `Conn.Config.retry_storage`.
const retry_capacity = 256;

/// Every buffer an endpoint needs, sized from `limits`. Loss recovery, TLS,
/// crypto, connection IDs, parameter bytes, sent-frame records, and stream
/// tables have a per-connection dimension. Datagram and frame scratch stays
/// on the socket.
/// The streams' buffers are `StreamSlot`s in a shared pool. The handshake's
/// flights and a server's certificate chain come from `listen` or `connect`.
/// RFC 9287 §3.1 asks for an unpredictable QUIC bit, and the machine holds no
/// entropy. One coin per connection is enough: the point is that a middlebox
/// never learns the bit is always set, not that it changes packet to packet.
/// The machine applies it only once the peer's parameters say it accepts one.
fn greaseCoin(io: Io) bool {
    var byte: [1]u8 = undefined;
    io.random(&byte);
    return coinFrom(byte[0]);
}

/// The bit a coin byte yields, split out so the mapping is testable without an
/// `Io`. The call sites themselves are two lines each and nothing but a stubbed
/// `Io` would catch them being deleted.
fn coinFrom(byte: u8) bool {
    return byte & 0x01 != 0;
}

/// RFC 9368 §§2.3 and 3: the client offers no switch on this flight.
fn clientVersionInformation(wire: quic.packet.Version, bytes: *[4]u8) TransportParameters.VersionInformation {
    mem.writeInt(u32, bytes[0..4], @backingInt(wire), .big);
    return .{ .chosen = wire, .available = bytes[0..4] };
}

/// RFC 9368 §§3 and 5: by default, every version the listener accepts is
/// fully deployed. The server authenticates this list in the handshake.
const deployed_versions = blk: {
    var bytes: [4 * Socket.server_versions.len]u8 = undefined;
    for (Socket.server_versions, 0..) |wire, index| {
        mem.writeInt(u32, bytes[index * 4 ..][0..4], @backingInt(wire), .big);
    }
    break :blk bytes;
};

pub fn Sizing(comptime limits_given: SizingLimits) type {
    comptime {
        assert(limits_given.connections > 0);
        assert(limits_given.streams > 0);
        assert(limits_given.stream_ring > 0);
        assert(limits_given.peer_initial <= limits_given.streams);
        assert(limits_given.sent_packets > 0);
        assert(limits_given.ack_eliciting_threshold > 0);
        assert(limits_given.crypto > 0);
        // IPv6's minimum path, 1280 bytes less 48 of headers. It holds the
        // padded Initial this shell writes (`Core.initial_payload_floor`).
        assert(limits_given.datagram >= 1232);
    }
    const connections = limits_given.connections;
    const streams = limits_given.streams;
    const ring = limits_given.stream_ring;
    const sent = limits_given.sent_packets;
    const datagram = limits_given.datagram;

    return struct {
        const Self = @This();

        pub const limits = limits_given;
        /// §4.1: the connection window, every ring full.
        pub const receive_limit: u64 = @as(u64, streams) * ring;

        /// One stream's buffers, the item the endpoint's pool hands out: the
        /// ring it sends from and the ring it receives into.
        pub const StreamSlot = struct {
            send: [ring]u8,
            recv: [ring]u8,
        };

        pub const Pool = std.heap.MemoryPool(StreamSlot);

        /// What one entry of the stream table costs, allocated whole by
        /// `listen` or `connect` whether a stream ever uses it or not: the
        /// machine's stream state, the table's slot, the driver's slot, and
        /// the shell's.
        pub const table_entry_bytes =
            @sizeOf(Conn.Stream) + @sizeOf(StreamTable.Slot) + @sizeOf(Core.Slot) + @sizeOf(quic.Driver.Slot);

        /// The alignment `listenBytes`, `connect_bytes`, and
        /// `allocation_bytes` assume of a `FixedBufferAllocator`'s memory:
        /// the strictest of the arrays and the pool's blocks it hands out.
        pub const allocation_alignment: usize = @max(
            @alignOf(StreamTable.Slot),
            @alignOf(Conn.Stream),
            @alignOf(Core.Slot),
            @alignOf(quic.Driver.Slot),
            arena_node_alignment,
            Pool.item_alignment.toByteUnits(),
        );

        /// Exactly what `listen` takes from a `FixedBufferAllocator` over
        /// memory aligned to `allocation_alignment` that holds nothing else,
        /// when the parameters name no stream count and the certificate chain
        /// decodes to `chain` DER bytes: the handshake's buffers, the chain,
        /// the stream table, and the pool (`reserve`). One byte less is
        /// `error.OutOfMemory` from `listen`.
        pub fn listenBytes(chain: u32) usize {
            const flight = driver.Flight.lengths(limits_given.tls, .server, chain);
            return reserve(chain, flight.total());
        }

        /// Exactly what `connect` takes, as `listenBytes` is for `listen`. A
        /// client loads no certificate, so this is one number.
        pub const connect_bytes: usize = reserve(0, driver.Flight.lengths(limits_given.tls, .client, 0).total());

        /// The most `listen` or `connect` takes, the chain at its limit: the
        /// size of memory for an endpoint whose certificate is not known when
        /// it is compiled.
        pub const allocation_bytes: usize = @max(listenBytes(limits_given.tls.chain), connect_bytes);

        /// Where a `FixedBufferAllocator` ends after the shared certificate
        /// chain, one handshake flight per connection, three stream-table
        /// arrays per connection, and the shared pool. The pool holds
        /// `preheat` slots, or one peer backlog per connection if that is more.
        ///
        /// The pool keeps its slots in a `std.heap.ArenaAllocator`, followed
        /// here step by step as Zig 0.17.1 runs it: the first slot takes a
        /// block half again as large as a header, the slot's alignment, the
        /// slot, and 16 bytes, and each slot after it that does not fit grows the block in place,
        /// as it does on a `FixedBufferAllocator`, past one slot's room the
        /// failed attempt left unused. So past the first, a slot costs two.
        fn reserve(chain: usize, handshake: usize) usize {
            var end = chain + connections * handshake;
            // Match `allocateStreams` per core, so every alignment is exact.
            for (0..connections) |_| {
                end = mem.alignForward(usize, end, @alignOf(StreamTable.Slot)) + streams * @sizeOf(StreamTable.Slot);
                end = mem.alignForward(usize, end, @alignOf(Conn.Stream)) + streams * @sizeOf(Conn.Stream);
                end = mem.alignForward(usize, end, @alignOf(Core.Slot)) + streams * @sizeOf(Core.Slot);
                end = mem.alignForward(usize, end, @alignOf(quic.Driver.Slot)) + streams * @sizeOf(quic.Driver.Slot);
            }
            if (pooled == 0) return end;

            const size = Pool.item_size;
            const alignment = Pool.item_alignment.toByteUnits();
            const node = mem.alignForward(usize, end, arena_node_alignment);
            const first = arena_header + alignment + size + 16;
            var block = mem.alignForward(usize, first + first / 2, 2);
            // Offsets into the block's buffer, which starts after the header.
            const buffer = node + arena_header;
            var used = mem.alignForward(usize, buffer, alignment) - buffer + size;
            for (1..pooled) |_| {
                used = mem.alignForward(usize, buffer + used, alignment) - buffer + size;
                if (arena_header + used <= block) continue;
                used = mem.alignForward(usize, buffer + used, alignment) - buffer + size;
                block = mem.alignForward(usize, arena_header + used, 2);
            }
            return node + block;
        }

        const pooled: usize = @max(limits_given.preheat, @as(usize, connections) * limits_given.peer_initial);
        /// The arena's block header, three words in Zig 0.17.1, and its
        /// alignment.
        const arena_header = 3 * @sizeOf(usize);
        const arena_node_alignment = @alignOf(usize);

        loss_state: [connections]Recovery,
        spaces: [connections][3]Recovery.Space,
        sent: [connections][3][sent]Recovery.SentPacket,
        /// The STREAM ranges each tracked 1-RTT packet carried, one per slot of
        /// the 1-RTT sent table, which `Conn` resends from when one is lost.
        sent_streams: [connections][sent]Conn.SentStreams,
        acked: [sent]Recovery.SentPacket,
        lost: [sent]Recovery.SentPacket,
        /// CRYPTO reassembly at the Initial and Handshake levels.
        crypto_in: [connections][2][limits_given.crypto]u8,
        /// CRYPTO reassembly at the application level, where only
        /// post-handshake messages arrive.
        crypto_in_app: [connections][limits_given.tls.post_handshake]u8,
        /// What this endpoint sent at the Initial and Handshake levels, for
        /// §13.3. The application level has none (`cryptoSent`).
        crypto_sent: [connections][2][limits_given.crypto]u8,
        connection_ids: [connections][2 * max_connection_id]u8,
        adopted_id: [connections][max_connection_id]u8,
        /// §17.2.5: the token and name a Retry handed this client. Outlives the
        /// datagram they arrived in, because every later Initial carries the
        /// token.
        retry_storage: [connections][retry_capacity]u8,
        original_id: [connections][own_id_len]u8,
        own_id: [connections][own_id_len]u8,
        parameter_bytes: [connections][parameter_capacity]u8,
        /// One record per tracked 1-RTT packet, for the RESET_STREAM or
        /// STOP_SENDING this shell composes itself.
        records: [connections][sent]Core.Record,
        datagram_in: [datagram]u8,
        opening_ids: [2 * max_connection_id]u8,
        datagram_out: [datagram]u8,
        plaintext: [datagram]u8,
        scratch: [datagram]u8,
        frames: [frames_per_packet]frame.Frame,
        stream_events: [streams]Conn.StreamEvent,
        /// MAX_DATA, one MAX_STREAM_DATA per stream, two MAX_STREAMS.
        control: [streams + 3]frame.Frame,
        offers: [streams]Conn.Offer,
        written: [streams]Conn.Written,
        /// The TLS driver and what the limits fix of its storage. Its flights
        /// are the endpoint's, from the allocator.
        tls: [connections]driver.Fixed(limits_given.tls),

        fn prepare(self: *Self) void {
            for (0..connections) |index| {
                self.loss_state[index] = .init;
                self.tls[index].init();
            }
        }

        fn deinit(self: *Self) void {
            for (&self.tls) |*tls| tls.deinit();
        }

        fn loss(self: *Self, index: usize) Conn.Loss {
            return .{
                .shared = &self.loss_state[index],
                .spaces = &self.spaces[index],
                .sent_initial = &self.sent[index][0],
                .sent_handshake = &self.sent[index][1],
                .sent_app = &self.sent[index][2],
                .sent_streams = &self.sent_streams[index],
            };
        }

        fn resetLoss(self: *Self, index: usize) void {
            self.loss_state[index] = .init;
        }

        /// `Conn.Config.crypto`: where each level's CRYPTO data is reassembled.
        fn cryptoReceived(self: *Self, index: usize) Conn.CryptoStorage {
            return .{
                .initial = &self.crypto_in[index][0],
                .handshake = &self.crypto_in[index][1],
                .app = &self.crypto_in_app[index],
            };
        }

        /// `Conn.Config.crypto_sent`. The application level is left empty on
        /// purpose: a client's post-handshake messages are received, not sent,
        /// and 0-RTT and post-handshake authentication are out of scope. A
        /// message the driver queues there anyway, such as the answer the core
        /// composes to a KeyUpdate, is `error.NoSpace` from
        /// `Conn.writeHandshake` before any of it is framed.
        fn cryptoSent(self: *Self, index: usize) Conn.CryptoStorage {
            return .{
                .initial = &self.crypto_sent[index][0],
                .handshake = &self.crypto_sent[index][1],
                .app = "",
            };
        }

        fn socketStorage(self: *Self) Socket.Storage {
            return .{
                .datagram_in = &self.datagram_in,
                .opening_ids = &self.opening_ids,
                .datagram_out = &self.datagram_out,
                .plaintext = &self.plaintext,
                .scratch = &self.scratch,
                .frames = &self.frames,
                .stream_events = &self.stream_events,
                .control = &self.control,
                .offers = &self.offers,
                .written = &self.written,
            };
        }

        fn coreStorage(self: *Self, index: usize) Core.Storage {
            return .{
                .crypto = self.cryptoReceived(index),
                .crypto_sent = self.cryptoSent(index),
                .connection_ids = &self.connection_ids[index],
                .adopted_id = &self.adopted_id[index],
                .retry_storage = &self.retry_storage[index],
                .original_id = &self.original_id[index],
                .own_id = &self.own_id[index],
                .parameter_bytes = &self.parameter_bytes[index],
                .stream_slots = &.{},
                .streams = &.{},
                .slots = &.{},
                .driver_slots = &.{},
                .records = &self.records[index],
            };
        }

        /// The caller's transport parameters with every number this sizing
        /// decides written over: the windows, the datagram size, and, when the
        /// caller named neither stream count, `peer_initial` bidirectional
        /// streams for the peer.
        fn advertised(given: TransportParameters) TransportParameters {
            var parameters = given;
            parameters.initial_max_data = receive_limit;
            parameters.initial_max_stream_data_bidi_local = ring;
            parameters.initial_max_stream_data_bidi_remote = ring;
            parameters.initial_max_stream_data_uni = ring;
            parameters.max_udp_payload_size = datagram;
            if (given.initial_max_streams_bidi == null and given.initial_max_streams_uni == null) {
                parameters.initial_max_streams_bidi = limits_given.peer_initial;
            }
            return parameters;
        }
    };
}

/// One QUIC endpoint over one UDP socket, with storage for
/// `S.limits.connections` connections: `Server` in `std.Io.net`, plus
/// `connect` for the client side. Every free core can accept a connection.
///
/// Built in place and never moved: `listen` or `connect` fills it, and the
/// machine and both tasks point into it until `deinit`.
pub fn Endpoint(comptime S: type) type {
    return struct {
        const Self = @This();

        sizing: S,
        socket: Socket,
        /// The machines, each pinned beside its core before `begin`.
        connections: [S.limits.connections]Conn,
        /// The per-connection state. The CID table routes to every live entry.
        cores: [S.limits.connections]Core,
        drivers: [S.limits.connections]quic.handshake.Driver,
        credentials: [S.limits.connections]driver.Credentials,
        alpn: []const []const u8,
        hybrid_groups: []const NamedGroup,
        classical_groups: ?[]const NamedGroup,
        parameters: TransportParameters,
        /// What the handshake's buffers, the stream table, and the pool come
        /// from, until `deinit`.
        allocator: Allocator,
        /// The handshake's flights, `driver.Flight.lengths` of each connection.
        flights: [S.limits.connections]driver.Flight,
        /// A server's certificate chain, exactly the DER bytes it decoded to.
        /// Empty for a client.
        chain: []u8,
        /// Every stream's buffers. A slot destroyed goes back on the pool's
        /// free list, never to the allocator, until `deinit`.
        pool: S.Pool,
        /// How many slots the pool has taken from the allocator, live or free.
        pool_capacity: u32,
        /// Established server connections waiting for `accept`, oldest first.
        accepted: [S.limits.connections]*Core,
        accept_head: u16,
        accept_len: u16,
        owned_prev: ?*Self,
        owned_next: ?*Self,

        /// The live endpoint list, keyed by identity. Callers build an
        /// `Endpoint` with `undefined`, so a flag stored in it cannot tell the
        /// first `prepare` from a repeated one. The list holds only addresses
        /// written by `prepare`, and a node is touched only after a match.
        const Registry = struct {
            var mutex: Io.Mutex = .init;
            var head: ?*Self = null;
        };

        // ast-grep-ignore: public-struct-field-default -- options bag: passed to `Endpoint.listen`
        pub const Listen = struct {
            io: Io,
            /// A bound UDP socket. The endpoint owns it: `deinit` closes it.
            socket: Io.net.Socket,
            /// The certificate chain, leaf first, in PEM. Decoded into memory
            /// from the allocator, so it need not outlive `listen`.
            certificate: []const u8,
            /// The private key for the leaf, in PEM, likewise.
            key: []const u8,
            /// The protocols this server speaks, in its order of preference.
            /// Borrowed: the slice and the names must outlive the endpoint.
            alpn: []const []const u8 = &.{},
            /// RFC 10024 hybrid groups accepted in server preference order.
            /// Empty disables hybrid negotiation (default). Borrowed.
            hybrid_groups: []const NamedGroup = &.{},
            /// Classical groups accepted in server preference order. Null keeps
            /// the core's default classical set; `&.{}` rejects classical groups.
            /// Borrowed.
            classical_groups: ?[]const NamedGroup = null,
            /// This endpoint's limits. The windows, the stream counts when both
            /// are null, and max_udp_payload_size come from the sizing; the
            /// connection IDs from the handshake. max_idle_timeout also bounds
            /// a handshake that goes nowhere, and without one `accept` waits
            /// until it is canceled. `version_information.available` can override
            /// the fully deployed versions during a rollout (RFC 9368 §5).
            /// The first Initial sets `chosen`. The listener accepts v1 and v2.
            parameters: TransportParameters = TransportParameters.empty,
            /// Optional keepalive PING interval in milliseconds while idle (0 disables).
            keep_alive_ms: u64 = 0,
            /// Enable RFC 8899 DPLPMTUD probing up to `SizingLimits.max_datagram`.
            enable_pmtud: bool = false,
        };

        // ast-grep-ignore: public-struct-field-default -- options bag: passed to `Endpoint.connect`
        pub const Connect = struct {
            io: Io,
            /// A bound UDP socket. The endpoint owns it: `deinit` closes it.
            socket: Io.net.Socket,
            peer: IpAddress,
            /// The name sent in server_name_indication, when there is one.
            /// Borrowed, as `alpn` is.
            server_name: ?[]const u8 = null,
            /// The protocols offered, in order; the server picks. Borrowed.
            alpn: []const []const u8 = &.{},
            /// The first QUIC version to use. The default pins the connection to v1.
            version: quic.packet.Version = .v1,
            /// RFC 9368 §2.1: allow one fresh attempt at this version only if
            /// a Version Negotiation packet offers it. Null pins `version`.
            /// Both versions must be supported and distinct. The endpoint
            /// supplies `version_information` on both attempts. An explicit
            /// parameter with this option returns `error.InvalidValue`.
            fallback_version: ?quic.packet.Version = null,
            /// There is no default: a client states whether it verifies.
            trust: Trust,
            /// RFC 10024 hybrid key-exchange policy. Defaults to `.empty` so
            /// existing callers stay classical unless they opt in. Borrowed.
            hybrid: HybridPolicy = .empty,
            /// Replaces supported_groups in the ClientHello, in order. Null
            /// advertises the hybrid policy's groups and every present keypair.
            /// Borrowed.
            advertised_groups: ?[]const NamedGroup = null,
            /// Replaces the first flight's key_share entries, in order. Null
            /// shares one entry per advertised group this client can key.
            /// Borrowed.
            key_share_groups: ?[]const NamedGroup = null,
            /// As in `Listen`.
            parameters: TransportParameters = TransportParameters.empty,
            /// Optional keepalive PING interval in milliseconds while idle (0 disables).
            keep_alive_ms: u64 = 0,
            /// Enable RFC 8899 DPLPMTUD probing up to `SizingLimits.max_datagram`.
            enable_pmtud: bool = false,
            /// Optional NSS Key Log callback (`SSLKEYLOGFILE` format for Wireshark).
            key_log: ?KeyLog = null,
        };

        /// Start the socket tasks with the certificate and key from `config`.
        /// The endpoint owns the socket even if `listen` fails.
        /// Call `deinit` after either result.
        ///
        /// `allocator` is where the handshake's buffers and the streams come
        /// from, and its failure is the one new way to fail. Here and in
        /// `connect` it supplies, in this order:
        ///
        /// 1. A server's certificate chain, exactly the DER bytes it decodes
        ///    to. It is decoded first into no more than `tls.chain` bytes, or
        ///    the PEM's length if that is less, and shrunk to fit; a chain
        ///    longer than `tls.chain` is `error.NoSpace`, before anything else
        ///    is taken.
        /// 2. The handshake's flights, `driver.Flight.lengths` of each: what
        ///    this endpoint composes (a server's flight follows from its
        ///    chain), and where the peer's Initial and Handshake messages are
        ///    reassembled (they follow from `tls`).
        /// 3. The stream tables, `S.table_entry_bytes` for each entry in
        ///    `connections * streams`.
        /// 4. The pool, which takes `preheat` slots at once and hands the
        ///    peer's credit (`peer_initial`, or the parameters' stream counts)
        ///    a slot each.
        ///
        /// After that it is called only when `openStream` or `acceptStream`
        /// finds the pool empty (`S.StreamSlot`, two `stream_ring` buffers),
        /// from whichever task holds the connection's mutex, and never because
        /// of anything the peer sends. A slot freed goes back to the pool, not
        /// to the allocator; everything goes back at `deinit`.
        ///
        /// So a `FixedBufferAllocator` with `preheat` at least the slots in use
        /// at once is an endpoint with no heap at all, through this same API:
        /// every byte reserved up front, nothing allocated once it runs, and an
        /// open past the reserve `error.OutOfMemory` rather than a surprise.
        /// Slots in use at once are the live streams plus the peer's backlog
        /// (`peer_initial`): a client making N requests one after another
        /// needs `1 + peer_initial`, and a server answering N peer streams at
        /// once `N + peer_initial`.
        ///
        /// The reserve, over memory aligned to `S.allocation_alignment` and
        /// when the parameters name no stream count, is `S.listenBytes(chain)`
        /// for a chain of `chain` DER bytes, `S.connect_bytes` for a client,
        /// and `S.allocation_bytes`, the larger of them with the chain at its
        /// limit, when the certificate is not known until run time. Each is
        /// exact: one byte less is `error.OutOfMemory` from `listen` or
        /// `connect`. It is the four steps above, each aligned to what it
        /// holds:
        ///
        ///     chain + connections * Flight.lengths(tls, role, chain).total()
        ///         + connections * streams * S.table_entry_bytes
        ///         + 24 + (2 * slots - 1) * @sizeOf(S.StreamSlot)
        ///
        /// where `slots` is `max(preheat, connections * peer_initial)`, and 24
        /// is the header of the pool's arena block. The arena leaves one
        /// slot's room behind each time it grows that block in place (Zig
        /// 0.17.1), so past the first a slot costs two. A single slot takes the
        /// arena's first block instead, half again `24 + 8 + slot + 16`
        /// (12,360 bytes with the default ring), and none takes nothing.
        ///
        /// For one connection and one concurrent peer stream, a server
        /// answering one stream at a time needs two live slots. Set
        /// `preheat = 2` to reserve both, because `pooled` is
        /// `max(preheat, connections * peer_initial)`.
        ///
        /// With the default limits and the TLS fixture certificate (411 DER
        /// bytes), `S.listenBytes(411)` is 37,848 bytes on aarch64:
        ///
        /// - 411 bytes for the chain
        /// - 20,159 bytes for the handshake
        /// - 6 bytes for alignment
        /// - 4 × 1,228 = 4,912 bytes for the stream table
        /// - 12,360 bytes for the first arena block
        ///
        /// The client needs 15,846 bytes for the handshake and 2 bytes for
        /// alignment. The same table and pool bring `S.connect_bytes` to
        /// 33,120 bytes. At the chain limit of 4,096 bytes, `S.allocation_bytes`
        /// is 45,216 bytes.
        ///
        /// Give each endpoint its own allocator.
        pub fn listen(self: *Self, allocator: Allocator, config: Listen) ListenError!void {
            const nowhere: IpAddress = .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 0 } };
            self.prepare(
                allocator,
                config.io,
                config.socket,
                nowhere,
                config.parameters,
                config.keep_alive_ms,
                config.enable_pmtud,
                true,
            );
            if (S.limits.connections > Socket.max_connections) return error.TooManyConnections;
            self.alpn = config.alpn;
            self.hybrid_groups = config.hybrid_groups;
            self.classical_groups = config.classical_groups;
            try driver.validateServerGroups(config.hybrid_groups, config.classical_groups);
            try self.loadCredentials(config.certificate, config.key);
            try self.allocateFlight(.server);
            try self.allocateStreams();
            try self.socket.start();
        }

        /// Wait for the next established server connection, oldest first.
        /// The socket loop authenticates first Initials and claims free cores.
        /// A full accept queue ends the newest connection and reuses its core.
        pub fn accept(self: *Self, io: Io) AcceptError!Connection {
            try self.socket.start();
            var failure: ?ConnectionError = null;
            const accepted: ?Connection = blk: {
                try self.socket.mutex.lock(io);
                defer self.socket.mutex.unlock(io);
                while (self.accept_len == 0) {
                    if (self.socket.failure) |err| {
                        failure = err;
                        break :blk null;
                    }
                    try self.socket.changed.wait(io, &self.socket.mutex);
                }
                const core = self.takeAccepted();
                const index = (@intFromPtr(core) - @intFromPtr(&self.cores[0])) / @sizeOf(Core);
                break :blk .{
                    .core = core,
                    .generation = core.generation,
                    .negotiated_group = self.sizing.tls[index].engine.negotiatedGroup(),
                };
            };
            if (failure) |err| {
                // Drop the mutex before stopping so the sender can observe the
                // failure and exit, then return only once no task is pending.
                self.socket.stop(io);
                return err;
            }
            return accepted.?;
        }

        /// Connect to `config.peer` and return once the handshake is done. The
        /// endpoint owns the socket from here, so `deinit` follows a failed
        /// `connect` too. `allocator` is as in `listen`.
        pub fn connect(self: *Self, allocator: Allocator, config: Connect) ConnectError!Connection {
            const io = config.io;
            self.prepare(
                allocator,
                io,
                config.socket,
                config.peer,
                config.parameters,
                config.keep_alive_ms,
                config.enable_pmtud,
                false,
            );
            if (S.limits.connections > Socket.max_connections) return error.TooManyConnections;
            const preference: ?Conn.VersionPreference = if (config.fallback_version) |fallback|
                .{ .original = config.version, .fallback = fallback }
            else
                null;
            if (preference) |policy| {
                if (!policy.valid()) return error.InvalidValue;
                if (config.parameters.version_information != null) return error.InvalidValue;
            }
            try self.allocateFlight(.client);
            try self.allocateStreams();
            const index = self.claim() orelse return error.ConnectionClosed;
            const core = &self.cores[index];
            try self.beginClient(index, config, config.version, preference);
            errdefer core.close(io, 0, core.generation);
            try self.socket.start();
            core.awaitEstablished(io) catch |err| {
                if (err != error.VersionNegotiation) return err;
                const policy = preference orelse return err;
                try self.restartClient(index, config, policy);
                try core.awaitEstablished(io);
            };
            return .{
                .core = core,
                .generation = core.generation,
                .negotiated_group = self.sizing.tls[index].engine.negotiatedGroup(),
            };
        }

        /// RFC 9368 §2.4: keep the socket and allocations, not the connection.
        /// `Core.end` removed the old route before it woke the caller.
        fn restartClient(
            self: *Self,
            index: usize,
            config: Connect,
            policy: Conn.VersionPreference,
        ) ConnectError!void {
            try self.socket.mutex.lock(config.io);
            defer self.socket.mutex.unlock(config.io);
            if (self.socket.failure) |err| return err;
            const core = &self.cores[index];
            const next = core.driver.next_version orelse return error.VersionNegotiation;
            assert(next == policy.fallback);
            self.sizing.resetLoss(index);
            core.reset(self.sizing.loss(index));
            // `reset` returned the peer's stream reserve to the pool.
            const reserve = core.driver.peer_backlog;
            try core.arm(@intCast(reserve.bidi + reserve.uni));
            try self.beginClient(index, config, next, policy);
            self.socket.wakeSender();
        }

        fn beginClient(
            self: *Self,
            index: usize,
            config: Connect,
            wire: quic.packet.Version,
            preference: ?Conn.VersionPreference,
        ) ConnectError!void {
            const io = config.io;
            const core = &self.cores[index];
            self.drivers[index] = try self.startTls(io, index, .{ .client = .{
                .policy = config.trust.policy(),
                .server_name = config.server_name,
                .alpn = config.alpn,
                .hybrid = config.hybrid,
                .advertised_groups = config.advertised_groups,
                .key_share_groups = config.key_share_groups,
                .key_log = config.key_log,
            } });
            const sizing = &self.sizing;
            const storage = &core.storage;
            io.random(storage.original_id);
            io.random(storage.own_id);

            var parameters = self.parameters;
            var version_bytes: [4]u8 = undefined;
            if (parameters.version_information == null) {
                parameters.version_information = clientVersionInformation(wire, &version_bytes);
            }
            parameters.initial_source_connection_id = storage.own_id;
            var config_conn = self.machine(
                index,
                Conn.clientConfig(storage.original_id, storage.own_id, sizing.loss(index)),
            );
            config_conn.version = wire;
            config_conn.version_preference = preference;
            config_conn.version_negotiated = wire != config.version;
            config_conn.connection_id_storage = storage.adopted_id;
            config_conn.retry_storage = storage.retry_storage;
            config_conn.transport_parameters = try self.encode(index, parameters, .client);
            // RFC 9287 §3: the obligation to accept a clear QUIC bit follows the
            // parameter we just advertised, so the two are set from one value.
            config_conn.grease_quic_bit = parameters.grease_quic_bit;
            config_conn.grease_outbound = greaseCoin(io);

            core.begin(config_conn, null);
        }

        /// Stop the socket's tasks, close it, and give back everything the
        /// allocator supplied. No CONNECTION_CLOSE: that is `Connection.close`.
        fn release(self: *Self, io: Io) void {
            self.socket.stop(io);
            self.sizing.deinit();
            self.socket.close(io);
            self.pool.deinit(self.allocator);
            for (&self.cores) |*core| {
                core.driver.deinit();
                self.allocator.free(core.storage.driver_slots);
                self.allocator.free(core.storage.slots);
                self.allocator.free(core.storage.streams);
                self.allocator.free(core.storage.stream_slots);
            }
            for (&self.flights) |*flight| {
                self.allocator.free(flight.server_hello);
                self.allocator.free(flight.peer_handshake);
                self.allocator.free(flight.peer_initial);
                self.allocator.free(flight.out);
            }
            self.allocator.free(self.chain);
        }

        /// Remove this endpoint from the registered list, if it is on it.
        /// Only nodes that were registered are dereferenced, so an endpoint
        /// the caller built with `undefined` is safe here.
        fn unregister(self: *Self, io: Io) bool {
            Registry.mutex.lockUncancelable(io);
            defer Registry.mutex.unlock(io);
            var it = Registry.head;
            while (it) |node| : (it = node.owned_next) {
                if (node != self) continue;
                if (node.owned_prev) |prev| prev.owned_next = node.owned_next else Registry.head = node.owned_next;
                if (node.owned_next) |next| next.owned_prev = node.owned_prev;
                node.owned_prev = null;
                node.owned_next = null;
                return true;
            }
            return false;
        }

        fn register(self: *Self, io: Io) void {
            Registry.mutex.lockUncancelable(io);
            defer Registry.mutex.unlock(io);
            self.owned_prev = null;
            self.owned_next = Registry.head;
            if (Registry.head) |head| head.owned_prev = self;
            Registry.head = self;
        }

        /// Cancel the socket's tasks, return once neither runs, close the
        /// socket, and give back everything the allocator supplied. No
        /// CONNECTION_CLOSE: that is `Connection.close`.
        pub fn deinit(self: *Self, io: Io) void {
            if (self.unregister(io)) self.release(io);
            self.* = undefined;
        }

        fn prepare(
            self: *Self,
            allocator: Allocator,
            io: Io,
            socket: Io.net.Socket,
            peer: IpAddress,
            parameters: TransportParameters,
            keep_alive_ms: u64,
            enable_pmtud: bool,
            allow_accept: bool,
        ) void {
            // A second `listen` or `connect` on the same endpoint replaces
            // the socket and every allocation. Nothing may still be running
            // on the storage, and what the last attempt took goes back first.
            const reused = self.unregister(io);
            if (reused) self.release(io);
            self.sizing.prepare();
            self.parameters = S.advertised(parameters);
            // §4.6: credit the table cannot back turns a legal peer into a
            // connection error, which `Conn.init` refuses too.
            const bidi = self.parameters.initial_max_streams_bidi orelse 0;
            const uni = self.parameters.initial_max_streams_uni orelse 0;
            assert(bidi + uni <= S.limits.streams);
            // Empty first, so `deinit` frees what exists whichever allocation
            // after this fails.
            self.allocator = allocator;
            for (&self.flights) |*flight| flight.* = .empty;
            self.chain = &.{};
            self.pool = .empty;
            self.pool_capacity = 0;
            self.accept_head = 0;
            self.accept_len = 0;
            var seed: u64 = undefined;
            io.random(mem.asBytes(&seed));
            self.socket.init(.{
                .io = io,
                .socket = socket,
                .connections = &self.cores,
                .capacity = S.limits.connections,
                .allow_accept = allow_accept,
                .handler = .{
                    .context = self,
                    .accept = acceptDatagram,
                    .established = establishedConnection,
                    .closed = closedConnection,
                },
                .storage = self.sizing.socketStorage(),
                .events = .init(&self.sizing.acked, &self.sizing.lost),
                .seed = seed,
                .id_len = own_id_len,
            });
            for (0..S.limits.connections) |index| {
                const generation: u64 = if (reused) self.cores[index].generation +% 1 else 0;
                self.cores[index].init(.{
                    .socket = &self.socket,
                    .peer = peer,
                    .conn = &self.connections[index],
                    .storage = self.sizing.coreStorage(index),
                    .loss = self.sizing.loss(index),
                    .idle_timeout_ms = self.parameters.max_idle_timeout orelse 0,
                    .max_ack_delay_ms = self.parameters.maxAckDelay(),
                    .keep_alive_ms = keep_alive_ms,
                    .ack_eliciting_threshold = S.limits.ack_eliciting_threshold,
                    .enable_pmtud = enable_pmtud,
                    .pool = .{ .context = self, .create = createSlot, .destroy = destroySlot },
                    .peer_streams = .{ .bidi = bidi, .uni = uni },
                    .generation = generation,
                });
            }
            self.register(io);
        }

        /// Decode the certificate chain into exactly the bytes it takes, and
        /// load the key. The chain is decoded first into no more than the PEM
        /// (which always holds its DER) or `tls.chain`, whichever is less, and
        /// that is then shrunk to fit: in place where the allocator can, which
        /// a `FixedBufferAllocator` always can for its newest allocation, and
        /// otherwise by decoding again into an allocation of the exact size.
        fn loadCredentials(self: *Self, certificate: []const u8, key: []const u8) ListenError!void {
            const first = &self.sizing.tls[0];
            self.chain = try self.allocator.alloc(u8, @min(certificate.len, S.limits.tls.chain));
            const used = try first.decodeChain(self.chain, certificate);
            if (self.allocator.resize(self.chain, used)) {
                self.chain = self.chain[0..used];
            } else {
                self.allocator.free(self.chain);
                self.chain = &.{};
                self.chain = try self.allocator.alloc(u8, used);
                const again = try first.decodeChain(self.chain, certificate);
                assert(again == used);
            }
            for (&self.sizing.tls, 0..) |*tls, index| {
                const again = try tls.decodeChain(self.chain, certificate);
                assert(again == used);
                try tls.loadKey(key);
                self.credentials[index] = try tls.credentials();
            }
        }

        /// The handshake's flights, before the stream table, so the pool is
        /// still the newest allocation once they are taken. A server's follow
        /// from the chain it loaded.
        fn allocateFlight(self: *Self, role: driver.Role) Allocator.Error!void {
            const lengths = driver.Flight.lengths(S.limits.tls, role, @intCast(self.chain.len));
            for (&self.flights) |*flight| {
                flight.out = try self.allocator.alloc(u8, lengths.out);
                flight.peer_initial = try self.allocator.alloc(u8, lengths.peer_initial);
                flight.peer_handshake = try self.allocator.alloc(u8, lengths.peer_handshake);
                flight.server_hello = try self.allocator.alloc(u8, lengths.server_hello);
            }
        }

        /// The stream table whole, then the pool: last, so that on a
        /// `FixedBufferAllocator` the pool's block is the newest allocation and
        /// grows in place. Then every stream the peer may open has its buffers
        /// before the first datagram can open it (§4.6).
        fn allocateStreams(self: *Self) Allocator.Error!void {
            const count = S.limits.streams;
            for (&self.cores) |*core| {
                core.storage.stream_slots = try self.allocator.alloc(StreamTable.Slot, count);
                const streams = try self.allocator.alloc(Conn.Stream, count);
                const slots = self.allocator.alloc(Core.Slot, count) catch |err| {
                    self.allocator.free(streams);
                    return err;
                };
                const driver_slots = self.allocator.alloc(quic.Driver.Slot, count) catch |err| {
                    self.allocator.free(slots);
                    self.allocator.free(streams);
                    return err;
                };
                core.attach(streams, slots, driver_slots);
            }
            self.pool = try .initCapacity(self.allocator, S.limits.preheat);
            self.pool_capacity = S.limits.preheat;
            const bidi = self.parameters.initial_max_streams_bidi orelse 0;
            const uni = self.parameters.initial_max_streams_uni orelse 0;
            for (&self.cores) |*core| try core.arm(@intCast(bidi + uni));
        }

        /// `Core.Pool.create`: a slot off the free list, or a new one.
        fn createSlot(context: *anyopaque) Allocator.Error!Core.Buffers {
            const self: *Self = @ptrCast(@alignCast(context));
            const grows = self.pool.free_list.first == null;
            const slot = try self.pool.create(self.allocator);
            if (grows) self.pool_capacity += 1;
            return .{ .send = &slot.send, .recv = &slot.recv, .recv_limit = 0 };
        }

        /// `Core.Pool.destroy`: back on the free list, from the buffers alone.
        fn destroySlot(context: *anyopaque, buffers: Core.Buffers) void {
            const self: *Self = @ptrCast(@alignCast(context));
            assert(buffers.send.len == S.limits.stream_ring);
            const send: *[S.limits.stream_ring]u8 = buffers.send[0..S.limits.stream_ring];
            const slot: *S.StreamSlot = @fieldParentPtr("send", send);
            assert(buffers.recv.ptr == &slot.recv);
            self.pool.destroy(@alignCast(slot));
        }

        /// Build one connection's handshake over its own flight. The Hello
        /// random and the ephemeral keys come from the platform.
        fn startTls(self: *Self, io: Io, index: usize, config: driver.Config) driver.Error!quic.handshake.Driver {
            var random: [32]u8 = undefined;
            io.random(&random);
            const tls = &self.sizing.tls[index];
            tls.restart();
            return tls.start(self.flights[index], config, random);
        }

        /// Claim a free core. A closed core is reset only after its old handles
        /// lose their generation, and its loss state starts empty.
        fn claim(self: *Self) ?usize {
            for (&self.cores, 0..) |*core, index| {
                switch (core.phase) {
                    .listening => return index,
                    .closed => {
                        // `accept` still owns this core's result. Reuse starts
                        // only after the application collects it.
                        if (core.accept_state == .queued) continue;
                        self.sizing.resetLoss(index);
                        core.reset(self.sizing.loss(index));
                        return index;
                    },
                    .handshaking, .established => {},
                }
            }
            return null;
        }

        /// `Socket.Handler.accept`: authenticate a first Initial, then claim a
        /// core and run the same server begin path as the single-connection shell.
        fn acceptDatagram(context: *anyopaque, from: *const IpAddress, data: []u8) void {
            const self: *Self = @ptrCast(@alignCast(context));
            const opening = Conn.Opening.fromDatagram(
                data,
                self.socket.storage.opening_ids,
                self.parameters.grease_quic_bit,
            ) catch return;
            opening.authenticate(data, self.socket.storage.scratch, self.socket.storage.plaintext) catch return;
            const index = self.claim() orelse return;
            // The machine borrows its IDs from its own core, not the shared
            // opening scratch that the next first Initial overwrites.
            const owned = Conn.Opening.fromDatagram(
                data,
                self.cores[index].storage.connection_ids,
                self.parameters.grease_quic_bit,
            ) catch unreachable;
            self.begin(self.socket.io, index, owned, data, from.*) catch return;
        }

        /// `Socket.Handler.established`: queue oldest first.
        fn establishedConnection(context: *anyopaque, connection: *Core) void {
            const self: *Self = @ptrCast(@alignCast(context));
            if (!self.socket.allow_accept) return;
            assert(connection.accept_state == .none);
            assert(self.accept_len < self.accepted.len);
            const tail = (self.accept_head + self.accept_len) % self.accepted.len;
            self.accepted[tail] = connection;
            connection.accept_state = .queued;
            self.accept_len += 1;
        }

        /// `Socket.Handler.closed`: retire a queued close so its core can be
        /// reused immediately. `accept` returns established connections only.
        fn closedConnection(context: *anyopaque, connection: *Core) void {
            const self: *Self = @ptrCast(@alignCast(context));
            if (!self.socket.allow_accept) return;
            if (connection.accept_state != .queued) return;
            var index: u16 = 0;
            while (index < self.accept_len) : (index += 1) {
                const at = (self.accept_head + index) % self.accepted.len;
                if (self.accepted[at] != connection) continue;
                while (index + 1 < self.accept_len) : (index += 1) {
                    const target = (self.accept_head + index) % self.accepted.len;
                    const from = (self.accept_head + index + 1) % self.accepted.len;
                    self.accepted[target] = self.accepted[from];
                }
                self.accept_len -= 1;
                connection.accept_state = .none;
                return;
            }
            unreachable;
        }

        fn takeAccepted(self: *Self) *Core {
            assert(self.accept_len > 0);
            const connection = self.accepted[self.accept_head];
            connection.accept_state = .handed;
            self.accept_head = @intCast((self.accept_head + 1) % self.accepted.len);
            self.accept_len -= 1;
            return connection;
        }

        /// A server's machine, named by the client's first Initial (§7.2).
        fn begin(
            self: *Self,
            io: Io,
            index: usize,
            opening: Conn.Opening,
            first: []u8,
            from: IpAddress,
        ) (driver.Error || TransportParameters.Error)!void {
            self.drivers[index] = try self.startTls(io, index, .{ .server = .{
                .credentials = self.credentials[index],
                .alpn = self.alpn,
                .hybrid_groups = self.hybrid_groups,
                .classical_groups = self.classical_groups,
            } });
            const sizing = &self.sizing;
            const core = &self.cores[index];
            const storage = &core.storage;
            io.random(storage.own_id);
            var parameters = self.parameters;
            parameters.version_information = .{
                .chosen = opening.version,
                .available = if (self.parameters.version_information) |info| info.available else &deployed_versions,
            };
            parameters.original_destination_connection_id = opening.destination_connection_id;
            parameters.initial_source_connection_id = storage.own_id;
            var config = self.machine(index, opening.serverConfig(storage.own_id, sizing.loss(index)));
            config.transport_parameters = try self.encode(index, parameters, .server);
            config.grease_quic_bit = parameters.grease_quic_bit;
            config.grease_outbound = greaseCoin(io);
            core.peer = from;
            core.begin(config, first);
        }

        /// Fill in what every machine this endpoint builds shares.
        fn machine(self: *Self, index: usize, base: Conn.Config) Conn.Config {
            var config = base;
            config.tls = self.drivers[index];
            config.crypto = self.cores[index].storage.crypto;
            config.crypto_sent = self.cores[index].storage.crypto_sent;
            config.stream_slots = self.cores[index].storage.stream_slots;
            config.streams = self.cores[index].storage.streams;
            config.receive_limit = S.receive_limit;
            config.max_streams_bidi = self.parameters.initial_max_streams_bidi orelse 0;
            config.max_streams_uni = self.parameters.initial_max_streams_uni orelse 0;
            return config;
        }

        fn encode(
            self: *Self,
            index: usize,
            parameters: TransportParameters,
            role: TransportParameters.Role,
        ) TransportParameters.Error![]const u8 {
            var writer: quic.Writer = .init(self.cores[index].storage.parameter_bytes);
            try TransportParameters.encode(&writer, parameters, role);
            return writer.written();
        }
    };
}

/// One QUIC connection: a handle on its endpoint's machine and tasks, which is
/// why it is a value and why it outlives no `Endpoint.deinit`.
pub const Connection = struct {
    core: *Core,
    /// The connection generation this handle names, so a reused core cannot
    /// make an old handle act on a later connection.
    generation: u64,
    /// The TLS 1.3 key-exchange group negotiated during the handshake.
    negotiated_group: ?NamedGroup = null,

    /// The TLS 1.3 key-exchange group negotiated for this connection.
    pub fn negotiatedGroup(self: Connection) ?NamedGroup {
        return self.negotiated_group;
    }

    pub const AcceptStreamError = ConnectionError || Io.Cancelable;
    /// `error.OutOfMemory` is the pool, which could not grow: the connection
    /// goes on as it was.
    pub const OpenStreamError = ConnectionError || Io.Cancelable || Allocator.Error;

    /// Wait for the next stream the peer opens, lowest ID first.
    ///
    /// Its buffers were ready before the peer could open it. Taking it lets
    /// the peer open one more, once the pool supplies the slot that stream
    /// will land in; a pool that cannot is not an error here, and the peer
    /// waits for credit until a stream closes (§4.6).
    ///
    /// An accepted implicit stream can have no bytes yet. `Stream.read` waits
    /// for them.
    ///
    /// A peer that opens more than this endpoint advertised has broken §4.6.
    /// The connection ends with `error.StreamLimit`, whether the peer exceeded
    /// the advertised limit or the table has no free slot.
    pub fn acceptStream(self: Connection, io: Io) AcceptStreamError!Stream {
        return self.stream(try self.core.acceptStream(io, self.generation));
    }

    /// Open a stream, waiting while the peer grants no credit for one (§4.6).
    /// `error.StreamLimit` when every slot is held, or kept for the streams
    /// the peer may open: close a stream first. `error.OutOfMemory` when the
    /// pool is empty and the allocator refuses another slot.
    pub fn openStream(self: Connection, io: Io, direction: Direction) OpenStreamError!Stream {
        return self.stream(try self.core.openStream(io, direction, self.generation));
    }

    /// Send what the streams still owe, then CONNECTION_CLOSE with NO_ERROR
    /// (§10.2). A single-connection endpoint stops its tasks. A pool keeps
    /// the other connections running and makes this core reusable.
    pub fn close(self: Connection, io: Io) void {
        self.core.close(io, 0, self.generation);
    }

    /// As `close`, with an application error `code` (§20.2).
    pub fn closeWith(self: Connection, io: Io, code: u64) void {
        self.core.close(io, code, self.generation);
    }

    fn stream(self: Connection, held: Core.Held) Stream {
        return .{
            .core = self.core,
            .index = held.index,
            .generation = held.generation,
            .connection_generation = self.generation,
            .id = held.id,
        };
    }
};

/// One QUIC stream: its slot and the generation that slot had when this handle
/// was made, so a handle kept past `close` is `error.StreamClosed` and never
/// someone else's stream.
pub const Stream = struct {
    core: *Core,
    index: u16,
    generation: u32,
    /// The connection generation this stream belongs to, distinct from the
    /// stream slot's generation.
    connection_generation: u64,
    /// §2.1: the wire stream id. A protocol above QUIC keys its streams by this
    /// number, so it is part of the handle rather than hidden in the machine.
    id: u64,

    pub const ReadError = ConnectionError || error{
        /// The peer reset the stream (§3.2).
        StreamReset,
        /// This handle was closed.
        StreamClosed,
    } || Io.Cancelable;

    pub const WriteError = ConnectionError || error{
        /// The peer asked this endpoint to stop sending (§3.5).
        StreamReset,
        /// This handle was closed, or the send half shut down.
        StreamClosed,
    } || Io.Cancelable;

    pub const ShutdownError = ConnectionError || error{StreamClosed} || Io.Cancelable;

    /// Read what has arrived into `data`, in order, waiting while there is
    /// none. 0 is the end of the stream: the peer's FIN, or `shutdown(.recv)`.
    /// A stream that only sends is `error.WrongDirection`.
    pub fn read(self: Stream, io: Io, data: [][]u8) ReadError!usize {
        const core = self.core;
        try core.socket.mutex.lock(io);
        defer core.socket.mutex.unlock(io);
        while (true) {
            if (core.generation != self.connection_generation) return error.ConnectionClosed;
            const entry = try core.held(self.index, self.generation);
            if (!entry.canRecv()) return error.WrongDirection;
            if (try readAvailable(&entry.recv, data)) |count| {
                // A read is what opens the window (§4.2), so the sender may now
                // owe the peer a MAX_STREAM_DATA or MAX_DATA.
                if (count > 0 and core.conn.hasFlowControlOwed()) {
                    core.socket.wakeSender();
                }
                return count;
            }
            try core.alive();
            try core.storage.slots[self.index].changed.wait(io, &core.socket.mutex);
        }
    }

    /// Queue as much of `bytes` as the send ring holds and wake the sender.
    /// Returns how many were queued. A full ring waits for the peer to
    /// acknowledge bytes, which frees their storage for later offsets.
    pub fn write(self: Stream, io: Io, bytes: []const u8) WriteError!usize {
        const core = self.core;
        try core.socket.mutex.lock(io);
        defer core.socket.mutex.unlock(io);
        while (true) {
            const count = self.writeAvailable(io, bytes) catch |err| switch (err) {
                error.NoSpace => {
                    const slot = &core.storage.slots[self.index];
                    slot.write_waiters += 1;
                    core.write_waiters += 1;
                    defer {
                        slot.write_waiters -= 1;
                        core.write_waiters -= 1;
                    }
                    try slot.changed.wait(io, &core.socket.mutex);
                    continue;
                },
                else => |e| return e,
            };
            return count;
        }
    }

    /// `write` without the wait: `error.NoSpace` when the send ring is full.
    /// The caller keeps the unaccepted suffix and retries after the peer
    /// acknowledges more bytes.
    pub fn tryWrite(self: Stream, io: Io, bytes: []const u8) WriteError!usize {
        const core = self.core;
        try core.socket.mutex.lock(io);
        defer core.socket.mutex.unlock(io);
        return self.writeAvailable(io, bytes);
    }

    /// Wait until `write` can accept a byte or fails. This lets an upper-layer
    /// mutex be released while peer progress is the only way forward.
    pub fn waitWrite(self: Stream, io: Io) WriteError!void {
        const core = self.core;
        try core.socket.mutex.lock(io);
        defer core.socket.mutex.unlock(io);
        const slot = &core.storage.slots[self.index];
        while (try self.sendRoom() == 0) {
            slot.write_waiters += 1;
            core.write_waiters += 1;
            defer {
                slot.write_waiters -= 1;
                core.write_waiters -= 1;
            }
            try slot.changed.wait(io, &core.socket.mutex);
        }
    }

    /// One nonblocking write with the connection's mutex held.
    fn writeAvailable(self: Stream, _: Io, bytes: []const u8) WriteError!usize {
        if (self.core.generation != self.connection_generation) return error.ConnectionClosed;
        if (bytes.len == 0) return 0;
        const room = try self.sendRoom();
        if (room == 0) return error.NoSpace;
        const count = @min(room, bytes.len);
        const entry = try self.core.held(self.index, self.generation);
        entry.send.write(bytes[0..count]) catch unreachable;
        if (self.core.socket.started) {
            self.core.flushDirect();
        } else {
            self.core.socket.wakeSender();
        }
        return count;
    }

    /// Free send-ring bytes, or zero when peer progress is required.
    fn sendRoom(self: Stream) WriteError!usize {
        const core = self.core;
        if (core.generation != self.connection_generation) return error.ConnectionClosed;
        const entry = try core.held(self.index, self.generation);
        try core.alive();
        if (!entry.canSend()) return error.WrongDirection;
        const send = &entry.send;
        if (send.stop_sending_code != null) return error.StreamReset;
        if (send.reset_code != null or send.final_size != null) return error.StreamClosed;
        assert(send.acked <= send.written);
        assert(send.written - send.acked <= send.buffer.len);
        return send.buffer.len - @as(usize, @intCast(send.written - send.acked));
    }

    /// End one half of the stream, or both, the way QUIC can:
    ///
    /// - `.send`: FIN after the bytes already written; reads go on.
    /// - `.recv`: STOP_SENDING, and reads return 0 from here.
    /// - `.both`: RESET_STREAM, then STOP_SENDING.
    ///
    /// Both frames carry application error code 0, the "nothing wrong" path.
    /// Use `reset` or `stopSending` to put a non-zero code on the wire. A half
    /// that is already over, or that a unidirectional stream never had, is
    /// left alone.
    pub fn shutdown(self: Stream, io: Io, how: ShutdownHow) ShutdownError!void {
        const core = self.core;
        try core.socket.mutex.lock(io);
        defer core.socket.mutex.unlock(io);
        if (core.generation != self.connection_generation) return error.ConnectionClosed;
        _ = try core.held(self.index, self.generation);
        try core.alive();
        switch (how) {
            .send => core.finishSending(self.index),
            .recv => core.stopReceiving(self.index, 0),
            .both => {
                core.resetSending(self.index, 0);
                core.stopReceiving(self.index, 0);
            },
        }
        core.storage.slots[self.index].changed.broadcast(io);
        core.socket.wakeSender();
    }

    /// §19.4: abandon the send half with RESET_STREAM carrying application
    /// error `code`. A half that already ended, or was already reset, is left
    /// alone; the receive half goes on.
    pub fn reset(self: Stream, io: Io, code: u64) ShutdownError!void {
        const core = self.core;
        try core.socket.mutex.lock(io);
        defer core.socket.mutex.unlock(io);
        if (core.generation != self.connection_generation) return error.ConnectionClosed;
        _ = try core.held(self.index, self.generation);
        try core.alive();
        core.resetSending(self.index, code);
        core.storage.slots[self.index].changed.broadcast(io);
        core.socket.wakeSender();
    }

    /// §19.5: ask the peer to stop sending with application error `code`.
    /// Reads return 0 from here. A receive half that is already over is left
    /// alone; the send half goes on. The first code wins: a second call, or a
    /// later `close`, does not rewrite it or put a second frame on the wire.
    pub fn stopSending(self: Stream, io: Io, code: u64) ShutdownError!void {
        const core = self.core;
        try core.socket.mutex.lock(io);
        defer core.socket.mutex.unlock(io);
        if (core.generation != self.connection_generation) return error.ConnectionClosed;
        _ = try core.held(self.index, self.generation);
        try core.alive();
        core.stopReceiving(self.index, code);
        core.storage.slots[self.index].changed.broadcast(io);
        core.socket.wakeSender();
    }

    /// Close both directions and release the handle: a FIN after what was
    /// written, STOP_SENDING if the peer could still send. The slot is reused
    /// once both halves are over. A closed handle is a no-op here and
    /// `error.StreamClosed` everywhere else.
    pub fn close(self: Stream, io: Io) void {
        const core = self.core;
        core.socket.mutex.lockUncancelable(io);
        defer core.socket.mutex.unlock(io);
        if (core.generation != self.connection_generation) return;
        _ = core.held(self.index, self.generation) catch return;
        if (core.phase != .closed) {
            core.finishSending(self.index);
            core.stopReceiving(self.index, 0);
        }
        core.release(self.index);
        core.socket.wakeSender();
    }

    /// A `std.Io.Reader` over `read`, as `Io.net.Stream.Reader` is over a
    /// socket: hand `&reader.interface` to anything that takes a reader. The
    /// peer's FIN is `error.EndOfStream`; a failed `read` is
    /// `error.ReadFailed`, and `err` holds why.
    pub const Reader = struct {
        io: Io,
        interface: Io.Reader,
        stream: Stream,
        err: ?Error,

        pub const Error = ReadError;

        /// The most slices one `read` fills: the caller's and the buffer.
        const max_vectors = 8;

        pub fn init(stream: Stream, io: Io, buffer: []u8) Reader {
            return .{
                .io = io,
                .interface = .{
                    .vtable = &.{
                        .stream = streamImpl,
                        .readVec = readVec,
                    },
                    .buffer = buffer,
                    .seek = 0,
                    .end = 0,
                },
                .stream = stream,
                .err = null,
            };
        }

        fn streamImpl(io_r: *Io.Reader, io_w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
            const dest = limit.slice(try io_w.writableSliceGreedy(1));
            var data: [1][]u8 = .{dest};
            const n = try readVec(io_r, &data);
            io_w.advance(n);
            return n;
        }

        fn readVec(io_r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
            const r: *Reader = @alignCast(@fieldParentPtr("interface", io_r));
            var vectors: [max_vectors][]u8 = undefined;
            const dest_n, const data_size = try io_r.writableVector(&vectors, data);
            const dest = vectors[0..dest_n];
            // `read` returns 0 for no room as well as for the FIN, so an empty
            // destination would read as the end of the stream.
            assert(dest[0].len > 0);
            const n = r.stream.read(r.io, dest) catch |err| {
                r.err = err;
                return error.ReadFailed;
            };
            if (n == 0) return error.EndOfStream;
            if (n > data_size) {
                r.interface.end += n - data_size;
                return data_size;
            }
            return n;
        }
    };

    /// A `std.Io.Writer` over `write`, as `Io.net.Stream.Writer` is over a
    /// socket. What it drains is queued for the connection's sender, which
    /// carries it in STREAM frames; a failed `write` is `error.WriteFailed`,
    /// and `err` holds why. The FIN is still `shutdown(.send)` or `close`.
    pub const Writer = struct {
        io: Io,
        interface: Io.Writer,
        stream: Stream,
        err: ?Error = null,

        pub const Error = WriteError;

        pub fn init(stream: Stream, io: Io, buffer: []u8) Writer {
            return .{
                .io = io,
                .stream = stream,
                .interface = .{
                    .vtable = &.{ .drain = drain },
                    .buffer = buffer,
                },
            };
        }

        /// One `write` per call, of the buffer first and then of the first
        /// slice of `data` with bytes in it: `write` takes one slice, and a
        /// short drain is the interface's to repeat.
        fn drain(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const w: *Writer = @alignCast(@fieldParentPtr("interface", io_w));
            assert(data.len > 0);
            const buffered = io_w.buffered();
            if (buffered.len > 0) return io_w.consume(try w.send(buffered));
            for (data[0 .. data.len - 1]) |bytes| {
                if (bytes.len > 0) return w.send(bytes);
            }
            const pattern = data[data.len - 1];
            if (pattern.len == 0 or splat == 0) return 0;
            // One copy of the pattern; the interface counts the rest.
            return w.send(pattern);
        }

        fn send(w: *Writer, bytes: []const u8) Io.Writer.Error!usize {
            assert(bytes.len > 0);
            const n = w.stream.write(w.io, bytes) catch |err| {
                w.err = err;
                return error.WriteFailed;
            };
            assert(n > 0);
            return n;
        }
    };

    /// What a read can return now, or null when it has to wait.
    fn readAvailable(recv: *quic.ReceiveStream, data: [][]u8) error{StreamReset}!?usize {
        switch (recv.state) {
            .reset_recvd => {
                _ = recv.readReset() catch unreachable;
                return error.StreamReset;
            },
            .reset_read => return error.StreamReset,
            .recv, .size_known, .data_recvd, .data_read => {},
        }
        var count: usize = 0;
        var capacity: usize = 0;
        for (data) |buffer| {
            capacity += buffer.len;
            // Only a reset refuses a read, and that is handled above.
            const taken = recv.readInto(buffer) catch unreachable;
            count += taken;
            if (taken < buffer.len) break;
        }
        if (count > 0) return count;
        if (recv.state == .data_read) return 0;
        if (recv.stop_sending_code != null) return 0;
        if (capacity == 0) return 0;
        return null;
    }
};

// -- Tests -------------------------------------------------------------------
//
// What needs no handshake. The handshake, streams in both directions, a
// canceled read, a stale handle, `deinit` with the tasks running, and
// `Stream.Reader` and `Stream.Writer` are in examples/hq.zig, which has a real
// TLS driver.

test "SizingLimits, every dependent length follows from its numbers" {
    const S = Sizing(.{
        .streams = 3,
        .stream_ring = 100,
        .sent_packets = 5,
        .crypto = 7,
        .datagram = 1300,
        .tls = .{ .post_handshake = 9 },
        .peer_initial = 2,
    });
    var sizing: S = undefined;
    const slot: S.StreamSlot = undefined;
    try testing.expectEqual(@as(u64, 300), S.receive_limit);
    try testing.expectEqual(3, sizing.stream_events.len);
    try testing.expectEqual(100, slot.recv.len);
    try testing.expectEqual(100, slot.send.len);
    try testing.expectEqual(5, sizing.sent[0][2].len);
    try testing.expectEqual(5, sizing.lost.len);
    try testing.expectEqual(5, sizing.records[0].len);
    try testing.expectEqual(5, sizing.sent_streams[0].len);
    try testing.expectEqual(7, sizing.cryptoReceived(0).handshake.len);
    try testing.expectEqual(7, sizing.cryptoSent(0).handshake.len);
    // The application level receives one post-handshake message and sends
    // nothing (`SizingLimits.crypto`).
    try testing.expectEqual(9, sizing.cryptoReceived(0).app.len);
    try testing.expectEqual(0, sizing.cryptoSent(0).app.len);
    try testing.expectEqual(1300, sizing.datagram_out.len);
    try testing.expectEqual(6, sizing.control.len);

    // The rings are the pool's: a larger one changes the slot, not the sizing.
    try testing.expectEqual(@sizeOf(S), @sizeOf(Sizing(.{
        .streams = 3,
        .stream_ring = 100_000,
        .sent_packets = 5,
        .crypto = 7,
        .datagram = 1300,
        .tls = .{ .post_handshake = 9 },
    })));
    try testing.expectEqual(200, @sizeOf(S.StreamSlot));

    const advertised = S.advertised(.{
        .max_idle_timeout = 30,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    });
    try testing.expectEqual(@as(?u64, 300), advertised.initial_max_data);
    try testing.expectEqual(@as(?u64, 100), advertised.initial_max_stream_data_bidi_remote);
    try testing.expectEqual(@as(?u64, 2), advertised.initial_max_streams_bidi);
    try testing.expectEqual(@as(?u64, 1300), advertised.max_udp_payload_size);
    try testing.expectEqual(@as(?u64, 30), advertised.max_idle_timeout);
}

/// The loopback fixtures, which tls ships and the build hands this module.
const test_certificate = @embedFile("tls_server_crt");
const test_key = @embedFile("tls_server_key");

test "RFC 9287 §3.1, the greasing coin uses the low bit" {
    try testing.expect(!coinFrom(0x00));
    try testing.expect(coinFrom(0x01));
    try testing.expect(!coinFrom(0xfe));
    try testing.expect(coinFrom(0xff));
}

test "RFC 9000 §17.2.5, a client endpoint reserves room for a Retry" {
    // A Retry's token and name have to outlive the datagram they arrived in,
    // because every later Initial carries the token. Nothing issues a Retry in
    // this build yet, so without a reservation the first one a real server sent
    // would fail with `error.NoSpace` — which is what happened before this
    // buffer existed.
    var sizing: Sizing(.{ .connections = 4 }) = undefined;
    for (0..4) |index| {
        try testing.expectEqual(retry_capacity, sizing.coreStorage(index).retry_storage.len);
    }
}

test "SizingLimits.datagram defaults to 1280 for pre-PMTU-discovery interop" {
    const defaults: SizingLimits = .{};
    try testing.expectEqual(@as(u16, 1280), defaults.datagram);
    try testing.expect(defaults.datagram <= 1280);
}

test "SizingLimits.connections reserves four connections" {
    const one = Sizing(.{});
    const four = Sizing(.{ .connections = 4 });
    // The AEAD cache makes Endpoint's size depend on the target's hardware
    // crypto features, so assert only that the connection arrays scale.
    try testing.expect(@sizeOf(Endpoint(one)) > 0);
    try testing.expect(@sizeOf(Endpoint(four)) > @sizeOf(Endpoint(one)));
    try testing.expectEqual(1228, one.table_entry_bytes);
    try testing.expectEqual(37848, one.listenBytes(411));
    try testing.expectEqual(33120, one.connect_bytes);
    try testing.expectEqual(45216, one.allocation_bytes);

    try testing.expectEqual(158064, four.listenBytes(411));
    try testing.expectEqual(140400, four.connect_bytes);
    try testing.expectEqual(176488, four.allocation_bytes);
}

test "SizingLimits.connections above Socket.max_connections is refused at listen" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const any: IpAddress = .{ .ip4 = .loopback(0) };
    var endpoint: Endpoint(Sizing(.{ .connections = Socket.max_connections + 1 })) = undefined;
    try testing.expectError(error.TooManyConnections, endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = try any.bind(io, .{ .mode = .dgram }),
        .certificate = test_certificate,
        .key = test_key,
    }));
    endpoint.deinit(io);
}

/// File scope: an endpoint is tens of kilobytes and must not move.
var test_endpoint: Endpoint(Sizing(.{})) = undefined;

test "RFC 9000 §14.1, accept drops what cannot start a connection, and is cancelable" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var address: IpAddress = undefined;
    const socket = bound: {
        var port: u16 = 47501;
        while (port < 47551) : (port += 1) {
            address = .{ .ip4 = .loopback(port) };
            break :bound address.bind(io, .{ .mode = .dgram, .protocol = .udp }) catch continue;
        }
        return error.NoFreePort;
    };
    const local: IpAddress = .{ .ip4 = .loopback(0) };
    const sender = try local.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sender.close(io);

    try test_endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = socket,
        .certificate = test_certificate,
        .key = test_key,
    });
    defer test_endpoint.deinit(io);

    var accepting = try io.concurrent(Endpoint(Sizing(.{})).accept, .{ &test_endpoint, io });
    // A short datagram, then a full-size one that is not QUIC at all.
    const junk: [1200]u8 = @splat(0x40);
    try sender.send(io, &address, junk[0..20]);
    try sender.send(io, &address, &junk);
    try testing.expectError(error.Canceled, accepting.cancel(io));
    try testing.expectEqual(Core.Phase.listening, test_endpoint.cores[0].phase);
}

test "accept returns the socket's receive failure" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const any: IpAddress = .{ .ip4 = .loopback(0) };
    try test_endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = try any.bind(io, .{ .mode = .dgram }),
        .certificate = test_certificate,
        .key = test_key,
    });
    defer test_endpoint.deinit(io);
    try test_endpoint.socket.mutex.lock(io);
    test_endpoint.socket.failure = error.NetworkDown;
    test_endpoint.socket.changed.broadcast(io);
    test_endpoint.socket.mutex.unlock(io);
    try testing.expectError(error.NetworkDown, test_endpoint.accept(io));
}

test "a queued close retires before its core is reused" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const any: IpAddress = .{ .ip4 = .loopback(0) };
    var endpoint: Endpoint(Sizing(.{ .connections = 4 })) = undefined;
    try endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = try any.bind(io, .{ .mode = .dgram }),
        .certificate = test_certificate,
        .key = test_key,
    });
    defer endpoint.deinit(io);

    endpoint.cores[0].phase = .closed;
    endpoint.cores[0].failure = error.HandshakeFailed;
    endpoint.cores[0].accept_state = .queued;
    endpoint.accepted[0] = &endpoint.cores[0];
    endpoint.accept_len = 1;
    Endpoint(Sizing(.{ .connections = 4 })).closedConnection(&endpoint, &endpoint.cores[0]);
    try testing.expectEqual(@as(u16, 0), endpoint.accept_len);
    try testing.expectEqual(Core.AcceptState.none, endpoint.cores[0].accept_state);
    var junk: [Conn.min_initial_datagram]u8 = @splat(0x40);
    Endpoint(Sizing(.{ .connections = 4 })).acceptDatagram(&endpoint, &any, &junk);
    try testing.expectEqual(@as(usize, 0), endpoint.claim().?);
    try testing.expectEqual(Core.Phase.listening, endpoint.cores[0].phase);
}

/// A version 1 Initial from a client that named the server `dcid`, sealed under
/// the keys that name seeds (§5.2 of RFC 9001) and padded to 1200 bytes
/// (§14.1). Its payload is a PING and padding: enough to open, and no CRYPTO.
fn clientInitial(out: *[Conn.min_initial_datagram]u8, dcid: *const [8]u8) void {
    out[0..5].* = .{ 0xc3, 0, 0, 0, 1 };
    out[5] = dcid.len;
    out[6..14].* = dcid.*;
    out[14] = 8; // The client's own name, which the test never reads back.
    out[15..23].* = @splat(0xc1);
    out[23] = 0; // No token.
    const pn_offset = 26;
    const pn_len = 4;
    const payload_len = out.len - pn_offset - pn_len - quic.protection.tag_length;
    // The Length field is a two-byte varint counting what follows it.
    const length: u16 = out.len - pn_offset;
    out[24] = 0x40 | @as(u8, @intCast(length >> 8));
    out[25] = @truncate(length);
    out[pn_offset..][0..pn_len].* = @splat(0); // Packet number 0.
    var payload: [payload_len]u8 = @splat(0);
    payload[0] = 0x01; // PING; the rest is PADDING.
    const secrets = quic.protection.initialSecrets(.v1, dcid);
    const keys = quic.protection.deriveKeys(&secrets.client, .aes_128_gcm, .v1) catch unreachable;
    const sealed = quic.protection.sealPacket(&keys, 0, pn_offset, pn_len, &payload, out) catch unreachable;
    assert(sealed == out.len);
}

/// Wait under the socket mutex for the receiver to process `count` datagrams.
/// A drop counts but cannot wake `Endpoint.accept`.
fn waitReceived(socket: *Socket, count: u64) !void {
    const io = socket.io;
    const deadline = Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromSeconds(5), .clock = .awake });
    while (socket.received.count < count) {
        if (socket.failure) |err| return err;
        try socket.received.changed.waitTimeout(io, &socket.mutex, .{ .deadline = deadline });
    }
}

test "RFC 9000 §8.1, a first datagram that does not open leaves the endpoint as it was, and a genuine one then opens" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var address: IpAddress = undefined;
    const socket = bound: {
        var port: u16 = 47551;
        while (port < 47601) : (port += 1) {
            address = .{ .ip4 = .loopback(port) };
            break :bound address.bind(io, .{ .mode = .dgram, .protocol = .udp }) catch continue;
        }
        return error.NoFreePort;
    };
    const local: IpAddress = .{ .ip4 = .loopback(0) };
    const sender = try local.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sender.close(io);

    try test_endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = socket,
        .certificate = test_certificate,
        .key = test_key,
    });
    defer test_endpoint.deinit(io);
    const nowhere: IpAddress = .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 0 } };

    var genuine: [Conn.min_initial_datagram]u8 = undefined;
    clientInitial(&genuine, &.{ 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1 });

    // The header reads true and the tag does not verify: one flipped bit.
    var bad_tag = genuine;
    bad_tag[bad_tag.len - 1] ^= 0x01;
    // The Length field claims 2800 bytes more than the datagram has.
    var too_long = genuine;
    too_long[24] = 0x40 | @as(u8, @intCast((genuine.len - 26 + 2800) >> 8));
    too_long[25] = @truncate(genuine.len - 26 + 2800);
    // Random ciphertext after a true header.
    var noise = genuine;
    io.random(noise[26..]);

    try test_endpoint.socket.mutex.lock(io);
    defer test_endpoint.socket.mutex.unlock(io);
    const invalid = [_]*const [Conn.min_initial_datagram]u8{ &bad_tag, &too_long, &noise };
    for (invalid, 1..) |datagram, count| {
        try sender.send(io, &address, datagram);
        try waitReceived(&test_endpoint.socket, count);
        try testing.expectEqual(Core.Phase.listening, test_endpoint.cores[0].phase);
        try testing.expect(test_endpoint.cores[0].peer.eql(&nowhere));
    }

    // The next datagram, from anyone, is a first attempt: this one is.
    try sender.send(io, &address, &genuine);
    try waitReceived(&test_endpoint.socket, invalid.len + 1);
    try testing.expectEqual(Core.Phase.handshaking, test_endpoint.cores[0].phase);
    try testing.expect(test_endpoint.cores[0].peer.eql(&sender.address));
}

/// File scope: an endpoint is tens of kilobytes and must not move.
var pair_endpoint: Endpoint(Sizing(.{ .connections = 2 })) = undefined;

test "RFC 9000 §5.1, two first Initials open two cores on one endpoint" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var address: IpAddress = undefined;
    const socket = bound: {
        var port: u16 = 47701;
        while (port < 47751) : (port += 1) {
            address = .{ .ip4 = .loopback(port) };
            break :bound address.bind(io, .{ .mode = .dgram, .protocol = .udp }) catch continue;
        }
        return error.NoFreePort;
    };
    const local: IpAddress = .{ .ip4 = .loopback(0) };
    const sender = try local.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sender.close(io);

    try pair_endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = socket,
        .certificate = test_certificate,
        .key = test_key,
    });
    defer pair_endpoint.deinit(io);

    // Two clients, two destination IDs, two packets sealed under each ID's own
    // initial secrets: the only way both can open is a core per connection.
    var opened: [2][8]u8 = undefined;
    var initial: [2][Conn.min_initial_datagram]u8 = undefined;
    for (&initial, 0..) |*datagram, index| {
        var dcid: [8]u8 = @splat(0);
        dcid[0] = @intCast(0xa1 + index);
        dcid[7] = @intCast(index + 1);
        opened[index] = dcid;
        clientInitial(datagram, &dcid);
        try sender.send(io, &address, datagram);
    }

    // The endpoint's receive task owns the pool; wait on it with a deadline so
    // a broken pool fails here instead of hanging the suite.
    try pair_endpoint.socket.mutex.lock(io);
    defer pair_endpoint.socket.mutex.unlock(io);
    try waitReceived(&pair_endpoint.socket, 2);
    try testing.expectEqual(@as(u16, 2), pair_endpoint.socket.live);

    var seen: [2]bool = .{ false, false };
    for (&pair_endpoint.cores) |*core| {
        try testing.expectEqual(Core.Phase.handshaking, core.phase);
        for (opened, 0..) |dcid, index| {
            if (mem.eql(u8, core.initial_id, &dcid)) seen[index] = true;
        }
    }
    try testing.expect(seen[0] and seen[1]);

    // The pool is full: a third destination ID is dropped by the socket and
    // takes neither core over.
    var third_id: [8]u8 = @splat(0);
    third_id[0] = 0xb1;
    third_id[7] = 3;
    var third: [Conn.min_initial_datagram]u8 = undefined;
    clientInitial(&third, &third_id);
    try sender.send(io, &address, &third);
    try waitReceived(&pair_endpoint.socket, 3);
    try testing.expectEqual(@as(u16, 2), pair_endpoint.socket.live);
    for (&pair_endpoint.cores) |*core| try testing.expect(!mem.eql(u8, core.initial_id, &third_id));
}

// -- Anti-amplification -------------------------------------------------------
//
// §8.1 is the one policy in this shell that counts bytes: a server that has not
// validated the peer's address may send three times what it received, and not
// one byte more. `Conn.amplificationBudget` reports it and `payloadCap` turns it
// into a per-packet payload cap, so the budget bounds the bytes on the wire
// rather than the caller's buffer.

/// The ALPN the server offers and the client asks for.
const budget_alpn = "h3";

/// File scope: an endpoint and a client's handshake storage are tens of
/// kilobytes and must not move.
///
/// The datagram buffer is 4096, four times an Initial, because that is the
/// sizing attempt 2 measured sending zero bytes with: the budget was compared
/// against the buffer, and 3600 is less than 4096.
const budget_sizing = Sizing(.{ .datagram = 4096 });
const BudgetEndpoint = Endpoint(budget_sizing);
var budget_endpoint: BudgetEndpoint = undefined;
var budget_client_tls: driver.Storage(.{}) = undefined;

/// §7.2: the name a client invents for the server, and its own.
const budget_dcid = [_]u8{ 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8 };
const budget_scid = [_]u8{ 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };

/// §8.2: what the client carries in its ClientHello. The numbers are the
/// machine's own (`receive_limit`, `max_streams_*` below), because `Conn.init`
/// refuses a pair that disagrees, and a server adopts them as the peer's limits.
/// A function rather than a global: the bytes are built at comptime, and a
/// global may not point into a comptime var.
fn budgetParameters() []const u8 {
    const bytes = comptime blk: {
        var buffer: [128]u8 = undefined;
        var writer: quic.Writer = .init(&buffer);
        TransportParameters.encode(&writer, .{
            .initial_max_data = 2048,
            .initial_max_stream_data_bidi_local = 1024,
            .initial_max_stream_data_bidi_remote = 1024,
            .initial_max_stream_data_uni = 1024,
            .initial_max_streams_bidi = 1,
            .initial_max_streams_uni = 1,
            .initial_source_connection_id = &budget_scid,
            .disable_active_migration = false,
            .grease_quic_bit = false,
        }, .client) catch unreachable;
        break :blk buffer[0..writer.written().len].*;
    };
    return &bytes;
}

var budget_client_recovery: Recovery = .init;
var budget_client_spaces: [3]Recovery.Space = undefined;
var budget_client_sent_initial: [16]Recovery.SentPacket = undefined;
var budget_client_sent_handshake: [16]Recovery.SentPacket = undefined;
var budget_client_sent_app: [16]Recovery.SentPacket = undefined;
var budget_client_sent_streams: [16]Conn.SentStreams = undefined;
var budget_client_adopted: [20]u8 = undefined;
var budget_client_crypto_initial: [2048]u8 = undefined;
var budget_client_crypto_handshake: [4096]u8 = undefined;
var budget_client_sent_crypto_initial: [2048]u8 = undefined;
var budget_client_sent_crypto_handshake: [4096]u8 = undefined;
var budget_client_slots: [2]StreamTable.Slot = undefined;
var budget_client_send: [2][1024]u8 = undefined;
var budget_client_recv: [2][1024]u8 = undefined;
var budget_client_streams: [2]Conn.Stream = .{
    Conn.Stream.init(&budget_client_send[0], &budget_client_recv[0], 1024),
    Conn.Stream.init(&budget_client_send[1], &budget_client_recv[1], 1024),
};
var budget_out: [1500]u8 = undefined;
var budget_frames: [1400]u8 = undefined;
var budget_in: [1500]u8 = undefined;
var budget_plaintext: [1500]u8 = undefined;
var budget_dropped: [16]frame.Frame = undefined;
var budget_stream_events: [16]Conn.StreamEvent = undefined;
var budget_acked: [32]Recovery.SentPacket = undefined;
var budget_lost: [32]Recovery.SentPacket = undefined;

test "RFC 9000 §8.1, a real ClientHello is answered within three times what arrived" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const here: IpAddress = .{ .ip4 = .loopback(0) };

    try budget_endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = try here.bind(io, .{ .mode = .dgram, .protocol = .udp }),
        .certificate = test_certificate,
        .key = test_key,
        .alpn = &.{budget_alpn},
        .parameters = .{ .max_idle_timeout = 3000, .disable_active_migration = false, .grease_quic_bit = false },
    });
    defer budget_endpoint.deinit(io);
    // No tasks: this test advances the sender itself, so every packet the
    // server writes is counted at a point the test chose, and a spin is
    // visible as a deadline in the past rather than as load on a core.
    budget_endpoint.socket.stop(io);

    // The client's socket is where the server's packets go, and where the test
    // collects them for the client to read.
    const client_socket = try here.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer client_socket.close(io);

    // A real client: a real ClientHello, real key schedule, real AEAD.
    budget_client_tls.init();
    defer budget_client_tls.deinit();
    // The fixture is self-signed, and this test is about bytes, not trust.
    const policy = (Trust{ .insecure = {} }).policy();
    const handshake = try budget_client_tls.start(.{ .client = .{
        .policy = policy,
        .server_name = "localhost",
        .alpn = &.{budget_alpn},
    } }, @splat(0x11));

    var report: Recovery.Events = .init(&budget_acked, &budget_lost);
    var client: Conn = .init(.{
        .role = .client,
        .loss = .{
            .shared = &budget_client_recovery,
            .spaces = &budget_client_spaces,
            .sent_initial = &budget_client_sent_initial,
            .sent_handshake = &budget_client_sent_handshake,
            .sent_app = &budget_client_sent_app,
            .sent_streams = &budget_client_sent_streams,
        },
        .original_destination_connection_id = &budget_dcid,
        .destination_connection_id = &budget_dcid,
        .source_connection_id = &budget_scid,
        .connection_id_storage = &budget_client_adopted,
        .tls = handshake,
        .transport_parameters = budgetParameters(),
        .crypto = .{
            .initial = &budget_client_crypto_initial,
            .handshake = &budget_client_crypto_handshake,
            .app = "",
        },
        .crypto_sent = .{
            .initial = &budget_client_sent_crypto_initial,
            .handshake = &budget_client_sent_crypto_handshake,
            .app = "",
        },
        .stream_slots = &budget_client_slots,
        .streams = &budget_client_streams,
        .receive_limit = 2048,
        .max_streams_bidi = 1,
        .max_streams_uni = 1,
    });

    // §14.1: the ClientHello rides a datagram padded to 1200 bytes, which is
    // what a server is allowed to answer with three times.
    const hello = (try client.writeHandshake(&budget_frames, &budget_out, @intCast(budget_out.len), 0)) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(Conn.min_initial_datagram, hello);

    // The endpoint claims a core and walks the Initial, exactly as its receive
    // task would.
    BudgetEndpoint.acceptDatagram(&budget_endpoint, &client_socket.address, budget_out[0..hello]);
    const core = &budget_endpoint.cores[0];
    try testing.expectEqual(Core.Phase.handshaking, core.phase);
    try testing.expectEqual(@as(u64, hello), core.conn.bytes_received);

    var rounds: usize = 0;
    var flushed = false;
    while (rounds < 8) : (rounds += 1) {
        const wait = try core.turn();
        // §8.1, after every pass: the server has never written more than three
        // times what it received, not even mid-flight.
        try testing.expect(core.conn.bytes_sent <= 3 * core.conn.bytes_received);
        if (!flushed) {
            // One flush wrote more than one packet: the padded Initial, then a
            // chunk of the handshake CRYPTO data. With a 4096-byte datagram
            // buffer a gate on the buffer's width sends nothing here, which is
            // the measurement that closed attempt 2.
            try testing.expect(core.conn.bytes_sent > Conn.min_initial_datagram);
            flushed = true;
        }
        // §6.2.2.1 of RFC 9002: a sender with nothing it may send must be
        // asleep. A deadline already in the past is a task waking in a loop.
        if (wait) |timeout| {
            const now = Io.Timestamp.now(io, .awake);
            try testing.expect(timeout.deadline.raw.nanoseconds > now.nanoseconds);
        }

        // Give the server's packets to the client, and the client's handshake
        // bytes back to the server.
        var moved = false;
        while (true) {
            const message = client_socket.receiveTimeout(io, &budget_in, .{
                .duration = .{ .raw = .fromMilliseconds(5), .clock = .awake },
            }) catch break;
            var walk: Conn.Datagram = .init(message.data);
            while (try walk.next(&client, &budget_plaintext, &budget_dropped, &budget_stream_events, &report, 0)) |_| {}
            moved = true;
        }
        while (true) {
            const length = (try client.writeHandshake(
                &budget_frames,
                &budget_out,
                @intCast(budget_out.len),
                0,
            )) orelse break;
            core.onDatagram(budget_out[0..length]);
            moved = true;
        }
        if (!moved) break;
        if (core.phase == .established and client.app != null) break;
    }

    // The handshake finished, which is the forward progress: a server that wrote
    // nothing, or stopped for good, never gets here.
    try testing.expect(flushed);
    try testing.expectEqual(Core.Phase.established, core.phase);
    try testing.expect(core.conn.handshakeConfirmed());
    try testing.expect(client.app != null);
    // §8.1: the client's Finished was a Handshake packet, so the address is
    // validated and the budget no longer applies.
    try testing.expect(core.conn.peer_address_validated);
    try testing.expect(core.conn.amplificationBudget() == null);
    try testing.expect(core.conn.bytes_sent <= 3 * core.conn.bytes_received);
}
// -- The handshake's buffers -------------------------------------------------
//
// What `listen` and `connect` take from the allocator for TLS, and when they
// give it back.

/// tls's fixture certificate, in the DER bytes it decodes to.
const test_chain = 411;

/// A sizing whose chain limit is one byte short of the fixture's.
var test_short: Endpoint(Sizing(.{ .tls = .{ .chain = test_chain - 1 } })) = undefined;

test "RFC 8446 §4.4.2, a certificate longer than tls.chain fails listen with NoSpace, not a truncation" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const any: IpAddress = .{ .ip4 = .loopback(0) };

    var counted: testing.FailingAllocator = .init(testing.allocator, .{});
    try testing.expectError(error.NoSpace, test_short.listen(counted.allocator(), .{
        .io = io,
        .socket = try any.bind(io, .{ .mode = .dgram }),
        .certificate = test_certificate,
        .key = test_key,
    }));
    // Decoding stopped at the limit: never more than it was asked for, and
    // nothing after it, no flight and no streams.
    try testing.expectEqual(1, counted.allocations);
    try testing.expectEqual(test_chain - 1, counted.allocated_bytes);
    test_short.deinit(io);
    try testing.expectEqual(counted.allocated_bytes, counted.freed_bytes);
}

test "the handshake's buffers come from the allocator at listen and connect, sized from the certificate, and go back" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const any: IpAddress = .{ .ip4 = .loopback(0) };
    const S = Sizing(.{});

    var server_counted: testing.FailingAllocator = .init(testing.allocator, .{});
    const listening = try any.bind(io, .{ .mode = .dgram });
    try test_endpoint.listen(server_counted.allocator(), .{
        .io = io,
        .socket = listening,
        .certificate = test_certificate,
        .key = test_key,
    });
    // The chain is the certificate's DER exactly, and the flight follows from
    // it, not from the limit.
    const server_flight = driver.Flight.lengths(S.limits.tls, .server, test_chain);
    try testing.expectEqual(test_chain, test_endpoint.chain.len);
    try testing.expectEqual(server_flight.out, test_endpoint.flights[0].out.len);
    try testing.expectEqual(server_flight.peer_handshake, test_endpoint.flights[0].peer_handshake.len);
    try testing.expectEqual(server_flight.server_hello, test_endpoint.flights[0].server_hello.len);
    try testing.expect(server_flight.out < driver.Flight.lengths(S.limits.tls, .server, S.limits.tls.chain).out);
    const outstanding = server_counted.allocated_bytes - server_counted.freed_bytes;
    try testing.expect(outstanding >= test_chain + server_flight.total());
    test_endpoint.deinit(io);
    try testing.expectEqual(server_counted.allocated_bytes, server_counted.freed_bytes);
    try testing.expectEqual(server_counted.allocations, server_counted.deallocations);

    // A client that gets no answer: its handshake ends on the idle timeout,
    // or on the port refusing it, and its memory goes back all the same.
    var client_counted: testing.FailingAllocator = .init(testing.allocator, .{});
    const nobody = try any.bind(io, .{ .mode = .dgram });
    const nowhere = nobody.address;
    nobody.close(io);
    const client_flight = driver.Flight.lengths(S.limits.tls, .client, 0);
    if (test_endpoint.connect(client_counted.allocator(), .{
        .io = io,
        .socket = try any.bind(io, .{ .mode = .dgram }),
        .peer = nowhere,
        .trust = .insecure,
        .parameters = .{ .max_idle_timeout = 50, .disable_active_migration = false, .grease_quic_bit = false },
    })) |_| {
        return error.TestUnexpectedResult;
    } else |_| {}
    try testing.expectEqual(0, test_endpoint.chain.len);
    try testing.expectEqual(client_flight.out, test_endpoint.flights[0].out.len);
    try testing.expectEqual(0, test_endpoint.flights[0].server_hello.len);
    test_endpoint.deinit(io);
    try testing.expect(client_counted.allocated_bytes >= client_flight.total());
    try testing.expectEqual(client_counted.allocated_bytes, client_counted.freed_bytes);
    try testing.expectEqual(client_counted.allocations, client_counted.deallocations);
}

test "RFC 9000 §10.1, a connect that times out stops the endpoint's tasks" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const any: IpAddress = .{ .ip4 = .loopback(0) };

    // A bound socket that never answers: every Initial goes into a hole, so the
    // handshake can only end on the idle timeout.
    const silent = try any.bind(io, .{ .mode = .dgram });
    defer silent.close(io);

    var endpoint: Endpoint(Sizing(.{})) = undefined;
    defer endpoint.deinit(io);
    try testing.expectError(error.IdleTimeout, endpoint.connect(testing.allocator, .{
        .io = io,
        .socket = try any.bind(io, .{ .mode = .dgram }),
        .peer = silent.address,
        .trust = .insecure,
        .parameters = .{ .max_idle_timeout = 50, .disable_active_migration = false, .grease_quic_bit = false },
    }));

    // The endpoint owns the socket from `connect` on, including a failed one.
    // If the receive task is still parked in `receive`, the `threaded.deinit`
    // below waits for it forever: a dropped handshake has to fail, not hang.
    try testing.expect(!endpoint.socket.started);
}

test "a second connect frees the previous attempt before allocating again" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const any: IpAddress = .{ .ip4 = .loopback(0) };

    const silent = try any.bind(io, .{ .mode = .dgram });
    defer silent.close(io);
    const silent_peer = silent.address;

    var counted: testing.FailingAllocator = .init(testing.allocator, .{});
    var endpoint: Endpoint(Sizing(.{})) = undefined;
    defer endpoint.deinit(io);
    const parameters: TransportParameters = .{
        .max_idle_timeout = 50,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };

    try testing.expectError(error.IdleTimeout, endpoint.connect(counted.allocator(), .{
        .io = io,
        .socket = try any.bind(io, .{ .mode = .dgram }),
        .peer = silent_peer,
        .trust = .insecure,
        .parameters = parameters,
    }));
    const first_live = counted.allocated_bytes - counted.freed_bytes;
    try testing.expect(first_live > 0);

    try testing.expectError(error.IdleTimeout, endpoint.connect(counted.allocator(), .{
        .io = io,
        .socket = try any.bind(io, .{ .mode = .dgram }),
        .peer = silent_peer,
        .trust = .insecure,
        .parameters = parameters,
    }));
    const second_live = counted.allocated_bytes - counted.freed_bytes;
    try testing.expectEqual(first_live, second_live);

    endpoint.deinit(io);
    try testing.expectEqual(@as(usize, 0), counted.allocated_bytes - counted.freed_bytes);
    try testing.expectEqual(counted.allocations, counted.deallocations);
}

test "a second listen frees the previous chain and handshake buffers" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const any: IpAddress = .{ .ip4 = .loopback(0) };

    var counted: testing.FailingAllocator = .init(testing.allocator, .{});
    var endpoint: Endpoint(Sizing(.{})) = undefined;
    defer endpoint.deinit(io);

    try endpoint.listen(counted.allocator(), .{
        .io = io,
        .socket = try any.bind(io, .{ .mode = .dgram }),
        .certificate = test_certificate,
        .key = test_key,
    });
    const first_live = counted.allocated_bytes - counted.freed_bytes;
    try testing.expect(first_live > 0);
    try testing.expectEqual(test_chain, endpoint.chain.len);

    try endpoint.listen(counted.allocator(), .{
        .io = io,
        .socket = try any.bind(io, .{ .mode = .dgram }),
        .certificate = test_certificate,
        .key = test_key,
    });
    const second_live = counted.allocated_bytes - counted.freed_bytes;
    try testing.expectEqual(first_live, second_live);

    endpoint.deinit(io);
    try testing.expectEqual(@as(usize, 0), counted.allocated_bytes - counted.freed_bytes);
    try testing.expectEqual(counted.allocations, counted.deallocations);
}

const RecvFailIo = struct {
    var real: Io = undefined;
    var vtable: Io.VTable = undefined;

    fn install(real_io: Io) Io {
        real = real_io;
        vtable = real_io.vtable.*;
        vtable.operate = operate;
        return .{ .userdata = real_io.userdata, .vtable = &vtable };
    }

    fn operate(userdata: ?*anyopaque, operation: Io.Operation) Io.Cancelable!Io.Operation.Result {
        return switch (operation) {
            .net_receive => .{ .net_receive = .{ error.NetworkDown, 0 } },
            else => real.vtable.operate(userdata, operation),
        };
    }
};

test "a socket receive failure ends the sender task and leaves no tasks pending" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const real_io = threaded.io();
    const io = RecvFailIo.install(real_io);
    const any: IpAddress = .{ .ip4 = .loopback(0) };

    var endpoint: Endpoint(Sizing(.{})) = undefined;
    try endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = try any.bind(real_io, .{ .mode = .dgram }),
        .certificate = test_certificate,
        .key = test_key,
    });
    defer endpoint.deinit(real_io);

    try testing.expectError(error.NetworkDown, endpoint.accept(io));
    try testing.expect(!endpoint.socket.started);
    try testing.expectEqual(@as(?*anyopaque, null), endpoint.socket.group.token.load(.acquire));

    // A failed socket stays failed and does not spawn a second pair of tasks.
    try testing.expectError(error.NetworkDown, endpoint.accept(io));
    try testing.expectEqual(@as(?*anyopaque, null), endpoint.socket.group.token.load(.acquire));
}

var version_server_endpoint: Endpoint(Sizing(.{})) = undefined;
var version_client_endpoint: Endpoint(Sizing(.{})) = undefined;

// RFC 9000 §§5.2.2, 6.1 and 17.2.1: an unknown version needs neither a
// recognizable Initial nor a free core. Its IDs can use the full byte range.
test "a listener sends stateless Version Negotiation with both IDs reversed" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const local: IpAddress = .{ .ip4 = .loopback(0) };
    const server = &version_server_endpoint;
    var counted: testing.FailingAllocator = .init(testing.allocator, .{});
    const socket = try local.bind(io, .{ .mode = .dgram });
    defer server.deinit(io);
    try server.listen(counted.allocator(), .{
        .io = io,
        .socket = socket,
        .certificate = test_certificate,
        .key = test_key,
    });
    const allocations = counted.allocations;
    const sender = try local.bind(io, .{ .mode = .dgram });
    defer sender.close(io);
    const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } };
    const destination: [255]u8 = @splat(0xd1);
    const source: [255]u8 = @splat(0x5c);
    for ([_]u8{ 0, 8, 21, 255 }, [_]u8{ 8, 0, 20, 255 }) |dcid_len, scid_len| {
        var request: [Conn.min_initial_datagram]u8 = @splat(0);
        var writer: quic.Writer = .init(&request);
        // Neither the fixed bit nor the type bits follow v1 or v2 Initial rules.
        try writer.put(&.{ 0xbf, 0xfa, 0xfa, 0xfa, 0xfa });
        try writer.putByte(dcid_len);
        try writer.put(destination[0..dcid_len]);
        try writer.putByte(scid_len);
        try writer.put(source[0..scid_len]);
        try sender.send(io, &socket.address, &request);

        var response: [Conn.min_initial_datagram]u8 = undefined;
        const message = try sender.receiveTimeout(io, &response, timeout);
        try testing.expect(message.from.eql(&socket.address));
        try testing.expectEqual(7 + @as(usize, dcid_len) + scid_len + 8, message.data.len);
        const reply = try quic.packet.parseVersionNegotiation(try quic.packet.parseInvariant(message.data));
        try testing.expectEqualSlices(u8, source[0..scid_len], reply.destination_connection_id);
        try testing.expectEqualSlices(u8, destination[0..dcid_len], reply.source_connection_id);
        try testing.expectEqual(quic.packet.Version.v1, reply.at(0));
        try testing.expectEqual(quic.packet.Version.v2, reply.at(1));
    }
    try server.socket.mutex.lock(io);
    defer server.socket.mutex.unlock(io);
    try testing.expectEqual(allocations, counted.allocations);
    try testing.expectEqual(@as(u16, 0), server.socket.live);
    try testing.expectEqual(0, server.socket.routes.count());
    try testing.expectEqual(@as(u16, 0), server.accept_len);
    try testing.expectEqual(Core.Phase.listening, server.cores[0].phase);
    try testing.expectEqual(@as(u64, 0), server.cores[0].generation);
}

// RFC 9368 §§3 and 5, RFC 9369 §4: only the server reports its deployment.
test "RFC 9369 §4, quic-io sends version_information for both roles" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    try expectVersionInformation(io, .v1, null);
    try expectVersionInformation(io, .v2, null);
    // A rollout can still accept v2 before every instance offers it.
    try expectVersionInformation(io, .v2, .{ .chosen = .v1, .available = &.{ 0, 0, 0, 1 } });
}

fn expectVersionInformation(io: Io, wire: quic.packet.Version, rollout: ?TransportParameters.VersionInformation) !void {
    const local: IpAddress = .{ .ip4 = .loopback(0) };
    const server_socket = try local.bind(io, .{ .mode = .dgram });
    var server_parameters: TransportParameters = .empty;
    server_parameters.version_information = rollout;
    const alpn = "t";
    defer version_server_endpoint.deinit(io);
    try version_server_endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = server_socket,
        .certificate = test_certificate,
        .key = test_key,
        .alpn = &.{alpn},
        .parameters = server_parameters,
    });

    var accepting = try io.concurrent(Endpoint(Sizing(.{})).accept, .{ &version_server_endpoint, io });
    defer _ = accepting.cancel(io) catch {};
    const parameters: TransportParameters = .{
        .max_idle_timeout = 2000,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    defer version_client_endpoint.deinit(io);
    const client_conn = try version_client_endpoint.connect(testing.allocator, .{
        .io = io,
        .socket = try local.bind(io, .{ .mode = .dgram }),
        .peer = server_socket.address,
        .server_name = "localhost",
        .alpn = &.{alpn},
        .trust = .insecure,
        .version = wire,
        .parameters = parameters,
    });
    const server_conn = try accepting.await(io);

    var client_decoded: TransportParameters = .empty;
    try TransportParameters.decode(
        version_client_endpoint.cores[0].conn.transport_parameters,
        .server,
        &client_decoded,
    );
    const client_info = client_decoded.version_information.?;
    try testing.expectEqual(wire, client_info.chosen);
    try testing.expectEqual(@as(u32, 1), client_info.count());
    try testing.expectEqual(wire, client_info.at(0));

    var server_decoded: TransportParameters = .empty;
    try TransportParameters.decode(
        version_server_endpoint.cores[0].conn.transport_parameters,
        .client,
        &server_decoded,
    );
    const server_info = server_decoded.version_information.?;
    try testing.expectEqual(wire, server_info.chosen);
    try testing.expectEqual(@as(u32, if (rollout == null) 2 else 1), server_info.count());
    try testing.expectEqual(quic.packet.Version.v1, server_info.at(0));
    if (rollout == null) try testing.expectEqual(quic.packet.Version.v2, server_info.at(1));

    client_conn.close(io);
    server_conn.close(io);
}

// RFC 9368 §§2.1, 2.4 and 4: a simulated peer answers only the first v2
// flight by hand. The real TLS server authenticates its versions on v1.
test "Version Negotiation fallback is explicit, fresh and downgrade checked" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    try expectFallback(io, .pinned);
    try expectFallback(io, .no_match);
    try expectFallback(io, .v1_only);
    try expectFallback(io, .downgrade);
}

const FallbackCase = enum { pinned, no_match, v1_only, downgrade };

fn expectFallback(io: Io, scenario: FallbackCase) !void {
    const E = Endpoint(Sizing(.{}));
    const server = &version_server_endpoint;
    const client = &version_client_endpoint;
    const local: IpAddress = .{ .ip4 = .loopback(0) };
    const socket = try local.bind(io, .{ .mode = .dgram });
    var parameters: TransportParameters = .empty;
    parameters.max_idle_timeout = 3000;
    var deployed = parameters;
    if (scenario == .v1_only) {
        deployed.version_information = .{ .chosen = .v1, .available = &.{ 0, 0, 0, 1 } };
    }
    defer server.deinit(io);
    try server.listen(testing.allocator, .{
        .io = io,
        .socket = socket,
        .certificate = test_certificate,
        .key = test_key,
        .alpn = &.{"t"},
        .parameters = deployed,
    });
    server.socket.stop(io);

    const options: E.Connect = .{
        .io = io,
        .socket = try local.bind(io, .{ .mode = .dgram }),
        .peer = socket.address,
        .server_name = "localhost",
        .alpn = &.{"t"},
        .trust = .insecure,
        .version = .v2,
        .fallback_version = if (scenario == .pinned) null else .v1,
        .parameters = parameters,
    };
    defer client.deinit(io);
    var connecting = try io.concurrent(E.connect, .{ client, testing.allocator, options });
    defer _ = connecting.cancel(io) catch {};
    const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } };
    var first: [1500]u8 = undefined;
    const original = try socket.receiveTimeout(io, &first, timeout);
    const header = try quic.packet.parseInvariant(original.data);
    try testing.expectEqual(quic.packet.Version.v2, header.version);
    const reserved: quic.packet.Version = @fromBackingInt(@intCast(0x0a0a0a0a));
    try offerVersion(io, socket, &original.from, &header, if (scenario == .no_match) reserved else .v1);
    if (scenario == .pinned or scenario == .no_match) {
        try testing.expectError(error.VersionNegotiation, connecting.await(io));
        try testing.expectEqual(@as(u64, 0), client.cores[0].generation);
        try testing.expect(client.cores[0].driver.next_version == null);
        return;
    }

    var second: [1500]u8 = undefined;
    const next = try socket.receiveTimeout(io, &second, timeout);
    const fresh = try quic.packet.parseInvariant(next.data);
    try testing.expectEqual(quic.packet.Version.v1, fresh.version);
    try testing.expect(original.from.eql(&next.from));
    try testing.expect(!mem.eql(u8, header.destination_connection_id, fresh.destination_connection_id));
    try testing.expect(!mem.eql(u8, header.source_connection_id, fresh.source_connection_id));
    const before = try initialRandom(original.data);
    const after = try initialRandom(next.data);
    try testing.expect(!mem.eql(u8, &before, &after));

    // A second, correctly addressed offer must not cause a third attempt.
    try offerVersion(io, socket, &next.from, &fresh, .v2);
    {
        try server.socket.mutex.lock(io);
        defer server.socket.mutex.unlock(io);
        E.acceptDatagram(server, &next.from, next.data);
    }
    try server.socket.start();
    if (scenario == .downgrade) {
        try testing.expectError(error.VersionNegotiation, connecting.await(io));
    } else {
        const connection = try connecting.await(io);
        defer connection.close(io);
        try testing.expectEqual(quic.packet.Version.v1, connection.core.conn.version);
        try testing.expect(connection.core.conn.version_negotiated);
        var sent: TransportParameters = .empty;
        try TransportParameters.decode(connection.core.conn.transport_parameters, .server, &sent);
        try testing.expectEqualSlices(u8, fresh.source_connection_id, sent.initial_source_connection_id.?);
        try testing.expectEqual(quic.packet.Version.v1, sent.version_information.?.chosen);
        try testing.expectEqual(@as(u32, 1), sent.version_information.?.count());
    }
    try testing.expectEqual(@as(u64, 1), client.cores[0].generation);
    try testing.expect(client.cores[0].driver.next_version == null);
}

fn offerVersion(
    io: Io,
    socket: Io.net.Socket,
    peer: *const IpAddress,
    header: *const quic.packet.Invariant,
    offered: quic.packet.Version,
) !void {
    var bytes: [64]u8 = undefined;
    var writer: quic.Writer = .init(&bytes);
    try quic.connection_setup.VersionNegotiation.write(&writer, header, &.{offered});
    try socket.send(io, peer, writer.written());
}

// RFC 9001 §5.2 and RFC 8446 §4.1.2: each new connection starts at packet
// number zero with its own Initial keys and a fresh ClientHello random.
fn initialRandom(datagram: []const u8) ![32]u8 {
    const initial = try quic.packet.parseLong(datagram);
    try testing.expectEqual(quic.packet.Kind.initial, initial.kind);
    try testing.expectEqual(0, initial.token.len);
    const secrets = quic.protection.initialSecrets(initial.version, initial.destination_connection_id);
    var keys = try quic.protection.deriveReceiveKeys(&secrets.client, .aes_128_gcm, initial.version);
    defer keys.deinit();
    var copy: [1500]u8 = undefined;
    var plaintext: [1500]u8 = undefined;
    const packet = copy[0 .. initial.body_offset + initial.length];
    @memcpy(packet, datagram[0..packet.len]);
    const opened = try quic.protection.openPacketWith(&keys, packet, initial.body_offset, null, &plaintext);
    try testing.expectEqual(@as(u64, 0), opened.packet_number);
    var cursor: quic.Cursor = .init(opened.payload);
    const crypto = (try frame.read(&cursor)).crypto;
    try testing.expectEqual(@as(u64, 0), crypto.offset);
    try testing.expect(crypto.data.len >= 38);
    try testing.expectEqual(@as(u8, 1), crypto.data[0]); // ClientHello
    return crypto.data[6..38].*;
}

var gen_server_endpoint: Endpoint(Sizing(.{})) = undefined;
var gen_client_endpoint: Endpoint(Sizing(.{})) = undefined;

test "a second connect bumps the generation and rejects the old handle" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var address: IpAddress = undefined;
    const server_socket = bound: {
        var port: u16 = 47901;
        while (port < 47951) : (port += 1) {
            address = .{ .ip4 = .loopback(port) };
            break :bound address.bind(io, .{ .mode = .dgram, .protocol = .udp }) catch continue;
        }
        return error.NoFreePort;
    };
    const alpn = "t";
    try gen_server_endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = server_socket,
        .certificate = test_certificate,
        .key = test_key,
        .alpn = &.{alpn},
    });
    defer gen_server_endpoint.deinit(io);

    const local: IpAddress = .{ .ip4 = .loopback(0) };
    var accepting = try io.concurrent(Endpoint(Sizing(.{})).accept, .{ &gen_server_endpoint, io });
    const first = try gen_client_endpoint.connect(testing.allocator, .{
        .io = io,
        .socket = try local.bind(io, .{ .mode = .dgram }),
        .peer = address,
        .server_name = "localhost",
        .alpn = &.{alpn},
        .trust = .insecure,
    });
    defer gen_client_endpoint.deinit(io);
    const first_server = try accepting.await(io);
    const first_generation = first.generation;
    const first_stream = try first.openStream(io, .bidi);

    first.close(io);
    first_server.close(io);

    var next_accepting = try io.concurrent(Endpoint(Sizing(.{})).accept, .{ &gen_server_endpoint, io });
    const second = try gen_client_endpoint.connect(testing.allocator, .{
        .io = io,
        .socket = try local.bind(io, .{ .mode = .dgram }),
        .peer = address,
        .server_name = "localhost",
        .alpn = &.{alpn},
        .trust = .insecure,
    });
    const second_generation = second.generation;
    try testing.expect(first_generation != second_generation);

    // The old connection and stream handles name no connection on this core.
    try testing.expectError(error.ConnectionClosed, first.openStream(io, .bidi));
    try testing.expectError(error.ConnectionClosed, first.acceptStream(io));
    var buffer: [4]u8 = undefined;
    var slices = [_][]u8{&buffer};
    try testing.expectError(error.ConnectionClosed, first_stream.read(io, &slices));
    first.close(io);

    // Closing the stale handle did not close the new connection.
    const second_stream = try second.openStream(io, .bidi);
    second_stream.close(io);
    const second_server = try next_accepting.await(io);
    second.close(io);
    second_server.close(io);
}

// -- The application level's CRYPTO buffers ----------------------------------
//
// Two machines over two `Sizing`s, wired as `Endpoint.machine` wires one, with
// the handshake between them carried in memory: no socket and no tasks, so a
// test can hand the client exactly the CRYPTO frames it means to.

const TestSizing = Sizing(.{});
var test_client_sizing: TestSizing = undefined;
var test_server_sizing: TestSizing = undefined;
/// Each driver with its flights inline, which is all an endpoint adds to the
/// sizing's `tls`: the machines here are wired by hand.
var test_client_tls: driver.Storage(TestSizing.limits.tls) = undefined;
var test_server_tls: driver.Storage(TestSizing.limits.tls) = undefined;
var test_client: Conn = undefined;
var test_server: Conn = undefined;

/// Build both machines and run their handshake to the end. `deinit`
/// `test_client_tls` and `test_server_tls` afterwards.
fn testHandshake() !void {
    const client = &test_client_sizing;
    const server = &test_server_sizing;
    client.prepare();
    server.prepare();
    test_client_tls.init();
    test_server_tls.init();
    const alpn: []const []const u8 = &.{"hq-interop"};
    const trust: Trust = .insecure;
    const credentials = try test_server_tls.credentials(test_certificate, test_key);
    const server_role: driver.Config = .{ .server = .{ .credentials = credentials, .alpn = alpn } };
    const server_tls = try test_server_tls.start(server_role, @splat(0x22));
    const client_role: driver.Config = .{ .client = .{ .policy = trust.policy(), .alpn = alpn } };
    const client_tls = try test_client_tls.start(client_role, @splat(0x11));

    client.original_id[0] = @splat(0xc0);
    client.own_id[0] = @splat(0xc1);
    var client_config = Conn.clientConfig(&client.original_id[0], &client.own_id[0], client.loss(0));
    client_config.connection_id_storage = &client.adopted_id[0];
    client_config.tls = client_tls;
    client_config.crypto = client.cryptoReceived(0);
    client_config.crypto_sent = client.cryptoSent(0);
    client_config.transport_parameters = try testParameters(client, .{
        .initial_source_connection_id = &client.own_id[0],
        .disable_active_migration = false,
        .grease_quic_bit = false,
    }, .client);
    test_client = .init(client_config);
    const first = (try test_client.writeHandshake(
        &client.scratch,
        &client.datagram_out,
        @intCast(client.datagram_out.len),
        0,
    )).?;

    server.own_id[0] = @splat(0x5e);
    const opening: Conn.Opening = try .fromDatagram(client.datagram_out[0..first], &server.connection_ids[0], false);
    // The endpoint under test advertises nothing it does not also accept, so the
    // flag above and `server_config.grease_quic_bit` below are the same value.
    var server_config = opening.serverConfig(&server.own_id[0], server.loss(0));
    server_config.tls = server_tls;
    server_config.crypto = server.cryptoReceived(0);
    server_config.crypto_sent = server.cryptoSent(0);
    server_config.transport_parameters = try testParameters(server, .{
        .original_destination_connection_id = opening.destination_connection_id,
        .initial_source_connection_id = &server.own_id[0],
        .disable_active_migration = false,
        .grease_quic_bit = false,
    }, .server);
    test_server = .init(server_config);
    try testFeed(&test_server, server, client.datagram_out[0..first]);

    var rounds: u32 = 0;
    while (rounds < 8) : (rounds += 1) {
        const answered = try testCarry(&test_server, server, &test_client, client);
        const finished = try testCarry(&test_client, client, &test_server, server);
        if (!answered and !finished) break;
    }
    try testing.expect(test_client_tls.fixed.engine.done());
    try testing.expect(test_server_tls.fixed.engine.done());
}

fn testParameters(
    sizing: *TestSizing,
    parameters: TransportParameters,
    role: TransportParameters.Role,
) TransportParameters.Error![]const u8 {
    var writer: quic.Writer = .init(&sizing.parameter_bytes[0]);
    try TransportParameters.encode(&writer, parameters, role);
    return writer.written();
}

/// Every handshake datagram `from` owes, fed to `to`. Whether there was one.
fn testCarry(from: *Conn, from_sizing: *TestSizing, to: *Conn, to_sizing: *TestSizing) !bool {
    var moved = false;
    while (try from.writeHandshake(
        &from_sizing.scratch,
        &from_sizing.datagram_out,
        @intCast(from_sizing.datagram_out.len),
        0,
    )) |length| {
        try testFeed(to, to_sizing, from_sizing.datagram_out[0..length]);
        moved = true;
    }
    return moved;
}

fn testFeed(conn: *Conn, sizing: *TestSizing, datagram: []u8) Conn.Error!void {
    var events: Recovery.Events = .init(&sizing.acked, &sizing.lost);
    _ = try conn.feed(datagram, &sizing.plaintext, &sizing.frames, &sizing.stream_events, &events, 0);
}

/// One 1-RTT packet from the server carrying one CRYPTO frame, fed to the
/// client.
fn testServerCrypto(offset: u64, data: []const u8) Conn.Error!void {
    const server = &test_server_sizing;
    var writer: quic.Writer = .init(&server.scratch);
    try frame.write(&writer, .{ .crypto = .{ .offset = offset, .data = data } });
    const length = try test_server.writeFrames(.app, writer.written(), &server.datagram_out, .data(0));
    try testFeed(&test_client, &test_client_sizing, server.datagram_out[0..length]);
}

/// A NewSessionTicket (§4.6.1 of RFC 8446) exactly `len` bytes long: no nonce,
/// no extensions, and the ticket itself the rest.
fn testTicket(comptime len: u32) [len]u8 {
    const fixed = 4 + 4 + 4 + 1 + 2 + 2;
    comptime assert(len > fixed);
    var message: [len]u8 = @splat(0x7e);
    message[0] = 4; // new_session_ticket
    mem.writeInt(u24, message[1..4], len - 4, .big);
    message[4..12].* = @splat(0); // ticket_lifetime, ticket_age_add
    message[12] = 0; // ticket_nonce, empty
    mem.writeInt(u16, message[13..15], len - fixed, .big);
    message[len - 2 ..][0..2].* = .{ 0, 0 }; // extensions, empty
    return message;
}

test "RFC 8446 §4.6, a post-handshake message of tls.post_handshake bytes arrives, one byte more is NoSpace" {
    try testHandshake();
    defer test_client_tls.deinit();
    defer test_server_tls.deinit();
    const limit = TestSizing.limits.tls.post_handshake;
    const client_tls = &test_client_tls.fixed.engine.engine.client;

    // Exactly the limit, in one frame: the ring and the driver each hold it.
    try testServerCrypto(0, &testTicket(limit));
    try testing.expectEqual(limit - 17, client_tls.lastTicket().?.ticket.len);

    // QUIC forbids KeyUpdate (§6 of RFC 9001), but tls's client answers one at
    // the application level, which is the one CRYPTO send there it can make.
    // The buffer for it is empty, and the answer is refused before a byte of
    // it is framed.
    const key_update = [_]u8{ 24, 0, 0, 1, 1 };
    try testServerCrypto(limit, &key_update);
    const app_sent = test_client.app.?.next_packet_number;
    try testing.expectError(
        error.NoSpace,
        test_client.writeHandshake(
            &test_client_sizing.scratch,
            &test_client_sizing.datagram_out,
            @intCast(test_client_sizing.datagram_out.len),
            0,
        ),
    );
    try testing.expectEqual(app_sent, test_client.app.?.next_packet_number);
    try testing.expectEqual(0, test_client.replayCrypto(.app).len);

    // One byte over, in one frame: the ring refuses it, and takes none of it.
    const offset = limit + key_update.len;
    const over = testTicket(limit + 1);
    try testing.expectError(error.NoSpace, testServerCrypto(offset, &over));
    try testing.expectEqual(offset, test_client.crypto[@backingInt(Conn.SpaceId.app)].received());

    // The same message in two frames: each fits the ring, and the driver,
    // which reassembles whole messages, refuses the second.
    const half = over.len / 2;
    try testServerCrypto(offset, over[0..half]);
    try testing.expectError(error.NoSpace, testServerCrypto(offset + half, over[half..]));
}

var pq_server_endpoint: Endpoint(Sizing(.{})) = undefined;
var pq_client_endpoint: Endpoint(Sizing(.{})) = undefined;

// RFC 9001 §4, RFC 10024 — a PQ-only client and PQ-only server complete a
// multi-packet Initial handshake over real UDP loopback, negotiate
// X25519MLKEM768, and exchange stream bytes both ways.
test "RFC 10024, quic-io completes a hybrid-only handshake over loopback UDP" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const pq_groups = [_]NamedGroup{.x25519_mlkem768};
    const pq_hybrid: HybridPolicy = .{
        .supported_groups = &pq_groups,
        .initial_key_share = .x25519_mlkem768,
        .classical_fallback = .reject,
    };

    // Invalid server group policy (no hybrid and no classical) fails at listen.
    {
        const any: IpAddress = .{ .ip4 = .loopback(0) };
        try testing.expectError(error.NoKeyExchangeGroups, pq_server_endpoint.listen(testing.allocator, .{
            .io = io,
            .socket = try any.bind(io, .{ .mode = .dgram, .protocol = .udp }),
            .certificate = test_certificate,
            .key = test_key,
            .hybrid_groups = &.{},
            .classical_groups = &.{},
        }));
        pq_server_endpoint.deinit(io);
    }

    var address: IpAddress = undefined;
    const server_socket = bound: {
        var port: u16 = 47701;
        while (port < 47751) : (port += 1) {
            address = .{ .ip4 = .loopback(port) };
            break :bound address.bind(io, .{ .mode = .dgram, .protocol = .udp }) catch continue;
        }
        return error.NoFreePort;
    };

    try pq_server_endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = server_socket,
        .certificate = test_certificate,
        .key = test_key,
        .alpn = &.{"postgresql"},
        .hybrid_groups = &pq_groups,
        .classical_groups = &.{},
    });
    defer pq_server_endpoint.deinit(io);

    var accepting = try io.concurrent(Endpoint(Sizing(.{})).accept, .{ &pq_server_endpoint, io });

    const client_bind: IpAddress = .{ .ip4 = .loopback(0) };
    const client_socket = try client_bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    const client_conn = try pq_client_endpoint.connect(testing.allocator, .{
        .io = io,
        .socket = client_socket,
        .peer = address,
        .server_name = "localhost",
        .alpn = &.{"postgresql"},
        .trust = .insecure,
        .hybrid = pq_hybrid,
        .advertised_groups = &pq_groups,
        .key_share_groups = &pq_groups,
    });
    defer pq_client_endpoint.deinit(io);

    const server_conn = try accepting.await(io);
    try testing.expectEqual(@as(?NamedGroup, .x25519_mlkem768), client_conn.negotiatedGroup());
    try testing.expectEqual(@as(?NamedGroup, .x25519_mlkem768), server_conn.negotiatedGroup());

    const client_stream = try client_conn.openStream(io, .bidi);
    try testing.expectEqual(@as(usize, 4), try client_stream.write(io, "ping"));
    try client_stream.shutdown(io, .send);

    const server_stream = try server_conn.acceptStream(io);
    var recv_buf: [16]u8 = undefined;
    var recv_slices = [_][]u8{&recv_buf};
    const n_req = try server_stream.read(io, &recv_slices);
    try testing.expectEqualStrings("ping", recv_buf[0..n_req]);
    try testing.expectEqual(@as(usize, 4), try server_stream.write(io, "pong"));
    try server_stream.shutdown(io, .send);

    const n_resp = try client_stream.read(io, &recv_slices);
    try testing.expectEqualStrings("pong", recv_buf[0..n_resp]);

    client_conn.close(io);
    server_conn.close(io);
}

// RFC 9001 §4.8, RFC 10024 — a hybrid-only client fails over loopback UDP when
// the server offers classical groups only.
test "RFC 10024, quic-io hybrid-only client fails against a classical-only server" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const pq_groups = [_]NamedGroup{.x25519_mlkem768};
    const pq_hybrid: HybridPolicy = .{
        .supported_groups = &pq_groups,
        .initial_key_share = .x25519_mlkem768,
        .classical_fallback = .reject,
    };

    var address: IpAddress = undefined;
    const server_socket = bound: {
        var port: u16 = 47751;
        while (port < 47801) : (port += 1) {
            address = .{ .ip4 = .loopback(port) };
            break :bound address.bind(io, .{ .mode = .dgram, .protocol = .udp }) catch continue;
        }
        return error.NoFreePort;
    };

    try pq_server_endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = server_socket,
        .certificate = test_certificate,
        .key = test_key,
        .alpn = &.{"postgresql"},
    });
    defer pq_server_endpoint.deinit(io);

    const client_bind: IpAddress = .{ .ip4 = .loopback(0) };
    const client_socket = try client_bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    var params = TransportParameters.empty;
    params.max_idle_timeout = 2000;
    try testing.expectError(error.ConnectionClosed, pq_client_endpoint.connect(testing.allocator, .{
        .io = io,
        .socket = client_socket,
        .peer = address,
        .server_name = "localhost",
        .alpn = &.{"postgresql"},
        .trust = .insecure,
        .hybrid = pq_hybrid,
        .advertised_groups = &pq_groups,
        .key_share_groups = &pq_groups,
        .parameters = params,
    }));
    pq_client_endpoint.deinit(io);
}

// RFC 9001 §4.8, RFC 10024 — a classical-only client fails over loopback UDP
// when the server accepts hybrid groups only (`classical_groups = &.{}`).
test "RFC 10024, quic-io classical-only client fails against a hybrid-only server" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const pq_groups = [_]NamedGroup{.x25519_mlkem768};

    var address: IpAddress = undefined;
    const server_socket = bound: {
        var port: u16 = 47801;
        while (port < 47851) : (port += 1) {
            address = .{ .ip4 = .loopback(port) };
            break :bound address.bind(io, .{ .mode = .dgram, .protocol = .udp }) catch continue;
        }
        return error.NoFreePort;
    };

    try pq_server_endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = server_socket,
        .certificate = test_certificate,
        .key = test_key,
        .alpn = &.{"postgresql"},
        .hybrid_groups = &pq_groups,
        .classical_groups = &.{},
    });
    defer pq_server_endpoint.deinit(io);

    const client_bind: IpAddress = .{ .ip4 = .loopback(0) };
    const client_socket = try client_bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    var params = TransportParameters.empty;
    params.max_idle_timeout = 2000;
    try testing.expectError(error.ConnectionClosed, pq_client_endpoint.connect(testing.allocator, .{
        .io = io,
        .socket = client_socket,
        .peer = address,
        .server_name = "localhost",
        .alpn = &.{"postgresql"},
        .trust = .insecure,
        .parameters = params,
    }));
    pq_client_endpoint.deinit(io);
}

test {
    _ = Core;
}
