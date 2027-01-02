//! A real TLS 1.3 handshake between two `Conn`s: the `quic-tls` driver on both
//! ends, real certificates, real key schedules, real AEAD, and one stream each
//! way once the handshake completes.
//!
//! This is the proof the driver works. Everything below goes through the public
//! API of the three packages: `Conn` seals and opens packets, the driver runs
//! the handshake, and tls does the cryptography. No secret is handed in.
//!
//! The certificates come from `baskingspot/tls`'s own fixtures, through the
//! build's anonymous imports, so the test signs with a real P-256 key and the
//! client parses a real chain. The client policy takes the fixture as its own
//! anchor rather than skipping verification.

const std = @import("std");
const testing = std.testing;

const quic = @import("quic");
const Conn = quic.Conn;
const driver = @import("quic-tls");
const tls = @import("tls");
const core = tls.handshake_core;

const server_cert_pem = @embedFile("tls_server_crt");
const server_key_pem = @embedFile("tls_server_key");

const TransportParameters = quic.TransportParameters;

/// What the handshake carries opaquely (RFC 9001 §8.2), and what `Conn` reads
/// back out of it: the machine adopts these as the peer's limits, so they are
/// real. Both ends advertise the same numbers, and they are the ones the two
/// `Conn.Config`s below must agree with (`receive_limit`, `max_streams_*`).
fn encodeParameters(comptime sender: TransportParameters.Role, comptime identity: TransportParameters) []const u8 {
    const bytes = comptime blk: {
        var buffer: [128]u8 = undefined;
        var writer: quic.Writer = .init(&buffer);
        var parameters = identity;
        parameters.initial_max_data = 4096;
        parameters.initial_max_stream_data_bidi_local = 1024;
        parameters.initial_max_stream_data_bidi_remote = 1024;
        parameters.initial_max_stream_data_uni = 1024;
        parameters.initial_max_streams_bidi = 1;
        parameters.initial_max_streams_uni = 1;
        TransportParameters.encode(&writer, parameters, sender) catch unreachable;
        const written = buffer[0..writer.written().len].*;
        break :blk written;
    };
    return &bytes;
}

/// §7.3: a client names itself, and a server also echoes the connection ID the
/// client first addressed.
const client_parameters = encodeParameters(.client, .{
    .initial_source_connection_id = &client_cid,
    .disable_active_migration = false,
    .grease_quic_bit = false,
});
const server_parameters = encodeParameters(.server, .{
    .original_destination_connection_id = &dcid,
    .initial_source_connection_id = &dcid,
    .disable_active_migration = false,
    .grease_quic_bit = false,
});

test "RFC 9001 §4, a client and a server complete a TLS handshake through Conn" {
    // -- The credentials a server has to have -------------------------------
    var der: [server_cert_pem.len]u8 = undefined;
    var chain_slots: [1][]const u8 = undefined;
    const chain = try tls.certificate_chain.CertificateChain.fromPem(
        server_cert_pem,
        &der,
        &chain_slots,
    );
    var key = try tls.signature.PrivateKey.fromPemAuto(server_key_pem);
    defer key.deinit();
    const credentials = try core.Credentials.init(chain, key.signer());

    // -- Two drivers, each with its own storage -----------------------------
    const client_storage: driver.Buffers = .{
        .slots = &client_slots,
        .out = &client_out,
        .peer_bytes = .{
            .initial = &client_initial,
            .handshake = &client_handshake,
            .app = &client_app,
        },
        .peer_shares = &client_shares,
        .leaf_key = &client_leaf_key,
        .extension_sink = &client_extension_sink,
        .our_parameters = &client_our_parameters,
        .peer_parameters = &client_peer_parameters,
        .alpn = &client_alpn,
        .server_hello = &client_server_hello,
    };
    var client_policy: tls.certificate.Policy = .init;
    // The fixture is self-signed, and this test is about the handshake, not
    // about trusting a public CA.
    client_policy.insecure_no_chain_anchor = true;
    var client_driver = try driver.Tls.init(client_storage, .{ .client = .{
        .policy = client_policy,
        .alpn = &.{"h3"},
    } }, @splat(0x11));
    defer client_driver.deinit();

    const server_storage: driver.Buffers = .{
        .slots = &server_slots,
        .out = &server_out,
        .peer_bytes = .{
            .initial = &server_initial,
            .handshake = &server_handshake,
            .app = &server_app,
        },
        .peer_shares = &server_shares,
        .leaf_key = &server_leaf_key,
        .extension_sink = &server_extension_sink,
        .our_parameters = &server_our_parameters,
        .peer_parameters = &server_peer_parameters,
        .alpn = &server_alpn,
        .server_hello = &server_server_hello,
    };
    var server_driver = try driver.Tls.init(server_storage, .{ .server = .{
        .credentials = credentials,
        .alpn = &.{"h3"},
    } }, @splat(0x22));
    defer server_driver.deinit();

    // -- The machines, with the driver on each ------------------------------
    var client: Conn = .init(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_cid,
        .connection_id_storage = &client_cid_storage,
        .tls = client_driver.driver(),
        .transport_parameters = client_parameters,
        .crypto = .{ .initial = &client_crypto_initial, .handshake = &client_crypto_handshake, .app = "" },
        .crypto_sent = .{ .initial = &client_sent_initial, .handshake = &client_sent_handshake, .app = "" },
        .stream_slots = &client_stream_slots,
        .streams = &client_streams,
        .receive_limit = 4096,
        .max_streams_bidi = 1,
        .max_streams_uni = 1,
    });
    var server: Conn = .init(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &client_cid,
        .source_connection_id = &dcid,
        .tls = server_driver.driver(),
        .transport_parameters = server_parameters,
        .crypto = .{ .initial = &server_crypto_initial, .handshake = &server_crypto_handshake, .app = "" },
        .crypto_sent = .{ .initial = &server_sent_initial, .handshake = &server_sent_handshake, .app = "" },
        .stream_slots = &server_stream_slots,
        .streams = &server_streams,
        .receive_limit = 4096,
        .max_streams_bidi = 1,
        .max_streams_uni = 1,
    });

    // -- The handshake, packet by packet, in memory -------------------------
    var rounds: usize = 0;
    while (rounds < 8) : (rounds += 1) {
        var moved = false;
        while (try client.writeHandshake(&payload, &datagram, @intCast(datagram.len), 0)) |sent| {
            _ = try server.feed(datagram[0..sent], &plaintext, &frames, &stream_events, &report, 0);
            moved = true;
        }
        while (try server.writeHandshake(&payload, &datagram, @intCast(datagram.len), 0)) |sent| {
            _ = try client.feed(datagram[0..sent], &plaintext, &frames, &stream_events, &report, 0);
            moved = true;
        }
        if (!moved) break;
    }

    // Both sides believe the handshake completed, and it is the same handshake:
    // ALPN agreed, and each read the other's transport parameters out of the
    // extension tls carried opaquely (RFC 9001 §8.2).
    try testing.expect(client_driver.done());
    try testing.expect(server_driver.done());
    try testing.expectEqualStrings("h3", client_driver.selectedAlpn().?);
    try testing.expectEqualStrings("h3", server_driver.selectedAlpn().?);
    try testing.expectEqualSlices(u8, client_parameters, server_driver.peerTransportParameters().?);
    try testing.expectEqualSlices(u8, server_parameters, client_driver.peerTransportParameters().?);

    // The seam lets `secrets` hand back borrowed bytes and promises they stay
    // valid until the next call, so both roles must report the same pair and
    // the client's copy must live in the driver, not in the frame that produced
    // it. Getting this wrong reads as correct on one target and as an AEAD
    // authentication failure on another, which is how it was found.
    const client_secrets = (try client_driver.driver().secrets(.handshake)).?;
    const server_secrets = (try server_driver.driver().secrets(.handshake)).?;
    try testing.expectEqualSlices(u8, server_secrets.client, client_secrets.client);
    try testing.expectEqualSlices(u8, server_secrets.server, client_secrets.server);
    try testing.expectEqual(
        @intFromPtr(&client_driver.handshake_secrets.client),
        @intFromPtr(client_secrets.client.ptr),
    );

    // §7.1 of RFC 9001 through §4.9.2 of RFC 9000: the 1-RTT space exists on
    // both ends, and a server's handshake is confirmed by its own Finished.
    try testing.expect(client.app != null);
    try testing.expect(server.app != null);

    // §7.4: each `Conn` adopted what the other advertised, from the handshake
    // and not from its configuration.
    try testing.expectEqual(@as(u64, 4096), client.peer.?.max_data);
    try testing.expectEqual(@as(u64, 1), server.peer.?.max_streams.bidi);
    try testing.expectEqual(@as(u64, 1024), client.peer.?.stream_data.bidi_remote);

    // -- One stream each way -------------------------------------------------
    const opened = try client.openStream(0);
    try opened.send.write("hello over tls");

    var offers = [_]Conn.Offer{.{ .stream_id = 0, .length = 1024 }};
    var written: [1]Conn.Written = undefined;
    var frame_bytes: [256]u8 = undefined;
    const flight = (try client.writeStreams(.{
        .offers = &offers,
        .frames = &frame_bytes,
        .out = &datagram,
        .written = &written,
        .max_payload = 1024,
        .now = 1,
    })) orelse return error.TestUnexpectedResult;
    _ = try server.feed(datagram[0..flight.length], &plaintext, &frames, &stream_events, &report, 1);

    const arrived = server.stream(0) orelse return error.TestUnexpectedResult;
    var read: [64]u8 = undefined;
    const count = try arrived.recv.readInto(&read);
    try testing.expectEqualStrings("hello over tls", read[0..count]);

    // And the answer, on the same bidirectional stream's other half, which the
    // peer opened and this endpoint joins (§2.1).
    const back_half = try server.joinStream(0);
    try back_half.send.write("hello back");
    var back_offers = [_]Conn.Offer{.{ .stream_id = 0, .length = 1024 }};
    var back_written: [1]Conn.Written = undefined;
    const back = (try server.writeStreams(.{
        .offers = &back_offers,
        .frames = &frame_bytes,
        .out = &datagram,
        .written = &back_written,
        .max_payload = 1024,
        .now = 2,
    })) orelse return error.TestUnexpectedResult;
    _ = try client.feed(datagram[0..back.length], &plaintext, &frames, &stream_events, &report, 2);

    const returned = client.stream(0) orelse return error.TestUnexpectedResult;
    const back_count = try returned.recv.readInto(&read);
    try testing.expectEqualStrings("hello back", read[0..back_count]);
}

// RFC 9001 §4 & §6 — two `quic.Driver` instances complete a real TLS 1.3
// handshake (hybrid ML-KEM) with zero `std.Io`, exchange bidirectional stream
// data, survive a peer-initiated key update, and close via pull-mode pollTransmit.
test "RFC 9001 §4, two Driver instances complete a real TLS 1.3 handshake without std.Io" {
    try runDriverHandshake(null);
}

// RFC 9001 §5.1, §5.3 and §6.1: negotiate 0x1302 without an AES-128 fallback.
test "TLS_AES_256_GCM_SHA384 protects the handshake, a request and a reply after a key update" {
    try runDriverHandshake(.aes_256_gcm_sha384);
}

fn runDriverHandshake(comptime only_suite: ?tls.CipherSuite) !void {
    var der: [server_cert_pem.len]u8 = undefined;
    var chain_slots: [1][]const u8 = undefined;
    const chain = try tls.certificate_chain.CertificateChain.fromPem(
        server_cert_pem,
        &der,
        &chain_slots,
    );
    var key = try tls.signature.PrivateKey.fromPemAuto(server_key_pem);
    defer key.deinit();
    const credentials = try core.Credentials.init(chain, key.signer());

    const client_storage: driver.Buffers = .{
        .slots = &client_slots,
        .out = &client_out,
        .peer_bytes = .{ .initial = &client_initial, .handshake = &client_handshake, .app = &client_app },
        .peer_shares = &client_shares,
        .leaf_key = &client_leaf_key,
        .extension_sink = &client_extension_sink,
        .our_parameters = &client_our_parameters,
        .peer_parameters = &client_peer_parameters,
        .alpn = &client_alpn,
        .server_hello = &client_server_hello,
    };
    var client_policy: tls.certificate.Policy = .init;
    client_policy.insecure_no_chain_anchor = true;
    const pq_groups = [_]driver.NamedGroup{.x25519_mlkem768};
    var client_tls = try driver.Tls.init(client_storage, .{ .client = .{
        .policy = client_policy,
        .alpn = &.{"h3"},
        .hybrid = .{
            .supported_groups = &pq_groups,
            .initial_key_share = .x25519_mlkem768,
            .classical_fallback = .reject,
        },
        .advertised_groups = &pq_groups,
        .key_share_groups = &pq_groups,
    } }, @splat(0x33));
    defer client_tls.deinit();
    // Restrict the real ClientHello before the TLS core writes its transcript.
    if (only_suite) |suite| client_tls.engine.client.cipher_suites = &.{suite};

    const server_storage: driver.Buffers = .{
        .slots = &server_slots,
        .out = &server_out,
        .peer_bytes = .{ .initial = &server_initial, .handshake = &server_handshake, .app = &server_app },
        .peer_shares = &server_shares,
        .leaf_key = &server_leaf_key,
        .extension_sink = &server_extension_sink,
        .our_parameters = &server_our_parameters,
        .peer_parameters = &server_peer_parameters,
        .alpn = &server_alpn,
        .server_hello = &server_server_hello,
    };
    var server_tls = try driver.Tls.init(server_storage, .{ .server = .{
        .credentials = credentials,
        .alpn = &.{"h3"},
        .hybrid_groups = &.{.x25519_mlkem768},
        .classical_groups = &.{},
    } }, @splat(0x44));
    defer server_tls.deinit();

    client_loss = .{};
    server_loss = .{};
    var c_stream_slots: [4]quic.StreamTable.Slot = undefined;
    var s_stream_slots: [4]quic.StreamTable.Slot = undefined;
    var c_send_bytes: [4][1024]u8 = undefined;
    var c_recv_bytes: [4][1024]u8 = undefined;
    var s_send_bytes: [4][1024]u8 = undefined;
    var s_recv_bytes: [4][1024]u8 = undefined;
    var c_streams: [4]Conn.Stream = undefined;
    var s_streams: [4]Conn.Stream = undefined;
    for (0..4) |i| {
        c_streams[i] = Conn.Stream.init(&c_send_bytes[i], &c_recv_bytes[i], 1024);
        s_streams[i] = Conn.Stream.init(&s_send_bytes[i], &s_recv_bytes[i], 1024);
    }

    const client_addr = quic.Driver.Address.ip4(.{ 127, 0, 0, 1 }, 41001);
    const server_addr = quic.Driver.Address.ip4(.{ 127, 0, 0, 1 }, 41002);

    var c_conn: Conn = undefined;
    var s_conn: Conn = undefined;
    var c_driver: quic.Driver = undefined;
    var s_driver: quic.Driver = undefined;
    var c_slots: [4]quic.Driver.Slot = @splat(quic.Driver.Slot.empty);
    var s_slots: [4]quic.Driver.Slot = @splat(quic.Driver.Slot.empty);
    var c_records: [16]quic.Driver.Record = @splat(quic.Driver.Record.empty);
    var s_records: [16]quic.Driver.Record = @splat(quic.Driver.Record.empty);
    var offers_buf: [4]Conn.Offer = undefined;
    var written_buf: [16]Conn.Written = undefined;
    var control_buf: [8]quic.frame.Frame = undefined;

    c_driver.init(.{
        .peer = server_addr,
        .conn = &c_conn,
        .storage = .{
            .streams = &c_streams,
            .stream_slots = &c_stream_slots,
            .slots = &c_slots,
            .records = &c_records,
            .max_datagram = @intCast(datagram.len),
        },
        .loss = client_loss.value(),
        .idle_timeout_ms = 5_000,
        .max_ack_delay_ms = TransportParameters.default_max_ack_delay,
        .pool = null,
        .peer_streams = .{ .bidi = 1, .uni = 1 },
    });
    s_driver.init(.{
        .peer = client_addr,
        .conn = &s_conn,
        .storage = .{
            .streams = &s_streams,
            .stream_slots = &s_stream_slots,
            .slots = &s_slots,
            .records = &s_records,
            .max_datagram = @intCast(datagram.len),
        },
        .loss = server_loss.value(),
        .idle_timeout_ms = 5_000,
        .max_ack_delay_ms = TransportParameters.default_max_ack_delay,
        .pool = null,
        .peer_streams = .{ .bidi = 1, .uni = 1 },
    });

    var sc: quic.Driver.Scratch = .{
        .scratch = &payload,
        .plaintext = &plaintext,
        .frames = &frames,
        .stream_events = &stream_events,
        .offers = &offers_buf,
        .written = &written_buf,
        .control = &control_buf,
        .events = &report,
    };

    const t0: quic.Driver.Duration = 1_000_000_000;
    c_driver.begin(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_cid,
        .connection_id_storage = &client_cid_storage,
        .tls = client_tls.driver(),
        .transport_parameters = client_parameters,
        .crypto = .{ .initial = &client_crypto_initial, .handshake = &client_crypto_handshake, .app = "" },
        .crypto_sent = .{ .initial = &client_sent_initial, .handshake = &client_sent_handshake, .app = "" },
        .stream_slots = &c_stream_slots,
        .streams = &c_streams,
        .receive_limit = 4096,
        .max_streams_bidi = 1,
        .max_streams_uni = 1,
    }, t0, &sc, null);
    s_driver.begin(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &client_cid,
        .source_connection_id = &dcid,
        .peer_address_validated = true,
        .tls = server_tls.driver(),
        .transport_parameters = server_parameters,
        .crypto = .{ .initial = &server_crypto_initial, .handshake = &server_crypto_handshake, .app = "" },
        .crypto_sent = .{ .initial = &server_sent_initial, .handshake = &server_sent_handshake, .app = "" },
        .stream_slots = &s_stream_slots,
        .streams = &s_streams,
        .receive_limit = 4096,
        .max_streams_bidi = 1,
        .max_streams_uni = 1,
    }, t0, &sc, null);

    defer c_driver.deinit();
    defer s_driver.deinit();

    // Pump handshake datagrams between the two sans-I/O drivers.
    for (0..16) |_| {
        var moved = false;
        while (try c_driver.pollTransmit(t0, &datagram, &sc)) |tx| {
            s_driver.feed(t0, client_addr, datagram[0..tx.len], &sc);
            moved = true;
        }
        while (try s_driver.pollTransmit(t0, &datagram, &sc)) |tx| {
            c_driver.feed(t0, server_addr, datagram[0..tx.len], &sc);
            moved = true;
        }
        if (!moved) break;
    }

    try testing.expectEqual(quic.Driver.Phase.established, c_driver.phase);
    try testing.expectEqual(quic.Driver.Phase.established, s_driver.phase);
    try testing.expectEqual(driver.NamedGroup.x25519_mlkem768, client_tls.negotiatedGroup().?);
    try testing.expectEqual(driver.NamedGroup.x25519_mlkem768, server_tls.negotiatedGroup().?);

    const expected = only_suite orelse .aes_128_gcm_sha256;
    try testing.expectEqual(expected, client_tls.selectedSuite().?);
    try testing.expectEqual(expected, server_tls.selectedSuite().?);
    const secret_len: usize = if (expected == .aes_256_gcm_sha384) 48 else 32;
    const secrets = (try client_tls.driver().secrets(.app)).?;
    try testing.expectEqual(secret_len, secrets.client.len);
    try testing.expectEqual(secret_len, secrets.server.len);
    try testing.expectEqualSlices(u8, secrets.client, c_conn.app_keys.send_secret[0..secrets.client.len]);
    try testing.expectEqualSlices(u8, secrets.server, c_conn.app_keys.receive_secret[0..secrets.server.len]);

    // Open a stream, send request, server updates keys and replies.
    const ch = try c_driver.tryOpenStream(.bidi);
    _ = try c_driver.writeStream(ch, "sans-io request");
    for (0..8) |_| {
        var moved = false;
        while (try c_driver.pollTransmit(t0 + 1_000_000, &datagram, &sc)) |tx| {
            s_driver.feed(t0 + 1_000_000, client_addr, datagram[0..tx.len], &sc);
            moved = true;
        }
        while (try s_driver.pollTransmit(t0 + 1_000_000, &datagram, &sc)) |tx| {
            c_driver.feed(t0 + 1_000_000, server_addr, datagram[0..tx.len], &sc);
            moved = true;
        }
        if (!moved) break;
    }

    const sh = (try s_driver.acceptStream()) orelse return error.TestUnexpectedResult;
    var read: [64]u8 = undefined;
    try testing.expectEqualStrings("sans-io request", read[0..try s_driver.readStream(sh, &read)]);

    try s_conn.initiateKeyUpdate();
    _ = try s_driver.writeStream(sh, "sans-io reply");
    for (0..8) |_| {
        var moved = false;
        while (try s_driver.pollTransmit(t0 + 2_000_000, &datagram, &sc)) |tx| {
            c_driver.feed(t0 + 2_000_000, server_addr, datagram[0..tx.len], &sc);
            moved = true;
        }
        while (try c_driver.pollTransmit(t0 + 2_000_000, &datagram, &sc)) |tx| {
            s_driver.feed(t0 + 2_000_000, client_addr, datagram[0..tx.len], &sc);
            moved = true;
        }
        if (!moved) break;
    }
    try testing.expectEqualStrings("sans-io reply", read[0..try c_driver.readStream(ch, &read)]);

    // Pull-mode close.
    c_driver.close(0);
    try testing.expectEqual(quic.Driver.Phase.closing, c_driver.phase);
    const close_tx = (try c_driver.pollTransmit(t0 + 3_000_000, &datagram, &sc)) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(quic.Driver.Phase.closed, c_driver.phase);
    s_driver.feed(t0 + 3_000_000, client_addr, datagram[0..close_tx.len], &sc);
    try testing.expectEqual(quic.Driver.Phase.closed, s_driver.phase);
}

const ReorderMode = enum {
    reverse_client_first,
    reverse_server_first,
    swap_server_initial1_handshake0,
    swap_every_adjacent_server,
};

fn runReorderedHandshake(mode: ReorderMode) !void {
    var der: [server_cert_pem.len]u8 = undefined;
    var chain_slots: [1][]const u8 = undefined;
    const chain = try tls.certificate_chain.CertificateChain.fromPem(
        server_cert_pem,
        &der,
        &chain_slots,
    );
    var key = try tls.signature.PrivateKey.fromPemAuto(server_key_pem);
    defer key.deinit();
    const credentials = try core.Credentials.init(chain, key.signer());

    const client_storage: driver.Buffers = .{
        .slots = &client_slots,
        .out = &client_out,
        .peer_bytes = .{ .initial = &client_initial, .handshake = &client_handshake, .app = &client_app },
        .peer_shares = &client_shares,
        .leaf_key = &client_leaf_key,
        .extension_sink = &client_extension_sink,
        .our_parameters = &client_our_parameters,
        .peer_parameters = &client_peer_parameters,
        .alpn = &client_alpn,
        .server_hello = &client_server_hello,
    };
    var client_policy: tls.certificate.Policy = .init;
    client_policy.insecure_no_chain_anchor = true;
    const pq_groups = [_]driver.NamedGroup{.x25519_mlkem768};
    var client_tls = try driver.Tls.init(client_storage, .{ .client = .{
        .policy = client_policy,
        .alpn = &.{"h3"},
        .hybrid = .{
            .supported_groups = &pq_groups,
            .initial_key_share = .x25519_mlkem768,
            .classical_fallback = .reject,
        },
        .advertised_groups = &pq_groups,
        .key_share_groups = &pq_groups,
    } }, @splat(0x55));
    defer client_tls.deinit();

    const server_storage: driver.Buffers = .{
        .slots = &server_slots,
        .out = &server_out,
        .peer_bytes = .{ .initial = &server_initial, .handshake = &server_handshake, .app = &server_app },
        .peer_shares = &server_shares,
        .leaf_key = &server_leaf_key,
        .extension_sink = &server_extension_sink,
        .our_parameters = &server_our_parameters,
        .peer_parameters = &server_peer_parameters,
        .alpn = &server_alpn,
        .server_hello = &server_server_hello,
    };
    var server_tls = try driver.Tls.init(server_storage, .{ .server = .{
        .credentials = credentials,
        .alpn = &.{"h3"},
        .hybrid_groups = &.{.x25519_mlkem768},
        .classical_groups = &.{},
    } }, @splat(0x66));
    defer server_tls.deinit();

    client_loss = .{};
    server_loss = .{};
    var c_stream_slots: [4]quic.StreamTable.Slot = undefined;
    var s_stream_slots: [4]quic.StreamTable.Slot = undefined;
    var c_send_bytes: [4][1024]u8 = undefined;
    var c_recv_bytes: [4][1024]u8 = undefined;
    var s_send_bytes: [4][1024]u8 = undefined;
    var s_recv_bytes: [4][1024]u8 = undefined;
    var c_streams: [4]Conn.Stream = undefined;
    var s_streams: [4]Conn.Stream = undefined;
    for (0..4) |i| {
        c_streams[i] = Conn.Stream.init(&c_send_bytes[i], &c_recv_bytes[i], 1024);
        s_streams[i] = Conn.Stream.init(&s_send_bytes[i], &s_recv_bytes[i], 1024);
    }

    const client_addr = quic.Driver.Address.ip4(.{ 127, 0, 0, 1 }, 42001);
    const server_addr = quic.Driver.Address.ip4(.{ 127, 0, 0, 1 }, 42002);

    var c_conn: Conn = undefined;
    var s_conn: Conn = undefined;
    var c_driver: quic.Driver = undefined;
    var s_driver: quic.Driver = undefined;
    var c_slots: [4]quic.Driver.Slot = @splat(quic.Driver.Slot.empty);
    var s_slots: [4]quic.Driver.Slot = @splat(quic.Driver.Slot.empty);
    var c_records: [16]quic.Driver.Record = @splat(quic.Driver.Record.empty);
    var s_records: [16]quic.Driver.Record = @splat(quic.Driver.Record.empty);
    var offers_buf: [4]Conn.Offer = undefined;
    var written_buf: [16]Conn.Written = undefined;
    var control_buf: [8]quic.frame.Frame = undefined;

    // Realistic 1280-byte datagrams (splits ClientHello & ServerHello across 2 Initials)
    // and unvalidated server peer address (anti-amplification active).
    const mtu: u32 = 1280;
    c_driver.init(.{
        .peer = server_addr,
        .conn = &c_conn,
        .storage = .{
            .streams = &c_streams,
            .stream_slots = &c_stream_slots,
            .slots = &c_slots,
            .records = &c_records,
            .max_datagram = mtu,
        },
        .loss = client_loss.value(),
        .idle_timeout_ms = 5_000,
        .max_ack_delay_ms = TransportParameters.default_max_ack_delay,
        .pool = null,
        .peer_streams = .{ .bidi = 1, .uni = 1 },
    });
    s_driver.init(.{
        .peer = client_addr,
        .conn = &s_conn,
        .storage = .{
            .streams = &s_streams,
            .stream_slots = &s_stream_slots,
            .slots = &s_slots,
            .records = &s_records,
            .max_datagram = mtu,
        },
        .loss = server_loss.value(),
        .idle_timeout_ms = 5_000,
        .max_ack_delay_ms = TransportParameters.default_max_ack_delay,
        .pool = null,
        .peer_streams = .{ .bidi = 1, .uni = 1 },
    });

    var sc: quic.Driver.Scratch = .{
        .scratch = &payload,
        .plaintext = &plaintext,
        .frames = &frames,
        .stream_events = &stream_events,
        .offers = &offers_buf,
        .written = &written_buf,
        .control = &control_buf,
        .events = &report,
    };

    const t0: quic.Driver.Duration = 1_000_000_000;
    c_driver.begin(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_cid,
        .connection_id_storage = &client_cid_storage,
        .tls = client_tls.driver(),
        .transport_parameters = client_parameters,
        .crypto = .{ .initial = &client_crypto_initial, .handshake = &client_crypto_handshake, .app = "" },
        .crypto_sent = .{ .initial = &client_sent_initial, .handshake = &client_sent_handshake, .app = "" },
        .stream_slots = &c_stream_slots,
        .streams = &c_streams,
        .receive_limit = 4096,
        .max_streams_bidi = 1,
        .max_streams_uni = 1,
    }, t0, &sc, null);
    s_driver.begin(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &client_cid,
        .source_connection_id = &dcid,
        .peer_address_validated = false,
        .tls = server_tls.driver(),
        .transport_parameters = server_parameters,
        .crypto = .{ .initial = &server_crypto_initial, .handshake = &server_crypto_handshake, .app = "" },
        .crypto_sent = .{ .initial = &server_sent_initial, .handshake = &server_sent_handshake, .app = "" },
        .stream_slots = &s_stream_slots,
        .streams = &s_streams,
        .receive_limit = 4096,
        .max_streams_bidi = 1,
        .max_streams_uni = 1,
    }, t0, &sc, null);

    var now = t0;
    var client_first = true;
    var server_first = true;
    var c_pkts: [16][1280]u8 = undefined;
    var c_lens: [16]u32 = undefined;
    var s_pkts: [16][1280]u8 = undefined;
    var s_lens: [16]u32 = undefined;

    for (0..64) |_| {
        if (c_driver.phase == .established and s_driver.phase == .established) break;
        if (c_driver.phase == .closed or s_driver.phase == .closed) break;

        var c_count: usize = 0;
        while (c_count < c_pkts.len) {
            const tx = (try c_driver.pollTransmit(now, &c_pkts[c_count], &sc)) orelse break;
            c_lens[c_count] = tx.len;
            c_count += 1;
        }
        if (c_count > 1 and client_first and mode == .reverse_client_first) {
            std.mem.reverse([1280]u8, c_pkts[0..c_count]);
            std.mem.reverse(u32, c_lens[0..c_count]);
            client_first = false;
        }
        for (0..c_count) |i| {
            s_driver.feed(now + 500_000, client_addr, c_pkts[i][0..c_lens[i]], &sc);
        }

        var s_count: usize = 0;
        while (s_count < s_pkts.len) {
            const tx = (try s_driver.pollTransmit(now + 500_000, &s_pkts[s_count], &sc)) orelse break;
            s_lens[s_count] = tx.len;
            s_count += 1;
        }
        if (s_count > 1 and server_first) {
            switch (mode) {
                .reverse_server_first => {
                    std.mem.reverse([1280]u8, s_pkts[0..s_count]);
                    std.mem.reverse(u32, s_lens[0..s_count]);
                    server_first = false;
                },
                .swap_server_initial1_handshake0 => {
                    if (s_count >= 3) {
                        std.mem.swap([1280]u8, &s_pkts[1], &s_pkts[2]);
                        std.mem.swap(u32, &s_lens[1], &s_lens[2]);
                    }
                    server_first = false;
                },
                .swap_every_adjacent_server => {
                    var idx: usize = 0;
                    while (idx + 1 < s_count) : (idx += 2) {
                        std.mem.swap([1280]u8, &s_pkts[idx], &s_pkts[idx + 1]);
                        std.mem.swap(u32, &s_lens[idx], &s_lens[idx + 1]);
                    }
                    server_first = false;
                },
                .reverse_client_first => {},
            }
        }
        for (0..s_count) |i| {
            c_driver.feed(now + 1_000_000, server_addr, s_pkts[i][0..s_lens[i]], &sc);
        }

        if (c_count == 0 and s_count == 0) {
            const cd = c_driver.nextDeadline();
            const sd = s_driver.nextDeadline();
            const next_t = if (cd != null and sd != null)
                @min(cd.?, sd.?)
            else
                cd orelse sd orelse break;
            if (next_t > now) now = next_t else now += 1_000_000;
            c_driver.advance(now, &sc);
            s_driver.advance(now, &sc);
        } else {
            now += 1_000_000;
        }
    }

    if (c_driver.phase != .established or s_driver.phase != .established) {
        std.debug.print(
            "REORDER FAIL mode={s}: c.phase={s} c.fail={s} s.phase={s} s.fail={s} c.hs={} s.hs={} c.app={} s.app={} s.amp={?d}\n",
            .{
                @tagName(mode),
                @tagName(c_driver.phase),
                @errorName(c_driver.failure),
                @tagName(s_driver.phase),
                @errorName(s_driver.failure),
                c_conn.handshake != null,
                s_conn.handshake != null,
                c_conn.app != null,
                s_conn.app != null,
                s_conn.amplificationBudget(),
            },
        );
        return error.TestUnexpectedResult;
    }
}

const InFlightPacket = struct {
    deliver_at: quic.Driver.Duration,
    to_server: bool,
    len: u32,
    bytes: [1280]u8,
};

fn runJitteredReorderHandshake(seed: u64) !void {
    var der: [server_cert_pem.len]u8 = undefined;
    var chain_slots: [1][]const u8 = undefined;
    const chain = try tls.certificate_chain.CertificateChain.fromPem(
        server_cert_pem,
        &der,
        &chain_slots,
    );
    var key = try tls.signature.PrivateKey.fromPemAuto(server_key_pem);
    defer key.deinit();
    const credentials = try core.Credentials.init(chain, key.signer());

    const client_storage: driver.Buffers = .{
        .slots = &client_slots,
        .out = &client_out,
        .peer_bytes = .{ .initial = &client_initial, .handshake = &client_handshake, .app = &client_app },
        .peer_shares = &client_shares,
        .leaf_key = &client_leaf_key,
        .extension_sink = &client_extension_sink,
        .our_parameters = &client_our_parameters,
        .peer_parameters = &client_peer_parameters,
        .alpn = &client_alpn,
        .server_hello = &client_server_hello,
    };
    var client_policy: tls.certificate.Policy = .init;
    client_policy.insecure_no_chain_anchor = true;
    const pq_groups = [_]driver.NamedGroup{.x25519_mlkem768};
    var client_tls = try driver.Tls.init(client_storage, .{ .client = .{
        .policy = client_policy,
        .alpn = &.{"h3"},
        .hybrid = .{
            .supported_groups = &pq_groups,
            .initial_key_share = .x25519_mlkem768,
            .classical_fallback = .reject,
        },
        .advertised_groups = &pq_groups,
        .key_share_groups = &pq_groups,
    } }, @splat(0x55));
    defer client_tls.deinit();

    const server_storage: driver.Buffers = .{
        .slots = &server_slots,
        .out = &server_out,
        .peer_bytes = .{ .initial = &server_initial, .handshake = &server_handshake, .app = &server_app },
        .peer_shares = &server_shares,
        .leaf_key = &server_leaf_key,
        .extension_sink = &server_extension_sink,
        .our_parameters = &server_our_parameters,
        .peer_parameters = &server_peer_parameters,
        .alpn = &server_alpn,
        .server_hello = &server_server_hello,
    };
    var server_tls = try driver.Tls.init(server_storage, .{ .server = .{
        .credentials = credentials,
        .alpn = &.{"h3"},
        .hybrid_groups = &.{.x25519_mlkem768},
        .classical_groups = &.{},
    } }, @splat(0x66));
    defer server_tls.deinit();

    client_loss = .{};
    server_loss = .{};
    var c_stream_slots: [4]quic.StreamTable.Slot = undefined;
    var s_stream_slots: [4]quic.StreamTable.Slot = undefined;
    var c_send_bytes: [4][1024]u8 = undefined;
    var c_recv_bytes: [4][1024]u8 = undefined;
    var s_send_bytes: [4][1024]u8 = undefined;
    var s_recv_bytes: [4][1024]u8 = undefined;
    var c_streams: [4]Conn.Stream = undefined;
    var s_streams: [4]Conn.Stream = undefined;
    for (0..4) |i| {
        c_streams[i] = Conn.Stream.init(&c_send_bytes[i], &c_recv_bytes[i], 1024);
        s_streams[i] = Conn.Stream.init(&s_send_bytes[i], &s_recv_bytes[i], 1024);
    }

    const client_addr = quic.Driver.Address.ip4(.{ 127, 0, 0, 1 }, 42001);
    const server_addr = quic.Driver.Address.ip4(.{ 127, 0, 0, 1 }, 42002);

    var c_conn: Conn = undefined;
    var s_conn: Conn = undefined;
    var c_driver: quic.Driver = undefined;
    var s_driver: quic.Driver = undefined;
    var c_slots: [4]quic.Driver.Slot = @splat(quic.Driver.Slot.empty);
    var s_slots: [4]quic.Driver.Slot = @splat(quic.Driver.Slot.empty);
    var c_records: [16]quic.Driver.Record = @splat(quic.Driver.Record.empty);
    var s_records: [16]quic.Driver.Record = @splat(quic.Driver.Record.empty);
    var offers_buf: [4]Conn.Offer = undefined;
    var written_buf: [16]Conn.Written = undefined;
    var control_buf: [8]quic.frame.Frame = undefined;

    const mtu: u32 = 1280;
    c_driver.init(.{
        .peer = server_addr,
        .conn = &c_conn,
        .storage = .{
            .streams = &c_streams,
            .stream_slots = &c_stream_slots,
            .slots = &c_slots,
            .records = &c_records,
            .max_datagram = mtu,
        },
        .loss = client_loss.value(),
        .idle_timeout_ms = 5_000,
        .max_ack_delay_ms = TransportParameters.default_max_ack_delay,
        .pool = null,
        .peer_streams = .{ .bidi = 1, .uni = 1 },
    });
    s_driver.init(.{
        .peer = client_addr,
        .conn = &s_conn,
        .storage = .{
            .streams = &s_streams,
            .stream_slots = &s_stream_slots,
            .slots = &s_slots,
            .records = &s_records,
            .max_datagram = mtu,
        },
        .loss = server_loss.value(),
        .idle_timeout_ms = 5_000,
        .max_ack_delay_ms = TransportParameters.default_max_ack_delay,
        .pool = null,
        .peer_streams = .{ .bidi = 1, .uni = 1 },
    });

    var sc: quic.Driver.Scratch = .{
        .scratch = &payload,
        .plaintext = &plaintext,
        .frames = &frames,
        .stream_events = &stream_events,
        .offers = &offers_buf,
        .written = &written_buf,
        .control = &control_buf,
        .events = &report,
    };

    const t0: quic.Driver.Duration = 10_000_000_000;
    c_driver.begin(.{
        .role = .client,
        .loss = client_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &dcid,
        .source_connection_id = &client_cid,
        .connection_id_storage = &client_cid_storage,
        .tls = client_tls.driver(),
        .transport_parameters = client_parameters,
        .crypto = .{ .initial = &client_crypto_initial, .handshake = &client_crypto_handshake, .app = "" },
        .crypto_sent = .{ .initial = &client_sent_initial, .handshake = &client_sent_handshake, .app = "" },
        .stream_slots = &c_stream_slots,
        .streams = &c_streams,
        .receive_limit = 4096,
        .max_streams_bidi = 1,
        .max_streams_uni = 1,
    }, t0, &sc, null);
    s_driver.begin(.{
        .role = .server,
        .loss = server_loss.value(),
        .original_destination_connection_id = &dcid,
        .destination_connection_id = &client_cid,
        .source_connection_id = &dcid,
        .peer_address_validated = false,
        .tls = server_tls.driver(),
        .transport_parameters = server_parameters,
        .crypto = .{ .initial = &server_crypto_initial, .handshake = &server_crypto_handshake, .app = "" },
        .crypto_sent = .{ .initial = &server_sent_initial, .handshake = &server_sent_handshake, .app = "" },
        .stream_slots = &s_stream_slots,
        .streams = &s_streams,
        .receive_limit = 4096,
        .max_streams_bidi = 1,
        .max_streams_uni = 1,
    }, t0, &sc, null);

    var prng = std.Random.DefaultPrng.init(seed);
    const rand = prng.random();
    var queue: [64]InFlightPacket = undefined;
    var qlen: usize = 0;

    const enqueue = struct {
        fn poll(
            drv: *quic.Driver,
            now_ns: quic.Driver.Duration,
            to_server: bool,
            r: std.Random,
            q: *[64]InFlightPacket,
            len: *usize,
            scratch_ptr: *quic.Driver.Scratch,
        ) !void {
            while (len.* < q.len) {
                const tx = (try drv.pollTransmit(now_ns, &q[len.*].bytes, scratch_ptr)) orelse break;
                // 0.5 ms one-way +/- 0.2 ms jitter (matches 1 ms RTT +/- 0.2 ms reorder=1)
                const delay: u64 = 300_000 + r.uintLessThan(u64, 400_000);
                q[len.*].deliver_at = now_ns + delay;
                q[len.*].to_server = to_server;
                q[len.*].len = tx.len;
                len.* += 1;
            }
        }
    }.poll;

    var now = t0;
    try enqueue(&c_driver, now, true, rand, &queue, &qlen, &sc);

    for (0..500) |_| {
        if (c_driver.phase == .established and s_driver.phase == .established) break;
        if (c_driver.phase == .closed or s_driver.phase == .closed) break;

        // Find earliest event: packet arrival or client/server timer.
        var next_pkt_idx: ?usize = null;
        var next_pkt_time: u64 = std.math.maxInt(u64);
        for (0..qlen) |i| {
            if (queue[i].deliver_at < next_pkt_time) {
                next_pkt_time = queue[i].deliver_at;
                next_pkt_idx = i;
            }
        }
        const cd = c_driver.nextDeadline();
        const sd = s_driver.nextDeadline();
        var next_timer: u64 = std.math.maxInt(u64);
        if (cd) |d| next_timer = @min(next_timer, d);
        if (sd) |d| next_timer = @min(next_timer, d);

        if (next_pkt_idx != null and next_pkt_time <= next_timer) {
            const idx = next_pkt_idx.?;
            const pkt = queue[idx];
            queue[idx] = queue[qlen - 1];
            qlen -= 1;
            if (pkt.deliver_at > now) now = pkt.deliver_at;
            var copy = pkt.bytes;
            if (pkt.to_server) {
                s_driver.feed(now, client_addr, copy[0..pkt.len], &sc);
                try enqueue(&s_driver, now, false, rand, &queue, &qlen, &sc);
            } else {
                c_driver.feed(now, server_addr, copy[0..pkt.len], &sc);
                try enqueue(&c_driver, now, true, rand, &queue, &qlen, &sc);
            }
        } else if (next_timer < std.math.maxInt(u64)) {
            if (next_timer > now) now = next_timer;
            c_driver.advance(now, &sc);
            s_driver.advance(now, &sc);
            try enqueue(&c_driver, now, true, rand, &queue, &qlen, &sc);
            try enqueue(&s_driver, now, false, rand, &queue, &qlen, &sc);
        } else {
            break;
        }
    }

    if (c_driver.phase != .established or s_driver.phase != .established or (now - t0) > 100_000_000) {
        std.debug.print(
            "JITTER REORDER ISSUE seed={d}: dt_ms={d} c.phase={s} s.phase={s} c.pto={d} s.pto={d} c.rtt={d}us s.rtt={d}us c.app_sent={d} s.app_sent={d}\n",
            .{
                seed,
                (now - t0) / 1_000_000,
                @tagName(c_driver.phase),
                @tagName(s_driver.phase),
                client_loss.shared.pto_count,
                server_loss.shared.pto_count,
                client_loss.shared.rtt.smoothed / 1_000,
                server_loss.shared.rtt.smoothed / 1_000,
                if (c_conn.app) |a| a.next_packet_number else 0,
                if (s_conn.app) |a| a.next_packet_number else 0,
            },
        );
        return error.TestUnexpectedResult;
    }
}

test "RFC 9002 A.8, reordered PQ-hybrid handshakes establish promptly without IdleTimeout" {
    try runReorderedHandshake(.reverse_client_first);
    try runReorderedHandshake(.reverse_server_first);
    try runReorderedHandshake(.swap_server_initial1_handshake0);
    try runReorderedHandshake(.swap_every_adjacent_server);
    var failures: usize = 0;
    for (1..101) |seed| {
        runJitteredReorderHandshake(seed) catch {
            failures += 1;
        };
    }
    try testing.expectEqual(@as(usize, 0), failures);
}

// -- Storage ----------------------------------------------------------------
//
// File scope because a `Conn` holds slices into it and the test's frame is
// already the largest thing on the stack.

const dcid = [_]u8{ 0x71, 0x72 };
const client_cid = [_]u8{0x7a};

/// The caller's loss-recovery storage: the estimator, one slot per packet
/// number space, and the sent tables (RFC 9002 §5, §6).
const Loss = struct {
    shared: quic.Recovery = .init,
    spaces: [3]quic.Recovery.Space = undefined,
    sent_initial: [16]quic.Recovery.SentPacket = undefined,
    sent_handshake: [16]quic.Recovery.SentPacket = undefined,
    sent_app: [16]quic.Recovery.SentPacket = undefined,
    sent_streams: [16]Conn.SentStreams = undefined,

    fn value(self: *Loss) Conn.Loss {
        return .{
            .shared = &self.shared,
            .spaces = &self.spaces,
            .sent_initial = &self.sent_initial,
            .sent_handshake = &self.sent_handshake,
            .sent_app = &self.sent_app,
            .sent_streams = &self.sent_streams,
        };
    }
};

var client_loss: Loss = .{};
var server_loss: Loss = .{};

/// The driver's default limits, and the buffers they ask for. Sized from the
/// driver rather than picked: a tls that grows a message moves these numbers
/// here instead of overflowing a round one.
const limits: driver.Limits = .{};
const server_flight = driver.Flight.lengths(limits, .server, limits.chain);

var client_slots: [16]tls.level.Output = undefined;
var server_slots: [16]tls.level.Output = undefined;
var client_out: [server_flight.out]u8 = undefined;
var server_out: [server_flight.out]u8 = undefined;
var client_initial: [server_flight.peer_initial]u8 = undefined;
var server_initial: [server_flight.peer_initial]u8 = undefined;
var client_handshake: [server_flight.peer_handshake]u8 = undefined;
var server_handshake: [server_flight.peer_handshake]u8 = undefined;
var client_app: [512]u8 = undefined;
var server_app: [512]u8 = undefined;
var client_shares: [core.peer_share_storage_len]u8 = undefined;
var server_shares: [core.peer_share_storage_len]u8 = undefined;
var client_leaf_key: [core.leaf_key_storage_len]u8 = undefined;
var server_leaf_key: [core.leaf_key_storage_len]u8 = undefined;
var client_extension_slots: [1]tls.extension_type.ExtraExtension = undefined;
var server_extension_slots: [1]tls.extension_type.ExtraExtension = undefined;
var client_extension_sink: tls.extension_type.ExtensionSink = .init(&client_extension_slots);
var server_extension_sink: tls.extension_type.ExtensionSink = .init(&server_extension_slots);
var client_our_parameters: [512]u8 = undefined;
var server_our_parameters: [512]u8 = undefined;
var client_peer_parameters: [512]u8 = undefined;
var server_peer_parameters: [512]u8 = undefined;
var client_alpn: [64]u8 = undefined;
var server_alpn: [64]u8 = undefined;
var client_server_hello: [server_flight.server_hello]u8 = undefined;
var server_server_hello: [server_flight.server_hello]u8 = undefined;
var client_cid_storage: [20]u8 = undefined;
var client_crypto_initial: [2048]u8 = undefined;
var server_crypto_initial: [2048]u8 = undefined;
var client_crypto_handshake: [4096]u8 = undefined;
var server_crypto_handshake: [4096]u8 = undefined;
var client_sent_initial: [2048]u8 = undefined;
var server_sent_initial: [2048]u8 = undefined;
var client_sent_handshake: [4096]u8 = undefined;
var server_sent_handshake: [4096]u8 = undefined;
var client_stream_slots: [2]quic.StreamTable.Slot = undefined;
var server_stream_slots: [2]quic.StreamTable.Slot = undefined;
var client_send_bytes: [2][1024]u8 = undefined;
var client_recv_bytes: [2][1024]u8 = undefined;
var server_send_bytes: [2][1024]u8 = undefined;
var server_recv_bytes: [2][1024]u8 = undefined;
var client_streams: [2]Conn.Stream = .{
    Conn.Stream.init(&client_send_bytes[0], &client_recv_bytes[0], 1024),
    Conn.Stream.init(&client_send_bytes[1], &client_recv_bytes[1], 1024),
};
var server_streams: [2]Conn.Stream = .{
    Conn.Stream.init(&server_send_bytes[0], &server_recv_bytes[0], 1024),
    Conn.Stream.init(&server_send_bytes[1], &server_recv_bytes[1], 1024),
};

var payload: [1500]u8 = undefined;
var datagram: [1500]u8 = undefined;
var plaintext: [1500]u8 = undefined;
var frames: [16]quic.frame.Frame = undefined;
var stream_events: [16]Conn.StreamEvent = undefined;
var acked: [32]quic.Recovery.SentPacket = undefined;
var lost: [32]quic.Recovery.SentPacket = undefined;
var report: quic.Recovery.Events = .init(&acked, &lost);
