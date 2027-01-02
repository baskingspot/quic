//! RFC 9001 Appendix A and independent AES-256-GCM test vectors.
//!
//! RFC 9001 gives the client and server Initials in A.2 and A.3 and a
//! ChaCha20-Poly1305 packet in A.5. The AES-256-GCM values come from OpenSSL.
//!
//! This file lives outside `src/` so the vectors stay out of the package a
//! consumer fetches.

const std = @import("std");
const testing = std.testing;

const quic = @import("quic");
const protection = quic.protection;

const data = @import("rfc9001_data.zig");

test "RFC 9001 A.1, the Initial secrets come from the connection ID" {
    const secrets = protection.initialSecrets(.v1, &data.dcid);
    try testing.expectEqualSlices(u8, &data.client_initial_secret, &secrets.client);
    try testing.expectEqualSlices(u8, &data.server_initial_secret, &secrets.server);

    const client = try protection.deriveKeys(&secrets.client, .aes_128_gcm, .v1);
    try testing.expectEqualSlices(u8, &data.client_key, client.keyBytes());
    try testing.expectEqualSlices(u8, &data.client_iv, &client.iv);
    try testing.expectEqualSlices(u8, &data.client_hp, client.headerKeyBytes());

    const server = try protection.deriveKeys(&secrets.server, .aes_128_gcm, .v1);
    try testing.expectEqualSlices(u8, &data.server_key, server.keyBytes());
    try testing.expectEqualSlices(u8, &data.server_iv, &server.iv);
    try testing.expectEqualSlices(u8, &data.server_hp, server.headerKeyBytes());
}

test "RFC 9001 A.2, the client Initial seals to the printed packet" {
    const secrets = protection.initialSecrets(.v1, &data.dcid);
    const client = try protection.deriveKeys(&secrets.client, .aes_128_gcm, .v1);

    // A.2 prints a 22-byte header with a 4-byte packet number, so the number
    // starts at offset 18, and a 1162-byte payload.
    const pn_offset = data.client_header.len - 4;
    try testing.expectEqual(@as(usize, 18), pn_offset);

    var packet: [1200]u8 = undefined;
    @memcpy(packet[0..data.client_header.len], &data.client_header);
    const total = try protection.sealPacket(
        &client,
        2,
        pn_offset,
        4,
        &data.client_payload,
        &packet,
    );

    try testing.expectEqual(data.client_packet.len, total);
    try testing.expectEqualSlices(u8, &data.client_packet, packet[0..total]);

    // The sample and the mask A.2 prints, taken from the sealed bytes.
    const sample = packet[pn_offset + 4 ..][0..16];
    try testing.expectEqualSlices(u8, &data.client_sample, sample);
    try testing.expectEqualSlices(u8, &data.client_mask, &protection.mask(&client, sample.*));
}

test "RFC 9001 A.2, the client Initial the RFC printed opens back" {
    const secrets = protection.initialSecrets(.v1, &data.dcid);
    const client = try protection.deriveKeys(&secrets.client, .aes_128_gcm, .v1);

    var packet: [1200]u8 = undefined;
    @memcpy(&packet, &data.client_packet);

    var plaintext: [1162]u8 = undefined;
    const opened = try protection.openPacket(&client, &packet, 18, null, &plaintext);

    try testing.expectEqual(@as(u64, 2), opened.packet_number);
    try testing.expectEqual(@as(u32, 22), opened.header_len);
    try testing.expectEqualSlices(u8, &data.client_payload, opened.payload);
}

test "RFC 9001 A.3, the server Initial seals and opens" {
    const secrets = protection.initialSecrets(.v1, &data.dcid);
    const server = try protection.deriveKeys(&secrets.server, .aes_128_gcm, .v1);

    // A.3: a 20-byte header with a 2-byte packet number of 1, and 99 bytes of
    // frames.
    const pn_offset = data.server_header.len - 2;
    try testing.expectEqual(@as(usize, 18), pn_offset);

    var packet: [135]u8 = undefined;
    @memcpy(packet[0..data.server_header.len], &data.server_header);
    const total = try protection.sealPacket(
        &server,
        1,
        pn_offset,
        2,
        &data.server_payload,
        &packet,
    );

    try testing.expectEqual(data.server_packet.len, total);
    try testing.expectEqualSlices(u8, &data.server_packet, packet[0..total]);

    const sample = packet[pn_offset + 4 ..][0..16];
    try testing.expectEqualSlices(u8, &data.server_sample, sample);
    try testing.expectEqualSlices(u8, &data.server_mask, &protection.mask(&server, sample.*));

    var plaintext: [99]u8 = undefined;
    const opened = try protection.openPacket(&server, packet[0..total], pn_offset, null, &plaintext);
    try testing.expectEqual(@as(u64, 1), opened.packet_number);
    try testing.expectEqualSlices(u8, &data.server_payload, opened.payload);
}

test "RFC 9001 A.5, the ChaCha20 short header packet" {
    const keys = try protection.deriveKeys(&data.chacha_secret, .chacha20_poly1305, .v1);
    try testing.expectEqualSlices(u8, &data.chacha_key, keys.keyBytes());
    try testing.expectEqualSlices(u8, &data.chacha_iv, &keys.iv);
    try testing.expectEqualSlices(u8, &data.chacha_hp, keys.headerKeyBytes());

    try testing.expectEqualSlices(u8, &data.chacha_nonce, &protection.nonce(&keys, 654360564));

    // A short header with an empty destination connection ID: one byte, then a
    // three-byte packet number at offset 1.
    var packet: [21]u8 = undefined;
    @memcpy(packet[0..data.chacha_header.len], &data.chacha_header);

    const total = try protection.sealPacket(
        &keys,
        654360564,
        1,
        3,
        &data.chacha_plaintext,
        &packet,
    );
    try testing.expectEqual(@as(u32, 21), total);
    try testing.expectEqualSlices(u8, &data.chacha_packet, packet[0..total]);

    // The protected header and ciphertext the RFC prints, separately.
    try testing.expectEqualSlices(u8, &data.chacha_protected_header, packet[0..data.chacha_header.len]);
    try testing.expectEqualSlices(u8, &data.chacha_ciphertext, packet[4..]);

    const sample = packet[1 + 4 ..][0..16];
    try testing.expectEqualSlices(u8, &data.chacha_sample, sample);
    try testing.expectEqualSlices(u8, &data.chacha_mask, &protection.mask(&keys, sample.*));

    // Opening needs the number's neighbourhood, because the wire carries only
    // its low three bytes: with the previous packet as context the full number
    // comes back.
    var opened_packet = packet;
    var plaintext: [1]u8 = undefined;
    const opened = try protection.openPacket(
        &keys,
        &opened_packet,
        1,
        654360563,
        &plaintext,
    );
    try testing.expectEqual(@as(u64, 654360564), opened.packet_number);
    try testing.expectEqualSlices(u8, &data.chacha_plaintext, opened.payload);
}

// RFC 9001 §5.1, §5.3, §5.4.3, §6.1 and RFC 9369 §3.3.2. OpenSSL 3.5.9
// TLS13-KDF (EXPAND_ONLY, SHA384, prefix "tls13 ", empty context) produced
// the keys. `openssl enc -aes-256-ecb -nopad` gave the first five mask bytes.
// EVP_aes_256_gcm sealed a PING with packet number zero (nonce = IV).
test "TLS_AES_256_GCM_SHA384 matches OpenSSL for QUIC v1 and v2 through a key update" {
    const hex = data.hex;
    const secret = comptime hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" ++
        "202122232425262728292a2b2c2d2e2f");
    const sample = comptime hex("000102030405060708090a0b0c0d0e0f");
    const cases = comptime [_]struct {
        version: quic.packet.Version,
        key: [32]u8,
        iv: [12]u8,
        hp: [32]u8,
        mask: [5]u8,
        sealed: [17]u8,
        next_secret: [48]u8,
        next_key: [32]u8,
        next_iv: [12]u8,
    }{
        .{
            .version = .v1,
            .key = hex("95c517eea81b6469ff8f27a065fd04c1a27b3023591b93e273a9df5f921d1f68"),
            .iv = hex("a8d8316bf5bb0bbfa74cbf17"),
            .hp = hex("307135de335efef95873468a03d3dfa1e38050df7cc6ab7f22fd7aced73b66e5"),
            .mask = hex("2cff08d4b9"),
            .sealed = hex("44b84d542c2829d0f1c8a0b4d9d2583112"),
            .next_secret = hex("d21f524277390ba96b86484d9c687f850f1e4d1f997033bba06051129179a762" ++
                "a94067d065f3f715e83d65a7bf8c79b9"),
            .next_key = hex("1a8ec1b9043b8a548f7780a26fd9f9cfb8f3eccf5fe64cd5879769c455e84e8c"),
            .next_iv = hex("d710ad4869fa86124824cbb1"),
        },
        .{
            .version = .v2,
            .key = hex("14e4a47ecdc8b1251dc9b79bc1a7e2d1ca02ed74bb2681f2ed84b86917dfa814"),
            .iv = hex("ae59bef75ac7aeb9ab58ef0f"),
            .hp = hex("d2b9adbe4cceb2b521e5f06c660c6619a99b5fad02c1e5af86b56e8e0190ec91"),
            .mask = hex("dab86af4a2"),
            .sealed = hex("9e2fe75fbc0403833d91b62dd972a14549"),
            .next_secret = hex("5d745f2979be4db8e0cee23c76e261c7dd642f4181be807cef5b222c3d249eea" ++
                "8aef3941a4bb072775e4cf0bf1eae44c"),
            .next_key = hex("16b58be08573ad797179d693ae9c7d7f5bbad821cd12c50dd441d02796b2ef07"),
            .next_iv = hex("321af7498ce594b7874ae725"),
        },
    };
    for (cases) |case| {
        var keys = try protection.deriveKeys(&secret, .aes_256_gcm, case.version);
        defer keys.deinit();
        try testing.expectEqualSlices(u8, &case.key, keys.keyBytes());
        try testing.expectEqualSlices(u8, &case.iv, &keys.iv);
        try testing.expectEqualSlices(u8, &case.hp, keys.headerKeyBytes());
        try testing.expectEqualSlices(u8, &case.mask, &protection.mask(&keys, sample));
        var sealed: [17]u8 = undefined;
        try protection.seal(&keys, 0, "\x43\x00\x00\x00\x00", "\x01", &sealed);
        try testing.expectEqualSlices(u8, &case.sealed, &sealed);

        const next_secret = protection.updateSecret(secret, case.version);
        try testing.expectEqualSlices(u8, &case.next_secret, &next_secret);
        var next = protection.updateKeys(next_secret, keys.hp, keys.suite, case.version);
        defer next.deinit();
        try testing.expectEqualSlices(u8, &case.next_key, next.keyBytes());
        try testing.expectEqualSlices(u8, &case.next_iv, &next.iv);
        try testing.expectEqualSlices(u8, &case.hp, next.headerKeyBytes());
        try testing.expectEqualSlices(u8, &case.mask, &protection.mask(&next, sample));
    }
}

test "RFC 9001 A.2, one bit of the packet and the tag does not verify" {
    const secrets = protection.initialSecrets(.v1, &data.dcid);
    const client = try protection.deriveKeys(&secrets.client, .aes_128_gcm, .v1);

    // The payload is changed: the tag covers it.
    {
        var packet: [1200]u8 = undefined;
        @memcpy(&packet, &data.client_packet);
        packet[100] ^= 0x01;
        var plaintext: [1162]u8 = undefined;
        try testing.expectError(
            error.AuthenticationFailed,
            protection.openPacket(&client, &packet, 18, null, &plaintext),
        );
    }

    // The packet number is changed after header protection is removed: the
    // nonce changes with it, so the same tag fails.
    {
        var packet: [1200]u8 = undefined;
        @memcpy(&packet, &data.client_packet);
        var plaintext: [1162]u8 = undefined;
        const opened = try protection.openPacket(&client, &packet, 18, null, &plaintext);
        try testing.expectEqual(@as(u64, 2), opened.packet_number);

        var again: [1200]u8 = undefined;
        @memcpy(&again, &data.client_packet);
        // Flip a bit of the (still protected) packet number; header protection
        // spreads it, and the AEAD refuses the result.
        again[21] ^= 0x01;
        try testing.expectError(
            error.AuthenticationFailed,
            protection.openPacket(&client, &again, 18, null, &plaintext),
        );
    }

    // The wrong key is the wrong key. The buffer has to be generous: a wrong
    // header protection key also garbles the packet number length, so the
    // ciphertext may appear longer than the real payload.
    {
        const server = try protection.deriveKeys(&secrets.server, .aes_128_gcm, .v1);
        var packet: [1200]u8 = undefined;
        @memcpy(&packet, &data.client_packet);
        var plaintext: [1200]u8 = undefined;
        try testing.expectError(
            error.AuthenticationFailed,
            protection.openPacket(&server, &packet, 18, null, &plaintext),
        );
    }
}

test "RFC 9001 A.2, the machine reproduces the client Initial byte for byte" {
    // The golden gate for the connection machine: given the RFC's own payload
    // and packet number, its `writeFrames` must produce the printed packet.
    var loss: quic.Recovery = .init;
    var spaces: [3]quic.Recovery.Space = undefined;
    var sent_initial: [4]quic.Recovery.SentPacket = undefined;
    var sent_handshake: [4]quic.Recovery.SentPacket = undefined;
    var sent_app: [4]quic.Recovery.SentPacket = undefined;
    var sent_streams: [4]quic.Conn.SentStreams = undefined;
    var conn: quic.Conn = .init(.{
        .loss = .{
            .shared = &loss,
            .spaces = &spaces,
            .sent_initial = &sent_initial,
            .sent_handshake = &sent_handshake,
            .sent_app = &sent_app,
            .sent_streams = &sent_streams,
        },
        .role = .client,
        .original_destination_connection_id = &data.dcid,
        .destination_connection_id = &data.dcid,
        .source_connection_id = &.{},
        .packet_number_len = 4,
    });
    conn.initial.?.next_packet_number = 2;

    var out: [1200]u8 = undefined;
    const length = try conn.writeFrames(.initial, &data.client_payload, &out, .data(0));
    try testing.expectEqual(@as(u32, data.client_packet.len), length);
    try testing.expectEqualSlices(u8, &data.client_packet, out[0..length]);
}
