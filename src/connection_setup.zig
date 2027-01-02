//! Version negotiation and Retry, RFC 9000 §6 and RFC 9001 §5.8.
//!
//! Both are stateless: a server answers a packet it cannot or will not accept
//! without keeping anything, and a client has one small piece of memory about
//! what it has already seen. That memory is the whole of `Client` below, and it
//! exists because the rules that matter are about what happened before.
//!
//! Retry does not keep state either, but it does keep a secret in the open: the
//! integrity tag is AES-128-GCM with a key published in RFC 9001 §5.8, over a
//! pseudo-packet that prepends the client's original Destination Connection ID
//! to the Retry as sent. The tag is what stops an attacker who never saw the
//! Initial from injecting a Retry, and it is why the client must check it before
//! it spends a token. The key and the nonce are the version's (RFC 9369 §3.3.3),
//! so the tag is computed through `version.properties` and never from a constant
//! at the call site.

const std = @import("std");
const assert = std.debug.assert;
const mem = std.mem;
const testing = std.testing;

const packet = @import("packet.zig");
const TransportParameters = @import("TransportParameters.zig");
const version = @import("version.zig");
const Writer = @import("Writer.zig");

pub const VersionNegotiation = struct {
    /// §6.1: a server answers a long header it does not support. It must not
    /// answer a Version Negotiation packet with another one, and the destination
    /// and source IDs are echoed by swapping the ones it received (§17.2.1).
    ///
    /// RFC 9368 §2.1 narrows what goes in the list: each of the server's
    /// Offered Versions, plus reserved versions if it wants. It is not the
    /// Acceptable Versions set during a rollout (§5).
    pub fn write(
        writer: *Writer,
        received: *const packet.Invariant,
        supported: []const packet.Version,
    ) packet.Error!void {
        if (received.version == .negotiation) return error.WrongPacketType;
        try packet.writeVersionNegotiation(writer, .{
            .destination_connection_id = received.source_connection_id,
            .source_connection_id = received.destination_connection_id,
            .versions = supported,
        });
    }

    pub const Action = union(enum) {
        /// §4: the packet arrived after another one was processed, or it lists
        /// the version the client is trying. It is discarded.
        ignore,
        /// §2.1: no version this client supports appeared in the list. It
        /// aborts the attempt.
        abandon,
        /// §2.1: the Negotiated Version. The client starts a new connection
        /// whose first flight uses it, and that attempt carries
        /// `version_information` so §4 can check the negotiation was genuine.
        negotiate: packet.Version,
    };

    /// What a client does with a Version Negotiation packet.
    ///
    /// RFC 9368 §2.1 replaces RFC 9000 §6.2's "abandon the attempt" with a
    /// search: the client looks for a version it supports in the server's list
    /// and, finding one, starts a new connection with it. The choice here
    /// follows `supported`, the preference order for fresh attempts. The
    /// client repeats this choice with the authenticated server list (§4).
    /// A first flight can have a narrower compatibility list (§2.3).
    ///
    /// The attempt's version is still never switched in place. This is §2.1's
    /// incompatible negotiation, and §2.4 makes its second first flight a
    /// second connection; compatible negotiation (§2.3) is a different
    /// mechanism whose switch this package does not implement.
    pub fn handle(
        response: *const packet.VersionNegotiation,
        attempted: packet.Version,
        supported: []const packet.Version,
        responded: bool,
    ) Action {
        // §6.2: discard if any other packet was processed. §4: discard a packet
        // that lists the version the client selected, because a genuine server
        // that supports it would have used it.
        if (responded) return .ignore;
        if (lists(response, attempted)) return .ignore;

        for (supported) |candidate| {
            // Version 0 is the Version Negotiation sentinel, not a version a
            // connection can use (§17.2.1).
            if (candidate == .negotiation) continue;
            if (lists(response, candidate)) return .{ .negotiate = candidate };
        }
        return .abandon;
    }

    fn lists(response: *const packet.VersionNegotiation, wire: packet.Version) bool {
        var index: u32 = 0;
        while (index < response.count()) : (index += 1) {
            if (response.at(index) == wire) return true;
        }
        return false;
    }

    /// RFC 9368 §2.3, server side: the version to negotiate with this client,
    /// or null when there is none and incompatible negotiation must follow.
    ///
    /// The client's Available Versions are ordered by descending preference and
    /// the server MAY follow its own instead; this one follows the client's,
    /// because that is the order the caller's list already encodes and the
    /// result is reproducible from the bytes alone. A version is a candidate
    /// only if this server accepts it and it is compatible with the version the
    /// client chose (§2.2: nothing is assumed compatible unless a document says
    /// so, and RFC 9369 §4 says so for versions 1 and 2).
    ///
    /// The conversion of a first flight that would follow a choice (§2.3) is
    /// not implemented: `Conn` speaks one version for the life of a
    /// connection. A caller uses this to decide whether it can accept the
    /// first flight as it stands, not to change versions mid-connection.
    pub fn choose(
        client: TransportParameters.VersionInformation,
        accepted: []const packet.Version,
    ) ?packet.Version {
        var index: u32 = 0;
        while (index < client.count()) : (index += 1) {
            const candidate = client.at(index);
            if (!version.compatible(candidate, client.chosen)) continue;
            for (accepted) |supported| {
                if (supported == candidate) return candidate;
            }
        }
        return null;
    }

    pub const Error = error{
        /// §4: the negotiation was not genuine, or not the one the client would
        /// have made. The connection closes with VERSION_NEGOTIATION_ERROR
        /// (§10.2), which `error_code.Transport` names.
        VersionNegotiation,
    };

    /// RFC 9368 §4, server side: the client's Chosen Version must be the version
    /// the server is parsing the first flight as.
    ///
    /// A missing parameter is allowed: §4 says a server MAY complete the
    /// handshake without it, because a version 1 client that has never heard of
    /// this document cannot send one.
    pub fn serverAccepts(
        client: TransportParameters.VersionInformation,
        in_use: packet.Version,
    ) Error!void {
        if (client.chosen != in_use) return error.VersionNegotiation;
    }

    /// RFC 9368 §4 and §8, client side: the server's answer, checked.
    ///
    /// `negotiated` is the version the client learned from the long header that
    /// carried the server's parameters. `offered` is the version_information
    /// this client sent, or null when it sent none. `reacted` says this attempt
    /// exists because of a Version Negotiation packet, which turns two MAYs into
    /// MUSTs. The rules, in the order §4 gives them:
    ///
    /// - Missing: allowed unless the client reacted to a Version Negotiation
    ///   packet, except the §8 case of a version 1 client, which is treated as
    ///   if the server sent `{chosen: 1, available: [1]}`.
    /// - The server's Chosen Version must equal the Negotiated Version.
    /// - It must be a version the client offered.
    /// - A client that reacted must find a non-empty Available Versions list,
    ///   and must have selected the same version had it known that list.
    pub fn clientAccepts(
        server: ?TransportParameters.VersionInformation,
        negotiated: packet.Version,
        offered: ?TransportParameters.VersionInformation,
        reacted: bool,
    ) Error!void {
        const info = server orelse {
            if (!reacted) return;
            // §8: a version 1 client that reacted to a Version Negotiation
            // packet treats a missing parameter as this one, so a version 1
            // server that predates RFC 9368 still interoperates.
            if (negotiated != .v1) return error.VersionNegotiation;
            const synthesized: TransportParameters.VersionInformation = .{
                .chosen = .v1,
                .available = &version_1_bytes,
            };
            return clientAccepts(synthesized, negotiated, offered, reacted);
        };

        // §4: "clients MUST validate that the server's Chosen Version is equal
        // to the Negotiated Version".
        if (info.chosen != negotiated) return error.VersionNegotiation;

        // §4: "If a client receives Version Information where the server's
        // Chosen Version was not sent by the client as part of its Available
        // Versions, the client MUST close". A client that sent no list sent no
        // versions to check against.
        if (offered) |sent| {
            if (!sent.contains(info.chosen)) return error.VersionNegotiation;
        }

        if (!reacted) return;

        // §4: the downgrade check. The client would have picked the same
        // version from a Version Negotiation packet listing the server's
        // Available Versions plus the Negotiated Version. An empty list gives
        // the attacker nothing to have chosen from, and is refused.
        if (info.count() == 0) return error.VersionNegotiation;
        if (offered) |sent| {
            if (wouldSelect(sent, info, negotiated) != negotiated) {
                return error.VersionNegotiation;
            }
        }
    }

    /// §4: the first version in the client's own preference order that appears
    /// in the server's list. Null means the client would have abandoned, so the
    /// version it did pick was not the one it would have picked.
    fn wouldSelect(
        preference: TransportParameters.VersionInformation,
        available: TransportParameters.VersionInformation,
        negotiated: packet.Version,
    ) ?packet.Version {
        var index: u32 = 0;
        while (index < preference.count()) : (index += 1) {
            const candidate = preference.at(index);
            if (candidate == negotiated or available.contains(candidate)) return candidate;
        }
        return null;
    }
};

/// §8's synthesized answer: version 1 and nothing else, in wire bytes.
const version_1_bytes = [_]u8{ 0x00, 0x00, 0x00, 0x01 };

pub const Retry = struct {
    pub const Error = packet.Error || error{
        /// RFC 9001 §5.8: the tag did not match the pseudo-packet. §17.2.5.2:
        /// a client must discard the packet.
        IntegrityCheckFailed,
        /// §17.2.5.2: a client must discard a Retry with a zero-length token.
        EmptyToken,
    };

    /// The largest pseudo-packet this builds: one length byte, a 20-byte
    /// original destination ID, and a Retry that fits a datagram.
    pub const max_pseudo_packet = 1 + 20 + 1500;

    /// RFC 9001 §5.8: the tag over the pseudo-packet, which is the original
    /// Destination Connection ID and the Retry as sent without its tag.
    ///
    /// The key and the nonce come from the version (RFC 9369 §3.3.3): a Retry
    /// is one of the two things a client must not accept under another
    /// version, so the version is what selects them and not a caller's taste.
    pub fn integrityTag(
        wire_version: version.Version,
        original_destination_connection_id: []const u8,
        retry_without_tag: []const u8,
    ) [16]u8 {
        var pseudo: [max_pseudo_packet]u8 = undefined;
        const length = 1 + original_destination_connection_id.len + retry_without_tag.len;
        assert(length <= pseudo.len);

        pseudo[0] = @intCast(original_destination_connection_id.len);
        @memcpy(pseudo[1..][0..original_destination_connection_id.len], original_destination_connection_id);
        @memcpy(
            pseudo[1 + original_destination_connection_id.len ..][0..retry_without_tag.len],
            retry_without_tag,
        );

        const properties = version.properties(wire_version);
        var tag: [16]u8 = undefined;
        std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(
            &.{},
            &tag,
            &.{},
            pseudo[0..length],
            properties.retry_nonce,
            properties.retry_key,
        );
        return tag;
    }

    /// Build a Retry, tag included, into `out`. Returns its length.
    pub fn write(
        out: []u8,
        original_destination_connection_id: []const u8,
        retry: packet.RetryToWrite,
    ) Error!u32 {
        var writer: Writer = .init(out);
        const offsets = try packet.writeRetry(&writer, retry);
        const tag = integrityTag(retry.version, original_destination_connection_id, out[0..offsets.integrity_tag]);
        writer.patch(offsets.integrity_tag, &tag);
        return writer.pos;
    }

    /// §17.2.5.2: a client discards a Retry whose tag does not validate.
    ///
    /// The tag is computed from public bytes with a published key, so an
    /// ordinary comparison leaks nothing: there is no secret to be timed.
    pub fn validate(
        raw: []const u8,
        original_destination_connection_id: []const u8,
        wire_version: version.Version,
    ) Error!void {
        if (raw.len < packet.retry_integrity_tag_len) return error.Truncated;
        const body = raw[0 .. raw.len - packet.retry_integrity_tag_len];
        const sent = raw[raw.len - packet.retry_integrity_tag_len ..];
        const expected = integrityTag(wire_version, original_destination_connection_id, body);
        if (!mem.eql(u8, &expected, sent)) return error.IntegrityCheckFailed;
    }
};

/// The small amount of client state the rules in §6.2 and §17.2.5.2 depend on.
pub const Client = struct {
    /// The Destination Connection ID the client put in its first Initial, which
    /// the Retry tag covers.
    original_destination_connection_id: []const u8,
    /// §17.2.5.2: "A client MUST accept and process at most one Retry packet for
    /// each connection attempt."
    retried: bool,
    /// Set when any packet from the server has been processed. §6.2 discards a
    /// Version Negotiation packet after that, and §17.2.5.2 discards a Retry.
    responded: bool,
    /// Set when a 1-RTT packet has been sent. §17.2.5.2: a Retry after that is
    /// discarded.
    one_rtt_sent: bool,

    pub const Outcome = enum { accepted, ignored };

    pub fn init(original_destination_connection_id: []const u8) Client {
        return .{
            .original_destination_connection_id = original_destination_connection_id,
            .retried = false,
            .responded = false,
            .one_rtt_sent = false,
        };
    }

    /// Note that the server answered: any later Retry is discarded.
    pub fn onServerResponse(self: *Client) void {
        self.responded = true;
    }

    /// Note that a 1-RTT packet has been sent.
    pub fn onOneRttSent(self: *Client) void {
        self.one_rtt_sent = true;
    }

    /// RFC 9000 §6.2 and RFC 9368 §4: a Retry counts as a response, but a
    /// discarded Version Negotiation packet cannot preclude a valid response.
    pub fn onVersionNegotiation(
        self: *Client,
        response: *const packet.VersionNegotiation,
        attempted: packet.Version,
        supported: []const packet.Version,
    ) VersionNegotiation.Action {
        if (self.retried or self.one_rtt_sent) return .ignore;
        const action = VersionNegotiation.handle(response, attempted, supported, self.responded);
        if (action != .ignore) self.responded = true;
        return action;
    }

    /// §17.2.5.2: validate a Retry and decide whether to use its token.
    ///
    /// `retry` is the parsed packet and `raw` is the bytes it came from, because
    /// the tag covers the bytes and not the parsed fields. The order is
    /// deliberate: a Retry after the first response, or a second Retry, is
    /// ignored without spending an integrity check, because it is already
    /// disqualified. A first Retry with a bad tag is an error, because that is
    /// either corruption or an injection, and neither may be retried.
    pub fn onRetry(
        self: *Client,
        retry: *const packet.Retry,
        raw: []const u8,
    ) Retry.Error!Outcome {
        if (self.responded or self.one_rtt_sent or self.retried) return .ignored;
        // §17.2.5.2: a zero-length token is a discard. The parser refuses one
        // too; this is the client's own guard for a caller that built the
        // struct itself.
        if (retry.token.len == 0) return error.EmptyToken;
        // The tag is computed under the version the packet names: a Retry
        // under some other version is one the caller's version check has
        // already dropped.
        try Retry.validate(raw, self.original_destination_connection_id, retry.version);
        self.retried = true;
        return .accepted;
    }
};

test "RFC 9001 Appendix A.4, the worked Retry example validates" {
    // The packet as printed, tag included. The unused bits are 0x0f there.
    const raw = [_]u8{
        0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0,
        0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74,
        0x6f, 0x6b, 0x65, 0x6e, 0x04, 0xa2, 0x65, 0xba,
        0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f,
        0x0f, 0x24, 0x96, 0xba,
    };
    const odcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };

    try Retry.validate(&raw, &odcid, .v1);

    // A different original connection ID changes the pseudo-packet.
    const other = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x09 };
    try testing.expectError(error.IntegrityCheckFailed, Retry.validate(&raw, &other, .v1));
}

test "RFC 9001 §5.8, a server building the same Retry produces the printed bytes" {
    const odcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const expected = [_]u8{
        0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0,
        0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74,
        0x6f, 0x6b, 0x65, 0x6e, 0x04, 0xa2, 0x65, 0xba,
        0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f,
        0x0f, 0x24, 0x96, 0xba,
    };

    var out: [128]u8 = undefined;
    const length = try Retry.write(&out, &odcid, .{
        .destination_connection_id = &.{},
        .source_connection_id = &.{ 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5 },
        .token = "token",
        .unused = 0x0f,
    });
    try testing.expectEqual(expected.len, length);
    try testing.expectEqualSlices(u8, &expected, out[0..length]);
}

test "RFC 9369 A.4, a version 2 Retry validates and rebuilds to the printed bytes" {
    const odcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const expected = [_]u8{
        0xcf, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0,
        0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74,
        0x6f, 0x6b, 0x65, 0x6e, 0xc8, 0x64, 0x6c, 0xe8,
        0xbf, 0xe3, 0x39, 0x52, 0xd9, 0x55, 0x54, 0x36,
        0x65, 0xdc, 0xc7, 0xb6,
    };

    // §3.3.3's key and nonce over the same pseudo-packet.
    try Retry.validate(&expected, &odcid, .v2);

    // The same bytes under version 1's key are not this packet.
    try testing.expectError(error.IntegrityCheckFailed, Retry.validate(&expected, &odcid, .v1));

    var out: [128]u8 = undefined;
    const length = try Retry.write(&out, &odcid, .{
        .version = .v2,
        .destination_connection_id = &.{},
        .source_connection_id = &.{ 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5 },
        .token = "token",
        .unused = 0x0f,
    });
    try testing.expectEqual(expected.len, length);
    try testing.expectEqualSlices(u8, &expected, out[0..length]);

    // The parser reads version 2's Retry bits (0b00, where version 1 has
    // 0b11), and the version is what says which key the tag belongs to.
    const parsed = (try packet.parse(&expected, 0)).retry;
    try testing.expectEqual(version.Version.v2, parsed.version);
}

test "RFC 9000 §17.2.5.2, a Retry with a broken tag is refused, not retried" {
    const odcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    var raw: [128]u8 = undefined;

    var out: [128]u8 = undefined;
    const length = try Retry.write(&out, &odcid, .{
        .destination_connection_id = &.{},
        .source_connection_id = &.{ 0xaa, 0xbb },
        .token = "tok",
    });
    @memcpy(raw[0..length], out[0..length]);

    var client: Client = .init(&odcid);
    const parsed = (try packet.parse(raw[0..length], 0)).retry;
    try testing.expectEqual(Client.Outcome.accepted, try client.onRetry(&parsed, raw[0..length]));

    // One bit in the tag is corruption or an injection.
    var broken: [128]u8 = undefined;
    @memcpy(broken[0..length], raw[0..length]);
    broken[length - 1] ^= 0x01;

    var second: Client = .init(&odcid);
    const broken_parsed = (try packet.parse(broken[0..length], 0)).retry;
    try testing.expectError(
        error.IntegrityCheckFailed,
        second.onRetry(&broken_parsed, broken[0..length]),
    );
    try testing.expect(!second.retried);
}

test "RFC 9000 §17.2.5.2, a second Retry is ignored" {
    const odcid = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
    var out: [128]u8 = undefined;
    const length = try Retry.write(&out, &odcid, .{
        .destination_connection_id = &.{},
        .source_connection_id = &.{ 0xaa, 0xbb },
        .token = "first",
    });

    var client: Client = .init(&odcid);
    const parsed = (try packet.parse(out[0..length], 0)).retry;
    try testing.expectEqual(Client.Outcome.accepted, try client.onRetry(&parsed, out[0..length]));

    // RFC 9000 §6.2: the accepted Retry also closes the negotiation window.
    const late: packet.VersionNegotiation = .{
        .destination_connection_id = &.{},
        .source_connection_id = &odcid,
        .versions = &.{ 0x6b, 0x33, 0x43, 0xcf },
    };
    try testing.expect(client.onVersionNegotiation(&late, .v1, &.{ .v1, .v2 }) == .ignore);

    // The same Retry again, byte for byte, is still a second Retry.
    try testing.expectEqual(Client.Outcome.ignored, try client.onRetry(&parsed, out[0..length]));

    // A different one with a valid tag is also ignored.
    var other: [128]u8 = undefined;
    const other_length = try Retry.write(&other, &odcid, .{
        .destination_connection_id = &.{},
        .source_connection_id = &.{ 0xcc, 0xdd },
        .token = "second",
    });
    const other_parsed = (try packet.parse(other[0..other_length], 0)).retry;
    try testing.expectEqual(
        Client.Outcome.ignored,
        try client.onRetry(&other_parsed, other[0..other_length]),
    );
}

test "RFC 9000 §17.2.5.2, a Retry after a 1-RTT packet is ignored" {
    const odcid = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
    var out: [128]u8 = undefined;
    const length = try Retry.write(&out, &odcid, .{
        .destination_connection_id = &.{},
        .source_connection_id = &.{ 0xaa, 0xbb },
        .token = "late",
    });

    const parsed = (try packet.parse(out[0..length], 0)).retry;
    var client: Client = .init(&odcid);
    client.onOneRttSent();
    try testing.expectEqual(Client.Outcome.ignored, try client.onRetry(&parsed, out[0..length]));

    // A Retry after any other server packet is the same case.
    var second: Client = .init(&odcid);
    second.onServerResponse();
    try testing.expectEqual(Client.Outcome.ignored, try second.onRetry(&parsed, out[0..length]));
}

test "RFC 9368 §2.1 and §4, a version negotiation selects an offered version" {
    // The client tried version 1; the server offers 1 and a reserved version.
    var bytes: [64]u8 = undefined;
    bytes[0] = 0xc0;
    bytes[1..5].* = .{ 0, 0, 0, 0 };
    bytes[5] = 2;
    bytes[6] = 0xaa;
    bytes[7] = 0xbb;
    bytes[8] = 1;
    bytes[9] = 0xcc;
    bytes[10..14].* = .{ 0, 0, 0, 1 };
    bytes[14..18].* = .{ 0xfa, 0xfa, 0xfa, 0xfa };

    const response = (try packet.parse(bytes[0..18], 0)).version_negotiation;
    // The list contains the version the client tried, so a genuine server that
    // supports it would have answered in it; §4 makes the packet a discard.
    try testing.expectEqual(
        VersionNegotiation.Action.ignore,
        VersionNegotiation.handle(&response, .v1, &.{ .v1, .v2 }, false),
    );

    // Without a common version the attempt is abandoned.
    var other_bytes: [32]u8 = undefined;
    other_bytes[0] = 0xc0;
    other_bytes[1..5].* = .{ 0, 0, 0, 0 };
    other_bytes[5] = 2;
    other_bytes[6] = 0xaa;
    other_bytes[7] = 0xbb;
    other_bytes[8] = 0; // source connection ID length: the header is 9 bytes
    other_bytes[9..13].* = .{ 0xfa, 0xfa, 0xfa, 0xfa };
    const other = (try packet.parse(other_bytes[0..13], 0)).version_negotiation;
    try testing.expectEqual(
        VersionNegotiation.Action.abandon,
        VersionNegotiation.handle(&other, .v1, &.{ .v1, .v2 }, false),
    );

    // After any other packet was processed, even a valid one is discarded.
    try testing.expectEqual(
        VersionNegotiation.Action.ignore,
        VersionNegotiation.handle(&other, .v1, &.{ .v1, .v2 }, true),
    );

    // A server that offers version 2 to a client that supports both, while the
    // attempt was version 1: the answer names the new attempt's version.
    var both_bytes: [32]u8 = undefined;
    both_bytes[0] = 0xc0;
    both_bytes[1..5].* = .{ 0, 0, 0, 0 };
    both_bytes[5] = 2;
    both_bytes[6] = 0xaa;
    both_bytes[7] = 0xbb;
    both_bytes[8] = 0;
    both_bytes[9..13].* = .{ 0x6b, 0x33, 0x43, 0xcf }; // version 2
    const v2_offer = (try packet.parse(both_bytes[0..13], 0)).version_negotiation;
    try testing.expectEqual(
        VersionNegotiation.Action{ .negotiate = .v2 },
        VersionNegotiation.handle(&v2_offer, .v1, &.{ .v1, .v2 }, false),
    );

    // The client's order is the preference: a list that prefers version 2
    // picks it even when the server lists version 1 first. The attempt is an
    // unrelated version so that the discard rule does not apply.
    var two_bytes: [32]u8 = undefined;
    two_bytes[0] = 0xc0;
    two_bytes[1..5].* = .{ 0, 0, 0, 0 };
    two_bytes[5] = 2;
    two_bytes[6] = 0xaa;
    two_bytes[7] = 0xbb;
    two_bytes[8] = 0;
    two_bytes[9..13].* = .{ 0, 0, 0, 1 };
    two_bytes[13..17].* = .{ 0x6b, 0x33, 0x43, 0xcf };
    const two_offers = (try packet.parse(two_bytes[0..17], 0)).version_negotiation;
    try testing.expectEqual(
        VersionNegotiation.Action{ .negotiate = .v2 },
        VersionNegotiation.handle(
            &two_offers,
            @fromBackingInt(@as(u32, 0x0a0a0a0a)),
            &.{ .v2, .v1 },
            false,
        ),
    );

    // A supported version the server did not list is not a candidate, and
    // version 0 never is. The client tried an unrelated version here, so the
    // four-version list does not trigger the discard rule.
    try testing.expectEqual(
        VersionNegotiation.Action{ .negotiate = .v1 },
        VersionNegotiation.handle(
            &two_offers,
            @fromBackingInt(@as(u32, 0x0a0a0a0a)),
            &.{ .negotiation, .v1, .v2 },
            false,
        ),
    );
}

test "RFC 9368 §2.3, the server chooses a compatible version from the client's list" {
    // The client's first flight is version 1, and can be converted to version 2.
    const offered = [_]u8{
        0x6b, 0x33, 0x43, 0xcf,
        0x00, 0x00, 0x00, 0x01,
    };
    const client: TransportParameters.VersionInformation = .{ .chosen = .v1, .available = &offered };

    // A server that accepts both follows the client's preference order.
    try testing.expectEqual(
        @as(?packet.Version, .v2),
        VersionNegotiation.choose(client, &.{ .v2, .v1 }),
    );
    // One that accepts only version 1 takes it.
    try testing.expectEqual(
        @as(?packet.Version, .v1),
        VersionNegotiation.choose(client, &.{.v1}),
    );
    // No common version is null: incompatible negotiation follows.
    try testing.expectEqual(
        @as(?packet.Version, null),
        VersionNegotiation.choose(client, &.{@fromBackingInt(@as(u32, 0x0a0a0a0a))}),
    );

    // §2.2: an unknown version is not assumed compatible with version 1, so a
    // server cannot pick one even if it accepts it.
    const greased = [_]u8{
        0x6b, 0x33, 0x43, 0xcf,
        0x0a, 0x0a, 0x0a, 0x0a,
    };
    const unknown: TransportParameters.VersionInformation = .{ .chosen = .v1, .available = &greased };
    try testing.expectEqual(
        @as(?packet.Version, .v2),
        VersionNegotiation.choose(unknown, &.{ @fromBackingInt(@as(u32, 0x0a0a0a0a)), .v2 }),
    );
}

test "RFC 9368 §4, the server checks the client's chosen version" {
    const offered = [_]u8{ 0x00, 0x00, 0x00, 0x01 };
    const client: TransportParameters.VersionInformation = .{ .chosen = .v1, .available = &offered };

    // The version in use is the version the client says it chose.
    try VersionNegotiation.serverAccepts(client, .v1);

    // A client that names another version was parsed as the wrong one.
    try testing.expectError(
        error.VersionNegotiation,
        VersionNegotiation.serverAccepts(client, .v2),
    );
}

test "RFC 9368 §4 and §8, the client checks the server's answer" {
    // A client that chose version 1 and offered both.
    const offered_bytes = [_]u8{
        0x6b, 0x33, 0x43, 0xcf,
        0x00, 0x00, 0x00, 0x01,
    };
    const offered: TransportParameters.VersionInformation = .{ .chosen = .v1, .available = &offered_bytes };

    // The server picked version 2 and says so, and lists the versions it
    // supports.
    const server_bytes = [_]u8{
        0x6b, 0x33, 0x43, 0xcf,
        0x00, 0x00, 0x00, 0x01,
    };
    const server: TransportParameters.VersionInformation = .{ .chosen = .v2, .available = &server_bytes };

    // Compatible negotiation without a Version Negotiation packet: the chosen
    // version is the one in the long header, and it was offered.
    try VersionNegotiation.clientAccepts(server, .v2, offered, false);

    // A chosen version that is not the negotiated one is a mismatch.
    try testing.expectError(
        error.VersionNegotiation,
        VersionNegotiation.clientAccepts(server, .v1, offered, false),
    );

    // And so is a version the client never offered.
    const only_v1 = [_]u8{ 0x00, 0x00, 0x00, 0x01 };
    const narrow: TransportParameters.VersionInformation = .{ .chosen = .v1, .available = &only_v1 };
    try testing.expectError(
        error.VersionNegotiation,
        VersionNegotiation.clientAccepts(server, .v2, narrow, false),
    );

    // Missing is allowed for a client that did not react to a Version
    // Negotiation packet, and refused for one that did.
    try VersionNegotiation.clientAccepts(null, .v1, offered, false);
    try testing.expectError(
        error.VersionNegotiation,
        VersionNegotiation.clientAccepts(null, .v2, offered, true),
    );

    // §8: a version 1 client that reacted treats the missing parameter as the
    // one a version 1 server would have sent.
    try VersionNegotiation.clientAccepts(null, .v1, offered, true);

    // §4's downgrade example: the client supports 14, 12, and 10 in that
    // order; an attacker's Version Negotiation packet listed 10 and 13, so the
    // second attempt chose 10. The server's real list includes 14, which the
    // client would have picked, so this attempt is not the one it would have
    // made.
    const wide = [_]u8{
        0x00, 0x00, 0x00, 0x0e,
        0x00, 0x00, 0x00, 0x0c,
        0x00, 0x00, 0x00, 0x0a,
    };
    const preference: TransportParameters.VersionInformation = .{
        .chosen = @fromBackingInt(@as(u32, 10)),
        .available = wide[0..12],
    };
    const deployed = [_]u8{
        0x00, 0x00, 0x00, 0x0a,
        0x00, 0x00, 0x00, 0x0d,
        0x00, 0x00, 0x00, 0x0e,
    };
    const answer: TransportParameters.VersionInformation = .{
        .chosen = @fromBackingInt(@as(u32, 10)),
        .available = &deployed,
    };
    try testing.expectError(
        error.VersionNegotiation,
        VersionNegotiation.clientAccepts(answer, @fromBackingInt(@as(u32, 10)), preference, true),
    );

    // The first scenario of the same example: the server's list is 13 and 14,
    // the client reacted and picked 14, and that is what it would have picked.
    const partial = [_]u8{
        0x00, 0x00, 0x00, 0x0d,
        0x00, 0x00, 0x00, 0x0e,
    };
    const picked: TransportParameters.VersionInformation = .{
        .chosen = @fromBackingInt(@as(u32, 14)),
        .available = &wide,
    };
    const honest: TransportParameters.VersionInformation = .{
        .chosen = @fromBackingInt(@as(u32, 14)),
        .available = &partial,
    };
    try VersionNegotiation.clientAccepts(honest, @fromBackingInt(@as(u32, 14)), picked, true);

    // An empty Available Versions field from a server, to a client that
    // reacted, is a downgrade attempt.
    const empty: TransportParameters.VersionInformation = .{
        .chosen = @fromBackingInt(@as(u32, 14)),
        .available = &.{},
    };
    try testing.expectError(
        error.VersionNegotiation,
        VersionNegotiation.clientAccepts(empty, @fromBackingInt(@as(u32, 14)), picked, true),
    );
}

test "RFC 9000 §6.1 and §17.2.1, the server echoes the connection IDs it saw" {
    // A client Initial: DCID 4 bytes, SCID 2 bytes, version 2.
    var bytes: [64]u8 = undefined;
    var writer: Writer = .init(&bytes);
    const offsets = try packet.writeLong(&writer, .{
        .kind = .initial,
        .destination_connection_id = &.{ 1, 2, 3, 4 },
        .source_connection_id = &.{ 9, 9 },
        .body_len = 4,
        .packet_number_len = 1,
    });
    _ = offsets;

    const invariant = try packet.parseInvariant(writer.written());
    const supported = [_]packet.Version{ .v1, @fromBackingInt(@intCast(0x0a0a0a0a)) };

    var out: [64]u8 = undefined;
    var out_writer: Writer = .init(&out);
    try VersionNegotiation.write(&out_writer, &invariant, &supported);

    const response = (try packet.parse(out_writer.written(), 0)).version_negotiation;
    // The client's SCID becomes the destination, and its DCID the source.
    try testing.expectEqualSlices(u8, &.{ 9, 9 }, response.destination_connection_id);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, response.source_connection_id);
    try testing.expectEqual(@as(u32, 2), response.count());

    // §6.1: a server must not answer a Version Negotiation packet with one.
    var vn_bytes: [16]u8 = undefined;
    vn_bytes[0] = 0xc0;
    vn_bytes[1..5].* = .{ 0, 0, 0, 0 };
    vn_bytes[5] = 0;
    vn_bytes[6] = 0;
    vn_bytes[7..11].* = .{ 0, 0, 0, 1 };
    const vn = try packet.parseInvariant(&vn_bytes);
    try testing.expectError(
        error.WrongPacketType,
        VersionNegotiation.write(&out_writer, &vn, &supported),
    );
}

test "RFC 9000 §17.2.5.2, a Retry with an empty token is discarded" {
    const odcid = [_]u8{0x01};
    var out: [128]u8 = undefined;
    // The packet writer refuses an empty token, so build the frame by hand and
    // tag it: a peer that sends one has done the same.
    out[0] = 0xf0;
    out[1..5].* = .{ 0, 0, 0, 1 };
    out[5] = 0;
    out[6] = 0;
    const body_length = 7;
    const tag = Retry.integrityTag(.v1, &odcid, out[0..body_length]);
    @memcpy(out[body_length..][0..16], &tag);

    const empty: packet.Retry = .{
        .version = .v1,
        .destination_connection_id = &.{},
        .source_connection_id = &.{},
        .token = &.{},
        .integrity_tag = @splat(0),
    };
    var client: Client = .init(&odcid);
    try testing.expectError(error.EmptyToken, client.onRetry(&empty, out[0 .. body_length + 16]));
    try testing.expect(!client.retried);
}
