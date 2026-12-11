//! QUIC versions, and what a version changes, RFC 9369.
//!
//! A version is four bytes in a long header, and a small set of constants that
//! those four bytes select: the Initial salt (RFC 9001 §5.2; RFC 9369 §3.3.1),
//! the HKDF labels (§5.1 and §6.1 of RFC 9001; §3.3.2 of RFC 9369), the Retry
//! integrity key and nonce (§5.8; §3.3.3), and the two bits of byte 0 that name
//! a long header type (§17.2 of RFC 9000; §3.2).
//!
//! Everything else QUIC does is version-invariant (RFC 8999), which is why this
//! module is the whole of the difference and why the callers below it take a
//! `Version` and ask: no use site branches on a version. A version this build
//! does not implement gets version 1's row, because a reader that cannot speak a
//! version still has to find the end of its packets; `supported` is the question
//! that says whether the answer means anything.

const testing = @import("std").testing;

/// A QUIC version. The registry is open (RFC 9000 §22.3), so this is a
/// non-exhaustive enum: a version this build has never heard of is still a
/// value, and version negotiation exists to deal with exactly that.
pub const Version = enum(u32) {
    /// §17.2.1: the version field of a Version Negotiation packet.
    negotiation = 0x00000000,
    v1 = 0x00000001,
    /// RFC 9369 §3.1: the first four bytes of the sha256sum of "QUICv2 version
    /// number", not 2, so that a middlebox cannot learn the second version from
    /// the number alone.
    v2 = 0x6b3343cf,
    _,
};

/// The two bits at 0x30 of byte 0 of a long header, for a version that has been
/// read (§17.2, Table 5).
///
/// The declaration order is this module's, not the wire's: which bits mean
/// which type is a property of the version, and `kindToWire` is the only
/// translation. Version 1 numbers Initial 0, 0-RTT 1, Handshake 2, Retry 3;
/// version 2 numbers them 1, 2, 3, 0 (RFC 9369 §3.2).
pub const Kind = enum { initial, zero_rtt, handshake, retry };

/// What a version decides. Every field is a constant from a specification, and
/// `properties` is the one place that picks the row.
pub const Properties = struct {
    /// The wire value of each `Kind`, indexed by `@intFromEnum`.
    kind_bits: [4]u2,
    /// RFC 9001 §5.2, RFC 9369 §3.3.1: the salt HKDF-Extract takes the client's
    /// Destination Connection ID with.
    initial_salt: [20]u8,
    /// RFC 9001 §5.1, RFC 9369 §3.3.2: the AEAD key label, the IV label, the
    /// header protection label, and the key update label.
    key_label: []const u8,
    iv_label: []const u8,
    hp_label: []const u8,
    ku_label: []const u8,
    /// RFC 9001 §5.8, RFC 9369 §3.3.3: the key and nonce the Retry integrity
    /// tag is computed under.
    retry_key: [16]u8,
    retry_nonce: [12]u8,
};

/// RFC 9001 §5.2, §5.1, and §5.8, unchanged: this row is what version 1 meant
/// before version 2 existed, byte for byte.
pub const version_1: Properties = .{
    .kind_bits = .{ 0x00, 0x01, 0x02, 0x03 },
    .initial_salt = .{
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
        0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
        0xcc, 0xbb, 0x7f, 0x0a,
    },
    .key_label = "quic key",
    .iv_label = "quic iv",
    .hp_label = "quic hp",
    .ku_label = "quic ku",
    .retry_key = .{
        0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
        0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
    },
    .retry_nonce = .{
        0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
    },
};

/// RFC 9369 §3.2 and §3.3: the second version, whose only differences are the
/// ones in this row.
pub const version_2: Properties = .{
    .kind_bits = .{ 0x01, 0x02, 0x03, 0x00 },
    // §3.3.1: the first 20 bytes of the sha256sum of "QUICv2 salt".
    .initial_salt = .{
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb,
        0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
        0xf9, 0xbd, 0x2e, 0xd9,
    },
    // §3.3.2: "quic" becomes "quicv2" in the four labels of §5.1 and §6.1.
    .key_label = "quicv2 key",
    .iv_label = "quicv2 iv",
    .hp_label = "quicv2 hp",
    .ku_label = "quicv2 ku",
    // §3.3.3: the sha256sum of "QUICv2 retry secret", expanded with the
    // "quicv2 key" and "quicv2 iv" labels above.
    .retry_key = .{
        0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2,
        0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
    },
    .retry_nonce = .{
        0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
    },
};

/// The row for `version`.
///
/// An unknown version answers with version 1's row. That is not a claim to
/// speak it: the type bits have to be read to find the end of a packet that
/// version negotiation will answer, and version 1's layout is the only one
/// there is to try (RFC 8999 §5.1 keeps the invariant part readable for exactly
/// this). `supported` is how a caller distinguishes the two answers.
pub fn properties(version: Version) Properties {
    return switch (version) {
        .v2 => version_2,
        else => version_1,
    };
}

/// Whether this build implements `version`.
pub fn supported(version: Version) bool {
    return switch (version) {
        .v1, .v2 => true,
        else => false,
    };
}

/// The `Kind` at `bits` for this version. Every four-bit pattern of two bits
/// names one of the four types, so this is total.
pub fn kindFromWire(version: Version, bits: u2) Kind {
    const table = properties(version).kind_bits;
    inline for (table, 0..) |wire, index| {
        if (wire == bits) return @fromBackingInt(@intCast(index));
    }
    unreachable;
}

/// The wire value of `kind` for this version: the inverse of `kindFromWire`.
pub fn kindToWire(version: Version, kind: Kind) u2 {
    return properties(version).kind_bits[@backingInt(kind)];
}

/// RFC 9368 §2.2: A is compatible with B when a first flight of A can be
/// converted into a first flight of B.
///
/// RFC 9369 §4 makes versions 1 and 2 compatible in both directions, and they
/// are the only pair any document names. §2.2 forbids assuming anything more:
/// a version this build does not know is compatible with itself (the identity
/// conversion) and with nothing else, and version 0 is not a version.
pub fn compatible(a: Version, b: Version) bool {
    if (a == .negotiation or b == .negotiation) return false;
    if (a == b) return true;
    return switch (a) {
        .v1, .v2 => b == .v1 or b == .v2,
        else => false,
    };
}

test "RFC 9369 §3.1, the version number is not 2" {
    try testing.expectEqual(@as(u32, 0x6b3343cf), @backingInt(Version.v2));
    try testing.expectEqual(@as(u32, 0x00000001), @backingInt(Version.v1));
    try testing.expect(supported(.v1));
    try testing.expect(supported(.v2));
    try testing.expect(!supported(.negotiation));
    try testing.expect(!supported(@fromBackingInt(@as(u32, 0x0a0a0a0a))));
}

test "RFC 9369 §3.2, the long header type bits move with the version" {
    // Version 1: Initial 0, 0-RTT 1, Handshake 2, Retry 3.
    try testing.expectEqual(@as(u2, 0x00), kindToWire(.v1, .initial));
    try testing.expectEqual(@as(u2, 0x01), kindToWire(.v1, .zero_rtt));
    try testing.expectEqual(@as(u2, 0x02), kindToWire(.v1, .handshake));
    try testing.expectEqual(@as(u2, 0x03), kindToWire(.v1, .retry));

    // Version 2: Initial 1, 0-RTT 2, Handshake 3, Retry 0.
    try testing.expectEqual(@as(u2, 0x01), kindToWire(.v2, .initial));
    try testing.expectEqual(@as(u2, 0x02), kindToWire(.v2, .zero_rtt));
    try testing.expectEqual(@as(u2, 0x03), kindToWire(.v2, .handshake));
    try testing.expectEqual(@as(u2, 0x00), kindToWire(.v2, .retry));

    // The translation is a bijection in both directions.
    inline for (.{ .v1, .v2 }) |version| {
        inline for (.{ .initial, .zero_rtt, .handshake, .retry }) |kind| {
            try testing.expectEqual(kind, kindFromWire(version, kindToWire(version, kind)));
        }
    }
}

test "RFC 9369 §3.3, the version 1 row is the RFC 9001 constants unchanged" {
    // The salt and the labels are what RFC 9001 §5.2 and Appendix A.1 print,
    // and version 2 must not move them.
    try testing.expectEqualSlices(
        u8,
        &.{
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
            0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
            0xcc, 0xbb, 0x7f, 0x0a,
        },
        &version_1.initial_salt,
    );
    try testing.expectEqualStrings("quic key", version_1.key_label);
    try testing.expectEqualStrings("quic iv", version_1.iv_label);
    try testing.expectEqualStrings("quic hp", version_1.hp_label);
    try testing.expectEqualStrings("quic ku", version_1.ku_label);

    // §3.3.1 to §3.3.3: version 2 changes all four, and the Retry key is the
    // published one, not a derivation of version 1's.
    try testing.expectEqualSlices(u8, &.{
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb,
        0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
        0xf9, 0xbd, 0x2e, 0xd9,
    }, &version_2.initial_salt);
    try testing.expectEqualStrings("quicv2 key", version_2.key_label);
    try testing.expectEqualStrings("quicv2 iv", version_2.iv_label);
    try testing.expectEqualStrings("quicv2 hp", version_2.hp_label);
    try testing.expectEqualStrings("quicv2 ku", version_2.ku_label);
    try testing.expectEqualSlices(u8, &.{
        0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2,
        0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
    }, &version_2.retry_key);
    try testing.expectEqualSlices(u8, &.{
        0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
    }, &version_2.retry_nonce);
}

test "RFC 9369 §3.3, an unknown version reads with version 1's layout" {
    const unknown: Version = @fromBackingInt(@as(u32, 0x0a0a0a0a));
    try testing.expectEqual(version_1, properties(unknown));
    try testing.expectEqual(version_2, properties(.v2));
    try testing.expectEqual(version_1, properties(.v1));
}

test "RFC 9368 §2.2 and RFC 9369 §4, the compatible pairs" {
    try testing.expect(compatible(.v1, .v1));
    try testing.expect(compatible(.v2, .v2));
    try testing.expect(compatible(.v1, .v2));
    try testing.expect(compatible(.v2, .v1));

    // A version nothing is known about is compatible with itself only, and
    // version 0 is not a version.
    const unknown: Version = @fromBackingInt(@as(u32, 0x0a0a0a0a));
    try testing.expect(compatible(unknown, unknown));
    try testing.expect(!compatible(unknown, .v1));
    try testing.expect(!compatible(.v1, unknown));
    try testing.expect(!compatible(.negotiation, .negotiation));
    try testing.expect(!compatible(.negotiation, .v1));
}
