//! Initial packet protection, RFC 9001 §5.
//!
//! Initial keys come from the Destination Connection ID the client put in its
//! first Initial packet, not from TLS (§5.2), so a server can open the first
//! packet before any handshake exists. That is the whole reason this module can
//! be written and tested before the handshake work lands.
//!
//! The salt and the labels are the version's, not the protocol's: RFC 9369 §3
//! gives version 2 its own, and ~version.properties~ is the one place that
//! picks them. Everything in this module above that selection is identical for
//! both versions, which is the point of the exercise.
//!
//! The AEAD is AES-128-GCM for Initial packets (§5.3, and §5.5 says AES header
//! protection applies until TLS picks a suite). TLS_AES_256_GCM_SHA384 is a
//! later addition, not a missing primitive: std has the SHA-384 HMAC and
//! AES-256-GCM, so it is a suite enum arm and a key schedule, not a cipher to
//! write. The header protection key
//! arrives with the label `quic hp` and masks the low four bits of the first
//! byte of a long header and the packet number (§5.4.1), sampling the
//! ciphertext four bytes past the packet number.
//!
//! Order matters and this module keeps it: a sender seals the payload and then
//! applies header protection; a receiver removes header protection first,
//! because the packet number length is inside the masked bits, then decrypts.
//!
//! Header protection uses `baskingspot/crypto`'s runtime-selected AES-128 block
//! primitive on baseline native targets. Provider builds and CPUs without
//! hardware AES retain std's cached context. ChaCha20 header protection and all
//! AEAD calls are unchanged. Nothing here implements a primitive, and the
//! constant-time comparison inside the AEAD tag check is the backend's.

const std = @import("std");
const crypto = std.crypto;
const Aes128 = crypto.core.aes.Aes128;
const ChaCha20Ietf = crypto.stream.chacha.ChaCha20IETF;
const assert = std.debug.assert;
const mem = std.mem;
const testing = std.testing;
const builtin = @import("builtin");

const backend = @import("crypto");

const hkdf = @import("hkdf.zig");
const packet_number = @import("packet_number.zig");
const version = @import("version.zig");

const StdHpContext = crypto.core.aes.AesEncryptCtx(Aes128);
const runtime_aes = backend.active == .native and !crypto.core.aes.has_hardware_support;
const HpContext = if (runtime_aes)
    union(enum) {
        software: StdHpContext,
        hardware: backend.aes.Aes128EncryptContext,
    }
else
    StdHpContext;

comptime {
    // Runtime selection adds only its tag and alignment to the cached std
    // context. Provider and compile-time accelerated targets keep the old size.
    if (runtime_aes) {
        assert(@sizeOf(HpContext) <= @sizeOf(StdHpContext) + 16);
    } else {
        assert(@sizeOf(HpContext) == @sizeOf(StdHpContext));
    }
}

pub const secret_length = hkdf.secret_length;

/// The AEADs this package protects packets with today. TLS_AES_256_GCM_SHA384
/// is not wired up; its parts are in std.
pub const Suite = enum {
    aes_128_gcm,
    chacha20_poly1305,

    /// The size of the traffic secret the suite's KDF produces. Both suites
    /// here are SHA-256, so 32 bytes. A 48-byte secret is
    /// TLS_AES_256_GCM_SHA384, which this package does not implement, and
    /// `deriveKeys` says so by returning an error rather than reading the first
    /// 32 bytes of a longer secret.
    pub fn secretLength(_: Suite) usize {
        return secret_length;
    }

    /// The AEAD key and header protection key length for the suite (§5.1).
    pub fn keyLength(self: Suite) usize {
        return switch (self) {
            .aes_128_gcm => 16,
            .chacha20_poly1305 => 32,
        };
    }
};

pub const tag_length = 16;
pub const sample_length = 16;
pub const mask_length = 5;
pub const nonce_length = 12;

pub const Error = error{
    /// §5.4.2: the packet is too short to hold a complete header protection
    /// sample, and must be discarded.
    TooShort,
    /// The tag did not verify. The packet is discarded, not a connection error.
    AuthenticationFailed,
    /// The caller's output buffer is too small.
    NoSpace,
    /// The packet ended inside its tag or its header.
    Truncated,
    /// A traffic secret whose length does not match the suite: 48 bytes means a
    /// SHA-384 suite, which this package does not implement.
    SecretLengthMismatch,
};

/// The three keys one direction uses (§5.1). `key` and `hp` are used up to
/// `suite.keyLength()` bytes; the rest is zero.
pub const Keys = KeysOf(backend.aead.Context);

/// Directional sending keys backed by `crypto.aead.EncryptContext` (allocates
/// a single `EVP_CIPHER_CTX` on OpenSSL instead of two).
pub const SendKeys = KeysOf(backend.aead.EncryptContext);

/// Directional receiving keys backed by `crypto.aead.DecryptContext` (allocates
/// a single `EVP_CIPHER_CTX` on OpenSSL instead of two).
pub const ReceiveKeys = KeysOf(backend.aead.DecryptContext);

fn KeysOf(comptime AeadCtx: type) type {
    return struct {
        const Self = @This();

        suite: Suite,
        key: [32]u8,
        iv: [nonce_length]u8,
        hp: [32]u8,
        /// Reusable AEAD context for this key epoch. Native crypto backends cache
        /// the AES-GCM schedule and GHASH tables here instead of rebuilding them
        /// for every packet.
        aead_ctx: AeadCtx,
        /// Cached AES header-protection state. ChaCha20 reads `hp` instead.
        hp_ctx: HpContext,

        pub fn keyBytes(self: *const Self) []const u8 {
            return self.key[0..self.suite.keyLength()];
        }

        pub fn headerKeyBytes(self: *const Self) []const u8 {
            return self.hp[0..self.suite.keyLength()];
        }

        pub fn deinit(self: *Self) void {
            if (AeadCtx == backend.aead.Context) {
                backend.aead.deinit(&self.aead_ctx);
            } else {
                self.aead_ctx.deinit();
            }
            deinitHpContext(&self.hp_ctx);
            crypto.secureZero(u8, mem.asBytes(self));
            self.* = undefined;
        }
    };
}

fn backendSuite(suite: Suite) backend.AeadAlgorithm {
    return switch (suite) {
        .aes_128_gcm => .aes_128_gcm,
        .chacha20_poly1305 => .chacha20_poly1305,
    };
}

const RawMaterial = struct {
    key: [32]u8,
    iv: [nonce_length]u8,
    hp: [32]u8,
};

fn initHpContext(key: [16]u8) HpContext {
    if (comptime runtime_aes) {
        if (backend.aes.Aes128EncryptContext.init(&key)) |hardware| {
            return .{ .hardware = hardware };
        }
        return .{ .software = Aes128.initEnc(key) };
    }
    return Aes128.initEnc(key);
}

fn deinitHpContext(ctx: *HpContext) void {
    if (comptime runtime_aes) {
        switch (ctx.*) {
            .software => {},
            .hardware => |*hardware| hardware.deinit(),
        }
    }
}

fn initKeysOf(comptime K: type, suite: Suite, raw: RawMaterial) K {
    var out: K = .{
        .suite = suite,
        .key = raw.key,
        .iv = raw.iv,
        .hp = raw.hp,
        .aead_ctx = undefined,
        .hp_ctx = initHpContext(raw.hp[0..16].*),
    };
    if (K == Keys) {
        backend.aead.initInto(&out.aead_ctx, backendSuite(suite), out.keyBytes()) catch unreachable;
    } else {
        out.aead_ctx.initInto(backendSuite(suite), out.keyBytes()) catch unreachable;
    }
    return out;
}

fn deriveMaterial(
    secret: []const u8,
    suite: Suite,
    wire_version: version.Version,
) Error!RawMaterial {
    if (secret.len != suite.secretLength()) return error.SecretLengthMismatch;

    var key: [32]u8 = @splat(0);
    var hp: [32]u8 = @splat(0);
    const labels = version.properties(wire_version);
    const sha256_secret: [secret_length]u8 = secret[0..secret_length].*;
    const iv = hkdf.expandLabel(nonce_length, sha256_secret, labels.iv_label, "");
    switch (suite) {
        .aes_128_gcm => {
            const raw_key = hkdf.expandLabel(16, sha256_secret, labels.key_label, "");
            const raw_hp = hkdf.expandLabel(16, sha256_secret, labels.hp_label, "");
            @memcpy(key[0..16], &raw_key);
            @memcpy(hp[0..16], &raw_hp);
        },
        .chacha20_poly1305 => {
            key = hkdf.expandLabel(32, sha256_secret, labels.key_label, "");
            hp = hkdf.expandLabel(32, sha256_secret, labels.hp_label, "");
        },
    }
    return .{ .key = key, .iv = iv, .hp = hp };
}

fn updateMaterial(
    secret: [secret_length]u8,
    hp: [32]u8,
    suite: Suite,
    wire_version: version.Version,
) RawMaterial {
    var key: [32]u8 = @splat(0);
    const labels = version.properties(wire_version);
    const iv = hkdf.expandLabel(nonce_length, secret, labels.iv_label, "");
    switch (suite) {
        .aes_128_gcm => {
            const raw_key = hkdf.expandLabel(16, secret, labels.key_label, "");
            @memcpy(key[0..16], &raw_key);
        },
        .chacha20_poly1305 => {
            key = hkdf.expandLabel(32, secret, labels.key_label, "");
        },
    }
    return .{ .key = key, .iv = iv, .hp = hp };
}

pub const InitialSecrets = struct {
    client: [secret_length]u8,
    server: [secret_length]u8,
};

/// §5.2: both Initial secrets from the client's Destination Connection ID.
///
/// The ID is the one in the client's first Initial packet, which after a Retry
/// is the one the server chose. The salt is the version's (RFC 9369 §3.3.1);
/// the two secret labels are not, because §3.3.2 changes only the labels that
/// take "quic" as their prefix, and these are "client in" and "server in".
pub fn initialSecrets(wire_version: version.Version, destination_connection_id: []const u8) InitialSecrets {
    const salt = version.properties(wire_version).initial_salt;
    const initial = hkdf.HkdfSha256.extract(&salt, destination_connection_id);
    return .{
        .client = hkdf.expandLabel(secret_length, initial, "client in", ""),
        .server = hkdf.expandLabel(secret_length, initial, "server in", ""),
    };
}

/// §5.1: the AEAD key, the IV, and the header protection key from a secret.
///
/// The secret is a slice because its length is the suite's, not ours: TLS 1.3
/// hands out 32-byte secrets for SHA-256 suites and 48-byte ones for SHA-384,
/// and a 48-byte secret is refused here instead of being truncated to 32.
///
/// The four labels are the version's (RFC 9369 §3.3.2): "quic key" for version
/// 1, "quicv2 key" for version 2. A key derived for the wrong version is a
/// packet nobody can open, so the version is a parameter and not a default.
pub fn deriveKeys(secret: []const u8, suite: Suite, wire_version: version.Version) Error!Keys {
    return initKeysOf(Keys, suite, try deriveMaterial(secret, suite, wire_version));
}

/// Derive directional sending keys (`SendKeys`) from a traffic secret.
pub fn deriveSendKeys(secret: []const u8, suite: Suite, wire_version: version.Version) Error!SendKeys {
    return initKeysOf(SendKeys, suite, try deriveMaterial(secret, suite, wire_version));
}

/// Derive directional receiving keys (`ReceiveKeys`) from a traffic secret.
pub fn deriveReceiveKeys(secret: []const u8, suite: Suite, wire_version: version.Version) Error!ReceiveKeys {
    return initKeysOf(ReceiveKeys, suite, try deriveMaterial(secret, suite, wire_version));
}

/// RFC 9001 §6.1, RFC 9369 §3.3.2: derive the next 1-RTT traffic secret from
/// the current one (`HKDF-Expand-Label(secret, "quic ku" / "quicv2 ku", "", 32)`).
pub fn updateSecret(secret: [secret_length]u8, wire_version: version.Version) [secret_length]u8 {
    const label = version.properties(wire_version).ku_label;
    return hkdf.expandLabel(secret_length, secret, label, "");
}

/// RFC 9001 §6.1: derive updated 1-RTT AEAD key and IV from the next traffic
/// secret while preserving the existing header protection key unchanged.
pub fn updateKeys(
    secret: [secret_length]u8,
    hp: [32]u8,
    suite: Suite,
    wire_version: version.Version,
) Keys {
    return initKeysOf(Keys, suite, updateMaterial(secret, hp, suite, wire_version));
}

/// Derive updated directional 1-RTT sending keys (`SendKeys`).
pub fn updateSendKeys(
    secret: [secret_length]u8,
    hp: [32]u8,
    suite: Suite,
    wire_version: version.Version,
) SendKeys {
    return initKeysOf(SendKeys, suite, updateMaterial(secret, hp, suite, wire_version));
}

/// Derive updated directional 1-RTT receiving keys (`ReceiveKeys`).
pub fn updateReceiveKeys(
    secret: [secret_length]u8,
    hp: [32]u8,
    suite: Suite,
    wire_version: version.Version,
) ReceiveKeys {
    return initKeysOf(ReceiveKeys, suite, updateMaterial(secret, hp, suite, wire_version));
}

fn nonceFromIv(iv: [nonce_length]u8, pn: u64) [nonce_length]u8 {
    var npub = iv;
    var i: usize = 0;
    while (i < 8) : (i += 1) {
        const shift: u6 = @intCast(i * 8);
        npub[nonce_length - 1 - i] ^= @truncate(pn >> shift);
    }
    return npub;
}

/// §5.3: the IV with the packet number exclusive-ored into its low bytes.
pub fn nonce(keys: *const Keys, pn: u64) [nonce_length]u8 {
    return nonceFromIv(keys.iv, pn);
}

fn maskImpl(keys: anytype, sample: [sample_length]u8) [mask_length]u8 {
    var out: [mask_length]u8 = undefined;
    switch (keys.suite) {
        .aes_128_gcm => {
            // §5.4.3: AES-ECB over the sample.
            if (comptime builtin.cpu.arch == .aarch64 and builtin.cpu.has(.aarch64, .aes)) {
                const Vec = @Vector(2, u64);
                var state: Vec = @bitCast(sample);
                const rks = keys.hp_ctx.key_schedule.round_keys;
                inline for (0..9) |r| {
                    asm volatile (
                        \\ aese %[s].16b, %[rk].16b
                        \\ aesmc %[s].16b, %[s].16b
                        : [s] "+x" (state),
                        : [rk] "x" (rks[r].repr),
                    );
                }
                asm volatile (
                    \\ aese %[s].16b, %[rk].16b
                    : [s] "+x" (state),
                    : [rk] "x" (rks[9].repr),
                );
                state ^= rks[10].repr;
                const block: [16]u8 = @bitCast(state);
                @memcpy(&out, block[0..mask_length]);
            } else {
                var block: [16]u8 = undefined;
                if (comptime runtime_aes) {
                    switch (keys.hp_ctx) {
                        .software => |*software| software.encrypt(&block, &sample),
                        .hardware => |*hardware| hardware.encrypt(&block, &sample),
                    }
                } else {
                    keys.hp_ctx.encrypt(&block, &sample);
                }
                @memcpy(&out, block[0..mask_length]);
            }
        },
        .chacha20_poly1305 => {
            // §5.4.4: raw ChaCha20, counter from the first four bytes of the
            // sample little-endian, nonce from the last twelve, over five
            // zero bytes.
            const counter = mem.readInt(u32, sample[0..4], .little);
            const npub: [nonce_length]u8 = sample[4..16].*;
            const zeros: [mask_length]u8 = @splat(0);
            ChaCha20Ietf.xor(
                &out,
                &zeros,
                counter,
                keys.hp[0..32].*,
                npub,
            );
        },
    }
    return out;
}

/// §5.4.1: the five-byte mask a 16-byte ciphertext sample produces.
pub fn mask(keys: *const Keys, sample: [sample_length]u8) [mask_length]u8 {
    return maskImpl(keys, sample);
}

fn applyHeaderProtectionImpl(keys: anytype, packet: []u8, pn_offset: u32) Error!void {
    const pn_len: u3 = @truncate((packet[0] & 0x03) + 1);
    const bytes = try sampleMaskImpl(keys, packet, pn_offset);
    maskFirstByte(packet, bytes[0]);
    var i: usize = 0;
    while (i < pn_len) : (i += 1) {
        packet[@as(usize, pn_offset) + i] ^= bytes[1 + i];
    }
}

/// §5.4.1, sending side: mask the first byte and the packet number in place.
///
/// The caller has already sealed the payload, because the sample comes from the
/// ciphertext.
pub fn applyHeaderProtection(keys: *const Keys, packet: []u8, pn_offset: u32) Error!void {
    return applyHeaderProtectionImpl(keys, packet, pn_offset);
}

fn removeHeaderProtectionImpl(keys: anytype, packet: []u8, pn_offset: u32) Error!u3 {
    const bytes = try sampleMaskImpl(keys, packet, pn_offset);
    maskFirstByte(packet, bytes[0]);
    const pn_len: u3 = @truncate((packet[0] & 0x03) + 1);
    var i: usize = 0;
    while (i < pn_len) : (i += 1) {
        packet[@as(usize, pn_offset) + i] ^= bytes[1 + i];
    }
    return pn_len;
}

/// §5.4.1, receiving side: unmask in place and report the packet number length.
///
/// The length comes out of the byte this removes protection from, which is why
/// this direction cannot read it first.
pub fn removeHeaderProtection(keys: *const Keys, packet: []u8, pn_offset: u32) Error!u3 {
    return removeHeaderProtectionImpl(keys, packet, pn_offset);
}

fn maskFirstByte(packet: []u8, byte: u8) void {
    // Long headers protect four bits, short headers five.
    packet[0] ^= if (packet[0] & 0x80 != 0) byte & 0x0f else byte & 0x1f;
}

fn sampleMaskImpl(keys: anytype, packet: []const u8, pn_offset: u32) Error![mask_length]u8 {
    // §5.4.2: assume the packet number is four bytes and sample past it.
    const start = @as(usize, pn_offset) + 4;
    if (start + sample_length > packet.len) return error.TooShort;
    var sample: [sample_length]u8 = undefined;
    @memcpy(&sample, packet[start..][0..sample_length]);
    return maskImpl(keys, sample);
}

/// §5.3, sending side: seal `plaintext` into `out`, which must hold it plus
/// the tag. `header` is the associated data, through the packet number.
pub fn seal(
    keys: *const Keys,
    pn: u64,
    header: []const u8,
    plaintext: []const u8,
    out: []u8,
) Error!void {
    return sealImpl(keys, pn, header, plaintext, out);
}

fn sealImpl(
    keys: anytype,
    pn: u64,
    header: []const u8,
    plaintext: []const u8,
    out: []u8,
) Error!void {
    if (out.len < plaintext.len + tag_length) return error.NoSpace;

    const npub = nonceFromIv(keys.iv, pn);
    const tag: *[tag_length]u8 = @ptrCast(out[plaintext.len..][0..tag_length]);
    if (@TypeOf(keys) == *const Keys) {
        backend.aead.encrypt(
            @constCast(&keys.aead_ctx),
            out[0..plaintext.len],
            tag,
            plaintext,
            header,
            &npub,
        ) catch unreachable;
    } else {
        @constCast(&keys.aead_ctx).encrypt(
            out[0..plaintext.len],
            tag,
            plaintext,
            header,
            &npub,
        ) catch unreachable;
    }
}

/// §5.3, sending side: two-slice zero-copy seal of `head ++ body` into `out`,
/// which must hold `head.len + body.len + tag_length`.
pub fn seal2(
    keys: *const Keys,
    pn: u64,
    header: []const u8,
    head: []const u8,
    body: []const u8,
    out: []u8,
) Error!void {
    return seal2Impl(keys, pn, header, head, body, out);
}

fn seal2Impl(
    keys: anytype,
    pn: u64,
    header: []const u8,
    head: []const u8,
    body: []const u8,
    out: []u8,
) Error!void {
    const total = head.len + body.len;
    if (out.len < total + tag_length) return error.NoSpace;

    const npub = nonceFromIv(keys.iv, pn);
    const tag: *[tag_length]u8 = @ptrCast(out[total..][0..tag_length]);
    if (@TypeOf(keys) == *const Keys) {
        backend.aead.encrypt2(
            @constCast(&keys.aead_ctx),
            out[0..total],
            tag,
            head,
            body,
            header,
            &npub,
        ) catch unreachable;
    } else {
        @constCast(&keys.aead_ctx).encrypt2(
            out[0..total],
            tag,
            head,
            body,
            header,
            &npub,
        ) catch unreachable;
    }
}

/// Protect one packet using two-slice zero-copy AEAD (`head ++ body`) and
/// header protection.
pub fn sealPacket2(
    keys: *const Keys,
    pn: u64,
    pn_offset: u32,
    pn_len: u3,
    head: []const u8,
    body: []const u8,
    packet: []u8,
) Error!u32 {
    return sealPacket2Impl(keys, pn, pn_offset, pn_len, head, body, packet);
}

/// Directional sending counterpart of `sealPacket2` using `SendKeys`.
pub fn sealPacket2With(
    keys: *const SendKeys,
    pn: u64,
    pn_offset: u32,
    pn_len: u3,
    head: []const u8,
    body: []const u8,
    packet: []u8,
) Error!u32 {
    return sealPacket2Impl(keys, pn, pn_offset, pn_len, head, body, packet);
}

fn sealPacket2Impl(
    keys: anytype,
    pn: u64,
    pn_offset: u32,
    pn_len: u3,
    head: []const u8,
    body: []const u8,
    packet: []u8,
) Error!u32 {
    assert(pn_len >= 1);
    assert(pn_len <= packet_number.max_len);

    const header_len = @as(usize, pn_offset) + pn_len;
    const payload_len = head.len + body.len;
    const total = header_len + payload_len + tag_length;
    if (packet.len < total) return error.NoSpace;

    try seal2Impl(keys, pn, packet[0..header_len], head, body, packet[header_len..total]);
    try applyHeaderProtectionImpl(keys, packet[0..total], pn_offset);
    return @intCast(total);
}

/// §5.3, receiving side: verify and decrypt. `out` holds the plaintext.
pub fn open(
    keys: *const Keys,
    pn: u64,
    header: []const u8,
    ciphertext: []const u8,
    tag: [tag_length]u8,
    out: []u8,
) Error!void {
    return openTagPtrImpl(keys, pn, header, ciphertext, &tag, out);
}

/// §5.3, receiving side: verify and decrypt using a caller-owned tag pointer
/// (avoids copying the 16-byte tag on the hot path).
pub fn openTagPtr(
    keys: *const Keys,
    pn: u64,
    header: []const u8,
    ciphertext: []const u8,
    tag: *const [tag_length]u8,
    out: []u8,
) Error!void {
    return openTagPtrImpl(keys, pn, header, ciphertext, tag, out);
}

fn openTagPtrImpl(
    keys: anytype,
    pn: u64,
    header: []const u8,
    ciphertext: []const u8,
    tag: *const [tag_length]u8,
    out: []u8,
) Error!void {
    if (out.len < ciphertext.len) return error.NoSpace;
    if (ciphertext.len + tag_length > std.math.maxInt(u32)) return error.NoSpace;

    const npub = nonceFromIv(keys.iv, pn);
    const res = if (@TypeOf(keys) == *const Keys)
        backend.aead.decrypt(
            @constCast(&keys.aead_ctx),
            out[0..ciphertext.len],
            ciphertext,
            tag,
            header,
            &npub,
        )
    else
        @constCast(&keys.aead_ctx).decrypt(
            out[0..ciphertext.len],
            ciphertext,
            tag,
            header,
            &npub,
        );
    res catch |err| switch (err) {
        error.AuthenticationFailed => return error.AuthenticationFailed,
        else => unreachable,
    };
}

/// A packet the caller has unprotected.
pub const Opened = struct {
    /// The full packet number, recovered from the truncated one (§17.1 of
    /// RFC 9000).
    packet_number: u64,
    /// The header, through the packet number: the AEAD's associated data.
    header_len: u32,
    /// The plaintext, written into the caller's buffer.
    payload: []u8,
};

/// Protect one packet in place: seal the payload and mask the header.
///
/// `packet` already holds the header through the packet number at `pn_offset`,
/// with the Length field counting `pn_len + payload.len + 16`, and has room for
/// all of it. Returns the packet's length.
pub fn sealPacket(
    keys: *const Keys,
    pn: u64,
    pn_offset: u32,
    pn_len: u3,
    payload: []const u8,
    packet: []u8,
) Error!u32 {
    return sealPacketImpl(keys, pn, pn_offset, pn_len, payload, packet);
}

/// Directional sending counterpart of `sealPacket` using `SendKeys`.
pub fn sealPacketWith(
    keys: *const SendKeys,
    pn: u64,
    pn_offset: u32,
    pn_len: u3,
    payload: []const u8,
    packet: []u8,
) Error!u32 {
    return sealPacketImpl(keys, pn, pn_offset, pn_len, payload, packet);
}

fn sealPacketImpl(
    keys: anytype,
    pn: u64,
    pn_offset: u32,
    pn_len: u3,
    payload: []const u8,
    packet: []u8,
) Error!u32 {
    assert(pn_len >= 1);
    assert(pn_len <= packet_number.max_len);

    const header_len = @as(usize, pn_offset) + pn_len;
    const total = header_len + payload.len + tag_length;
    if (packet.len < total) return error.NoSpace;

    try sealImpl(keys, pn, packet[0..header_len], payload, packet[header_len..total]);
    try applyHeaderProtectionImpl(keys, packet[0..total], pn_offset);
    return @intCast(total);
}

/// A packet whose header protection has been removed, before AEAD decryption.
pub const UnprotectedHeader = struct {
    /// The full packet number, recovered from the truncated one (§17.1 of
    /// RFC 9000).
    packet_number: u64,
    /// The header, through the packet number: the AEAD's associated data.
    header_len: u32,
    /// The key phase bit (0x04) from byte 0 of a short header (RFC 9001 §6).
    key_phase: bool,
};

/// Remove header protection in place and decode the packet number without
/// decrypting the payload yet. Short-header callers inspect `key_phase` to
/// select the current, previous, or next 1-RTT keys (RFC 9001 §6.3).
pub fn unprotectHeader(
    keys: *const Keys,
    packet: []u8,
    pn_offset: u32,
    largest_received: ?u64,
) Error!UnprotectedHeader {
    return unprotectHeaderImpl(keys, packet, pn_offset, largest_received);
}

/// Directional receiving counterpart of `unprotectHeader` using `ReceiveKeys`.
pub fn unprotectHeaderWith(
    keys: *const ReceiveKeys,
    packet: []u8,
    pn_offset: u32,
    largest_received: ?u64,
) Error!UnprotectedHeader {
    return unprotectHeaderImpl(keys, packet, pn_offset, largest_received);
}

fn unprotectHeaderImpl(
    keys: anytype,
    packet: []u8,
    pn_offset: u32,
    largest_received: ?u64,
) Error!UnprotectedHeader {
    const pn_len = try removeHeaderProtectionImpl(keys, packet, pn_offset);

    const header_len: u32 = pn_offset + pn_len;
    if (packet.len < @as(usize, header_len) + tag_length) return error.Truncated;

    const truncated = readTruncated(packet[pn_offset..][0..pn_len]);
    const pn = packet_number.decode(truncated, @as(u6, pn_len) * 8, largest_received);
    return .{
        .packet_number = pn,
        .header_len = header_len,
        .key_phase = (packet[0] & 0x04) != 0,
    };
}

/// Verify and decrypt a packet whose header was already unprotected by
/// `unprotectHeader`.
pub fn decryptPayload(
    keys: *const Keys,
    packet: []const u8,
    header: UnprotectedHeader,
    plaintext: []u8,
) Error!Opened {
    return decryptPayloadImpl(keys, packet, header, plaintext);
}

/// Directional receiving counterpart of `decryptPayload` using `ReceiveKeys`.
pub fn decryptPayloadWith(
    keys: *const ReceiveKeys,
    packet: []const u8,
    header: UnprotectedHeader,
    plaintext: []u8,
) Error!Opened {
    return decryptPayloadImpl(keys, packet, header, plaintext);
}

fn decryptPayloadImpl(
    keys: anytype,
    packet: []const u8,
    header: UnprotectedHeader,
    plaintext: []u8,
) Error!Opened {
    const ciphertext = packet[header.header_len .. packet.len - tag_length];
    if (plaintext.len < ciphertext.len) return error.NoSpace;
    const tag: *const [tag_length]u8 = @ptrCast(packet[packet.len - tag_length ..][0..tag_length]);

    try openTagPtrImpl(
        keys,
        header.packet_number,
        packet[0..header.header_len],
        ciphertext,
        tag,
        plaintext[0..ciphertext.len],
    );

    return .{
        .packet_number = header.packet_number,
        .header_len = header.header_len,
        .payload = plaintext[0..ciphertext.len],
    };
}

/// Remove protection from one packet in place and recover its number.
///
/// `packet` is exactly one packet, not the datagram: the tag sits at its end.
/// `plaintext` receives the payload. `largest_received` is the largest packet
/// number already processed in this space, or null for the first.
pub fn openPacket(
    keys: *const Keys,
    packet: []u8,
    pn_offset: u32,
    largest_received: ?u64,
    plaintext: []u8,
) Error!Opened {
    const header = try unprotectHeader(keys, packet, pn_offset, largest_received);
    return decryptPayload(keys, packet, header, plaintext);
}

/// Directional receiving counterpart of `openPacket` using `ReceiveKeys`.
pub fn openPacketWith(
    keys: *const ReceiveKeys,
    packet: []u8,
    pn_offset: u32,
    largest_received: ?u64,
    plaintext: []u8,
) Error!Opened {
    const header = try unprotectHeaderWith(keys, packet, pn_offset, largest_received);
    return decryptPayloadWith(keys, packet, header, plaintext);
}

fn readTruncated(bytes: []const u8) u64 {
    var value: u64 = 0;
    for (bytes) |byte| value = (value << 8) | byte;
    return value;
}

test "RFC 9001 Appendix A.1, the client and server keys from the Initial secret" {
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const secrets = initialSecrets(.v1, &dcid);

    const client = try deriveKeys(&secrets.client, .aes_128_gcm, .v1);
    try testing.expectEqualSlices(u8, &.{
        0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46,
        0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2, 0x2d,
    }, client.keyBytes());
    try testing.expectEqualSlices(u8, &.{
        0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c,
    }, &client.iv);
    try testing.expectEqualSlices(u8, &.{
        0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10,
        0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed, 0xd2,
    }, client.headerKeyBytes());

    const server = try deriveKeys(&secrets.server, .aes_128_gcm, .v1);
    try testing.expectEqualSlices(u8, &.{
        0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c,
        0x88, 0xf0, 0xf3, 0x79, 0xb6, 0x06, 0x7e, 0x37,
    }, server.keyBytes());
    try testing.expectEqualSlices(u8, &.{
        0x0a, 0xc1, 0x49, 0x3c, 0xa1, 0x90, 0x58, 0x53, 0xb0, 0xbb, 0xa0, 0x3e,
    }, &server.iv);
    try testing.expectEqualSlices(u8, &.{
        0xc2, 0x06, 0xb8, 0xd9, 0xb9, 0xf0, 0xf3, 0x76,
        0x44, 0x43, 0x0b, 0x49, 0x0e, 0xea, 0xa3, 0x14,
    }, server.headerKeyBytes());
}

test "RFC 9001 Appendix A.2 and A.3, the header protection masks" {
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const secrets = initialSecrets(.v1, &dcid);

    const sample = [_]u8{
        0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8,
        0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23, 0xdc, 0x9b,
    };
    const client_keys = try deriveKeys(&secrets.client, .aes_128_gcm, .v1);
    const client_mask = mask(&client_keys, sample);
    try testing.expectEqualSlices(u8, &.{ 0x43, 0x7b, 0x9a, 0xec, 0x36 }, &client_mask);

    const server_sample = [_]u8{
        0x2c, 0xd0, 0x99, 0x1c, 0xd2, 0x5b, 0x0a, 0xac,
        0x40, 0x6a, 0x58, 0x16, 0xb6, 0x39, 0x41, 0x00,
    };
    const server_keys = try deriveKeys(&secrets.server, .aes_128_gcm, .v1);
    const server_mask = mask(&server_keys, server_sample);
    try testing.expectEqualSlices(u8, &.{ 0x2e, 0xc0, 0xd8, 0x35, 0x6a }, &server_mask);
}

test "RFC 9001 Appendix A.5, the ChaCha20 header protection mask and the nonce" {
    const secret = [_]u8{
        0x9a, 0xc3, 0x12, 0xa7, 0xf8, 0x77, 0x46, 0x8e,
        0xbe, 0x69, 0x42, 0x27, 0x48, 0xad, 0x00, 0xa1,
        0x54, 0x43, 0xf1, 0x82, 0x03, 0xa0, 0x7d, 0x60,
        0x60, 0xf6, 0x88, 0xf3, 0x0f, 0x21, 0x63, 0x2b,
    };
    const keys = try deriveKeys(&secret, .chacha20_poly1305, .v1);

    try testing.expectEqualSlices(u8, &.{
        0xc6, 0xd9, 0x8f, 0xf3, 0x44, 0x1c, 0x3f, 0xe1,
        0xb2, 0x18, 0x20, 0x94, 0xf6, 0x9c, 0xaa, 0x2e,
        0xd4, 0xb7, 0x16, 0xb6, 0x54, 0x88, 0x96, 0x0a,
        0x7a, 0x98, 0x49, 0x79, 0xfb, 0x23, 0xe1, 0xc8,
    }, keys.keyBytes());

    // A.5: the nonce for packet number 654360564.
    try testing.expectEqualSlices(u8, &.{
        0xe0, 0x45, 0x9b, 0x34, 0x74, 0xbd, 0xd0, 0xe4, 0x6d, 0x41, 0x7e, 0xb0,
    }, &nonce(&keys, 654360564));

    const sample = [_]u8{
        0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80,
        0x57, 0x5d, 0x79, 0x99, 0xc2, 0x5a, 0x5b, 0xfb,
    };
    try testing.expectEqualSlices(u8, &.{ 0xae, 0xfe, 0xfe, 0x7d, 0x03 }, &mask(&keys, sample));
}

test "RFC 9369 A.1, the version 2 Initial keys from the same connection ID" {
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const secrets = initialSecrets(.v2, &dcid);

    // The salt of §3.3.1 over the same connection ID leaves different secrets.
    try testing.expectEqualSlices(u8, &.{
        0x14, 0xec, 0x9d, 0x6e, 0xb9, 0xfd, 0x7a, 0xf8, 0x3b, 0xf5, 0xa6, 0x68, 0xbc, 0x17, 0xa7, 0xe2,
        0x83, 0x76, 0x6a, 0xad, 0xe7, 0xec, 0xd0, 0x89, 0x1f, 0x70, 0xf9, 0xff, 0x7f, 0x4b, 0xf4, 0x7b,
    }, &secrets.client);
    try testing.expectEqualSlices(u8, &.{
        0x02, 0x63, 0xdb, 0x17, 0x82, 0x73, 0x1b, 0xf4, 0x58, 0x8e, 0x7e, 0x4d, 0x93, 0xb7, 0x46, 0x39,
        0x07, 0xcb, 0x8c, 0xd8, 0x20, 0x0b, 0x5d, 0xa5, 0x5a, 0x8b, 0xd4, 0x88, 0xea, 0xfc, 0x37, 0xc1,
    }, &secrets.server);

    // And the labels of §3.3.2 turn them into the printed keys.
    const client = try deriveKeys(&secrets.client, .aes_128_gcm, .v2);
    try testing.expectEqualSlices(u8, &.{
        0x8b, 0x1a, 0x0b, 0xc1, 0x21, 0x28, 0x42, 0x90, 0xa2, 0x9e, 0x09, 0x71, 0xb5, 0xcd, 0x04, 0x5d,
    }, client.keyBytes());
    try testing.expectEqualSlices(u8, &.{
        0x91, 0xf7, 0x3e, 0x23, 0x51, 0xd8, 0xfa, 0x91, 0x66, 0x0e, 0x90, 0x9f,
    }, &client.iv);
    try testing.expectEqualSlices(u8, &.{
        0x45, 0xb9, 0x5e, 0x15, 0x23, 0x5d, 0x6f, 0x45, 0xa6, 0xb1, 0x9c, 0xbc, 0xb0, 0x29, 0x4b, 0xa9,
    }, client.headerKeyBytes());

    const server = try deriveKeys(&secrets.server, .aes_128_gcm, .v2);
    try testing.expectEqualSlices(u8, &.{
        0x82, 0xdb, 0x63, 0x78, 0x61, 0xd5, 0x5e, 0x1d, 0x01, 0x1f, 0x19, 0xea, 0x71, 0xd5, 0xd2, 0xa7,
    }, server.keyBytes());
    try testing.expectEqualSlices(u8, &.{
        0xdd, 0x13, 0xc2, 0x76, 0x49, 0x9c, 0x02, 0x49, 0xd3, 0x31, 0x06, 0x52,
    }, &server.iv);
    try testing.expectEqualSlices(u8, &.{
        0xed, 0xf6, 0xd0, 0x5c, 0x83, 0x12, 0x12, 0x01, 0xb4, 0x36, 0xe1, 0x68, 0x77, 0x59, 0x3c, 0x3a,
    }, server.headerKeyBytes());

    // The same connection ID under version 1 is still the RFC 9001 A.1 key:
    // the new row did not move the old one.
    const v1_secrets = initialSecrets(.v1, &dcid);
    const v1 = try deriveKeys(&v1_secrets.client, .aes_128_gcm, .v1);
    try testing.expectEqualSlices(u8, &.{
        0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46,
        0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2, 0x2d,
    }, v1.keyBytes());
}

test "RFC 9369 A.2, the version 2 client Initial's header protection sample" {
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const secrets = initialSecrets(.v2, &dcid);
    const keys = try deriveKeys(&secrets.client, .aes_128_gcm, .v2);

    // A.2 prints the sample taken from the protected payload and the mask it
    // produces; the packet's own first byte becomes d3 -> d7 under it.
    const sample = [_]u8{
        0xff, 0xe6, 0x7b, 0x6a, 0xbc, 0xdb, 0x42, 0x98,
        0xb4, 0x85, 0xdd, 0x04, 0xde, 0x80, 0x60, 0x71,
    };
    try testing.expectEqualSlices(u8, &.{ 0x94, 0xa0, 0xc9, 0x5e, 0x80 }, &mask(&keys, sample));
}

test "RFC 9369 A.3, the version 2 server Initial protects to the printed packet" {
    // The unprotected header: Initial (type bits 0b01), version 2, an empty
    // destination connection ID, the server's source connection ID, no token,
    // a two-byte length of 117, and packet number 1.
    var packet: [256]u8 = undefined;
    const header = [_]u8{
        0xd1, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0,
        0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x00,
        0x40, 0x75, 0x00, 0x01,
    };
    @memcpy(packet[0..header.len], &header);

    // An ACK, a CRYPTO frame carrying the ServerHello, and no padding.
    const payload = [_]u8{
        0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x40,
        0x5a, 0x02, 0x00, 0x00, 0x56, 0x03, 0x03, 0xee,
        0xfc, 0xe7, 0xf7, 0xb3, 0x7b, 0xa1, 0xd1, 0x63,
        0x2e, 0x96, 0x67, 0x78, 0x25, 0xdd, 0xf7, 0x39,
        0x88, 0xcf, 0xc7, 0x98, 0x25, 0xdf, 0x56, 0x6d,
        0xc5, 0x43, 0x0b, 0x9a, 0x04, 0x5a, 0x12, 0x00,
        0x13, 0x01, 0x00, 0x00, 0x2e, 0x00, 0x33, 0x00,
        0x24, 0x00, 0x1d, 0x00, 0x20, 0x9d, 0x3c, 0x94,
        0x0d, 0x89, 0x69, 0x0b, 0x84, 0xd0, 0x8a, 0x60,
        0x99, 0x3c, 0x14, 0x4e, 0xca, 0x68, 0x4d, 0x10,
        0x81, 0x28, 0x7c, 0x83, 0x4d, 0x53, 0x11, 0xbc,
        0xf3, 0x2b, 0xb9, 0xda, 0x1a, 0x00, 0x2b, 0x00,
        0x02, 0x03, 0x04,
    };

    // The server's Initial keys come from the client's chosen destination
    // connection ID, not the empty one in its own header.
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const secrets = initialSecrets(.v2, &dcid);
    const keys = try deriveKeys(&secrets.server, .aes_128_gcm, .v2);

    const total = try sealPacket(&keys, 1, 18, 2, &payload, &packet);
    try testing.expectEqual(@as(u32, 135), total);

    try testing.expectEqualSlices(u8, &.{
        0xdc, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x00,
        0x40, 0x75, 0xd9, 0x2f, 0xaa, 0xf1, 0x6f, 0x05, 0xd8, 0xa4, 0x39, 0x8c, 0x47, 0x08, 0x96, 0x98,
        0xba, 0xee, 0xa2, 0x6b, 0x91, 0xeb, 0x76, 0x1d, 0x9b, 0x89, 0x23, 0x7b, 0xbf, 0x87, 0x26, 0x30,
        0x17, 0x91, 0x53, 0x58, 0x23, 0x00, 0x35, 0xf7, 0xfd, 0x39, 0x45, 0xd8, 0x89, 0x65, 0xcf, 0x17,
        0xf9, 0xaf, 0x6e, 0x16, 0x88, 0x6c, 0x61, 0xbf, 0xc7, 0x03, 0x10, 0x6f, 0xba, 0xf3, 0xcb, 0x4c,
        0xfa, 0x52, 0x38, 0x2d, 0xd1, 0x6a, 0x39, 0x3e, 0x42, 0x75, 0x75, 0x07, 0x69, 0x80, 0x75, 0xb2,
        0xc9, 0x84, 0xc7, 0x07, 0xf0, 0xa0, 0x81, 0x2d, 0x8c, 0xd5, 0xa6, 0x88, 0x1e, 0xaf, 0x21, 0xce,
        0xda, 0x98, 0xf4, 0xbd, 0x23, 0xf6, 0xfe, 0x1a, 0x3e, 0x2c, 0x43, 0xed, 0xd9, 0xce, 0x7c, 0xa8,
        0x4b, 0xed, 0x85, 0x21, 0xe2, 0xe1, 0x40,
    }, packet[0..total]);

    // And it opens back to the payload it was made from.
    var opened: [payload.len]u8 = undefined;
    const result = try openPacket(&keys, packet[0..total], 18, null, &opened);
    try testing.expectEqual(@as(u64, 1), result.packet_number);
    try testing.expectEqualSlices(u8, &payload, result.payload);
}

test "RFC 9369 A.5, a version 2 ChaCha20-Poly1305 short header packet" {
    // A traffic secret from TLS, not an Initial one, and the four values the
    // version 2 labels produce from it.
    const secret = [_]u8{
        0x9a, 0xc3, 0x12, 0xa7, 0xf8, 0x77, 0x46, 0x8e,
        0xbe, 0x69, 0x42, 0x27, 0x48, 0xad, 0x00, 0xa1,
        0x54, 0x43, 0xf1, 0x82, 0x03, 0xa0, 0x7d, 0x60,
        0x60, 0xf6, 0x88, 0xf3, 0x0f, 0x21, 0x63, 0x2b,
    };
    const keys = try deriveKeys(&secret, .chacha20_poly1305, .v2);
    try testing.expectEqualSlices(u8, &.{
        0x3b, 0xfc, 0xdd, 0xd7, 0x2b, 0xcf, 0x02, 0x54,
        0x1d, 0x7f, 0xa0, 0xdd, 0x1f, 0x5f, 0x9e, 0xee,
        0xa8, 0x17, 0xe0, 0x9a, 0x69, 0x63, 0xa0, 0xe6,
        0xc7, 0xdf, 0x0f, 0x9a, 0x1b, 0xab, 0x90, 0xf2,
    }, keys.keyBytes());
    try testing.expectEqualSlices(u8, &.{
        0xa6, 0xb5, 0xbc, 0x6a, 0xb7, 0xda, 0xfc, 0xe3, 0x0f, 0xff, 0xf5, 0xdd,
    }, &keys.iv);
    try testing.expectEqualSlices(u8, &.{
        0xd6, 0x59, 0x76, 0x0d, 0x2b, 0xa4, 0x34, 0xa2,
        0x26, 0xfd, 0x37, 0xb3, 0x5c, 0x69, 0xe2, 0xda,
        0x82, 0x11, 0xd1, 0x0c, 0x4f, 0x12, 0x53, 0x87,
        0x87, 0xd6, 0x56, 0x45, 0xd5, 0xd1, 0xb8, 0xe2,
    }, keys.headerKeyBytes());

    // The key update label moves too, though this package does not update keys
    // yet: it is one of the four §3.3.2 names.
    const ku = hkdf.expandLabel(32, secret, version.properties(.v2).ku_label, "");
    try testing.expectEqualSlices(u8, &.{
        0xc6, 0x93, 0x74, 0xc4, 0x9e, 0x3d, 0x2a, 0x94,
        0x66, 0xfa, 0x68, 0x9e, 0x49, 0xd4, 0x76, 0xdb,
        0x5d, 0x0d, 0xfb, 0xc8, 0x7d, 0x32, 0xce, 0xea,
        0xa6, 0x34, 0x3f, 0xd0, 0xae, 0x4c, 0x7d, 0x88,
    }, &ku);

    // One PING, packet number 654360564, three bytes of it, and an empty
    // destination connection ID.
    const pn: u64 = 654360564;
    try testing.expectEqualSlices(u8, &.{
        0xa6, 0xb5, 0xbc, 0x6a, 0xb7, 0xda, 0xfc, 0xe3, 0x28, 0xff, 0x4a, 0x29,
    }, &nonce(&keys, pn));

    var packet: [64]u8 = undefined;
    packet[0..4].* = .{ 0x42, 0x00, 0xbf, 0xf4 };
    const total = try sealPacket(&keys, pn, 1, 3, &[_]u8{0x01}, &packet);
    try testing.expectEqual(@as(u32, 21), total);
    try testing.expectEqualSlices(u8, &.{
        0x55, 0x58, 0xb1, 0xc6, 0x0a, 0xe7, 0xb6, 0xb9, 0x32, 0xbc, 0x27, 0xd7,
        0x86, 0xf4, 0xbc, 0x2b, 0xb2, 0x0f, 0x21, 0x62, 0xba,
    }, packet[0..total]);
}

test "RFC 9001 §5.1, a secret of the wrong length is refused, not truncated" {
    // A SHA-384 suite hands out a 48-byte secret. This package implements the
    // two SHA-256 suites, so the answer is an error that says so, not the first
    // 32 bytes of somebody else's secret.
    const sha384_secret: [48]u8 = @splat(0x5a);
    try testing.expectError(
        error.SecretLengthMismatch,
        deriveKeys(&sha384_secret, .aes_128_gcm, .v1),
    );
    try testing.expectError(
        error.SecretLengthMismatch,
        deriveKeys(&sha384_secret, .chacha20_poly1305, .v1),
    );

    // And one byte short is the same mistake.
    const short: [31]u8 = @splat(0);
    try testing.expectError(error.SecretLengthMismatch, deriveKeys(&short, .aes_128_gcm, .v1));
}

test "RFC 9001 §5.4.2, a packet too short for a sample is discarded" {
    const zero: [secret_length]u8 = @splat(0);
    const keys = try deriveKeys(&zero, .aes_128_gcm, .v1);
    // A sample is 16 bytes from four past the packet number, so a packet with
    // fewer than 20 bytes after `pn_offset` has no complete sample.
    var packet = [_]u8{0xc0} ++ @as([18]u8, @splat(0));
    try testing.expectError(error.TooShort, removeHeaderProtection(&keys, &packet, 0));
    try testing.expectError(error.TooShort, removeHeaderProtection(&keys, packet[0..19], 0));
}

test "RFC 9001 §5.3, a flipped tag fails to verify" {
    const seven: [secret_length]u8 = @splat(7);
    const keys = try deriveKeys(&seven, .aes_128_gcm, .v1);
    var plaintext = [_]u8{ 1, 2, 3, 4 };
    var sealed: [plaintext.len + tag_length]u8 = undefined;
    const header = [_]u8{ 0xc3, 0, 0, 0, 1 };
    try seal(&keys, 9, &header, &plaintext, &sealed);

    var opened: [plaintext.len]u8 = undefined;
    try open(&keys, 9, &header, sealed[0..plaintext.len], sealed[plaintext.len..][0..tag_length].*, &opened);
    try testing.expectEqualSlices(u8, &plaintext, &opened);

    var tag: [tag_length]u8 = sealed[plaintext.len..][0..tag_length].*;
    tag[0] ^= 0x01;
    try testing.expectError(
        error.AuthenticationFailed,
        open(&keys, 9, &header, sealed[0..plaintext.len], tag, &opened),
    );

    // The header is authenticated too: changing it breaks the same way.
    var wrong_header = header;
    wrong_header[0] = 0xc7;
    try testing.expectError(
        error.AuthenticationFailed,
        open(&keys, 9, &wrong_header, sealed[0..plaintext.len], sealed[plaintext.len..][0..tag_length].*, &opened),
    );
}

test "RFC 9001 §6.1 and RFC 9369 §3.3.2, key update rotates key and iv while keeping hp" {
    const secret: [secret_length]u8 = @splat(0x5a);
    var v1_init = try deriveKeys(&secret, .aes_128_gcm, .v1);
    defer v1_init.deinit();
    const v1_next_secret = updateSecret(secret, .v1);
    var v1_next = updateKeys(v1_next_secret, v1_init.hp, .aes_128_gcm, .v1);
    defer v1_next.deinit();

    try testing.expect(!mem.eql(u8, &v1_init.key, &v1_next.key));
    try testing.expect(!mem.eql(u8, &v1_init.iv, &v1_next.iv));
    try testing.expectEqualSlices(u8, &v1_init.hp, &v1_next.hp);

    var send_init = try deriveSendKeys(&secret, .aes_128_gcm, .v1);
    defer send_init.deinit();
    var receive_init = try deriveReceiveKeys(&secret, .aes_128_gcm, .v1);
    defer receive_init.deinit();
    var send_next = updateSendKeys(v1_next_secret, send_init.hp, .aes_128_gcm, .v1);
    defer send_next.deinit();
    var receive_next = updateReceiveKeys(v1_next_secret, receive_init.hp, .aes_128_gcm, .v1);
    defer receive_next.deinit();

    try testing.expectEqualSlices(u8, &send_init.hp, &send_next.hp);
    try testing.expectEqualSlices(u8, &receive_init.hp, &receive_next.hp);

    // §5.4.3: every cached key type and updated generation matches std.
    const sample = [_]u8{
        0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8,
        0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23, 0xdc, 0x9b,
    };
    const reference = Aes128.initEnc(v1_init.hp[0..16].*);
    var block: [16]u8 = undefined;
    reference.encrypt(&block, &sample);
    const expected: [mask_length]u8 = block[0..mask_length].*;
    const masks = .{
        maskImpl(&v1_init, sample),
        maskImpl(&v1_next, sample),
        maskImpl(&send_init, sample),
        maskImpl(&send_next, sample),
        maskImpl(&receive_init, sample),
        maskImpl(&receive_next, sample),
    };
    inline for (masks) |actual| {
        try testing.expectEqualSlices(u8, &expected, &actual);
    }

    if (comptime runtime_aes) {
        // Force the union's software arm on hardware that selected native AES.
        var fallback = try deriveKeys(&secret, .aes_128_gcm, .v1);
        defer fallback.deinit();
        deinitHpContext(&fallback.hp_ctx);
        fallback.hp_ctx = .{ .software = Aes128.initEnc(fallback.hp[0..16].*) };
        const actual = maskImpl(&fallback, sample);
        try testing.expectEqualSlices(u8, &expected, &actual);
    }

    // QUIC v2 uses "quicv2 ku", producing a distinct next secret from v1.
    const v2_next_secret = updateSecret(secret, .v2);
    try testing.expect(!mem.eql(u8, &v1_next_secret, &v2_next_secret));
}

test "a sealed packet opens back to what it held" {
    inline for (.{ .aes_128_gcm, .chacha20_poly1305 }) |suite| {
        const secret: [secret_length]u8 = @splat(0x2a);
        const keys = try deriveKeys(&secret, suite, .v1);
        const payload = "a payload long enough for the sample";
        const pn: u64 = 42;

        // A long header, 8-byte destination connection ID, 2-byte packet number.
        var packet: [256]u8 = undefined;
        packet[0] = 0xc1;
        packet[1..5].* = .{ 0, 0, 0, 1 };
        packet[5] = 8;
        @memset(packet[6..14], 0xaa);
        packet[14] = 0;
        packet[15] = 0; // token length
        const body_len = 2 + payload.len + tag_length;
        packet[16] = 0x40;
        packet[17] = body_len; // the Length field, two-byte form
        const pn_offset: u32 = 18;
        packet[18] = 0; // packet number 42 in two bytes
        packet[19] = 42;

        const total = try sealPacket(&keys, pn, pn_offset, 2, payload, &packet);
        try testing.expectEqual(@as(u32, @intCast(20 + payload.len + tag_length)), total);

        var plaintext: [128]u8 = undefined;
        const opened = try openPacket(&keys, packet[0..total], pn_offset, null, &plaintext);
        try testing.expectEqual(pn, opened.packet_number);
        try testing.expectEqual(@as(u32, 20), opened.header_len);
        try testing.expectEqualStrings(payload, opened.payload);
    }
}

test "fuzz the unprotect path" {
    try testing.fuzz({}, struct {
        fn run(_: void, smith: *testing.Smith) anyerror!void {
            const dcid_len: u32 = smith.valueRangeAtMost(u32, 0, 20);
            var dcid_buf: [20]u8 = undefined;
            smith.bytes(dcid_buf[0..dcid_len]);
            const secrets = initialSecrets(.v1, dcid_buf[0..dcid_len]);

            var keys = try deriveKeys(&secrets.client, .aes_128_gcm, .v1);
            // Half the time, use whatever key a peer would have.
            if (smith.value(bool)) keys = try deriveKeys(&secrets.server, .aes_128_gcm, .v1);

            var packet_buf: [512]u8 = undefined;
            const len = smith.slice(&packet_buf);
            const pn_offset = smith.valueRangeAtMost(u32, 0, @intCast(len / 2));

            // Arbitrary bytes under a real key either fail to authenticate or
            // open, and a packet that opens reports a number the wire can hold.
            var plaintext: [512]u8 = undefined;
            if (openPacket(&keys, packet_buf[0..len], pn_offset, null, &plaintext)) |opened| {
                try testing.expect(opened.packet_number <= packet_number.max);
                try testing.expect(opened.header_len <= len);
                try testing.expect(opened.payload.len <= len);
            } else |err| {
                try testing.expect(switch (err) {
                    error.TooShort, error.AuthenticationFailed, error.Truncated => true,
                    else => false,
                });
            }
        }
    }.run, .{ .corpus = &.{ "", "\xc0", "\xc0\x00\x00\x00\x01" } });
}
