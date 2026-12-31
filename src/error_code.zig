//! QUIC transport error codes, RFC 9000 §20.1.
//!
//! A connection closes with one of these in a CONNECTION_CLOSE frame of type
//! 0x1c, or with an application code in type 0x1d. The registry is open (IANA,
//! §22.5), so an unknown code from a peer is a value, not an error. The
//! CRYPTO_ERROR block carries a TLS alert in its low byte (§20.1), which
//! `cryptoError` and `tlsAlert` move between.

const std = @import("std");
const testing = std.testing;

const frame = @import("frame.zig");

/// The transport error codes, plus anything a peer sends that this build does
/// not know.
pub const Transport = enum(u64) {
    no_error = 0x00,
    internal_error = 0x01,
    connection_refused = 0x02,
    flow_control_error = 0x03,
    stream_limit_error = 0x04,
    stream_state_error = 0x05,
    final_size_error = 0x06,
    frame_encoding_error = 0x07,
    transport_parameter_error = 0x08,
    connection_id_limit_error = 0x09,
    protocol_violation = 0x0a,
    invalid_token = 0x0b,
    application_error = 0x0c,
    crypto_buffer_exceeded = 0x0d,
    key_update_error = 0x0e,
    aead_limit_reached = 0x0f,
    no_viable_path = 0x10,
    /// RFC 9368 §10.2: the version negotiation failed... a named code, so a
    /// peer's close says what happened instead of 0x11 arriving as an unknown
    /// number.
    version_negotiation_error = 0x11,
    _,

    pub fn fromInt(code: u64) Transport {
        return @fromBackingInt(@intCast(code));
    }

    pub fn toInt(self: Transport) u64 {
        return @backingInt(self);
    }
};

/// The first code in the CRYPTO_ERROR block, which runs to 0x01ff.
pub const crypto_error_first: u64 = 0x0100;

/// A TLS alert carried in the CRYPTO_ERROR block: 0x0100 plus the alert byte.
pub fn cryptoError(tls_alert: u8) Transport {
    return @fromBackingInt(@intCast(crypto_error_first + tls_alert));
}

/// The alert inside a CRYPTO_ERROR code, or null for any other code.
pub fn tlsAlert(code: Transport) ?u8 {
    const value = code.toInt();
    if (value < crypto_error_first or value > 0x01ff) return null;
    return @intCast(value - crypto_error_first);
}

/// The code a connection closes with when a frame will not decode (§20.1).
///
/// §12.4 makes an unknown frame type a FRAME_ENCODING_ERROR, and lets an
/// endpoint treat a frame type in a longer-than-needed encoding as a
/// PROTOCOL_VIOLATION. Every other frame error is malformed wire.
pub fn forFrameError(err: frame.Error) Transport {
    return switch (err) {
        error.NonMinimalFrameType => .protocol_violation,
        error.UnknownFrameType,
        error.Truncated,
        error.InvalidAckRange,
        error.InvalidConnectionId,
        error.InvalidRetirePriorTo,
        error.EmptyToken,
        error.InvalidFrameType,
        error.NoSpace,
        => .frame_encoding_error,
    };
}

/// The code a connection closes with for any error the machine can report.
///
/// The caller handles a failed handshake first, because only its driver knows
/// the CRYPTO_ERROR code. Everything else is here so one table answers §20.1
/// and a truncation cannot quietly become INTERNAL_ERROR. An error this table
/// does not know is INTERNAL_ERROR, which is the honest answer for a bug.
pub fn forConnectionError(err: anyerror) Transport {
    return switch (err) {
        error.FlowControl => .flow_control_error,
        error.StreamLimit => .stream_limit_error,
        error.StreamState => .stream_state_error,
        error.FinalSize => .final_size_error,
        error.TransportParameter => .transport_parameter_error,
        // RFC 9001 §6.2: an invalid key update closes with KEY_UPDATE_ERROR.
        error.KeyUpdate => .key_update_error,
        // RFC 9001 §6.6: no further packet may use an exhausted AES-GCM key.
        error.AeadLimit => .aead_limit_reached,
        // RFC 9368 §4 and §10.2: a failed negotiation closes the connection
        // with VERSION_NEGOTIATION_ERROR, not with an unnamed 0x11.
        error.VersionNegotiation => .version_negotiation_error,
        error.ProtocolViolation, error.WrongFrameSpace, error.NonMinimalFrameType => .protocol_violation,
        error.Truncated,
        error.UnknownFrameType,
        error.InvalidFrameType,
        error.InvalidAckRange,
        error.InvalidRetirePriorTo,
        error.InvalidConnectionId,
        error.EmptyToken,
        error.StreamCountTooLarge,
        => .frame_encoding_error,
        else => .internal_error,
    };
}

test "RFC 9000 §20.1, the codes and their values" {
    try testing.expectEqual(@as(u64, 0x00), Transport.no_error.toInt());
    try testing.expectEqual(@as(u64, 0x07), Transport.frame_encoding_error.toInt());
    try testing.expectEqual(@as(u64, 0x0a), Transport.protocol_violation.toInt());
    try testing.expectEqual(@as(u64, 0x10), Transport.no_viable_path.toInt());
    try testing.expectEqual(@as(u64, 0x11), Transport.version_negotiation_error.toInt());

    // An unknown code is a code.
    const unknown: Transport = Transport.fromInt(0xdead);
    try testing.expectEqual(@as(u64, 0xdead), unknown.toInt());
}

test "RFC 9368 §10.2, a version negotiation error is the named 0x11" {
    // 0x11 used to fall through to the non-exhaustive arm, so a peer's close
    // read as an unnamed code. The registry entry is now a name.
    const code: Transport = Transport.fromInt(0x11);
    try testing.expectEqual(Transport.version_negotiation_error, code);
    try testing.expectEqual(@as(u64, 0x11), code.toInt());
    try testing.expectEqual(
        Transport.version_negotiation_error,
        forConnectionError(error.VersionNegotiation),
    );
}

test "RFC 9000 §20.1, CRYPTO_ERROR carries a TLS alert" {
    const code = cryptoError(0x2a);
    try testing.expectEqual(@as(u64, 0x012a), code.toInt());
    try testing.expectEqual(@as(?u8, 0x2a), tlsAlert(code));
    try testing.expectEqual(@as(?u8, null), tlsAlert(.protocol_violation));
    try testing.expectEqual(@as(?u8, null), tlsAlert(Transport.fromInt(0x01ff + 1)));
}

test "RFC 9000 §20.1, a truncated frame is FRAME_ENCODING_ERROR, not INTERNAL_ERROR" {
    try testing.expectEqual(
        Transport.frame_encoding_error,
        forConnectionError(error.Truncated),
    );
    try testing.expectEqual(
        Transport.frame_encoding_error,
        forConnectionError(error.InvalidAckRange),
    );
    try testing.expectEqual(
        Transport.frame_encoding_error,
        forConnectionError(error.InvalidConnectionId),
    );
    try testing.expectEqual(
        Transport.frame_encoding_error,
        forConnectionError(error.StreamCountTooLarge),
    );
    try testing.expectEqual(
        Transport.protocol_violation,
        forConnectionError(error.ProtocolViolation),
    );
    try testing.expectEqual(
        Transport.protocol_violation,
        forConnectionError(error.WrongFrameSpace),
    );
    try testing.expectEqual(
        Transport.flow_control_error,
        forConnectionError(error.FlowControl),
    );
    try testing.expectEqual(
        Transport.key_update_error,
        forConnectionError(error.KeyUpdate),
    );
    try testing.expectEqual(
        Transport.aead_limit_reached,
        forConnectionError(error.AeadLimit),
    );
}

test "RFC 9000 §12.4, a frame error names the code that closes the connection" {
    try testing.expectEqual(
        Transport.frame_encoding_error,
        forFrameError(error.UnknownFrameType),
    );
    try testing.expectEqual(
        Transport.protocol_violation,
        forFrameError(error.NonMinimalFrameType),
    );
    try testing.expectEqual(
        Transport.frame_encoding_error,
        forFrameError(error.InvalidAckRange),
    );
}
