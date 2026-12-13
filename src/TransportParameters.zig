//! QUIC transport parameters, RFC 9000 §18, RFC 9221 §3's
//! `max_datagram_frame_size`, RFC 9287 §3's `grease_quic_bit`, and RFC 9368
//! §3's `version_information`.
//!
//! These are the contents of the `quic_transport_parameters` TLS extension
//! (0x0039, §18). The extension carries a sequence of id, length, and value
//! triples; every id this build defines is listed in `Id`, and an id it does not
//! define must be ignored rather than refused.
//!
//! Reading fills a caller-owned struct and borrows the byte strings it finds.
//! Writing takes that struct. Both directions take the role of the endpoint
//! doing the work, because four parameters are server-only and a client that
//! sends one has a bug, while a server that receives one has a connection error.
//!
//! A parameter that is absent means its default, not zero. `maxUdpPayloadSize`
//! and the three others with defaults answer with the default when the field is
//! null; the field itself stays null so a decode and re-encode stays faithful.

const std = @import("std");
const testing = std.testing;
const expect = testing.expect;
const expectEqual = testing.expectEqual;
const mem = std.mem;
const assert = std.debug.assert;

const Cursor = @import("Cursor.zig");
const varint = @import("varint.zig");
const version = @import("version.zig");
const Writer = @import("Writer.zig");

const Version = version.Version;

const TransportParameters = @This();

pub const Error = error{
    /// The extension ended inside a parameter.
    Truncated,
    /// The caller's buffer has no room for the parameters.
    NoSpace,
    /// §18.2: a parameter appeared more than once.
    DuplicateParameter,
    /// §18.2: a parameter carried a value outside its allowed range.
    InvalidValue,
    /// §18.2: a client sent a server-only parameter.
    NotAllowed,
    /// More parameters than this decoder tracks for duplicates. Every version 1
    /// parameter is known, so this is a peer sending dozens of extensions.
    TooManyParameters,
};

/// §18.2: the smallest UDP payload an endpoint may advertise.
pub const min_max_udp_payload_size: u64 = 1200;
/// §18.2: the default when max_udp_payload_size is absent.
pub const default_max_udp_payload_size: u64 = 65527;
/// §18.2: ack_delay_exponent above this is invalid.
pub const max_ack_delay_exponent: u64 = 20;
/// §18.2: the default when ack_delay_exponent is absent.
pub const default_ack_delay_exponent: u64 = 3;
/// §18.2: max_ack_delay of this or above is invalid.
pub const max_ack_delay_limit: u64 = 1 << 14;
/// §18.2: the default when max_ack_delay is absent.
pub const default_max_ack_delay: u64 = 25;
/// §18.2: active_connection_id_limit below this is invalid.
pub const min_active_connection_id_limit: u64 = 2;
/// §4.6: a stream count above 2^60 would permit a stream id that a
/// variable-length integer cannot carry, so §4.6 makes the parameter with such
/// a count a TRANSPORT_PARAMETER_ERROR and a MAX_STREAMS frame with one a
/// FRAME_ENCODING_ERROR. The count is per direction: 2^60 streams of one kind
/// name ids up to 2^62 - 1, which is §16's ceiling.
pub const max_stream_count: u64 = 1 << 60;
/// §18.2: the default when active_connection_id_limit is absent.
pub const default_active_connection_id_limit: u64 = 2;
/// §3 of RFC 9221: the default when max_datagram_frame_size is absent. Zero
/// means the endpoint does not accept DATAGRAM frames.
pub const default_max_datagram_frame_size: u64 = 0;

/// The identities of the two endpoints. A parameter is server-only or it is
/// not, and the check runs on the side that reads or writes it.
pub const Role = enum {
    client,
    server,
};

/// §18.2, the preferred_address value: both address families, then the
/// alternative connection ID and its stateless reset token.
pub const PreferredAddress = struct {
    ipv4: [4]u8,
    ipv4_port: u16,
    ipv6: [16]u8,
    ipv6_port: u16,
    /// Borrowed from the extension bytes when read. 1 to 20 bytes.
    connection_id: []const u8,
    reset_token: [16]u8,
};

/// The parameter identifiers of §18.2, §3 of RFC 9221, and §3 of RFC 9287, in
/// registry order.
pub const Id = enum(u64) {
    original_destination_connection_id = 0x00,
    max_idle_timeout = 0x01,
    stateless_reset_token = 0x02,
    max_udp_payload_size = 0x03,
    initial_max_data = 0x04,
    initial_max_stream_data_bidi_local = 0x05,
    initial_max_stream_data_bidi_remote = 0x06,
    initial_max_stream_data_uni = 0x07,
    initial_max_streams_bidi = 0x08,
    initial_max_streams_uni = 0x09,
    ack_delay_exponent = 0x0a,
    max_ack_delay = 0x0b,
    disable_active_migration = 0x0c,
    preferred_address = 0x0d,
    active_connection_id_limit = 0x0e,
    initial_source_connection_id = 0x0f,
    retry_source_connection_id = 0x10,
    /// RFC 9368 §10.1. Both roles send it: the client's list is what enables
    /// compatible version negotiation, and the server's answer is what makes it
    /// safe.
    version_information = 0x11,
    /// §3 of RFC 9221. Not server-only: either endpoint may advertise it.
    max_datagram_frame_size = 0x20,
    /// RFC 9287 §3. Ignored by §18.2's rule for unknown ids only if this build
    /// did not know it; now that it does, a non-empty value is an error.
    grease_quic_bit = 0x2ab2,
    _,

    /// §18.2: a client must not send these, and a server that receives one
    /// closes the connection with TRANSPORT_PARAMETER_ERROR.
    pub fn isServerOnly(self: Id) bool {
        return switch (self) {
            .original_destination_connection_id,
            .stateless_reset_token,
            .preferred_address,
            .retry_source_connection_id,
            => true,
            else => false,
        };
    }
};

/// RFC 9368 §3, Figure 2: the `version_information` value.
///
/// The Chosen Version is the version the sender uses for this connection. The
/// Available Versions are four-byte entries, borrowed from the extension bytes
/// when read: the client's are the versions its first flight is compatible
/// with, in descending preference, and the server's are its deployed versions
/// with no ordering. The two lists are not the same kind of thing even though
/// they share an encoding, which is why the rules below depend on the role.
pub const VersionInformation = struct {
    chosen: Version,
    /// Four bytes each, network byte order. Use `count` and `at`.
    available: []const u8,

    pub fn count(self: *const VersionInformation) u32 {
        return @intCast(self.available.len / 4);
    }

    pub fn at(self: *const VersionInformation, index: u32) Version {
        assert(index < self.count());
        const start = @as(usize, index) * 4;
        return @fromBackingInt(@intCast(mem.readInt(u32, self.available[start..][0..4], .big)));
    }

    pub fn contains(self: *const VersionInformation, wire: Version) bool {
        var index: u32 = 0;
        while (index < self.count()) : (index += 1) {
            if (self.at(index) == wire) return true;
        }
        return false;
    }
};

/// A null field means the parameter was absent, and its default applies.
/// `disableActiveMigration` has no default: its presence is the signal.
original_destination_connection_id: ?[]const u8 = null,
max_idle_timeout: ?u64 = null,
stateless_reset_token: ?[16]u8 = null,
max_udp_payload_size: ?u64 = null,
initial_max_data: ?u64 = null,
initial_max_stream_data_bidi_local: ?u64 = null,
initial_max_stream_data_bidi_remote: ?u64 = null,
initial_max_stream_data_uni: ?u64 = null,
initial_max_streams_bidi: ?u64 = null,
initial_max_streams_uni: ?u64 = null,
ack_delay_exponent: ?u64 = null,
max_ack_delay: ?u64 = null,
disable_active_migration: bool,
preferred_address: ?PreferredAddress = null,
active_connection_id_limit: ?u64 = null,
initial_source_connection_id: ?[]const u8 = null,
retry_source_connection_id: ?[]const u8 = null,
/// RFC 9368 §3. Null means the peer sent no version information: for a server
/// that is allowed, and for a client it is allowed unless the attempt followed
/// a Version Negotiation packet (§4).
version_information: ?VersionInformation = null,
/// §3 of RFC 9221. Null means absent; zero means present without support.
max_datagram_frame_size: ?u64 = null,
/// RFC 9287 §3: sent empty, and its presence is the whole signal. Both roles
/// may send it. Advertising it obliges this endpoint to accept packets whose
/// QUIC bit is clear, which is `Conn.grease_quic_bit`.
grease_quic_bit: bool,

/// Every parameter absent: what a decode starts from, and what an endpoint that
/// advertises none of them holds.
pub const empty: TransportParameters = .{
    .original_destination_connection_id = null,
    .max_idle_timeout = null,
    .stateless_reset_token = null,
    .max_udp_payload_size = null,
    .initial_max_data = null,
    .initial_max_stream_data_bidi_local = null,
    .initial_max_stream_data_bidi_remote = null,
    .initial_max_stream_data_uni = null,
    .initial_max_streams_bidi = null,
    .initial_max_streams_uni = null,
    .ack_delay_exponent = null,
    .max_ack_delay = null,
    .disable_active_migration = false,
    .preferred_address = null,
    .active_connection_id_limit = null,
    .initial_source_connection_id = null,
    .retry_source_connection_id = null,
    .version_information = null,
    .max_datagram_frame_size = null,
    .grease_quic_bit = false,
};

pub fn maxUdpPayloadSize(self: *const TransportParameters) u64 {
    return self.max_udp_payload_size orelse default_max_udp_payload_size;
}

pub fn ackDelayExponent(self: *const TransportParameters) u64 {
    return self.ack_delay_exponent orelse default_ack_delay_exponent;
}

pub fn maxAckDelay(self: *const TransportParameters) u64 {
    return self.max_ack_delay orelse default_max_ack_delay;
}

pub fn activeConnectionIdLimit(self: *const TransportParameters) u64 {
    return self.active_connection_id_limit orelse default_active_connection_id_limit;
}

/// §3 of RFC 9221: absent means zero, which is "no DATAGRAM support".
pub fn maxDatagramFrameSize(self: *const TransportParameters) u64 {
    return self.max_datagram_frame_size orelse default_max_datagram_frame_size;
}

/// Read the value of the `quic_transport_parameters` extension into `out`.
///
/// `role` is the endpoint doing the decoding, so a server reading a client's
/// parameters refuses the four that only a server may send. Unknown parameters
/// are skipped as §18.2 requires. On error `out` is left part-written.
pub fn decode(bytes: []const u8, role: Role, out: *TransportParameters) Error!void {
    // Duplicate detection needs every id seen so far. The cap is far past any
    // version 1 extension: RFC 9000 defines 17 parameters and RFCs 9221 and 9287
    // add two more, so a peer past it is sending extensions in bulk, and
    // one connection error is cheaper than an unbounded scan per parameter.
    var seen: [64]u64 = undefined;
    var seen_len: usize = 0;

    var cursor: Cursor = .init(bytes);
    while (!cursor.atEnd()) {
        const id_value = try readVarint(&cursor);
        const length = try readVarint(&cursor);
        if (length > cursor.remaining()) return error.Truncated;
        const value = cursor.take(@intCast(length)).?;

        for (seen[0..seen_len]) |previous| {
            if (previous == id_value) return error.DuplicateParameter;
        }
        if (seen_len == seen.len) return error.TooManyParameters;
        seen[seen_len] = id_value;
        seen_len += 1;

        try apply(@fromBackingInt(@intCast(id_value)), value, role, out);
    }
}

fn apply(id: Id, value: []const u8, role: Role, out: *TransportParameters) Error!void {
    if (role == .server and id.isServerOnly()) return error.NotAllowed;

    switch (id) {
        .original_destination_connection_id => {
            out.original_destination_connection_id = try readOpaque(value);
        },
        .max_idle_timeout => out.max_idle_timeout = try readInt(value),
        .stateless_reset_token => out.stateless_reset_token = try readToken(value),
        .max_udp_payload_size => {
            const size = try readInt(value);
            if (size < min_max_udp_payload_size) return error.InvalidValue;
            out.max_udp_payload_size = size;
        },
        .initial_max_data => out.initial_max_data = try readInt(value),
        .initial_max_stream_data_bidi_local => {
            out.initial_max_stream_data_bidi_local = try readInt(value);
        },
        .initial_max_stream_data_bidi_remote => {
            out.initial_max_stream_data_bidi_remote = try readInt(value);
        },
        .initial_max_stream_data_uni => out.initial_max_stream_data_uni = try readInt(value),
        .initial_max_streams_bidi => out.initial_max_streams_bidi = try readStreamCount(value),
        .initial_max_streams_uni => out.initial_max_streams_uni = try readStreamCount(value),
        .ack_delay_exponent => {
            const exponent = try readInt(value);
            if (exponent > max_ack_delay_exponent) return error.InvalidValue;
            out.ack_delay_exponent = exponent;
        },
        .max_ack_delay => {
            const delay = try readInt(value);
            if (delay >= max_ack_delay_limit) return error.InvalidValue;
            out.max_ack_delay = delay;
        },
        .disable_active_migration => {
            if (value.len != 0) return error.InvalidValue;
            out.disable_active_migration = true;
        },
        .preferred_address => out.preferred_address = try readPreferredAddress(value),
        .active_connection_id_limit => {
            const limit = try readInt(value);
            if (limit < min_active_connection_id_limit) return error.InvalidValue;
            out.active_connection_id_limit = limit;
        },
        .initial_source_connection_id => {
            out.initial_source_connection_id = try readOpaque(value);
        },
        .retry_source_connection_id => {
            out.retry_source_connection_id = try readOpaque(value);
        },
        .version_information => {
            out.version_information = try readVersionInformation(value, role);
        },
        .max_datagram_frame_size => out.max_datagram_frame_size = try readInt(value),
        // RFC 9287 §3: "an endpoint that understands this transport parameter
        // MUST treat receipt of a non-empty value of the transport parameter as
        // a connection error of type TRANSPORT_PARAMETER_ERROR".
        .grease_quic_bit => {
            if (value.len != 0) return error.InvalidValue;
            out.grease_quic_bit = true;
        },
        // §18.2: a parameter this version does not define is ignored.
        else => {},
    }
}

/// Write the parameters as the extension's value bytes, in registry order.
pub fn encode(writer: *Writer, parameters: TransportParameters, role: Role) Error!void {
    if (parameters.original_destination_connection_id) |id| {
        try requireServer(role);
        try writeConnectionId(writer, .original_destination_connection_id, id);
    }
    if (parameters.max_idle_timeout) |value| {
        try writeInt(writer, .max_idle_timeout, value);
    }
    if (parameters.stateless_reset_token) |token| {
        try requireServer(role);
        try writeParam(writer, .stateless_reset_token, &token);
    }
    if (parameters.max_udp_payload_size) |value| {
        if (value < min_max_udp_payload_size) return error.InvalidValue;
        try writeInt(writer, .max_udp_payload_size, value);
    }
    if (parameters.initial_max_data) |value| {
        try writeInt(writer, .initial_max_data, value);
    }
    if (parameters.initial_max_stream_data_bidi_local) |value| {
        try writeInt(writer, .initial_max_stream_data_bidi_local, value);
    }
    if (parameters.initial_max_stream_data_bidi_remote) |value| {
        try writeInt(writer, .initial_max_stream_data_bidi_remote, value);
    }
    if (parameters.initial_max_stream_data_uni) |value| {
        try writeInt(writer, .initial_max_stream_data_uni, value);
    }
    if (parameters.initial_max_streams_bidi) |value| {
        try writeStreamCount(writer, .initial_max_streams_bidi, value);
    }
    if (parameters.initial_max_streams_uni) |value| {
        try writeStreamCount(writer, .initial_max_streams_uni, value);
    }
    if (parameters.ack_delay_exponent) |value| {
        if (value > max_ack_delay_exponent) return error.InvalidValue;
        try writeInt(writer, .ack_delay_exponent, value);
    }
    if (parameters.max_ack_delay) |value| {
        if (value >= max_ack_delay_limit) return error.InvalidValue;
        try writeInt(writer, .max_ack_delay, value);
    }
    if (parameters.disable_active_migration) {
        try writeParam(writer, .disable_active_migration, &.{});
    }
    if (parameters.preferred_address) |address| {
        try requireServer(role);
        try writePreferredAddress(writer, address);
    }
    if (parameters.active_connection_id_limit) |value| {
        if (value < min_active_connection_id_limit) return error.InvalidValue;
        try writeInt(writer, .active_connection_id_limit, value);
    }
    if (parameters.initial_source_connection_id) |id| {
        try writeConnectionId(writer, .initial_source_connection_id, id);
    }
    if (parameters.retry_source_connection_id) |id| {
        try requireServer(role);
        try writeConnectionId(writer, .retry_source_connection_id, id);
    }
    if (parameters.version_information) |info| {
        try writeVersionInformation(writer, info, role);
    }
    if (parameters.max_datagram_frame_size) |value| {
        try writeInt(writer, .max_datagram_frame_size, value);
    }
    if (parameters.grease_quic_bit) {
        try writeParam(writer, .grease_quic_bit, &.{});
    }
}

/// RFC 9368 §3 and §4: read the value, refusing what the peer must not send.
///
/// The length is the first rule: a Chosen Version is four bytes and the list is
/// four bytes each, so anything shorter or not a multiple of four is a parsing
/// failure, which §4 makes TRANSPORT_PARAMETER_ERROR. Zero is not a version, and
/// §4 says so for both fields. The membership rule is the server's alone: a
/// client must include its Chosen Version in its own list, and a server's list
/// need not contain the version it chose, because it may be removing support for
/// it (§3).
fn readVersionInformation(value: []const u8, role: Role) Error!VersionInformation {
    if (value.len < 4 or value.len % 4 != 0) return error.InvalidValue;
    const chosen: Version = @fromBackingInt(@intCast(mem.readInt(u32, value[0..4], .big)));
    if (chosen == .negotiation) return error.InvalidValue;

    var entry = value[4..];
    while (entry.len >= 4) : (entry = entry[4..]) {
        const available: Version = @fromBackingInt(@intCast(mem.readInt(u32, entry[0..4], .big)));
        if (available == .negotiation) return error.InvalidValue;
    }

    const info: VersionInformation = .{ .chosen = chosen, .available = value[4..] };
    if (role == .server and !info.contains(chosen)) return error.InvalidValue;
    return info;
}

/// RFC 9368 §3: the encoder refuses what the peer would have to refuse, and it
/// refuses before anything is written. A client's Chosen Version has to be in
/// its list; a server's need not be (§3, and §10.1's two different meanings).
fn writeVersionInformation(writer: *Writer, info: VersionInformation, role: Role) Error!void {
    if (info.chosen == .negotiation) return error.InvalidValue;
    if (info.available.len % 4 != 0) return error.InvalidValue;
    if (role == .client and !info.contains(info.chosen)) return error.InvalidValue;

    var entry = info.available;
    while (entry.len >= 4) : (entry = entry[4..]) {
        const available: Version = @fromBackingInt(@intCast(mem.readInt(u32, entry[0..4], .big)));
        if (available == .negotiation) return error.InvalidValue;
    }

    try writeVarint(writer, @backingInt(Id.version_information));
    try writeVarint(writer, 4 + info.available.len);
    var chosen: [4]u8 = undefined;
    mem.writeInt(u32, &chosen, @backingInt(info.chosen), .big);
    try writer.put(&chosen);
    try writer.put(info.available);
}

fn requireServer(role: Role) Error!void {
    // §18.2: a client must not include a server-only parameter.
    if (role == .client) return error.NotAllowed;
}

fn readVarint(cursor: *Cursor) Error!u64 {
    return varint.decode(cursor) catch |err| switch (err) {
        error.Truncated => return error.Truncated,
    };
}

fn readInt(value: []const u8) Error!u64 {
    var cursor: Cursor = .init(value);
    const number = try readVarint(&cursor);
    // A parameter carries exactly one integer, so trailing bytes are malformed.
    if (!cursor.atEnd()) return error.InvalidValue;
    return number;
}

/// §4.6: an initial_max_streams value is a stream count, and a count above 2^60
/// names a stream id §16 has no encoding for. 2^60 itself is the last count
/// that fits.
fn readStreamCount(value: []const u8) Error!u64 {
    const count = try readInt(value);
    if (count > max_stream_count) return error.InvalidValue;
    return count;
}

/// A connection ID parameter holds the bytes of a connection ID, so at most 20
/// of them in version 1 (§17.2).
fn readOpaque(value: []const u8) Error![]const u8 {
    if (value.len > 20) return error.InvalidValue;
    return value;
}

fn readToken(value: []const u8) Error![16]u8 {
    if (value.len != 16) return error.InvalidValue;
    var token: [16]u8 = undefined;
    @memcpy(&token, value);
    return token;
}

/// §18.2, Figure 22: 4 + 2 + 16 + 2 bytes of address, a length byte, the
/// connection ID, and its stateless reset token.
fn readPreferredAddress(value: []const u8) Error!PreferredAddress {
    var cursor: Cursor = .init(value);
    const ipv4 = cursor.take(4) orelse return error.Truncated;
    const ipv4_port = cursor.take(2) orelse return error.Truncated;
    const ipv6 = cursor.take(16) orelse return error.Truncated;
    const ipv6_port = cursor.take(2) orelse return error.Truncated;

    const id_len = cursor.next() orelse return error.Truncated;
    // §18.2: a zero-length connection ID here is a TRANSPORT_PARAMETER_ERROR,
    // and so is one over the version 1 limit.
    if (id_len < 1 or id_len > 20) return error.InvalidValue;
    const connection_id = cursor.take(id_len) orelse return error.Truncated;
    const token = cursor.take(16) orelse return error.Truncated;
    if (!cursor.atEnd()) return error.InvalidValue;

    var address: PreferredAddress = undefined;
    @memcpy(&address.ipv4, ipv4);
    @memcpy(&address.ipv6, ipv6);
    @memcpy(&address.reset_token, token);
    address.ipv4_port = mem.readInt(u16, ipv4_port[0..2], .big);
    address.ipv6_port = mem.readInt(u16, ipv6_port[0..2], .big);
    address.connection_id = connection_id;
    return address;
}

fn writePreferredAddress(writer: *Writer, address: PreferredAddress) Error!void {
    if (address.connection_id.len < 1 or address.connection_id.len > 20) {
        return error.InvalidValue;
    }
    // The fixed fields, the length byte, the connection ID, and the token.
    const length = 4 + 2 + 16 + 2 + 1 + address.connection_id.len + 16;
    try writeVarint(writer, @backingInt(Id.preferred_address));
    try writeVarint(writer, length);

    try writer.put(&address.ipv4);
    try writeU16(writer, address.ipv4_port);
    try writer.put(&address.ipv6);
    try writeU16(writer, address.ipv6_port);
    try writer.putByte(@intCast(address.connection_id.len));
    try writer.put(address.connection_id);
    try writer.put(&address.reset_token);
}

/// §17.2: a connection ID is at most 20 bytes, and this decoder refuses a
/// longer one, so a longer one here would be bytes that cannot come back.
fn writeConnectionId(writer: *Writer, id: Id, connection_id: []const u8) Error!void {
    if (connection_id.len > 20) return error.InvalidValue;
    try writeParam(writer, id, connection_id);
}

fn writeParam(writer: *Writer, id: Id, value: []const u8) Error!void {
    try writeVarint(writer, @backingInt(id));
    try writeVarint(writer, value.len);
    try writer.put(value);
}

fn writeInt(writer: *Writer, id: Id, value: u64) Error!void {
    // §16: a transport parameter value is a variable-length integer, so a value
    // above 2^62 - 1 has no encoding on the wire.
    if (value > varint.max) return error.InvalidValue;

    var buf: [8]u8 = undefined;
    var scratch: Writer = .init(&buf);
    try writeVarint(&scratch, value);
    try writeParam(writer, id, scratch.written());
}

/// §4.6: a count above 2^60 would be one the peer must answer with
/// TRANSPORT_PARAMETER_ERROR, so it is refused here instead of sent.
fn writeStreamCount(writer: *Writer, id: Id, value: u64) Error!void {
    if (value > max_stream_count) return error.InvalidValue;
    try writeInt(writer, id, value);
}

fn writeU16(writer: *Writer, value: u16) Error!void {
    var buf: [2]u8 = undefined;
    mem.writeInt(u16, &buf, value, .big);
    try writer.put(&buf);
}

fn writeVarint(writer: *Writer, value: u64) Error!void {
    varint.write(writer, value) catch |err| switch (err) {
        error.NoSpace => return error.NoSpace,
        // Every value written here is a parameter id, a length of a checked
        // parameter, or a value `writeInt` already bounded.
        error.Overflow => unreachable,
    };
}

/// Append one parameter to `writer`.
fn putParam(writer: *Writer, id: u64, value: []const u8) !void {
    try varint.write(writer, id);
    try varint.write(writer, value.len);
    try writer.put(value);
}

/// Append one integer parameter to `writer`.
fn putIntParam(writer: *Writer, id: u64, value: u64) !void {
    var buf: [8]u8 = undefined;
    var scratch: Writer = .init(&buf);
    try varint.write(&scratch, value);
    try putParam(writer, id, scratch.written());
}

test "RFC 9000 §18.2, an empty extension means every default" {
    var params: TransportParameters = TransportParameters.empty;
    try decode(&.{}, .client, &params);
    try expectEqual(@as(?u64, null), params.max_ack_delay);
    try expectEqual(default_max_udp_payload_size, params.maxUdpPayloadSize());
    try expectEqual(default_ack_delay_exponent, params.ackDelayExponent());
    try expectEqual(default_max_ack_delay, params.maxAckDelay());
    try expectEqual(default_active_connection_id_limit, params.activeConnectionIdLimit());
    try expect(params.disable_active_migration == false);
}

test "RFC 9000 §18.2, the whole list round trips" {
    const source: TransportParameters = .{
        .original_destination_connection_id = &.{ 1, 2, 3, 4, 5, 6, 7, 8 },
        .max_idle_timeout = 30_000,
        .stateless_reset_token = @splat(0x33),
        .max_udp_payload_size = 1400,
        .initial_max_data = 1 << 20,
        .initial_max_stream_data_bidi_local = 1000,
        .initial_max_stream_data_bidi_remote = 2000,
        .initial_max_stream_data_uni = 3000,
        .initial_max_streams_bidi = 10,
        .initial_max_streams_uni = 11,
        .ack_delay_exponent = 4,
        .max_ack_delay = 26,
        .disable_active_migration = true,
        .active_connection_id_limit = 4,
        .initial_source_connection_id = &.{ 9, 10 },
        .retry_source_connection_id = &.{ 11, 12, 13 },
        .grease_quic_bit = true,
    };

    var buf: [512]u8 = undefined;
    var writer: Writer = .init(&buf);
    try encode(&writer, source, .server);

    var decoded: TransportParameters = TransportParameters.empty;
    try decode(writer.written(), .client, &decoded);

    try testing.expectEqualSlices(
        u8,
        source.original_destination_connection_id.?,
        decoded.original_destination_connection_id.?,
    );
    try expectEqual(@as(?u64, 30_000), decoded.max_idle_timeout);
    try testing.expectEqualSlices(u8, &source.stateless_reset_token.?, &decoded.stateless_reset_token.?);
    try expectEqual(@as(?u64, 1400), decoded.max_udp_payload_size);
    try expectEqual(@as(?u64, 1 << 20), decoded.initial_max_data);
    try expectEqual(@as(?u64, 1000), decoded.initial_max_stream_data_bidi_local);
    try expectEqual(@as(?u64, 2000), decoded.initial_max_stream_data_bidi_remote);
    try expectEqual(@as(?u64, 3000), decoded.initial_max_stream_data_uni);
    try expectEqual(@as(?u64, 10), decoded.initial_max_streams_bidi);
    try expectEqual(@as(?u64, 11), decoded.initial_max_streams_uni);
    try expectEqual(@as(?u64, 4), decoded.ack_delay_exponent);
    try expectEqual(@as(?u64, 26), decoded.max_ack_delay);
    try expect(decoded.disable_active_migration);
    try expectEqual(@as(?u64, 4), decoded.active_connection_id_limit);
    try testing.expectEqualSlices(u8, &.{ 9, 10 }, decoded.initial_source_connection_id.?);
    try testing.expectEqualSlices(u8, &.{ 11, 12, 13 }, decoded.retry_source_connection_id.?);
    try expect(decoded.grease_quic_bit);
}

test "RFC 9287 §3, grease_quic_bit is empty and a value is refused" {
    // The parameter's presence is the signal, so the encoding is a zero-length
    // value and nothing else is legal.
    const source: TransportParameters = .{
        .grease_quic_bit = true,
        .disable_active_migration = false,
    };
    var buf: [64]u8 = undefined;
    var writer: Writer = .init(&buf);
    try encode(&writer, source, .client);
    try testing.expectEqualSlices(u8, &.{ 0x6a, 0xb2, 0x00 }, writer.written());

    var decoded: TransportParameters = TransportParameters.empty;
    try decode(writer.written(), .server, &decoded);
    try expect(decoded.grease_quic_bit);

    // 0x2ab2 is a two-byte varint, then a one-byte length of 1 and its value.
    const with_value = [_]u8{ 0x6a, 0xb2, 0x01, 0x00 };
    try testing.expectError(error.InvalidValue, decode(&with_value, .server, &decoded));
}

test "RFC 9368 §3, version_information round trips and carries both roles' rules" {
    // A client's list: the versions its first flight is compatible with, in
    // descending preference, with the Chosen Version included (§3). Version 2
    // is preferred; version 1 is the one on the wire (§2.5).
    const available = [_]u8{
        0x6b, 0x33, 0x43, 0xcf,
        0x00, 0x00, 0x00, 0x01,
    };
    const source: TransportParameters = .{
        .version_information = .{ .chosen = .v1, .available = &available },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    var buf: [64]u8 = undefined;
    var writer: Writer = .init(&buf);
    try encode(&writer, source, .client);
    // 0x11, a length of 12, the Chosen Version, then the two entries.
    try testing.expectEqualSlices(u8, &.{
        0x11, 0x0c,
        0x00, 0x00,
        0x00, 0x01,
        0x6b, 0x33,
        0x43, 0xcf,
        0x00, 0x00,
        0x00, 0x01,
    }, writer.written());

    var decoded: TransportParameters = TransportParameters.empty;
    try decode(writer.written(), .server, &decoded);
    const info = decoded.version_information.?;
    try expectEqual(Version.v1, info.chosen);
    try expectEqual(@as(u32, 2), info.count());
    try expectEqual(Version.v2, info.at(0));
    try expectEqual(Version.v1, info.at(1));
    try expect(info.contains(.v2));

    // A server's answer need not contain its own choice, and its list may be
    // empty: it could be removing support for the version it is using (§3).
    const answer: TransportParameters = .{
        .version_information = .{ .chosen = .v2, .available = &.{} },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    var answer_buf: [32]u8 = undefined;
    var answer_writer: Writer = .init(&answer_buf);
    try encode(&answer_writer, answer, .server);
    var answer_decoded: TransportParameters = TransportParameters.empty;
    try decode(answer_writer.written(), .client, &answer_decoded);
    try expectEqual(Version.v2, answer_decoded.version_information.?.chosen);
    try expectEqual(@as(u32, 0), answer_decoded.version_information.?.count());

    // §4: a client that does not list its own Chosen Version is a parsing
    // failure for the server, and the encoder refuses to send one.
    const unlisted: TransportParameters = .{
        .version_information = .{ .chosen = .v1, .available = available[0..4] },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    try testing.expectError(error.InvalidValue, encode(&writer, unlisted, .client));

    var client_buf: [32]u8 = undefined;
    var client_writer: Writer = .init(&client_buf);
    try putParam(&client_writer, 0x11, &.{ 0x00, 0x00, 0x00, 0x01, 0x6b, 0x33, 0x43, 0xcf });
    var params: TransportParameters = TransportParameters.empty;
    try testing.expectError(error.InvalidValue, decode(client_writer.written(), .server, &params));
    // The same bytes are ordinary when a client reads them: a server's list
    // does not have to name its choice.
    try decode(client_writer.written(), .client, &params);
    try expectEqual(Version.v1, params.version_information.?.chosen);

    // §4: zero is not a version, in either field.
    try testing.expectError(
        error.InvalidValue,
        decode(&.{ 0x11, 0x04, 0x00, 0x00, 0x00, 0x00 }, .client, &params),
    );
    try testing.expectError(
        error.InvalidValue,
        decode(&.{ 0x11, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 }, .client, &params),
    );

    // §4: too short, or a length that is not a multiple of four, is a parsing
    // failure.
    try testing.expectError(error.InvalidValue, decode(&.{ 0x11, 0x00 }, .client, &params));
    try testing.expectError(error.InvalidValue, decode(&.{ 0x11, 0x03, 1, 2, 3 }, .client, &params));
    try testing.expectError(
        error.InvalidValue,
        decode(&.{ 0x11, 0x05, 0, 0, 0, 1, 0xaa }, .client, &params),
    );

    // The encoder's own refusals, before it writes anything.
    var refused: [32]u8 = undefined;
    var refused_writer: Writer = .init(&refused);
    const zero: TransportParameters = .{
        .version_information = .{ .chosen = .negotiation, .available = &.{} },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    try testing.expectError(error.InvalidValue, encode(&refused_writer, zero, .server));
    try expectEqual(@as(u32, 0), refused_writer.pos);
    const ragged: TransportParameters = .{
        .version_information = .{ .chosen = .v1, .available = &.{ 1, 2, 3 } },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    try testing.expectError(error.InvalidValue, encode(&refused_writer, ragged, .client));
    const entry_zero: TransportParameters = .{
        .version_information = .{ .chosen = .v1, .available = &.{ 0, 0, 0, 1, 0, 0, 0, 0 } },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    try testing.expectError(error.InvalidValue, encode(&refused_writer, entry_zero, .client));
    try expectEqual(@as(u32, 0), refused_writer.pos);
}

test "RFC 9000 §18.2, preferred_address round trips" {
    const source: TransportParameters = .{
        .preferred_address = .{
            .ipv4 = .{ 127, 0, 0, 1 },
            .ipv4_port = 4433,
            .ipv6 = @splat(0xfe),
            .ipv6_port = 4434,
            .connection_id = &.{ 1, 2, 3 },
            .reset_token = @splat(0x44),
        },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };

    var buf: [128]u8 = undefined;
    var writer: Writer = .init(&buf);
    try encode(&writer, source, .server);

    var decoded: TransportParameters = TransportParameters.empty;
    try decode(writer.written(), .client, &decoded);

    const address = decoded.preferred_address.?;
    try testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &address.ipv4);
    try expectEqual(@as(u16, 4433), address.ipv4_port);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, address.connection_id);
    try expectEqual(@as(u16, 4434), address.ipv6_port);
    try testing.expectEqualSlices(u8, &source.preferred_address.?.reset_token, &address.reset_token);

    // §18.2: a zero-length connection ID in a preferred address is an error.
    var bad_buf: [64]u8 = undefined;
    var bad: Writer = .init(&bad_buf);
    const empty_id: TransportParameters = .{
        .preferred_address = .{
            .ipv4 = @splat(0),
            .ipv4_port = 0,
            .ipv6 = @splat(0),
            .ipv6_port = 0,
            .connection_id = &.{},
            .reset_token = @splat(0),
        },
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    try testing.expectError(error.InvalidValue, encode(&bad, empty_id, .server));
}

test "RFC 9000 §18.2, a duplicated parameter is refused" {
    var buf: [32]u8 = undefined;
    var writer: Writer = .init(&buf);
    try putIntParam(&writer, 0x01, 1000);
    try putIntParam(&writer, 0x01, 2000);

    var params: TransportParameters = TransportParameters.empty;
    try testing.expectError(error.DuplicateParameter, decode(writer.written(), .client, &params));
}

test "RFC 9000 §18.2, a server refuses the server-only parameters" {
    const server_only = [_]u64{ 0x00, 0x02, 0x0d, 0x10 };
    for (server_only) |id| {
        var buf: [64]u8 = undefined;
        var writer: Writer = .init(&buf);
        const token: [16]u8 = @splat(0);
        switch (id) {
            0x02 => try putParam(&writer, id, &token),
            else => try putParam(&writer, id, &.{1}),
        }
        var params: TransportParameters = TransportParameters.empty;
        try testing.expectError(error.NotAllowed, decode(writer.written(), .server, &params));
    }

    // The same bytes are ordinary when a client is the receiver.
    var buf: [64]u8 = undefined;
    var writer: Writer = .init(&buf);
    try putIntParam(&writer, 0x01, 5);
    var params: TransportParameters = TransportParameters.empty;
    try decode(writer.written(), .client, &params);
    try expectEqual(@as(?u64, 5), params.max_idle_timeout);
}

test "RFC 9000 §18.2, a client cannot write a server-only parameter" {
    var buf: [64]u8 = undefined;
    const params: TransportParameters = .{
        .initial_source_connection_id = &.{1},
        .retry_source_connection_id = &.{2},
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    var writer: Writer = .init(&buf);
    try testing.expectError(error.NotAllowed, encode(&writer, params, .client));
}

test "RFC 9000 §18.2, out-of-range values are refused" {
    const cases = [_]struct { id: u64, value: u64 }{
        .{ .id = 0x03, .value = 1199 }, // max_udp_payload_size below 1200
        .{ .id = 0x0a, .value = 21 }, // ack_delay_exponent above 20
        .{ .id = 0x0b, .value = 1 << 14 }, // max_ack_delay at 2^14
        .{ .id = 0x0e, .value = 1 }, // active_connection_id_limit below 2
    };
    for (cases) |case| {
        var buf: [64]u8 = undefined;
        var writer: Writer = .init(&buf);
        try putIntParam(&writer, case.id, case.value);
        var params: TransportParameters = TransportParameters.empty;
        try testing.expectError(error.InvalidValue, decode(writer.written(), .client, &params));
    }

    // A stateless reset token is exactly 16 bytes.
    var short_buf: [64]u8 = undefined;
    var short_writer: Writer = .init(&short_buf);
    try putParam(&short_writer, 0x02, &.{ 0, 0, 0 });
    var params: TransportParameters = TransportParameters.empty;
    try testing.expectError(error.InvalidValue, decode(short_writer.written(), .client, &params));

    // disable_active_migration is a zero-length value.
    var long_buf: [64]u8 = undefined;
    var long_writer: Writer = .init(&long_buf);
    try putParam(&long_writer, 0x0c, &.{1});
    try testing.expectError(error.InvalidValue, decode(long_writer.written(), .client, &params));

    // A connection ID parameter holds at most 20 bytes.
    var cid_buf: [64]u8 = undefined;
    var cid_writer: Writer = .init(&cid_buf);
    try putParam(&cid_writer, 0x0f, &@as([21]u8, @splat(0xaa)));
    try testing.expectError(error.InvalidValue, decode(cid_writer.written(), .client, &params));

    // An integer parameter with trailing bytes is not one integer.
    var trailing_buf: [64]u8 = undefined;
    var trailing_writer: Writer = .init(&trailing_buf);
    try putParam(&trailing_writer, 0x01, &.{ 0x01, 0x02 });
    try testing.expectError(error.InvalidValue, decode(trailing_writer.written(), .client, &params));
}

test "RFC 9000 §4.6, a stream count above 2^60 is refused in both directions" {
    // initial_max_streams_bidi and initial_max_streams_uni, one at a time.
    for ([_]u64{ 0x08, 0x09 }) |id| {
        // One more than the last count whose stream ids fit a variable-length
        // integer; it would permit an id §16 cannot encode.
        var buf: [64]u8 = undefined;
        var writer: Writer = .init(&buf);
        try putIntParam(&writer, id, max_stream_count + 1);
        var params: TransportParameters = TransportParameters.empty;
        try testing.expectError(error.InvalidValue, decode(writer.written(), .client, &params));

        // The boundary itself is legal: 2^60 streams of one kind end at id
        // 2^62 - 1, which is the largest one there is.
        var ok_buf: [64]u8 = undefined;
        var ok: Writer = .init(&ok_buf);
        try putIntParam(&ok, id, max_stream_count);
        try decode(ok.written(), .client, &params);
        try expectEqual(
            max_stream_count,
            params.initial_max_streams_bidi orelse params.initial_max_streams_uni,
        );
    }

    // The encoder does not write what the peer must refuse, and it refuses
    // before anything is written.
    var buf: [64]u8 = undefined;
    var writer: Writer = .init(&buf);
    const too_many: TransportParameters = .{
        .initial_max_streams_bidi = max_stream_count + 1,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    try testing.expectError(error.InvalidValue, encode(&writer, too_many, .client));
    try expectEqual(@as(u32, 0), writer.pos);
}

test "RFC 9000 §18.2, a parameter this version does not define is ignored" {
    var buf: [64]u8 = undefined;
    var writer: Writer = .init(&buf);
    try putParam(&writer, 0x4000, &.{ 1, 2, 3 }); // an unassigned identifier
    try putIntParam(&writer, 0x01, 7);

    var params: TransportParameters = TransportParameters.empty;
    try decode(writer.written(), .client, &params);
    try expectEqual(@as(?u64, 7), params.max_idle_timeout);
    try expectEqual(@as(?u64, null), params.max_datagram_frame_size);

    // A duplicated unknown parameter is still a duplicate.
    var dup_buf: [64]u8 = undefined;
    var dup_writer: Writer = .init(&dup_buf);
    try putParam(&dup_writer, 0x4000, &.{1});
    try putParam(&dup_writer, 0x4000, &.{2});
    try testing.expectError(error.DuplicateParameter, decode(dup_writer.written(), .client, &params));
}

test "RFC 9221 §3, max_datagram_frame_size round trips and defaults to zero" {
    var params: TransportParameters = TransportParameters.empty;
    try decode(&.{}, .client, &params);
    try expectEqual(@as(?u64, null), params.max_datagram_frame_size);
    try expectEqual(default_max_datagram_frame_size, params.maxDatagramFrameSize());

    // Either endpoint may send it, so the server reads a client's value and the
    // client reads a server's with no role check in the way.
    const source: TransportParameters = .{
        .max_datagram_frame_size = 65535,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    var buf: [32]u8 = undefined;
    var writer: Writer = .init(&buf);
    try encode(&writer, source, .client);
    var decoded: TransportParameters = TransportParameters.empty;
    try decode(writer.written(), .server, &decoded);
    try expectEqual(@as(?u64, 65535), decoded.max_datagram_frame_size);
    try expectEqual(@as(u64, 65535), decoded.maxDatagramFrameSize());

    // Zero is a present value, not an absence: the endpoint answered, and the
    // answer is that it accepts no datagram. Re-encoding keeps that.
    const zero: TransportParameters = .{
        .max_datagram_frame_size = 0,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    var zero_buf: [16]u8 = undefined;
    var zero_writer: Writer = .init(&zero_buf);
    try encode(&zero_writer, zero, .server);
    var zero_decoded: TransportParameters = TransportParameters.empty;
    try decode(zero_writer.written(), .client, &zero_decoded);
    try expectEqual(@as(?u64, 0), zero_decoded.max_datagram_frame_size);
    try expectEqual(@as(u64, 0), zero_decoded.maxDatagramFrameSize());
}

// §18 gives each parameter an (identifier, length, value) tuple, and §7.4
// makes a malformed one a TRANSPORT_PARAMETER_ERROR. The length is a varint,
// so it can declare more bytes than any buffer holds; the declaration is
// refused before the value is taken.
test "RFC 9000 §18, a parameter that declares more bytes than are left is refused" {
    // Id 0x01 with a length of 4 and no bytes.
    var params: TransportParameters = TransportParameters.empty;
    try testing.expectError(error.Truncated, decode(&.{ 0x01, 0x04 }, .client, &params));
    try testing.expectError(error.Truncated, decode(&.{0x01}, .client, &params));

    // §16 allows a length in the eight-byte form, so the check cannot assume
    // the declared length fits the cursor's u32 position. This is 2^40 with a
    // single byte behind it: the length is refused before the byte is read.
    const huge = [_]u8{ 0x01, 0xcd, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xaa };
    try testing.expectError(error.Truncated, decode(&huge, .client, &params));

    // The largest length the form carries, with nothing behind it.
    const longest = [_]u8{ 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    try testing.expectError(error.Truncated, decode(&longest, .client, &params));
    try expectEqual(@as(?u64, null), params.max_idle_timeout);
}

test "RFC 9000 §18.2, encode refuses a value the wire has no encoding for" {
    // A parameter value is a variable-length integer (§18.2) and §16 caps the
    // encoding at 2^62 - 1, so a bigger field has no bytes to write. It is a
    // caller bug that returns, not one that panics.
    var buf: [64]u8 = undefined;
    var writer: Writer = .init(&buf);
    const too_big: TransportParameters = .{
        .max_idle_timeout = 1 << 62,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    try testing.expectError(error.InvalidValue, encode(&writer, too_big, .client));
    try expectEqual(@as(u32, 0), writer.pos);

    const largest: TransportParameters = .{
        .initial_max_data = varint.max,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    try encode(&writer, largest, .client);
    var params: TransportParameters = TransportParameters.empty;
    try decode(writer.written(), .client, &params);
    try expectEqual(@as(?u64, varint.max), params.initial_max_data);
}

test "RFC 9000 §17.2, encode refuses a connection ID longer than 20 bytes" {
    // The decoder refuses these bytes, so the encoder must not produce them:
    // an encode the peer reads as a TRANSPORT_PARAMETER_ERROR is never the
    // answer the caller wanted.
    const long = @as([21]u8, @splat(0xaa));
    var buf: [128]u8 = undefined;
    var writer: Writer = .init(&buf);

    const cases = [_]TransportParameters{
        .{ .original_destination_connection_id = &long, .disable_active_migration = false, .grease_quic_bit = false },
        .{ .initial_source_connection_id = &long, .disable_active_migration = false, .grease_quic_bit = false },
        .{ .retry_source_connection_id = &long, .disable_active_migration = false, .grease_quic_bit = false },
    };
    for (cases) |params| {
        try testing.expectError(error.InvalidValue, encode(&writer, params, .server));
        try expectEqual(@as(u32, 0), writer.pos);
    }

    // Twenty bytes is the limit and still writes.
    const limit = @as([20]u8, @splat(0xbb));
    try encode(&writer, .{
        .initial_source_connection_id = &limit,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    }, .client);
    var params: TransportParameters = TransportParameters.empty;
    try decode(writer.written(), .client, &params);
    try testing.expectEqualSlices(u8, &limit, params.initial_source_connection_id.?);
}

test "more distinct parameters than the decoder tracks is refused" {
    var buf: [1024]u8 = undefined;
    var writer: Writer = .init(&buf);
    var i: u64 = 0;
    while (i < 65) : (i += 1) try putParam(&writer, 0x4000 + i, &.{});

    var params: TransportParameters = TransportParameters.empty;
    try testing.expectError(error.TooManyParameters, decode(writer.written(), .client, &params));
}

test "fuzz the transport parameter decoder" {
    try testing.fuzz({}, struct {
        fn run(_: void, smith: *testing.Smith) anyerror!void {
            var buf: [256]u8 = undefined;
            const input = buf[0..smith.slice(&buf)];
            const role: Role = if (smith.value(bool)) .client else .server;

            var params: TransportParameters = TransportParameters.empty;
            decode(input, role, &params) catch |err| {
                try expect(switch (err) {
                    error.Truncated,
                    error.DuplicateParameter,
                    error.InvalidValue,
                    error.NotAllowed,
                    error.TooManyParameters,
                    => true,
                    else => false,
                });
                return;
            };

            // Whatever parsed re-encodes and parses back to the same values.
            // The encode is as a server: a client reading a server's
            // parameters would answer with its own, not echo them back.
            var out: [512]u8 = undefined;
            var writer: Writer = .init(&out);
            try encode(&writer, params, .server);
            var again: TransportParameters = TransportParameters.empty;
            try decode(writer.written(), role, &again);
            try expectEqual(params.max_idle_timeout, again.max_idle_timeout);
            try expectEqual(params.max_datagram_frame_size, again.max_datagram_frame_size);
            try expectEqual(params.disable_active_migration, again.disable_active_migration);
        }
    }.run, .{ .corpus = &.{ "", "\x01\x01\x05", "\x00\x01\x00", "\x20\x01\x00" } });
}
