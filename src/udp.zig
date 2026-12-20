//! Pure-bytes UDP offload helpers: Linux `UDP_SEGMENT` / `UDP_GRO` /
//! `IP_PKTINFO` control-message codecs and GRO datagram splitting.
//!
//! Nothing here opens a socket or allocates. Callers own the control and
//! payload buffers (whether driven by `io_uring`, `sendmsg`/`recvmmsg`, or
//! `std.Io`) and call into this module to encode outgoing cmsgs, parse
//! incoming cmsgs, and iterate coalesced GRO datagrams.

const std = @import("std");
const assert = std.debug.assert;
const mem = std.mem;
const testing = std.testing;
const builtin = @import("builtin");

/// Yields each datagram inside a received UDP payload buffer, splitting on
/// `gro_segment_size` when Linux `UDP_GRO` coalesced multiple datagrams into
/// one receive buffer.
pub const SegmentIterator = struct {
    payload: []u8,
    segment_size: usize,
    offset: usize,

    pub fn next(self: *SegmentIterator) ?[]u8 {
        if (self.offset >= self.payload.len) return null;
        if (self.segment_size == 0 or self.segment_size >= self.payload.len) {
            self.offset = self.payload.len;
            return self.payload;
        }
        const end = @min(self.offset + self.segment_size, self.payload.len);
        const slice = self.payload[self.offset..end];
        self.offset = end;
        return slice;
    }
};

/// Iterate the datagrams in `payload`. When `gro_segment_size` is zero or at
/// least `payload.len`, yields `payload` once (unless empty).
pub fn segments(payload: []u8, gro_segment_size: u16) SegmentIterator {
    return .{
        .payload = payload,
        .segment_size = gro_segment_size,
        .offset = 0,
    };
}

/// Linux `cmsghdr` alignment in bytes.
pub const cmsg_align: usize = std.os.linux.cmsg_align;

/// Round `len` up to `cmsg_align` (Linux `CMSG_ALIGN`).
pub fn cmsgAlign(len: usize) usize {
    return mem.alignForward(usize, len, cmsg_align);
}

/// Total control-buffer bytes occupied by one cmsg carrying `data_len` payload
/// bytes, including trailing alignment padding (Linux `CMSG_SPACE`).
pub fn cmsgSpace(data_len: usize) usize {
    return cmsgAlign(cmsgAlign(@sizeOf(std.os.linux.cmsghdr)) + data_len);
}

/// Control-buffer bytes for one `UDP_SEGMENT` cmsg.
pub const segment_cmsg_space: usize = cmsgSpace(@sizeOf(u16));

/// Control-buffer bytes for one `IP_PKTINFO` cmsg.
pub const pktinfo_cmsg_space: usize = cmsgSpace(@sizeOf(std.os.linux.in_pktinfo));

/// Control-buffer bytes for one `IPV6_PKTINFO` cmsg.
pub const pktinfo6_cmsg_space: usize = cmsgSpace(@sizeOf(std.os.linux.in6_pktinfo));

/// Control-buffer bytes for `UDP_SEGMENT` plus either `IP_PKTINFO` or
/// `IPV6_PKTINFO` in one `msghdr`.
pub const tx_cmsg_space: usize = segment_cmsg_space + @max(pktinfo_cmsg_space, pktinfo6_cmsg_space);

/// Append one Linux cmsg at `offset` (rounded up to `cmsg_align`) in `ctrl`,
/// zeroing alignment padding, and return the padded end offset (`CMSG_SPACE`
/// advance). Suitable both for `msg_controllen` and for chaining a second cmsg.
pub fn putCmsg(
    ctrl: []u8,
    offset: usize,
    level: i32,
    kind: u32,
    data: []const u8,
) usize {
    const linux = std.os.linux;
    const start = cmsgAlign(offset);
    const hdr_len = cmsgAlign(@sizeOf(linux.cmsghdr));
    const data_start = start + hdr_len;
    const data_end = data_start + data.len;
    const padded_end = cmsgAlign(data_end);
    assert(padded_end <= ctrl.len);

    @memset(ctrl[offset..padded_end], 0);
    const hdr: linux.cmsghdr = .{
        .len = hdr_len + data.len,
        .level = level,
        .type = @intCast(kind),
    };
    @memcpy(ctrl[start..][0..@sizeOf(linux.cmsghdr)], mem.asBytes(&hdr));
    @memcpy(ctrl[data_start..data_end], data);
    return padded_end;
}

/// Append a Linux `UDP_SEGMENT` (GSO) cmsg for `segment_size` bytes at `offset`.
pub fn putSegment(ctrl: []u8, offset: usize, segment_size: u16) usize {
    assert(segment_size > 0);
    const linux = std.os.linux;
    return putCmsg(
        ctrl,
        offset,
        linux.IPPROTO.UDP,
        linux.UDP.SEGMENT,
        mem.asBytes(&segment_size),
    );
}

/// Append a Linux `IP_PKTINFO` cmsg at `offset`.
pub fn putPktInfo(ctrl: []u8, offset: usize, info: std.os.linux.in_pktinfo) usize {
    const linux = std.os.linux;
    return putCmsg(
        ctrl,
        offset,
        linux.IPPROTO.IP,
        linux.IP.PKTINFO,
        mem.asBytes(&info),
    );
}

/// Append a Linux `IPV6_PKTINFO` cmsg at `offset`.
pub fn putPktInfo6(ctrl: []u8, offset: usize, info: std.os.linux.in6_pktinfo) usize {
    const linux = std.os.linux;
    return putCmsg(
        ctrl,
        offset,
        linux.IPPROTO.IPV6,
        linux.IPV6.PKTINFO,
        mem.asBytes(&info),
    );
}

/// The ancillary data a Linux UDP receive carries for QUIC endpoints.
pub const CmsgInfo = struct {
    /// `UDP_GRO`: the size of each coalesced datagram (the last may be
    /// shorter); 0 when the payload is a single datagram.
    gro_segment_size: u16,
    /// `IP_PKTINFO`: the IPv4 packet's arrival interface and destination address.
    pktinfo: ?std.os.linux.in_pktinfo,
    /// `IPV6_PKTINFO`: the IPv6 packet's arrival interface and destination address.
    pktinfo6: ?std.os.linux.in6_pktinfo,

    pub const empty: CmsgInfo = .{
        .gro_segment_size = 0,
        .pktinfo = null,
        .pktinfo6 = null,
    };
};

/// Walk a Linux received control buffer for `UDP_GRO`, `IP_PKTINFO`, and
/// `IPV6_PKTINFO`. Every length is checked in `usize` against `control.len`: a
/// truncated or malformed header stops the walk without reading past `control`.
pub fn parseCmsgs(control: []const u8) CmsgInfo {
    const linux = std.os.linux;
    const hdr_size = @sizeOf(linux.cmsghdr);
    const data_offset = cmsgAlign(hdr_size);
    var info: CmsgInfo = .empty;
    var offset: usize = 0;

    while (offset + hdr_size <= control.len) {
        const hdr = mem.bytesToValue(linux.cmsghdr, control[offset..][0..hdr_size]);
        const len: usize = hdr.len;
        if (len < hdr_size or len > control.len - offset) break;
        if (len >= data_offset) {
            const data = control[offset + data_offset .. offset + len];
            if (hdr.level == linux.IPPROTO.UDP and hdr.type == linux.UDP.GRO) {
                // Linux writes a `c_int`; its low 16 bits hold the segment size.
                if (data.len >= @sizeOf(u16)) {
                    info.gro_segment_size = mem.readInt(u16, data[0..2], .native);
                }
            } else if (hdr.level == linux.IPPROTO.IP and hdr.type == linux.IP.PKTINFO) {
                if (data.len >= @sizeOf(linux.in_pktinfo)) {
                    const raw = data[0..@sizeOf(linux.in_pktinfo)];
                    info.pktinfo = mem.bytesToValue(linux.in_pktinfo, raw);
                }
            } else if (hdr.level == linux.IPPROTO.IPV6 and hdr.type == linux.IPV6.PKTINFO) {
                if (data.len >= @sizeOf(linux.in6_pktinfo)) {
                    const raw = data[0..@sizeOf(linux.in6_pktinfo)];
                    info.pktinfo6 = mem.bytesToValue(linux.in6_pktinfo, raw);
                }
            }
        }
        const step = cmsgAlign(len);
        if (step == 0 or step > control.len - offset) break;
        offset += step;
    }
    return info;
}

test "udp.segments splits coalesced GRO buffers and handles single/empty payloads" {
    var empty: [0]u8 = .{};
    var it_empty = segments(&empty, 1200);
    try testing.expect(it_empty.next() == null);

    var single = "hello".*;
    var it_zero = segments(&single, 0);
    try testing.expectEqualStrings("hello", it_zero.next().?);
    try testing.expect(it_zero.next() == null);

    var it_wide = segments(&single, 1200);
    try testing.expectEqualStrings("hello", it_wide.next().?);
    try testing.expect(it_wide.next() == null);

    var coalesced = "aaabbbcc".*;
    var it = segments(&coalesced, 3);
    try testing.expectEqualStrings("aaa", it.next().?);
    try testing.expectEqualStrings("bbb", it.next().?);
    try testing.expectEqualStrings("cc", it.next().?);
    try testing.expect(it.next() == null);
}

test "udp cmsg encode and parse round-trip UDP_SEGMENT, UDP_GRO, and IP_PKTINFO" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;

    // Encode UDP_SEGMENT + IP_PKTINFO into tx_cmsg_space.
    var tx_ctrl: [tx_cmsg_space]u8 align(cmsg_align) = undefined;
    var used = putSegment(&tx_ctrl, 0, 1452);
    try testing.expectEqual(segment_cmsg_space, used);
    const pktinfo: linux.in_pktinfo = .{
        .ifindex = 7,
        .spec_dst = 0x0100007f,
        .addr = 0x0200007f,
    };
    used = putPktInfo(&tx_ctrl, used, pktinfo);
    try testing.expectEqual(segment_cmsg_space + pktinfo_cmsg_space, used);

    // Parse back IP_PKTINFO (UDP_SEGMENT is TX-only and ignored on RX).
    const parsed_tx = parseCmsgs(tx_ctrl[0..used]);
    try testing.expectEqual(@as(u16, 0), parsed_tx.gro_segment_size);
    try testing.expectEqual(pktinfo, parsed_tx.pktinfo.?);
    try testing.expect(parsed_tx.pktinfo6 == null);

    // Encode UDP_SEGMENT + IPV6_PKTINFO into tx_cmsg_space and parse back.
    const pktinfo6: linux.in6_pktinfo = .{
        .addr = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .ifindex = 3,
    };
    var used6 = putSegment(&tx_ctrl, 0, 1452);
    used6 = putPktInfo6(&tx_ctrl, used6, pktinfo6);
    try testing.expectEqual(tx_cmsg_space, used6);
    const parsed6 = parseCmsgs(tx_ctrl[0..used6]);
    try testing.expectEqual(pktinfo6, parsed6.pktinfo6.?);
    try testing.expect(parsed6.pktinfo == null);

    // Encode a synthetic RX control buffer carrying UDP_GRO + IP_PKTINFO.
    var rx_ctrl: [64]u8 align(cmsg_align) = undefined;
    const gro_val: c_int = 8952;
    var rx_used = putCmsg(
        &rx_ctrl,
        0,
        linux.IPPROTO.UDP,
        linux.UDP.GRO,
        mem.asBytes(&gro_val),
    );
    rx_used = putPktInfo(&rx_ctrl, rx_used, pktinfo);
    const parsed_rx = parseCmsgs(rx_ctrl[0..rx_used]);
    try testing.expectEqual(@as(u16, 8952), parsed_rx.gro_segment_size);
    try testing.expectEqual(pktinfo, parsed_rx.pktinfo.?);
}

test "udp.parseCmsgs stops cleanly on truncated and malformed headers" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;

    try testing.expectEqual(CmsgInfo.empty, parseCmsgs(&.{}));
    try testing.expectEqual(CmsgInfo.empty, parseCmsgs(&.{ 1, 2, 3 }));

    // Zero-length header must not loop forever.
    var zero_hdr: [@sizeOf(linux.cmsghdr)]u8 align(cmsg_align) = @splat(0);
    try testing.expectEqual(CmsgInfo.empty, parseCmsgs(&zero_hdr));

    // Length past end of buffer must stop safely.
    var bad_hdr: [@sizeOf(linux.cmsghdr) + 8]u8 align(cmsg_align) = @splat(0);
    const hdr: *linux.cmsghdr = @ptrCast(&bad_hdr);
    hdr.* = .{
        .len = bad_hdr.len + 16,
        .level = linux.IPPROTO.UDP,
        .type = linux.UDP.GRO,
    };
    try testing.expectEqual(CmsgInfo.empty, parseCmsgs(&bad_hdr));
}
