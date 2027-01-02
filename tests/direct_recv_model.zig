//! Deterministic differential tests for optional direct receive delivery.
//!
//! A byte-stream model, an ordinary buffered receiver, and a receiver with a
//! `DirectRecvHook` see the same authenticated application packets. The direct
//! callback consumes a deterministic prefix and the test drains the buffered
//! suffix after every packet. Fixed seeds and coverage counters make a failure
//! reproducible and make a generator regression visible.

const std = @import("std");
const print = std.debug.print;
const mem = std.mem;
const testing = std.testing;

const quic = @import("quic");
const Conn = quic.Conn;
const Driver = quic.Driver;
const frame = quic.frame;
const handshake = quic.handshake;
const protection = quic.protection;
const ReceiveStream = quic.ReceiveStream;
const Recovery = quic.Recovery;
const StreamTable = quic.StreamTable;
const TransportParameters = quic.TransportParameters;
const Writer = quic.Writer;

const test_stream_id: u64 = 0;
const max_stream_bytes = 64;
const ring_capacity = 128;
const packet_capacity = 512;
const property_cases = 64;
const property_base_seed: u64 = 0x6d6f64656c726376;

const original_cid = [_]u8{ 0xd0, 0x69, 0x72, 0x65, 0x63, 0x74, 0x2d, 0x31 };
const client_cid = [_]u8{ 0xc1, 0x32 };
const server_cid = [_]u8{ 0x5e, 0x33 };

const LossTables = struct {
    shared: Recovery = .init,
    spaces: [3]Recovery.Space = undefined,
    sent: [3][16]Recovery.SentPacket = undefined,
    sent_streams: [16]Conn.SentStreams = @splat(Conn.SentStreams.empty),

    fn value(self: *LossTables) Conn.Loss {
        return .{
            .shared = &self.shared,
            .spaces = &self.spaces,
            .sent_initial = &self.sent[0],
            .sent_handshake = &self.sent[1],
            .sent_app = &self.sent[2],
            .sent_streams = &self.sent_streams,
        };
    }
};

fn encodeIdentity(
    buffer: []u8,
    sender: TransportParameters.Role,
    source: []const u8,
    original: ?[]const u8,
) []const u8 {
    const parameters: TransportParameters = .{
        .original_destination_connection_id = original,
        .initial_source_connection_id = source,
        .initial_max_data = ring_capacity,
        .initial_max_streams_bidi = 1,
        .disable_active_migration = false,
        .grease_quic_bit = false,
    };
    var writer: Writer = .init(buffer);
    TransportParameters.encode(&writer, parameters, sender) catch unreachable;
    return writer.written();
}

const Endpoint = struct {
    loss: LossTables = .{},
    stub: handshake.Stub = undefined,
    conn: Conn = undefined,
    send_buffers: [1][ring_capacity]u8 = undefined,
    recv_buffers: [1][ring_capacity]u8 = undefined,
    slots: [1]StreamTable.Slot = undefined,
    streams: [1]Conn.Stream = undefined,
    own_parameter_bytes: [64]u8 = undefined,
    peer_parameter_bytes: [64]u8 = undefined,
    client_secret: [protection.secret_length]u8 = @splat(0x41),
    server_secret: [protection.secret_length]u8 = @splat(0x52),
    acked: [16]Recovery.SentPacket = undefined,
    lost: [16]Recovery.SentPacket = undefined,
    report: Recovery.Events = undefined,
    plaintext: [packet_capacity]u8 = undefined,
    frames: [8]frame.Frame = undefined,
    stream_events: [4]Conn.StreamEvent = undefined,

    fn prepare(self: *Endpoint, role: Conn.Role, hook: ?Conn.DirectRecvHook) Conn.Config {
        self.report = .init(&self.acked, &self.lost);
        self.loss.shared = .init;
        for (0..3) |index| self.loss.spaces[index] = self.loss.shared.space(&self.loss.sent[index]);
        @memset(&self.recv_buffers[0], 0xa5);
        self.streams[0] = Conn.Stream.init(&self.send_buffers[0], &self.recv_buffers[0], ring_capacity);
        const client = role == .client;
        const own_id = if (client) &client_cid else &server_cid;
        const peer_id = if (client) &server_cid else &client_cid;
        const own_role: TransportParameters.Role = if (client) .client else .server;
        const peer_role: TransportParameters.Role = if (client) .server else .client;
        const own = encodeIdentity(
            &self.own_parameter_bytes,
            own_role,
            own_id,
            if (client) null else &original_cid,
        );
        const peer = encodeIdentity(
            &self.peer_parameter_bytes,
            peer_role,
            peer_id,
            if (client) &original_cid else null,
        );
        self.stub = .{
            .app_secrets = .{ .client = &self.client_secret, .server = &self.server_secret },
            .peer_parameters = peer,
            .confirmed = true,
        };
        return .{
            .role = role,
            .loss = self.loss.value(),
            .original_destination_connection_id = &original_cid,
            .destination_connection_id = peer_id,
            .source_connection_id = own_id,
            .tls = self.stub.driver(),
            .transport_parameters = own,
            .stream_slots = &self.slots,
            .streams = &self.streams,
            .receive_limit = ring_capacity,
            .max_streams_bidi = 1,
            .direct_recv = hook,
        };
    }

    fn init(self: *Endpoint, role: Conn.Role, hook: ?Conn.DirectRecvHook) !void {
        self.conn = .init(self.prepare(role, hook));
        try self.conn.installSpaces();
    }

    fn deinit(self: *Endpoint) void {
        self.conn.deinit();
        self.* = undefined;
    }

    fn feed(self: *Endpoint, wire: []u8, now: Conn.Duration) !Conn.Opened {
        return self.conn.feed(
            wire,
            &self.plaintext,
            &self.frames,
            &self.stream_events,
            &self.report,
            now,
        );
    }

    fn recv(self: *Endpoint) *ReceiveStream {
        return &self.conn.stream(test_stream_id).?.recv;
    }
};

const DriverFixture = struct {
    endpoint: Endpoint = .{},
    driver: Driver = undefined,
    driver_slots: [1]Driver.Slot = @splat(Driver.Slot.empty),
    records: [16]Driver.Record = @splat(Driver.Record.empty),
    scratch_bytes: [1400]u8 = undefined,
    offers: [1]Conn.Offer = undefined,
    written: [4]Conn.Written = undefined,
    control: [8]frame.Frame = undefined,

    fn init(self: *DriverFixture, hook: ?Conn.DirectRecvHook) !void {
        const config = self.endpoint.prepare(.server, hook);
        const client_address: Driver.Address = .ip4(.{ 127, 0, 0, 1 }, 40001);
        self.driver.init(.{
            .peer = client_address,
            .conn = &self.endpoint.conn,
            .storage = .{
                .streams = &self.endpoint.streams,
                .stream_slots = &self.endpoint.slots,
                .slots = &self.driver_slots,
                .records = &self.records,
                .max_datagram = packet_capacity,
            },
            .loss = self.endpoint.loss.value(),
            .idle_timeout_ms = 5_000,
            .max_ack_delay_ms = TransportParameters.default_max_ack_delay,
            .pool = null,
            .peer_streams = .{ .bidi = 1, .uni = 0 },
            .direct_recv = hook,
        });
        var sc = self.scratch();
        self.driver.begin(config, 0, &sc, null);
        try self.driver.conn.installSpaces();
    }

    fn deinit(self: *DriverFixture) void {
        self.driver.deinit();
        self.* = undefined;
    }

    fn scratch(self: *DriverFixture) Driver.Scratch {
        return .{
            .scratch = &self.scratch_bytes,
            .plaintext = &self.endpoint.plaintext,
            .frames = &self.endpoint.frames,
            .stream_events = &self.endpoint.stream_events,
            .offers = &self.offers,
            .written = &self.written,
            .control = &self.control,
            .events = &self.endpoint.report,
        };
    }

    fn feed(self: *DriverFixture, wire: []u8) void {
        var sc = self.scratch();
        self.driver.feed(0, null, wire, &sc);
    }
};

const ConsumeMode = enum { zero, partial, full, mixed };

const Callback = struct {
    source: []const u8,
    mode: ConsumeMode,
    prng: std.Random.DefaultPrng,
    output: [max_stream_bytes]u8 = undefined,
    len: u32 = 0,
    calls: u32 = 0,
    zero: u32 = 0,
    partial: u32 = 0,
    full: u32 = 0,
    active: bool = false,
    reentered: bool = false,
    valid: bool = true,
    reset_code: ?u64 = null,
    reset_requested: ?u64 = null,

    fn init(source: []const u8, mode: ConsumeMode, seed: u64) Callback {
        return .{ .source = source, .mode = mode, .prng = .init(seed) };
    }

    fn hook(self: *Callback) Conn.DirectRecvHook {
        return .{ .ctx = self, .on_data = onData };
    }

    fn onData(ctx: ?*anyopaque, id: u64, data: []const u8) usize {
        const self: *Callback = @ptrCast(@alignCast(ctx.?));
        if (self.active) {
            self.reentered = true;
            return 0;
        }
        self.active = true;
        defer self.active = false;
        self.calls += 1;
        const offset: usize = @intCast(self.len);
        if (id != test_stream_id or offset > self.source.len or data.len > self.source.len - offset) {
            self.valid = false;
            return 0;
        }
        if (!mem.eql(u8, data, self.source[offset..][0..data.len])) {
            self.valid = false;
            return 0;
        }
        const count = self.consumeCount(data.len);
        self.noteCount(count, data.len);
        @memcpy(self.output[offset..][0..count], data[0..count]);
        self.len += @intCast(count);
        self.noteResetRequest();
        return count;
    }

    fn consumeCount(self: *Callback, available: usize) usize {
        return switch (self.mode) {
            .zero => 0,
            .partial => available / 2,
            .full => available,
            .mixed => self.prng.random().uintLessThan(usize, available + 1),
        };
    }

    fn noteCount(self: *Callback, count: usize, available: usize) void {
        if (count == 0) {
            self.zero += 1;
        } else if (count == available) {
            self.full += 1;
        } else {
            self.partial += 1;
        }
    }

    fn noteResetRequest(self: *Callback) void {
        const code = self.reset_code orelse return;
        self.reset_requested = code;
    }
};

const PacketClass = enum { empty, reordered, duplicate, prefix, overlap, resumed, fin };

const Packet = struct {
    offset: u32,
    len: u32,
    fin: bool,
    class: PacketClass,
};

const Schedule = struct {
    source: [max_stream_bytes]u8,
    len: u32,
    mode: ConsumeMode,
    packets: [13]Packet = undefined,
    count: u32 = 0,
    expected_callbacks: u32 = 0,
    reset_packet: ?u32 = null,

    fn init(seed: u64) Schedule {
        var prng: std.Random.DefaultPrng = .init(seed);
        const random = prng.random();
        var source: [max_stream_bytes]u8 = undefined;
        random.bytes(&source);
        const len = 48 + random.uintLessThan(u32, max_stream_bytes - 47);
        const mode: ConsumeMode = switch (seed % 4) {
            0 => .zero,
            1 => .partial,
            2 => .full,
            else => .mixed,
        };
        var schedule: Schedule = .{ .source = source, .len = len, .mode = mode };
        schedule.generate(&prng);
        return schedule;
    }

    fn generate(self: *Schedule, prng: *std.Random.DefaultPrng) void {
        const random = prng.random();
        const first = self.len / 7;
        const second = 2 * self.len / 7;
        const third = 3 * self.len / 7;
        const fourth = 4 * self.len / 7;
        const fifth = 5 * self.len / 7;
        const sixth = 6 * self.len / 7;
        const second_early = random.boolean();
        const fin_on_data = random.boolean();
        const empty_offset = fourth + random.uintLessThan(u32, self.len - fourth + 1);
        const empty_position = random.uintLessThan(u32, 3);
        var eligible: [3]u32 = undefined;
        var eligible_count: u32 = 0;

        if (empty_position == 0) self.add(empty_offset, 0, false, .empty);
        self.addDirect(&eligible, &eligible_count, 0, first, .prefix);
        if (empty_position == 1) self.add(empty_offset, 0, false, .empty);
        if (second_early) {
            self.addDirect(&eligible, &eligible_count, first, second - first, .prefix);
        }
        self.addTailPermutation(random, first, second, third, fourth, fifth, sixth, second_early);
        if (empty_position == 2) self.add(empty_offset, 0, false, .empty);

        const overlap_start = random.uintLessThan(u32, second);
        const overlap_end = third + random.uintLessThan(u32, sixth - third + 1);
        self.add(overlap_start, overlap_end - overlap_start, false, .overlap);
        const overlap_duplicate = random.uintLessThan(u32, 3);
        if (overlap_duplicate == 0) self.add(overlap_start, overlap_end - overlap_start, false, .duplicate);
        self.add(empty_offset, 0, false, .empty);
        if (overlap_duplicate == 1) self.add(overlap_start, overlap_end - overlap_start, false, .duplicate);
        if (fin_on_data) {
            self.add(sixth, self.len - sixth, true, .resumed);
        } else {
            self.addDirect(&eligible, &eligible_count, sixth, self.len - sixth, .resumed);
        }
        if (overlap_duplicate == 2) self.add(overlap_start, overlap_end - overlap_start, false, .duplicate);
        if (fin_on_data) {
            self.add(sixth, self.len - sixth, true, .duplicate);
        } else {
            self.add(self.len, 0, true, .fin);
            self.add(self.len, 0, true, .duplicate);
        }
        self.expected_callbacks = eligible_count;
        if (random.boolean()) self.reset_packet = eligible[random.uintLessThan(u32, eligible_count)];
    }

    fn addTailPermutation(
        self: *Schedule,
        random: std.Random,
        first: u32,
        second: u32,
        third: u32,
        fourth: u32,
        fifth: u32,
        sixth: u32,
        second_early: bool,
    ) void {
        const offsets = [_]u32{ third, fourth, fifth };
        const lengths = [_]u32{ fourth - third, fifth - fourth, sixth - fifth };
        var order = [_]usize{ 0, 1, 2 };
        for (0..3) |index| {
            const other = index + random.uintLessThan(usize, 3 - index);
            mem.swap(usize, &order[index], &order[other]);
        }
        const duplicate_position = 1 + random.uintLessThan(usize, 3);
        const original = duplicate_position - 1 - random.uintLessThan(usize, duplicate_position);
        const duplicate_tail = order[original];
        for (order, 0..) |tail, position| {
            self.add(offsets[tail], lengths[tail], false, .reordered);
            if (position == 0 and !second_early) self.add(first, second - first, false, .prefix);
            if (position + 1 == duplicate_position) {
                self.add(offsets[duplicate_tail], lengths[duplicate_tail], false, .duplicate);
            }
        }
    }

    fn addDirect(
        self: *Schedule,
        eligible: *[3]u32,
        eligible_count: *u32,
        offset: u32,
        len: u32,
        class: PacketClass,
    ) void {
        eligible[eligible_count.*] = self.count;
        eligible_count.* += 1;
        self.add(offset, len, false, class);
    }

    fn add(self: *Schedule, offset: u32, len: u32, fin: bool, class: PacketClass) void {
        std.debug.assert(self.count < self.packets.len);
        self.packets[self.count] = .{ .offset = offset, .len = len, .fin = fin, .class = class };
        self.count += 1;
    }

    fn toFrame(self: *const Schedule, packet: Packet) frame.Frame {
        return .{ .stream = .{
            .id = test_stream_id,
            .offset = packet.offset,
            .data = self.source[packet.offset..][0..packet.len],
            .fin = packet.fin,
            .length_present = true,
        } };
    }
};

const Model = struct {
    received: [max_stream_bytes]bool = @splat(false),
    highest: u64 = 0,
    read_offset: u64 = 0,
    final_size: ?u64 = null,
    stop_code: ?u64 = null,

    fn apply(self: *Model, packet: Packet) void {
        const end = packet.offset + packet.len;
        // RFC 9000 §4.5: FIN also declares a size when it carries no data.
        if (packet.len > 0 or packet.fin) self.highest = @max(self.highest, end);
        for (packet.offset..end) |index| self.received[index] = true;
        if (packet.fin) self.final_size = end;
    }

    fn drain(self: *Model, source_len: u32) void {
        while (self.read_offset < source_len and self.received[self.read_offset]) self.read_offset += 1;
    }

    fn state(self: *const Model) ReceiveStream.State {
        const size = self.final_size orelse return .recv;
        return if (self.read_offset == size) .data_read else .size_known;
    }
};

const Coverage = struct {
    cases: u32 = 0,
    packets: u32 = 0,
    expected_packets: u32 = 0,
    callbacks: u32 = 0,
    expected_callbacks: u32 = 0,
    empty: u32 = 0,
    reordered: u32 = 0,
    duplicate: u32 = 0,
    prefix: u32 = 0,
    overlap: u32 = 0,
    resumed: u32 = 0,
    fin: u32 = 0,
    zero: u32 = 0,
    partial: u32 = 0,
    full: u32 = 0,
    buffered_suffix: u32 = 0,
    direct_only: u32 = 0,
    reset_flags: u32 = 0,
    reset_prefix: u32 = 0,
    reset_resumed: u32 = 0,

    fn note(self: *Coverage, class: PacketClass) void {
        switch (class) {
            .empty => self.empty += 1,
            .reordered => self.reordered += 1,
            .duplicate => self.duplicate += 1,
            .prefix => self.prefix += 1,
            .overlap => self.overlap += 1,
            .resumed => self.resumed += 1,
            .fin => {},
        }
    }

    fn merge(self: *Coverage, callback: *const Callback) void {
        self.callbacks += callback.calls;
        self.zero += callback.zero;
        self.partial += callback.partial;
        self.full += callback.full;
        self.cases += 1;
    }

    fn check(self: *const Coverage) !void {
        try testing.expectEqual(@as(u32, property_cases), self.cases);
        try testing.expectEqual(self.expected_packets, self.packets);
        try testing.expectEqual(self.expected_callbacks, self.callbacks);
        try testing.expectEqual(@as(u32, 2 * property_cases), self.empty);
        try testing.expectEqual(@as(u32, 3 * property_cases), self.reordered);
        try testing.expectEqual(@as(u32, 3 * property_cases), self.duplicate);
        try testing.expectEqual(@as(u32, 2 * property_cases), self.prefix);
        try testing.expectEqual(@as(u32, property_cases), self.overlap);
        try testing.expectEqual(@as(u32, property_cases), self.resumed);
        try testing.expectEqual(@as(u32, 2 * property_cases), self.fin);
        try testing.expect(self.zero >= property_cases / 4);
        try testing.expect(self.partial >= property_cases / 4);
        try testing.expect(self.full >= property_cases / 4);
        try testing.expect(self.buffered_suffix >= property_cases / 4);
        try testing.expect(self.direct_only >= property_cases / 4);
        try testing.expect(self.reset_flags > 0);
        try testing.expect(self.reset_prefix > 0);
        try testing.expect(self.reset_resumed > 0);
    }

    fn report(self: *const Coverage) void {
        print("direct-recv model seed=0x{x} cases={d} packets={d} callbacks={d}\n", .{
            property_base_seed, self.cases, self.packets, self.callbacks,
        });
        print("direct-recv schedules empty={d} reordered={d} duplicate={d} overlap={d} fin={d}\n", .{
            self.empty, self.reordered, self.duplicate, self.overlap, self.fin,
        });
        print("direct-recv schedule frames prefix={d} resumed={d}\n", .{ self.prefix, self.resumed });
        print("direct-recv callbacks zero={d} partial={d} full={d} buffered_suffix={d} direct_only={d}\n", .{
            self.zero, self.partial, self.full, self.buffered_suffix, self.direct_only,
        });
        print("direct-recv reset timing flags={d} prefix={d} resumed={d}\n", .{
            self.reset_flags, self.reset_prefix, self.reset_resumed,
        });
    }
};

const Delivery = struct {
    ordinary: Conn.Opened,
    direct: Conn.Opened,
};

fn deliver(
    sender: *Endpoint,
    ordinary: *Endpoint,
    direct: *Endpoint,
    values: []const frame.Frame,
    now: Conn.Duration,
) !Delivery {
    var payload: [packet_capacity]u8 = undefined;
    var writer: Writer = .init(&payload);
    for (values) |value| try frame.write(&writer, value);
    var wire: [packet_capacity]u8 = undefined;
    const sealed = try sender.conn.writeFrames(.app, writer.written(), &wire, .data(now));
    var ordinary_wire: [packet_capacity]u8 = undefined;
    var direct_wire: [packet_capacity]u8 = undefined;
    @memcpy(ordinary_wire[0..sealed], wire[0..sealed]);
    @memcpy(direct_wire[0..sealed], wire[0..sealed]);
    return .{
        .ordinary = try ordinary.feed(ordinary_wire[0..sealed], now),
        .direct = try direct.feed(direct_wire[0..sealed], now),
    };
}

fn deliverDriver(sender: *Endpoint, receiver: *DriverFixture, values: []const frame.Frame) !void {
    var payload: [packet_capacity]u8 = undefined;
    var writer: Writer = .init(&payload);
    for (values) |value| try frame.write(&writer, value);
    var wire: [packet_capacity]u8 = undefined;
    const sealed = try sender.conn.writeFrames(.app, writer.written(), &wire, .data(0));
    receiver.feed(wire[0..sealed]);
}

fn drainBuffered(endpoint: *Endpoint, output: []u8, len: *u32) !void {
    const recv = endpoint.recv();
    while (true) {
        const offset: usize = @intCast(len.*);
        const count = try recv.readInto(output[offset..]);
        len.* += @intCast(count);
        if (count == 0) break;
    }
}

fn expectCreditEqual(ordinary: *Endpoint, direct: *Endpoint, now: Conn.Duration) !void {
    var ordinary_frames: [4]frame.Frame = undefined;
    var direct_frames: [4]frame.Frame = undefined;
    const ordinary_due = ordinary.conn.flowControlOwed(&ordinary_frames, now);
    const direct_due = direct.conn.flowControlOwed(&direct_frames, now);
    try testing.expectEqual(ordinary_due.len, direct_due.len);
    for (ordinary_due, direct_due) |left, right| {
        var left_bytes: [32]u8 = undefined;
        var right_bytes: [32]u8 = undefined;
        var left_writer: Writer = .init(&left_bytes);
        var right_writer: Writer = .init(&right_bytes);
        try frame.write(&left_writer, left);
        try frame.write(&right_writer, right);
        try testing.expectEqualSlices(u8, left_writer.written(), right_writer.written());
    }
}

fn expectModelEqual(
    ordinary: *Endpoint,
    direct: *Endpoint,
    ordinary_output: []const u8,
    callback: *const Callback,
    model: *const Model,
    source: []const u8,
    now: Conn.Duration,
) !void {
    const expected = source[0..@intCast(model.read_offset)];
    try testing.expect(callback.valid);
    try testing.expect(!callback.reentered);
    try testing.expectEqualSlices(u8, expected, ordinary_output);
    try testing.expectEqualSlices(u8, expected, callback.output[0..callback.len]);
    const left = ordinary.recv();
    const right = direct.recv();
    try testing.expectEqual(model.state(), left.state);
    try testing.expectEqual(model.state(), right.state);
    try testing.expectEqual(model.highest, left.highest);
    try testing.expectEqual(model.highest, right.highest);
    try testing.expectEqual(model.read_offset, left.read_offset);
    try testing.expectEqual(model.read_offset, right.read_offset);
    try testing.expectEqual(model.final_size, left.final_size);
    try testing.expectEqual(model.final_size, right.final_size);
    try testing.expectEqual(model.stop_code, left.stop_sending_code);
    try testing.expectEqual(model.stop_code, right.stop_sending_code);
    try testing.expectEqual(model.highest, ordinary.conn.receive_window.used);
    try testing.expectEqual(model.highest, direct.conn.receive_window.used);
    try testing.expectEqual(left.limit, right.limit);
    try testing.expectEqual(left.window_size, right.window_size);
    try testing.expectEqual(left.window(), right.window());
    try testing.expectEqual(left.nextMaxStreamData(), right.nextMaxStreamData());
    try expectCreditEqual(ordinary, direct, now);
}

fn pendingLen(endpoint: *Endpoint) usize {
    const entry = endpoint.conn.stream(test_stream_id) orelse return 0;
    return entry.recv.pending_len;
}

fn expectEmptyPacket(
    ordinary: *Endpoint,
    direct: *Endpoint,
    opened: *const Delivery,
    highest_before: u64,
    ordinary_pending: usize,
    direct_pending: usize,
    index: usize,
) !void {
    try testing.expectEqual(@as(usize, 0), opened.ordinary.streams.len);
    try testing.expectEqual(@as(usize, 0), opened.direct.streams.len);
    try testing.expectEqual(highest_before, ordinary.recv().highest);
    try testing.expectEqual(highest_before, direct.recv().highest);
    try testing.expectEqual(highest_before, ordinary.conn.receive_window.used);
    try testing.expectEqual(highest_before, direct.conn.receive_window.used);
    try testing.expectEqual(ordinary_pending, ordinary.recv().pending_len);
    try testing.expectEqual(direct_pending, direct.recv().pending_len);
    if (index == 0) {
        const untouched: [ring_capacity]u8 = @splat(0xa5);
        try testing.expectEqualSlices(u8, &untouched, ordinary.recv().buffer);
        try testing.expectEqualSlices(u8, &untouched, direct.recv().buffer);
    }
}

fn applyScheduledReset(
    ordinary: *Endpoint,
    direct: *Endpoint,
    callback: *Callback,
    model: *Model,
    class: PacketClass,
    reset_here: bool,
    coverage: *Coverage,
) !void {
    if (!reset_here) {
        try testing.expectEqual(@as(?u64, null), callback.reset_requested);
        return;
    }
    try testing.expectEqual(@as(?u64, 0x99), callback.reset_requested);
    try testing.expectEqual(@as(?u64, null), ordinary.recv().stop_sending_code);
    try testing.expectEqual(@as(?u64, null), direct.recv().stop_sending_code);
    try testing.expectEqual(@as(?u64, 0x99), ordinary.recv().onStopSending(0x99));
    try testing.expectEqual(@as(?u64, 0x99), direct.recv().onStopSending(0x99));
    model.stop_code = 0x99;
    coverage.reset_flags += 1;
    switch (class) {
        .prefix => coverage.reset_prefix += 1,
        .resumed => coverage.reset_resumed += 1,
        else => unreachable,
    }
}

fn runPropertyCase(seed: u64, coverage: *Coverage) !void {
    const schedule: Schedule = .init(seed);
    coverage.expected_packets += schedule.count;
    coverage.expected_callbacks += schedule.expected_callbacks;
    var sender: Endpoint = .{};
    var ordinary: Endpoint = .{};
    var direct: Endpoint = .{};
    var callback: Callback = .init(schedule.source[0..schedule.len], schedule.mode, seed ^ 0x63616c6c6261636b);
    try sender.init(.client, null);
    defer sender.deinit();
    try ordinary.init(.server, null);
    defer ordinary.deinit();
    try direct.init(.server, callback.hook());
    defer direct.deinit();

    var model: Model = .{};
    var ordinary_output: [max_stream_bytes]u8 = undefined;
    var ordinary_len: u32 = 0;
    for (schedule.packets[0..schedule.count], 0..) |packet, index| {
        const now: Conn.Duration = index * 1_000;
        const before_direct = callback.len;
        const highest_before = model.highest;
        const ordinary_pending = pendingLen(&ordinary);
        const direct_pending = pendingLen(&direct);
        const reset_here = if (schedule.reset_packet) |value| value == @as(u32, @intCast(index)) else false;
        callback.reset_code = if (reset_here) 0x99 else null;
        callback.reset_requested = null;
        const opened = try deliver(&sender, &ordinary, &direct, &.{schedule.toFrame(packet)}, now);
        model.apply(packet);
        model.drain(schedule.len);
        if (packet.class == .empty) {
            try expectEmptyPacket(
                &ordinary,
                &direct,
                &opened,
                highest_before,
                ordinary_pending,
                direct_pending,
                index,
            );
        }
        try applyScheduledReset(&ordinary, &direct, &callback, &model, packet.class, reset_here, coverage);
        if (callback.len > before_direct) {
            if (direct.recv().readable() == 0) {
                coverage.direct_only += 1;
                try testing.expectEqual(@as(usize, 0), opened.direct.streams.len);
            } else {
                coverage.buffered_suffix += 1;
            }
        }
        try drainBuffered(&ordinary, &ordinary_output, &ordinary_len);
        try drainBuffered(&direct, &callback.output, &callback.len);
        try expectModelEqual(
            &ordinary,
            &direct,
            ordinary_output[0..ordinary_len],
            &callback,
            &model,
            schedule.source[0..schedule.len],
            now,
        );
        coverage.packets += 1;
        coverage.note(packet.class);
        if (packet.fin) coverage.fin += 1;
    }
    try testing.expectEqual(schedule.expected_callbacks, callback.calls);
    coverage.merge(&callback);
}

test "DirectRecvHook: seeded schedules match the byte model and buffered reads" {
    var coverage: Coverage = .{};
    for (0..property_cases) |index| {
        const seed = property_base_seed +% (@as(u64, @intCast(index)) *% 0x9e3779b97f4a7c15);
        runPropertyCase(seed, &coverage) catch |err| {
            print("direct-recv model failure case={d} seed=0x{x}\n", .{ index, seed });
            return err;
        };
    }
    try coverage.check();
    coverage.report();
}

const ResetOrder = enum { before, after };

fn runResetCase(order: ResetOrder, mode: ConsumeMode, seed: u64) !void {
    const source = "abcdefgh";
    var sender: Endpoint = .{};
    var ordinary: Endpoint = .{};
    var direct: Endpoint = .{};
    var callback: Callback = .init(source, mode, seed);
    try sender.init(.client, null);
    defer sender.deinit();
    try ordinary.init(.server, null);
    defer ordinary.deinit();
    try direct.init(.server, callback.hook());
    defer direct.deinit();

    const data: frame.Frame = .{ .stream = .{
        .id = test_stream_id,
        .offset = 0,
        .data = source,
        .fin = false,
        .length_present = true,
    } };
    const reset: frame.Frame = .{ .reset_stream = .{
        .stream_id = test_stream_id,
        .error_code = 0x72,
        .final_size = source.len,
    } };
    const values = if (order == .after)
        [_]frame.Frame{ data, reset }
    else
        [_]frame.Frame{ reset, data };
    const opened = try deliver(&sender, &ordinary, &direct, &values, 0);
    try testing.expect(opened.ordinary.streams.len > 0);
    try testing.expect(opened.direct.streams.len > 0);
    try testing.expect(opened.direct.streams[opened.direct.streams.len - 1].reset);
    try testing.expect(callback.valid);
    try testing.expect(!callback.reentered);
    try testing.expectEqual(ReceiveStream.State.reset_recvd, ordinary.recv().state);
    try testing.expectEqual(ReceiveStream.State.reset_recvd, direct.recv().state);
    try testing.expectEqual(ordinary.recv().highest, direct.recv().highest);
    try testing.expectEqual(ordinary.conn.receive_window.used, direct.conn.receive_window.used);
    try testing.expectEqual(@as(u64, source.len), direct.conn.receive_window.used);
    if (order == .before) {
        try testing.expectEqual(@as(u32, 0), callback.calls);
        try testing.expectEqual(@as(u32, 0), callback.len);
    } else {
        const expected: u32 = @intCast(if (mode == .full) source.len else source.len / 2);
        try testing.expectEqual(@as(u32, 1), callback.calls);
        try testing.expectEqualSlices(u8, source[0..expected], callback.output[0..callback.len]);
        var discarded: [source.len]u8 = undefined;
        try testing.expectError(error.StreamState, ordinary.recv().readInto(&discarded));
    }
    const left = try ordinary.recv().readReset();
    const right = try direct.recv().readReset();
    try testing.expectEqual(@as(u64, 0x72), left.error_code);
    try testing.expectEqual(@as(u64, 0x72), right.error_code);
    try testing.expectEqual(@as(u64, source.len), left.final_size);
    try testing.expectEqual(@as(u64, source.len), right.final_size);
}

test "DirectRecvHook: RESET_STREAM orders around direct delivery" {
    try runResetCase(.before, .full, 0x7265736574626566);
    try runResetCase(.after, .partial, 0x7265736574706172);
    try runResetCase(.after, .full, 0x726573657466756c);
    print("direct-recv reset coverage before=1 after=2\n", .{});
}

const DriverEvents = struct {
    opened: u32 = 0,
    readable: u32 = 0,
};

fn drainDriverEvents(driver: *Driver) DriverEvents {
    var result: DriverEvents = .{};
    while (driver.pollEvent()) |event| switch (event) {
        .stream_opened => |id| if (id == test_stream_id) {
            result.opened += 1;
        },
        .stream_readable => |id| if (id == test_stream_id) {
            result.readable += 1;
        },
        else => {},
    };
    return result;
}

test "DirectRecvHook: FIN stays buffered when direct delivery is eligible" {
    const source = "fin-buffered";
    var sender: Endpoint = .{};
    var receiver: DriverFixture = .{};
    var callback: Callback = .init(source, .full, 0x66696e6275666665);
    try sender.init(.client, null);
    defer sender.deinit();
    try receiver.init(callback.hook());
    defer receiver.deinit();
    try deliverDriver(&sender, &receiver, &.{.{ .stream = .{
        .id = test_stream_id,
        .offset = 0,
        .data = source,
        .fin = true,
        .length_present = true,
    } }});

    try testing.expectEqual(@as(u32, 0), callback.calls);
    const held = (try receiver.driver.acceptStream()) orelse return error.TestUnexpectedResult;
    var buffered: [source.len]u8 = undefined;
    const count = try receiver.driver.readStream(held, &buffered);
    try testing.expectEqualSlices(u8, source, buffered[0..count]);
    try testing.expectEqual(@as(usize, 0), try receiver.driver.readStream(held, &buffered));
    try testing.expectEqual(ReceiveStream.State.data_read, receiver.endpoint.recv().state);
    const events = drainDriverEvents(&receiver.driver);
    try testing.expectEqual(@as(u32, 1), events.opened);
    try testing.expectEqual(@as(u32, 1), events.readable);
    print("direct-recv FIN coverage buffered=1 direct_callbacks=0\n", .{});
}

test "DirectRecvHook: direct-only delivery accepts a peer stream without a readable event" {
    const source = "direct-only";
    var sender: Endpoint = .{};
    var receiver: DriverFixture = .{};
    var callback: Callback = .init(source, .full, 0x6469726563746f6e);
    try sender.init(.client, null);
    defer sender.deinit();
    try receiver.init(callback.hook());
    defer receiver.deinit();
    try deliverDriver(&sender, &receiver, &.{.{ .stream = .{
        .id = test_stream_id,
        .offset = 0,
        .data = source,
        .fin = false,
        .length_present = true,
    } }});

    const held = (try receiver.driver.acceptStream()) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(test_stream_id, held.id);
    var buffered: [source.len]u8 = undefined;
    try testing.expectError(error.WouldBlock, receiver.driver.readStream(held, &buffered));
    try testing.expect((try receiver.driver.acceptStream()) == null);
    const events = drainDriverEvents(&receiver.driver);
    try testing.expectEqual(@as(u32, 1), events.opened);
    try testing.expectEqual(@as(u32, 0), events.readable);
    try testing.expectEqual(@as(u32, 1), callback.calls);
    try testing.expectEqualSlices(u8, source, callback.output[0..callback.len]);
    try testing.expectEqual(@as(u64, source.len), receiver.endpoint.recv().read_offset);
    try testing.expectEqual(@as(u64, source.len), receiver.endpoint.recv().highest);
    try testing.expectEqual(@as(u64, source.len), receiver.driver.conn.receive_window.used);
}

test "DirectRecvHook: callback reset flag is applied after feed without reentry" {
    const source = "abcdef";
    var sender: Endpoint = .{};
    var receiver: DriverFixture = .{};
    var callback: Callback = .init(source, .full, 0x646566657273746f);
    callback.reset_code = 0x99;
    try sender.init(.client, null);
    defer sender.deinit();
    try receiver.init(callback.hook());
    defer receiver.deinit();
    try deliverDriver(&sender, &receiver, &.{.{ .stream = .{
        .id = test_stream_id,
        .offset = 0,
        .data = source,
        .fin = false,
        .length_present = true,
    } }});

    try testing.expect(callback.valid);
    try testing.expect(!callback.reentered);
    try testing.expectEqual(@as(u32, 1), callback.calls);
    try testing.expectEqualSlices(u8, source, callback.output[0..callback.len]);
    try testing.expectEqual(@as(?u64, 0x99), callback.reset_requested);
    // The callback only recorded application intent. The caller applies it
    // after the borrowed packet bytes and the connection are no longer active.
    try testing.expectEqual(@as(?u64, null), receiver.endpoint.recv().stop_sending_code);
    try testing.expect(!receiver.driver_slots[0].owe_stop);
    receiver.driver.stopReceivingIndex(0, callback.reset_requested.?);
    try testing.expectEqual(@as(?u64, 0x99), receiver.endpoint.recv().stop_sending_code);
    try testing.expect(receiver.driver_slots[0].owe_stop);
    try testing.expectEqual(@as(u64, 6), receiver.endpoint.recv().read_offset);
    try testing.expectEqual(@as(u64, 6), receiver.endpoint.recv().highest);
    try testing.expectEqual(@as(u64, 6), receiver.driver.conn.receive_window.used);
    const held = (try receiver.driver.acceptStream()) orelse return error.TestUnexpectedResult;
    var buffered: [source.len]u8 = undefined;
    try testing.expectError(error.WouldBlock, receiver.driver.readStream(held, &buffered));
    const events = drainDriverEvents(&receiver.driver);
    try testing.expectEqual(@as(u32, 1), events.opened);
    try testing.expectEqual(@as(u32, 0), events.readable);
    print("direct-recv reset-flag coverage callbacks=1 nested=0 applied_after_feed=1\n", .{});
}
