//! Gate tests that drive the relay through QUIC frames, the way a peer sees it.
const std = @import("std");
const bolt = @import("bolt");
const bind = @import("moq/bind.zig");
const message = @import("moq/message.zig");
const object = @import("moq/object.zig");
const auth = @import("moq/token.zig");
const param = @import("moq/param.zig");
const codec = @import("moq/wire.zig");
const relay = @import("relay.zig");
const room = @import("room.zig");

const testing = std.testing;
const api = [_]bolt.Header{.{ .name = "authorization", .value = "Bearer dev" }};

const Peer = struct {
    const Piece = struct { id: u64, offset: u64, at: usize, len: usize, fin: bool };
    const Span = struct { at: usize, len: usize };
    const Sent = struct { id: u64, offset: u64 };

    conn: *bolt.quic.QuicConn,
    identity: []const u8,
    pieces: std.ArrayList(Piece) = .empty,
    bytes: std.ArrayList(u8) = .empty,
    dgrams: std.ArrayList(Span) = .empty,
    dgram_bytes: std.ArrayList(u8) = .empty,
    sent: std.ArrayList(Sent) = .empty,
    next_bidi: u64 = 0,
    next_uni: u64 = 6,
    next_request: u64 = 0,
    next_alias: u64,
    /// The code of the CONNECTION_CLOSE that arrived.
    closed: ?u64 = null,

    var next_cid: u8 = 1;

    /// A connection that has not sent SETUP.
    fn connect(identity: []const u8) !Peer {
        const conn = try bolt.quic.create(testing.allocator);
        conn.used = true;
        conn.local_cid = .{ 0x77, 0, 0, 0, 0, 0, 0, next_cid };
        next_cid +%= 1;
        return .{ .conn = conn, .identity = identity, .next_alias = @as(u64, next_cid) * 100 };
    }

    /// Mint a token in room `demo` and send SETUP with it.
    fn join(identity: []const u8) !Peer {
        var peer = try connect(identity);
        errdefer peer.close();
        var token: [256]u8 = undefined;
        try peer.setup(try mint(&token, identity));
        return peer;
    }

    fn setup(self: *Peer, token: []const u8) !void {
        var path: [320]u8 = undefined;
        var body: [512]u8 = undefined;
        const n = try message.writeSetup(&body, .{
            .authority = "127.0.0.1",
            .path = try std.fmt.bufPrint(&path, "/demo?t={s}", .{token}),
        });
        try self.send(2, body[0..n], false);
    }

    fn close(self: *Peer) void {
        self.pieces.deinit(testing.allocator);
        self.bytes.deinit(testing.allocator);
        self.dgrams.deinit(testing.allocator);
        self.dgram_bytes.deinit(testing.allocator);
        self.sent.deinit(testing.allocator);
        bolt.quic.destroy(testing.allocator, self.conn);
    }

    /// Hand one packet to the relay and keep what it answers.
    fn packet(self: *Peer, frames: []const u8) !void {
        if (self.conn.discard) return;
        var out: [1200]u8 = undefined;
        const n = bind.onPacket(self.conn, frames, &out);
        try self.keep(out[0..n]);
        // bolt frees the connection once the reply is out.
        if (self.conn.discard) bind.onClose(self.conn);
    }

    /// Read everything the relay still has queued for this peer.
    fn drain(self: *Peer) !void {
        while (true) {
            const n = self.conn.send_len;
            try self.keep(self.conn.send_buf[0..n]);
            self.conn.send_len = 0;
            const before = self.pieces.items.len + self.dgrams.items.len;
            try self.packet(&.{0x01});
            if (n == 0 and self.conn.send_len == 0 and self.pieces.items.len + self.dgrams.items.len == before) return;
        }
    }

    fn keep(self: *Peer, frames: []const u8) !void {
        const see = struct {
            fn see(ctx: *anyopaque, slice: bolt.quic.StreamSlice) void {
                const peer: *Peer = @ptrCast(@alignCast(ctx));
                const at = peer.bytes.items.len;
                peer.bytes.appendSlice(testing.allocator, slice.data) catch @panic("memory");
                peer.pieces.append(testing.allocator, .{
                    .id = slice.id,
                    .offset = slice.offset,
                    .at = at,
                    .len = slice.data.len,
                    .fin = slice.fin,
                }) catch @panic("memory");
            }
        }.see;
        bolt.quic.readStreams(frames, self, see);
        try self.keepDatagrams(frames);
        if (bolt.quic.closesConnection(frames)) self.closed = try closeCode(frames);
    }

    fn keepDatagrams(self: *Peer, frames: []const u8) !void {
        var pos: usize = 0;
        while (pos < frames.len) {
            const b = frames[pos];
            if (b & 0xf8 == 0x08) {
                pos += 1;
                _ = bolt.quic.readVarint(frames, &pos) catch return;
                if (b & 0x04 != 0) _ = bolt.quic.readVarint(frames, &pos) catch return;
                const len: u64 = if (b & 0x02 != 0) bolt.quic.readVarint(frames, &pos) catch return else frames.len - pos;
                if (pos + len > frames.len) return;
                pos += @intCast(len);
                continue;
            }
            if (b == 0x30 or b == 0x31) {
                pos += 1;
                const data = if (b == 0x31) blk: {
                    const len = bolt.quic.readVarint(frames, &pos) catch return;
                    if (pos + len > frames.len) return;
                    const bytes = frames[pos..][0..@intCast(len)];
                    pos += @intCast(len);
                    break :blk bytes;
                } else blk: {
                    const bytes = frames[pos..];
                    pos = frames.len;
                    break :blk bytes;
                };
                const at = self.dgram_bytes.items.len;
                try self.dgram_bytes.appendSlice(testing.allocator, data);
                try self.dgrams.append(testing.allocator, .{ .at = at, .len = data.len });
                continue;
            }
            if (b == 0x04 or b == 0x05) {
                pos += 1;
                _ = bolt.quic.readVarint(frames, &pos) catch return;
                _ = bolt.quic.readVarint(frames, &pos) catch return;
                if (b == 0x04) _ = bolt.quic.readVarint(frames, &pos) catch return;
                continue;
            }
            if (!(bolt.quic.skipAuxFrame(frames, &pos) catch return)) return;
        }
    }

    fn sendDatagram(self: *Peer, dgram: []const u8) !void {
        var pkt: [1200]u8 = undefined;
        pkt[0] = 0x31;
        const ln = try bolt.quic.writeVarint(pkt[1..], dgram.len);
        @memcpy(pkt[1 + ln ..][0..dgram.len], dgram);
        try self.packet(pkt[0 .. 1 + ln + dgram.len]);
    }

    fn datagram(self: *Peer, index: usize) []const u8 {
        const span = self.dgrams.items[index];
        return self.dgram_bytes.items[span.at..][0..span.len];
    }

    /// Continue stream `id` where the last send on it stopped.
    fn send(self: *Peer, id: u64, data: []const u8, fin: bool) !void {
        const slot = for (self.sent.items) |*s| {
            if (s.id == id) break s;
        } else blk: {
            try self.sent.append(testing.allocator, .{ .id = id, .offset = 0 });
            break :blk &self.sent.items[self.sent.items.len - 1];
        };
        var frame: [2048]u8 = undefined;
        const n = try bolt.quic.writeStream(&frame, id, slot.offset, data, fin);
        slot.offset += data.len;
        try self.packet(frame[0..n]);
    }

    /// Send a first message on a new request stream.
    fn request(self: *Peer, msg: []const u8) !u64 {
        const id = self.next_bidi;
        self.next_bidi += 4;
        try self.send(id, msg, false);
        return id;
    }

    fn requestId(self: *Peer) u64 {
        defer self.next_request += 2;
        return self.next_request;
    }

    const Got = struct { data: []const u8, fin: bool };

    /// The bytes of one stream in offset order. A gap or an overlap fails the test.
    fn stream(self: *Peer, id: u64, dst: []u8) !Got {
        var len: usize = 0;
        var fin = false;
        for (self.pieces.items) |piece| {
            if (piece.id != id) continue;
            try testing.expect(!fin);
            try testing.expectEqual(@as(u64, len), piece.offset);
            @memcpy(dst[len..][0..piece.len], self.bytes.items[piece.at..][0..piece.len]);
            len += piece.len;
            fin = piece.fin;
        }
        return .{ .data = dst[0..len], .fin = fin };
    }

    /// Message number `index` on stream `id`.
    fn answer(self: *Peer, id: u64, index: usize, dst: []u8) !message.Message {
        const got = try self.stream(id, dst);
        var at: usize = 0;
        var i: usize = 0;
        while (true) : (i += 1) {
            const msg = try message.readMessage(got.data[at..]);
            if (i == index) return msg;
            at += msg.consumed;
        }
    }

    fn expectError(self: *Peer, id: u64, index: usize, code: u64) !void {
        var buf: [1024]u8 = undefined;
        const msg = try self.answer(id, index, &buf);
        try testing.expectEqual(message.request_error_type, msg.type_id);
        try testing.expectEqual(code, (try message.readRequestError(msg.body)).code);
    }

    fn expectOk(self: *Peer, id: u64, index: usize) !?message.Location {
        var buf: [1024]u8 = undefined;
        const msg = try self.answer(id, index, &buf);
        try testing.expectEqual(message.request_ok_type, msg.type_id);
        return message.readRequestOk(msg.body);
    }

    /// Publish with a fresh alias and return it.
    fn publish(self: *Peer, track: []const u8) !u64 {
        self.next_alias += 1;
        _ = try self.expectOk(try self.publishAs(track, self.next_alias), 0);
        return self.next_alias;
    }

    fn publishAs(self: *Peer, track: []const u8, alias: u64) !u64 {
        var body: [256]u8 = undefined;
        const n = try message.writePublish(&body, self.requestId(), &.{ "demo", self.identity }, track, alias);
        return self.request(body[0..n]);
    }

    fn put(self: *Peer, alias: u64, group: u64, object_id: u64, payload: []const u8) !void {
        var wire: [1024]u8 = undefined;
        const n = try object.writeSubgroup(&wire, alias, group, object_id, payload);
        const id = self.next_uni;
        self.next_uni += 4;
        try self.send(id, wire[0..n], true);
    }

    fn subscribe(self: *Peer, publisher: []const u8, track: []const u8) !u64 {
        var body: [256]u8 = undefined;
        const n = try message.writeSubscribe(&body, self.requestId(), &.{ "demo", publisher }, track, null);
        return self.request(body[0..n]);
    }

    /// SUBSCRIBE to the camera of Alice with these parameters.
    fn subscribeWith(self: *Peer, params: param.Params) !u64 {
        var body: [256]u8 = undefined;
        const n = try message.writeSubscribeWith(&body, self.requestId(), &.{ "demo", "alice" }, "camera", params);
        return self.request(body[0..n]);
    }

    fn update(self: *Peer, id: u64, params: param.Params) !void {
        var body: [256]u8 = undefined;
        const n = try message.writeRequestUpdateWith(&body, self.requestId(), params);
        try self.send(id, body[0..n], false);
    }

    /// Fan out until the relay has to drop. Bob reads nothing.
    fn fill(self: *Peer, alias: u64, count: u64) !void {
        for (0..count) |i| try self.put(alias, 1, i, &@as([900]u8, @splat('f')));
    }

    /// The parameters of the last PUBLISH_STATE_NOTIFY on stream `id`.
    fn lastNotify(self: *Peer, id: u64) !?param.Params {
        var buf: [4096]u8 = undefined;
        const got = try self.stream(id, &buf);
        var at: usize = 0;
        var last: ?param.Params = null;
        while (at < got.data.len) {
            const msg = try message.readMessage(got.data[at..]);
            at += msg.consumed;
            if (msg.type_id != message.publish_state_notify_type) continue;
            var pos: usize = 0;
            last = try param.read(msg.body, &pos);
        }
        return last;
    }

    /// SUBSCRIBE to a track of Alice that carries a Token.
    fn subscribeAs(self: *Peer, track: []const u8, token: auth.Token) !u64 {
        var raw: [512]u8 = undefined;
        var body: [1024]u8 = undefined;
        const n = try message.writeSubscribeWith(&body, self.requestId(), &.{ "demo", "alice" }, track, .{
            .token = raw[0..try auth.write(&raw, token)],
        });
        return self.request(body[0..n]);
    }

    fn fetch(self: *Peer, publisher: []const u8, track: []const u8, range: message.FetchRange) !u64 {
        var body: [256]u8 = undefined;
        const n = try message.writeFetch(&body, self.requestId(), &.{ "demo", publisher }, track, range);
        return self.request(body[0..n]);
    }

    /// Payloads of every finished object stream, in the order they were opened, joined by spaces.
    fn objects(self: *Peer, dst: []u8) ![]const u8 {
        var len: usize = 0;
        var id: u64 = 7;
        while (id < 7 + 4 * 256) : (id += 4) {
            var buf: [4096]u8 = undefined;
            const got = try self.stream(id, &buf);
            if (!got.fin) continue;
            const one = object.readSubgroup(got.data) catch continue;
            if (len != 0) {
                dst[len] = ' ';
                len += 1;
            }
            @memcpy(dst[len..][0..one.payload.len], one.payload);
            len += one.payload.len;
        }
        return dst[0..len];
    }

    fn expectObjects(self: *Peer, want: []const u8) !void {
        try self.drain();
        var buf: [4096]u8 = undefined;
        try testing.expectEqualStrings(want, try self.objects(&buf));
    }
};

/// The close is the last frame the relay writes.
fn closeCode(frames: []const u8) !u64 {
    var at = std.mem.lastIndexOfScalar(u8, frames, 0x1d) orelse return error.TestUnexpectedResult;
    at += 1;
    const code = try bolt.quic.readVarint(frames, &at);
    try testing.expectEqual(frames.len, at + 1);
    return code;
}

fn mint(dst: []u8, identity: []const u8) ![]const u8 {
    return mintAs(dst, identity, "");
}

/// `rest` is more JSON fields, with the comma in front.
fn mintAs(dst: []u8, identity: []const u8, rest: []const u8) ![]const u8 {
    var scratch: [512]u8 = undefined;
    var body: [128]u8 = undefined;
    const text = try std.fmt.bufPrint(&body, "{{\"room\":\"demo\",\"identity\":\"{s}\"{s}}}", .{ identity, rest });
    const resp = room.call(&scratch, .POST, "/v1/token", &api, text);
    return room.jsonString(resp.body, "token", dst) orelse error.TestUnexpectedResult;
}

fn open() !void {
    try room.boot(testing.allocator, "dev", "127.0.0.1", 8080);
    bind.install(room.quicHooks());
    var scratch: [512]u8 = undefined;
    _ = room.call(&scratch, .POST, "/v1/rooms", &api, "{\"name\":\"demo\"}");
}

test "fetch returns the origin, marks the gap, and refuses a group it never stored" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var bob = try Peer.join("bob");
    defer bob.close();

    const camera = try alice.publish("camera");
    try alice.put(camera, 4, 0, "origin");
    // Object 9 never arrives, and the ring keeps the newest 16 of the rest.
    var i: u64 = 1;
    while (i <= relay.ring + 4) : (i += 1) {
        if (i == 9) continue;
        var text: [8]u8 = undefined;
        try alice.put(camera, 4, i, try std.fmt.bufPrint(&text, "d{d}", .{i}));
    }

    const id = try bob.fetch("alice", "camera", .{ .start_group = 4, .start_object = 0, .end_group = 4, .end_object = relay.ring + 4 });
    try bob.drain();
    try testing.expectEqual(message.Location{ .group = 4, .object = relay.ring + 4 }, (try bob.expectOk(id, 0)).?);
    var buf: [4096]u8 = undefined;
    const got = try bob.stream(7, &buf);
    try testing.expect(got.fin);
    var reader: message.FetchReader = .{ .buf = got.data[2..] };
    const first = (try reader.next()).?;
    try testing.expectEqualStrings("origin", first.payload);
    try testing.expectEqual(@as(u64, 0), first.object_id);
    const lost = (try reader.next()).?;
    try testing.expect(lost.unknown);
    try testing.expectEqual(@as(u64, 3), lost.object_id);
    i = 4;
    while (i <= relay.ring + 4) : (i += 1) {
        const entry = (try reader.next()).?;
        try testing.expectEqual(i, entry.object_id);
        try testing.expectEqual(i == 9, entry.unknown);
    }
    try testing.expectEqual(@as(?message.FetchEntry, null), try reader.next());

    const missing = try bob.fetch("alice", "camera", .{ .start_group = 9, .start_object = 0, .end_group = 9, .end_object = 3 });
    try bob.expectError(missing, 0, message.err_invalid_range);
}

test "fetch ok names the largest object only when the range holds it" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var bob = try Peer.join("bob");
    defer bob.close();
    const camera = try alice.publish("camera");
    try alice.put(camera, 2, 0, "a");
    try alice.put(camera, 2, 1, "b");
    try alice.put(camera, 2, 2, "c");

    const all = try bob.fetch("alice", "camera", .{ .start_group = 2, .start_object = 0, .end_group = 2, .end_object = 2 });
    try testing.expectEqual(message.Location{ .group = 2, .object = 2 }, (try bob.expectOk(all, 0)).?);
    const early = try bob.fetch("alice", "camera", .{ .start_group = 2, .start_object = 0, .end_group = 2, .end_object = 1 });
    try testing.expectEqual(@as(?message.Location, null), try bob.expectOk(early, 0));
}

test "request update ok names the largest object of the track" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var bob = try Peer.join("bob");
    defer bob.close();
    const camera = try alice.publish("camera");
    try alice.put(camera, 3, 0, "a");
    try alice.put(camera, 3, 1, "b");
    _ = try alice.publish("empty");

    var body: [256]u8 = undefined;
    const sub = try bob.subscribe("alice", "camera");
    try bob.send(sub, body[0..try message.writeRequestUpdate(&body, bob.requestId(), null, .current_group, null)], false);
    const updated = (try bob.expectOk(sub, 1)).?;
    const asked = try bob.request(body[0..try message.writeTrackStatus(&body, bob.requestId(), &.{ "demo", "alice" }, "camera")]);
    try testing.expectEqual((try bob.expectOk(asked, 0)).?, updated);

    const quiet = try bob.subscribe("alice", "empty");
    try bob.send(quiet, body[0..try message.writeRequestUpdate(&body, bob.requestId(), null, null, true)], false);
    try testing.expectEqual(@as(?message.Location, null), try bob.expectOk(quiet, 1));
}

test "a malformed first request closes its stream and the session goes on" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var bob = try Peer.join("bob");
    defer bob.close();
    const camera = try alice.publish("camera");

    var body: [256]u8 = undefined;
    const n = try message.writeSubscribe(&body, bob.requestId(), &.{ "demo", "alice" }, "camera", null);
    const bad = bob.next_bidi;
    bob.next_bidi += 4;
    try bob.send(bad, body[0 .. n - 4], true);
    try bob.expectError(bad, 0, message.err_malformed_track);
    var buf: [256]u8 = undefined;
    try testing.expect((try bob.stream(bad, &buf)).fin);
    try alice.put(camera, 1, 0, "unheard");
    try bob.expectObjects("");

    const good = try bob.subscribe("alice", "camera");
    try testing.expectEqual(message.subscribe_ok_type, (try bob.answer(good, 0, &buf)).type_id);
    try alice.put(camera, 1, 1, "heard");
    try bob.expectObjects("unheard heard");
}

test "a finished object stream frees its slot and its retransmit is ignored" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    const camera = try alice.publish("camera");
    const before = room.hub.relay.objects;
    var i: u64 = 0;
    while (i < 100) : (i += 1) try alice.put(camera, 1, i, "x");
    try testing.expectEqual(before + 100, room.hub.relay.objects);

    var wire: [64]u8 = undefined;
    var frame: [128]u8 = undefined;
    const n = try object.writeSubgroup(&wire, camera, 1, 99, "x");
    try alice.packet(frame[0..try bolt.quic.writeStream(&frame, alice.next_uni - 4, 0, wire[0..n], true)]);
    try testing.expectEqual(before + 100, room.hub.relay.objects);
}

test "a publish whose alias another live track owns is refused" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var carol = try Peer.join("carol");
    defer carol.close();
    var bob = try Peer.join("bob");
    defer bob.close();

    _ = try alice.expectOk(try alice.publishAs("camera", 9), 0);
    _ = try bob.subscribe("alice", "camera");
    try carol.expectError(try carol.publishAs("mic", 9), 0, message.err_malformed_track);
    try testing.expectEqual(@as(?u64, null), room.trackAlias("mic"));
    try carol.put(9, 1, 0, "stray");
    try alice.put(9, 1, 0, "kept");
    try bob.expectObjects("kept");
    _ = try carol.expectOk(try carol.publishAs("mic", 10), 0);
}

/// Send a namespace request for `fields` and return its stream.
fn askNamespace(peer: *Peer, type_id: u64, fields: []const []const u8) !u64 {
    var body: [256]u8 = undefined;
    return peer.request(body[0..try message.writeNamespaceRequest(&body, type_id, peer.requestId(), fields, .{})]);
}

fn expectNotice(peer: *Peer, id: u64, index: usize, type_id: u64, suffix: []const u8) !void {
    var buf: [2048]u8 = undefined;
    const msg = try peer.answer(id, index, &buf);
    try testing.expectEqual(type_id, msg.type_id);
    const got = try message.readNamespaceNotice(msg.body);
    var text: [128]u8 = undefined;
    var len: usize = 0;
    for (got.fields[0..got.len]) |field| len += (try std.fmt.bufPrint(text[len..], "/{s}", .{field})).len;
    try testing.expectEqualStrings(suffix, text[0..len]);
}

/// PUBLISH number `index` from the relay, on its own stream.
fn expectPublished(peer: *Peer, index: usize, publisher: []const u8, track: []const u8) !u64 {
    const id = 1 + 4 * @as(u64, index);
    var buf: [1024]u8 = undefined;
    const msg = try peer.answer(id, 0, &buf);
    try testing.expectEqual(message.publish_type, msg.type_id);
    const got = try message.readPublish(msg.body);
    try testing.expectEqualStrings(publisher, got.fields[1]);
    try testing.expectEqualStrings(track, got.track);
    try testing.expectEqual(1 + 2 * @as(u64, index), got.request_id);
    return id;
}

fn stopSending(peer: *Peer, id: u64) !void {
    var frame: [16]u8 = undefined;
    frame[0] = 0x05;
    var n: usize = 1 + try bolt.quic.writeVarint(frame[1..], id);
    frame[n] = 0;
    n += 1;
    try peer.packet(frame[0..n]);
}

test "a namespace is published once per session and ends with its done message" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var bob = try Peer.join("bob");
    defer bob.close();

    const offer = try askNamespace(&alice, message.publish_namespace_type, &.{ "demo", "alice" });
    _ = try alice.expectOk(offer, 0);
    const again = try askNamespace(&alice, message.publish_namespace_type, &.{ "demo", "alice" });
    try alice.expectError(again, 0, message.err_not_supported);
    const foreign = try askNamespace(&alice, message.publish_namespace_type, &.{"other"});
    try alice.expectError(foreign, 0, message.err_unauthorized);

    var body: [64]u8 = undefined;
    try alice.send(offer, body[0..try message.writeNamespaceNotice(&body, true, &.{})], false);
    const watch = try askNamespace(&bob, message.subscribe_namespace_type, &.{"demo"});
    try bob.drain();
    _ = try bob.expectOk(watch, 0);
    var buf: [256]u8 = undefined;
    try testing.expectError(error.Truncated, bob.answer(watch, 1, &buf));
    const back = try askNamespace(&alice, message.publish_namespace_type, &.{ "demo", "alice" });
    _ = try alice.expectOk(back, 0);
}

test "a namespace subscriber sees the current namespaces, each change, and nothing after it stops" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var carol = try Peer.join("carol");
    defer carol.close();
    var bob = try Peer.join("bob");
    defer bob.close();

    _ = try askNamespace(&alice, message.publish_namespace_type, &.{ "demo", "alice" });
    const watch = try askNamespace(&bob, message.subscribe_namespace_type, &.{"demo"});
    try bob.drain();
    _ = try bob.expectOk(watch, 0);
    try expectNotice(&bob, watch, 1, message.namespace_type, "/alice");

    const offer = try askNamespace(&carol, message.publish_namespace_type, &.{ "demo", "carol" });
    try bob.drain();
    try expectNotice(&bob, watch, 2, message.namespace_type, "/carol");
    try stopSending(&carol, offer);
    try bob.drain();
    try expectNotice(&bob, watch, 3, message.namespace_done_type, "/carol");
    bind.onClose(alice.conn);
    try bob.drain();
    try expectNotice(&bob, watch, 4, message.namespace_done_type, "/alice");

    try stopSending(&bob, watch);
    _ = try askNamespace(&carol, message.publish_namespace_type, &.{ "demo", "carol" });
    try bob.drain();
    var buf: [1024]u8 = undefined;
    try testing.expectError(error.Truncated, bob.answer(watch, 5, &buf));
}

test "a tracks subscriber gets PUBLISH for each track and stops with STOP_SENDING" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var bob = try Peer.join("bob");
    defer bob.close();
    const camera = try alice.publish("camera");
    try alice.put(camera, 1, 0, "early");

    const watch = try askNamespace(&bob, message.subscribe_tracks_type, &.{ "demo", "alice" });
    try bob.drain();
    _ = try bob.expectOk(watch, 0);
    _ = try expectPublished(&bob, 0, "alice", "camera");
    const mic = try alice.publish("mic");
    try bob.drain();
    const heard = try expectPublished(&bob, 1, "alice", "mic");
    try alice.put(camera, 1, 1, "late");
    try alice.put(mic, 1, 0, "sound");
    try bob.expectObjects("early late sound");

    // Ending one track finishes its stream. Cancelling the request keeps the tracks already published.
    try stopSending(&bob, heard);
    try stopSending(&bob, watch);
    _ = try alice.publish("screen");
    try alice.put(mic, 1, 1, "unheard");
    try alice.put(camera, 1, 2, "last");
    try bob.expectObjects("early late sound last");
    var buf: [256]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), (try bob.stream(9, &buf)).data.len);
}

test "a subscribe-only token takes tracks and still cannot publish" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    _ = try alice.publish("camera");
    var token: [256]u8 = undefined;
    var scratch: [512]u8 = undefined;
    const resp = room.call(&scratch, .POST, "/v1/token", &api, "{\"room\":\"demo\",\"identity\":\"eve\",\"publish\":false}");
    var eve = try Peer.connect("eve");
    defer eve.close();
    try eve.setup(room.jsonString(resp.body, "token", &token) orelse return error.TestUnexpectedResult);
    _ = try askNamespace(&eve, message.subscribe_tracks_type, &.{ "demo", "alice" });
    try eve.drain();
    _ = try expectPublished(&eve, 0, "alice", "camera");
    try eve.expectError(try eve.publishAs("camera", 7), 0, message.err_unauthorized);
    try eve.expectError(try askNamespace(&eve, message.publish_namespace_type, &.{"demo"}), 0, message.err_unauthorized);
}

/// Publish sixteen tracks, `t0` to `t15`, and return their aliases.
fn sixteen(peer: *Peer) ![16]u64 {
    var aliases: [16]u64 = undefined;
    for (&aliases, 0..) |*alias, i| {
        var name: [8]u8 = undefined;
        alias.* = try peer.publish(try std.fmt.bufPrint(&name, "t{d}", .{i}));
    }
    return aliases;
}

test "a track past the subscription cap is skipped and the others keep flowing" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var carol = try Peer.join("carol");
    defer carol.close();
    var bob = try Peer.join("bob");
    defer bob.close();
    const aliases = try sixteen(&alice);
    const extra = try carol.publish("extra");

    const watch = try askNamespace(&bob, message.subscribe_tracks_type, &.{ "demo", "alice" });
    const wider = try askNamespace(&bob, message.subscribe_tracks_type, &.{ "demo", "carol" });
    try bob.drain();
    _ = try bob.expectOk(watch, 0);
    for (0..16) |i| {
        var name: [8]u8 = undefined;
        _ = try expectPublished(&bob, i, "alice", try std.fmt.bufPrint(&name, "t{d}", .{i}));
    }
    var buf: [1024]u8 = undefined;
    const skipped = try bob.answer(wider, 1, &buf);
    try testing.expectEqual(message.publish_skipped_type, skipped.type_id);
    try testing.expectEqualStrings("extra", (try message.readPublishSkipped(skipped.body)).track);
    try carol.put(extra, 1, 0, "unheard");
    try alice.put(aliases[0], 1, 0, "first");
    try alice.put(aliases[15], 1, 0, "sixteenth");
    try bob.expectObjects("first sixteenth");
}

test "the seventeenth subscribe is refused and the first sixteen keep flowing" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var carol = try Peer.join("carol");
    defer carol.close();
    var bob = try Peer.join("bob");
    defer bob.close();
    const aliases = try sixteen(&alice);
    _ = try carol.publish("extra");
    var last: u64 = 0;
    for (0..16) |i| {
        var name: [8]u8 = undefined;
        last = try bob.subscribe("alice", try std.fmt.bufPrint(&name, "t{d}", .{i}));
    }
    try bob.expectError(try bob.subscribe("carol", "extra"), 0, message.err_excessive_load);
    for (aliases) |alias| {
        try alice.put(alias, 1, 0, "x");
        try bob.drain();
    }
    try bob.expectObjects("x x x x x x x x x x x x x x x x");
    try stopSending(&bob, last);
    var buf: [256]u8 = undefined;
    const freed = try bob.subscribe("carol", "extra");
    try testing.expectEqual(message.subscribe_ok_type, (try bob.answer(freed, 0, &buf)).type_id);
}

test "a subscriber is told when its track ends" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var bob = try Peer.join("bob");
    defer bob.close();
    _ = try alice.publish("camera");
    const sub = try bob.subscribe("alice", "camera");
    bind.onClose(alice.conn);
    try bob.drain();
    var buf: [256]u8 = undefined;
    const msg = try bob.answer(sub, 1, &buf);
    try testing.expectEqual(message.publish_done_type, msg.type_id);
    try testing.expect((try bob.stream(sub, &buf)).fin);
}

test "a joined peer reads GOAWAY, and one without SETUP does not" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var bob = try Peer.connect("bob");
    defer bob.close();
    try bob.packet(&.{0x01});

    try testing.expectEqual(@as(usize, 2), bind.drain(.announce));
    _ = bind.drain(.announce);
    try alice.drain();
    try bob.drain();
    var buf: [256]u8 = undefined;
    const bye = try alice.answer(3, 1, &buf);
    try testing.expectEqual(message.goaway_type, bye.type_id);
    try testing.expectError(error.Truncated, alice.answer(3, 2, &buf));
    try testing.expectEqual(@as(usize, 0), (try bob.stream(3, &buf)).data.len);
}

test "after GOAWAY queued objects arrive, new requests are refused, and the connection closes" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var bob = try Peer.join("bob");
    defer bob.close();
    const camera = try alice.publish("camera");
    _ = try bob.subscribe("alice", "camera");
    try bob.drain();
    try alice.put(camera, 1, 0, "last");

    try testing.expectEqual(@as(usize, 2), bind.drain(.announce));
    // Bob's object still waits, so only Alice may close.
    try testing.expectEqual(@as(?u64, null), bob.closed);
    const late = try bob.subscribe("alice", "camera");
    try bob.expectError(late, 0, message.err_going_away);
    const refused = try alice.publishAs("mic", 900);
    try alice.expectError(refused, 0, message.err_going_away);
    try testing.expect(bind.drain(.finish) > 0);
    try bob.expectObjects("last");
    try alice.drain();

    try testing.expectEqual(@as(usize, 0), bind.drain(.finish));
    try bob.keep(bob.conn.send_buf[0..bob.conn.send_len]);
    try testing.expectEqual(@as(?u64, message.close_none), bob.closed);
}

test "start returns when it is stopped" {
    const run = struct {
        fn run(result: *anyerror!void) void {
            result.* = room.start(.{ .address = "127.0.0.1", .port = 0, .api_key = "dev" });
        }
    }.run;
    var result: anyerror!void = error.Unset;
    const thread = try std.Thread.spawn(.{}, run, .{&result});
    // The signal has its default action until `start` has installed the stop path.
    while (true) {
        var now: std.posix.Sigaction = undefined;
        std.posix.sigaction(.INT, null, &now);
        if (now.handler.handler != std.posix.SIG.DFL) break;
        try std.Thread.yield();
    }
    try std.posix.raise(.INT);
    thread.join();
    room.shutdown();
    try result;
}

test "an oversized control message closes the session, and so does a SETUP limit below the draft's" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    _ = try alice.publish("camera");
    var head: [16]u8 = undefined;
    var n = try codec.writeVi(&head, message.subscribe_type);
    n += try codec.writeVi(head[n..], message.default_max_control + 1);
    _ = try alice.request(head[0..n]);
    try testing.expectEqual(@as(?u64, message.close_field_length), alice.closed);

    var bob = try Peer.connect("bob");
    defer bob.close();
    var token: [256]u8 = undefined;
    var body: [512]u8 = undefined;
    n = try message.writeSetup(&body, .{ .path = "/demo", .token = try mint(&token, "bob"), .max_control_message_size = 100_000 });
    const at = std.mem.lastIndexOf(u8, body[0..n], body[n - 3 .. n]).?;
    // The limit is the last option. Lower it in place.
    @memcpy(body[at..n], &[_]u8{ 0xC0, 0x10, 0x00 });
    try bob.send(2, body[0..n], false);
    try testing.expectEqual(@as(?u64, message.close_protocol), bob.closed);
    try testing.expectEqual(@as(usize, 0), (try bob.stream(3, &body)).data.len);
}

test "an aliased token grants what the raw token does, and an unknown alias is refused" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    _ = try alice.publish("camera");

    // Bob joins with a token that cannot subscribe.
    var bob = try Peer.connect("bob");
    defer bob.close();
    var token: [256]u8 = undefined;
    var body: [1024]u8 = undefined;
    const publish_only = try mintAs(&token, "bob", ",\"subscribe\":false");
    try bob.send(2, body[0..try message.writeSetup(&body, .{ .path = "/demo", .token = publish_only, .token_alias = 1 })], false);
    var buf: [512]u8 = undefined;
    const answer = try message.readSetup((try bob.answer(3, 0, &buf)).body, true);
    try testing.expectEqual(@as(u64, auth.cache_size), answer.max_auth_cache);

    try bob.expectError(try bob.subscribeAs("camera", .{ .use = 1 }), 0, message.err_unauthorized);
    try bob.expectError(try bob.subscribeAs("camera", .{ .use = 2 }), 0, message.err_malformed_token);
    var full: [256]u8 = undefined;
    const both = try mint(&full, "bob");
    // The request fails, but its alias stays.
    try bob.expectError(try bob.subscribeAs("none", .{ .register = .{ .alias = 2, .value = both } }), 0, message.err_does_not_exist);
    const sub = try bob.subscribeAs("camera", .{ .use = 2 });
    try testing.expectEqual(message.subscribe_ok_type, (try bob.answer(sub, 0, &buf)).type_id);

    var other: [256]u8 = undefined;
    try bob.expectError(try bob.subscribeAs("camera", .{ .value = try mint(&other, "carol") }), 0, message.err_unauthorized);
    _ = try bob.subscribeAs("camera", .{ .register = .{ .alias = 2, .value = both } });
    try testing.expectEqual(@as(?u64, message.close_token_duplicate), bob.closed);
}

test "object properties survive subgroup and datagram delivery, and a truncated block is dropped" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var bob = try Peer.join("bob");
    defer bob.close();

    const camera = try alice.publish("camera");
    _ = try bob.subscribe("alice", "camera");

    const props = [_]u8{ 0x02, 0x01, 0x7f };
    var wire: [128]u8 = undefined;
    const n = try object.writeStream(&wire, .{
        .alias = camera,
        .group = 1,
        .object_id = 0,
        .properties = &props,
        .payload = "sub",
        .first_object = true,
    });
    const stream_id = alice.next_uni;
    alice.next_uni += 4;
    try alice.send(stream_id, wire[0..n], true);

    var dgram: [128]u8 = undefined;
    const dn = try object.writeObjectDatagram(&dgram, .{
        .alias = camera,
        .group = 1,
        .object_id = 1,
        .properties = &props,
        .payload = "dg",
    });
    try alice.sendDatagram(dgram[0..dn]);

    // Truncated property block in a subgroup stream (claims 5 property bytes, ends after 1).
    var bad: [32]u8 = undefined;
    var bn = try codec.writeVi(&bad, 0x31);
    bn += try codec.writeVi(bad[bn..], camera);
    bn += try codec.writeVi(bad[bn..], 2);
    bn += try codec.writeVi(bad[bn..], 0);
    bn += try codec.writeVi(bad[bn..], 5);
    bad[bn] = 0xaa;
    bn += 1;
    const bad_stream = alice.next_uni;
    alice.next_uni += 4;
    try alice.send(bad_stream, bad[0..bn], true);

    // Truncated property block in a datagram.
    var bad_dg: [32]u8 = undefined;
    var bdn = try codec.writeVi(&bad_dg, 0x09);
    bdn += try codec.writeVi(bad_dg[bdn..], camera);
    bdn += try codec.writeVi(bad_dg[bdn..], 2);
    bdn += try codec.writeVi(bad_dg[bdn..], 1);
    bdn += try codec.writeVi(bad_dg[bdn..], 4);
    bad_dg[bdn] = 0xbb;
    bdn += 1;
    try alice.sendDatagram(bad_dg[0..bdn]);

    try bob.drain();
    var buf: [256]u8 = undefined;
    const got_stream = try bob.stream(7, &buf);
    try testing.expect(got_stream.fin);
    const got_sub = try object.readSubgroup(got_stream.data);
    try testing.expectEqualStrings("sub", got_sub.payload);
    try testing.expectEqualSlices(u8, &props, got_sub.properties);
    // No second subgroup stream arrived from the truncated object.
    try testing.expectEqual(@as(usize, 0), (try bob.stream(11, &buf)).data.len);

    try testing.expectEqual(@as(usize, 1), bob.dgrams.items.len);
    const got_dg = try object.readDatagram(bob.datagram(0));
    try testing.expectEqualStrings("dg", got_dg.payload);
    try testing.expectEqualSlices(u8, &props, got_dg.properties);
}

test "one subgroup stream carries several objects, and a truncated second waits for more bytes" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var bob = try Peer.join("bob");
    defer bob.close();

    const camera = try alice.publish("camera");
    _ = try bob.subscribe("alice", "camera");

    // Header (subgroup 0, default priority, first object) + object 0 ("one") + object 1 ("two").
    var raw: [128]u8 = undefined;
    var n = try codec.writeVi(&raw, 0x70);
    n += try codec.writeVi(raw[n..], camera);
    n += try codec.writeVi(raw[n..], 4);
    n += try codec.writeVi(raw[n..], 0);
    n += try codec.writeBytes(raw[n..], "one");
    const split = n + 2; // cuts into object 1's payload
    n += try codec.writeVi(raw[n..], 0); // delta 0 => object_id = 1
    n += try codec.writeBytes(raw[n..], "two");

    const id = alice.next_uni;
    alice.next_uni += 4;
    try alice.send(id, raw[0..split], false);
    try bob.expectObjects("one");

    try alice.send(id, raw[split..n], true);
    try bob.expectObjects("one two");
}

test "nonzero subgroup ids stay distinct in the same group" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var bob = try Peer.join("bob");
    defer bob.close();

    const camera = try alice.publish("camera");
    _ = try bob.subscribe("alice", "camera");

    var wire: [128]u8 = undefined;
    const n0 = try object.writeStream(&wire, .{ .alias = camera, .group = 3, .subgroup = 0, .object_id = 0, .payload = "base" });
    const s0 = alice.next_uni;
    alice.next_uni += 4;
    try alice.send(s0, wire[0..n0], true);

    const n1 = try object.writeStream(&wire, .{ .alias = camera, .group = 3, .subgroup = 1, .object_id = 1, .payload = "enh" });
    const s1 = alice.next_uni;
    alice.next_uni += 4;
    try alice.send(s1, wire[0..n1], true);

    try bob.drain();
    var buf0: [256]u8 = undefined;
    var buf1: [256]u8 = undefined;
    const o0 = try object.readSubgroup((try bob.stream(7, &buf0)).data);
    const o1 = try object.readSubgroup((try bob.stream(11, &buf1)).data);
    try testing.expectEqual(@as(u64, 0), o0.subgroup);
    try testing.expectEqualStrings("base", o0.payload);
    try testing.expectEqual(@as(u64, 1), o1.subgroup);
    try testing.expectEqualStrings("enh", o1.payload);
}

test "end of group is stored and forwarded on a subgroup and on a datagram" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var bob = try Peer.join("bob");
    defer bob.close();

    const camera = try alice.publish("camera");
    _ = try bob.subscribe("alice", "camera");

    // Two objects on one subgroup stream with the END_OF_GROUP flag (0x08).
    var raw: [128]u8 = undefined;
    var n = try codec.writeVi(&raw, 0x38);
    n += try codec.writeVi(raw[n..], camera);
    n += try codec.writeVi(raw[n..], 1);
    n += try codec.writeVi(raw[n..], 0);
    n += try codec.writeBytes(raw[n..], "first");
    n += try codec.writeVi(raw[n..], 0);
    n += try codec.writeBytes(raw[n..], "last");
    const sid = alice.next_uni;
    alice.next_uni += 4;
    try alice.send(sid, raw[0..n], true);

    // Datagram with end_of_group.
    var dg: [64]u8 = undefined;
    const dn = try object.writeObjectDatagram(&dg, .{
        .alias = camera,
        .group = 2,
        .object_id = 0,
        .payload = "fin",
        .end_of_group = true,
    });
    try alice.sendDatagram(dg[0..dn]);

    try bob.drain();
    var buf0: [256]u8 = undefined;
    var buf1: [256]u8 = undefined;
    const first = try object.readSubgroup((try bob.stream(7, &buf0)).data);
    const second = try object.readSubgroup((try bob.stream(11, &buf1)).data);
    try testing.expect(!first.end_of_group);
    try testing.expectEqualStrings("first", first.payload);
    try testing.expect(second.end_of_group);
    try testing.expectEqualStrings("last", second.payload);

    try testing.expectEqual(@as(usize, 1), bob.dgrams.items.len);
    const got_dg = try object.readDatagram(bob.datagram(0));
    try testing.expect(got_dg.end_of_group);
    try testing.expectEqualStrings("fin", got_dg.payload);

    // Late subscriber sees the stored end-of-group bit too.
    var carol = try Peer.join("carol");
    defer carol.close();
    _ = try carol.subscribe("alice", "camera");
    try carol.drain();
    var buf2: [256]u8 = undefined;
    const stored = try object.readSubgroup((try carol.stream(7, &buf2)).data);
    try testing.expect(stored.end_of_group);
    try testing.expectEqualStrings("fin", stored.payload);
}

test "a status datagram is stored and forwarded, and status plus end of group is dropped" {
    try open();
    defer room.shutdown();
    var alice = try Peer.join("alice");
    defer alice.close();
    var bob = try Peer.join("bob");
    defer bob.close();

    const camera = try alice.publish("camera");
    _ = try bob.subscribe("alice", "camera");

    var dg: [64]u8 = undefined;
    const n = try object.writeObjectDatagram(&dg, .{
        .alias = camera,
        .group = 5,
        .object_id = 3,
        .status = object.status_end_of_group,
    });
    try alice.sendDatagram(dg[0..n]);

    // Illegal status + end_of_group datagram (0x20 | 0x02 | 0x08).
    dg[0] |= 0x02;
    try alice.sendDatagram(dg[0..n]);

    try bob.drain();
    try testing.expectEqual(@as(usize, 1), bob.dgrams.items.len);
    const got = try object.readDatagram(bob.datagram(0));
    try testing.expectEqual(@as(u64, 5), got.group);
    try testing.expectEqual(@as(u64, 3), got.object_id);
    try testing.expectEqual(@as(?u64, object.status_end_of_group), got.status);
    try testing.expectEqual(@as(usize, 0), got.payload.len);
}

fn pair(alice: *Peer, bob: *Peer) !u64 {
    try open();
    alice.* = try Peer.join("alice");
    bob.* = try Peer.join("bob");
    return alice.publish("camera");
}

test "descending group order sends the newer stored group first" {
    var alice: Peer = undefined;
    var bob: Peer = undefined;
    const camera = try pair(&alice, &bob);
    defer room.shutdown();
    defer alice.close();
    defer bob.close();
    try alice.put(camera, 1, 0, "a0");
    try alice.put(camera, 1, 1, "a1");
    try alice.put(camera, 2, 0, "b0");
    const all: param.Filter = .{ .start = .{ .group = 0, .object = 0 } };
    const id = try bob.subscribeWith(.{ .location = all, .order = .descending });
    try bob.expectObjects("b0 a0 a1");
    try bob.send(id, "", true);
    var carol = try Peer.join("carol");
    defer carol.close();
    _ = try carol.subscribeWith(.{ .location = all });
    try carol.expectObjects("a0 a1 b0");
}

test "an absolute start delivers the stored objects from there, then the live tail" {
    var alice: Peer = undefined;
    var bob: Peer = undefined;
    const camera = try pair(&alice, &bob);
    defer room.shutdown();
    defer alice.close();
    defer bob.close();
    for ([_][]const u8{ "one", "two", "three" }, 0..) |text, i| try alice.put(camera, 1, i, text);
    _ = try bob.subscribeWith(.{ .location = .{ .start = .{ .group = 1, .object = 1 } } });
    var carol = try Peer.join("carol");
    defer carol.close();
    _ = try carol.subscribeWith(.{ .location = .{ .start = .{ .group = 2, .object = 0 } } });
    var dave = try Peer.join("dave");
    defer dave.close();
    _ = try dave.subscribeWith(.{});
    try alice.put(camera, 1, 3, "four");
    try alice.put(camera, 2, 0, "later");
    try bob.expectObjects("two three four later");
    try carol.expectObjects("later");
    try dave.expectObjects("three four later");
}

test "range filters drop other subgroups until an update clears them" {
    var alice: Peer = undefined;
    var bob: Peer = undefined;
    const camera = try pair(&alice, &bob);
    defer room.shutdown();
    defer alice.close();
    defer bob.close();
    const id = try bob.subscribeWith(.{ .subgroups = param.Ranges.of(&.{.{ .start = 0, .end = 0 }}) });
    const Put = struct {
        fn layer(peer: *Peer, alias: u64, object_id: u64, subgroup: u64, payload: []const u8) !void {
            var wire: [256]u8 = undefined;
            const n = try object.writeStream(&wire, .{ .alias = alias, .group = 1, .subgroup = subgroup, .object_id = object_id, .payload = payload });
            const uni = peer.next_uni;
            peer.next_uni += 4;
            try peer.send(uni, wire[0..n], true);
        }
    };
    try Put.layer(&alice, camera, 0, 0, "base");
    try Put.layer(&alice, camera, 1, 1, "hidden");
    try bob.expectObjects("base");
    try bob.update(id, .{ .subgroups = .{} });
    try Put.layer(&alice, camera, 2, 1, "shown");
    try bob.expectObjects("base shown");
    try bob.update(id, .{ .object_ids = param.Ranges.of(&.{.{ .start = 4, .end = 5 }}) });
    try alice.put(camera, 1, 3, "low");
    try alice.put(camera, 1, 4, "in");
    try bob.expectObjects("base shown in");
}

test "an invalid range filter is refused and other subscriptions go on" {
    var alice: Peer = undefined;
    var bob: Peer = undefined;
    const camera = try pair(&alice, &bob);
    defer room.shutdown();
    defer alice.close();
    defer bob.close();
    _ = try bob.subscribeWith(.{});
    var body: [256]u8 = undefined;
    const n = try message.writeSubscribeWith(&body, bob.requestId(), &.{ "demo", "alice" }, "camera", .{
        .subgroups = param.Ranges.of(&.{.{ .start = 4, .end = 4 }}),
    });
    // The last range ends in the middle of its varint.
    body[n - 1] = 0x80;
    const id = try bob.request(body[0..n]);
    try bob.expectError(id, 0, message.err_invalid_filter);
    try alice.put(camera, 1, 0, "on");
    try bob.expectObjects("on");
}

test "fill opens one fetch stream and live objects stay on subgroup streams" {
    var alice: Peer = undefined;
    var bob: Peer = undefined;
    const camera = try pair(&alice, &bob);
    defer room.shutdown();
    defer alice.close();
    defer bob.close();
    try alice.put(camera, 4, 0, "origin");
    try alice.put(camera, 4, 1, "delta");
    _ = try bob.subscribeWith(.{ .fill = .{ .location = .{ .relative = 1 } } });
    try alice.put(camera, 4, 2, "live");
    try bob.drain();
    var buf: [1024]u8 = undefined;
    const got = try bob.stream(7, &buf);
    try testing.expect(got.fin);
    var reader: message.FetchReader = .{ .buf = got.data[2..] };
    try testing.expectEqualStrings("origin", (try reader.next()).?.payload);
    try testing.expectEqualStrings("delta", (try reader.next()).?.payload);
    const live = try object.readSubgroup((try bob.stream(11, &buf)).data);
    try testing.expectEqualStrings("live", live.payload);

    // STOP_SENDING on the fill stream leaves the subscription up.
    try bob.packet(&.{ 0x05, 7, 0 });
    try alice.put(camera, 4, 3, "more");
    try bob.drain();
    const more = try object.readSubgroup((try bob.stream(15, &buf)).data);
    try testing.expectEqualStrings("more", more.payload);
}

test "a full queue drops the lower priority object and keeps arrival order" {
    var alice: Peer = undefined;
    var bob: Peer = undefined;
    const camera = try pair(&alice, &bob);
    defer room.shutdown();
    defer alice.close();
    defer bob.close();
    const mic = try alice.publish("mic");
    _ = try bob.subscribeWith(.{ .priority = 200 });
    var body: [256]u8 = undefined;
    const n = try message.writeSubscribe(&body, bob.requestId(), &.{ "demo", "alice" }, "mic", 1);
    _ = try bob.request(body[0..n]);
    // The first ones leave at once. After that nothing does, and each new one has no room.
    var sent: u64 = 0;
    while (bind.dropped() == 0) : (sent += 1) {
        try testing.expect(sent < 64);
        try alice.put(camera, 1, sent, &@as([900]u8, @splat('v')));
    }
    try testing.expectEqual(@as(u64, 1), bind.dropped());
    try alice.put(mic, 1, 0, "voice");
    try testing.expectEqual(@as(u64, 2), bind.dropped());
    try bob.drain();
    var got: [4096]u8 = undefined;
    var voices: usize = 0;
    var videos: u64 = 0;
    var id: u64 = 7;
    while (id < 7 + 4 * 64) : (id += 4) {
        const one = object.readSubgroup((try bob.stream(id, &got)).data) catch continue;
        if (std.mem.eql(u8, one.payload, "voice")) voices += 1 else {
            try testing.expectEqual(videos, one.object_id);
            videos += 1;
        }
    }
    try testing.expectEqual(@as(usize, 1), voices);
    // The refused one, and the newest that made room for the voice.
    try testing.expectEqual(sent - 2, videos);
}

test "an object that waits past its delivery timeout is dropped" {
    var alice: Peer = undefined;
    var bob: Peer = undefined;
    const camera = try pair(&alice, &bob);
    defer room.shutdown();
    defer alice.close();
    defer bob.close();
    var carol = try Peer.join("carol");
    defer carol.close();
    _ = try bob.subscribeWith(.{ .object_timeout = 50 });
    _ = try carol.subscribeWith(.{});
    try alice.fill(camera, 8);
    bind.advanceClock(1000);
    try alice.put(camera, 1, 8, "fresh");
    var got: [8192]u8 = undefined;
    try bob.drain();
    const text = try bob.objects(&got);
    try testing.expect(text.len < 8 * 900);
    try testing.expect(std.mem.endsWith(u8, text, " fresh"));
    try testing.expect(bind.dropped() > 0);
    var all: [16384]u8 = undefined;
    try carol.drain();
    try testing.expectEqual(8 * 901 + 5, (try carol.objects(&all)).len);
}

test "a notify names the largest object, then the pause" {
    var alice: Peer = undefined;
    var bob: Peer = undefined;
    const camera = try pair(&alice, &bob);
    defer room.shutdown();
    defer alice.close();
    defer bob.close();
    const id = try bob.subscribeWith(.{});
    try testing.expect(try bob.lastNotify(id) == null);
    try alice.put(camera, 3, 0, "one");
    try alice.put(camera, 3, 1, "two");
    try bob.expectObjects("one two");
    try testing.expectEqual(param.Location{ .group = 3, .object = 1 }, (try bob.lastNotify(id)).?.largest.?);
    try bob.update(id, .{ .paused = true });
    try testing.expect((try bob.lastNotify(id)).?.paused.?);
    try alice.put(camera, 3, 2, "quiet");
    try bob.expectObjects("one two");
}
