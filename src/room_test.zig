//! Gate tests that drive the relay through QUIC frames, the way a peer sees it.
const std = @import("std");
const bolt = @import("bolt");
const bind = @import("moq/bind.zig");
const message = @import("moq/message.zig");
const object = @import("moq/object.zig");
const relay = @import("relay.zig");
const room = @import("room.zig");

const testing = std.testing;
const api = [_]bolt.Header{.{ .name = "authorization", .value = "Bearer dev" }};

const Peer = struct {
    const Piece = struct { id: u64, offset: u64, at: usize, len: usize, fin: bool };
    const Sent = struct { id: u64, offset: u64 };

    conn: *bolt.quic.QuicConn,
    identity: []const u8,
    pieces: std.ArrayList(Piece) = .empty,
    bytes: std.ArrayList(u8) = .empty,
    sent: std.ArrayList(Sent) = .empty,
    next_bidi: u64 = 0,
    next_uni: u64 = 6,
    next_request: u64 = 0,
    next_alias: u64,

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
        self.sent.deinit(testing.allocator);
        bolt.quic.destroy(testing.allocator, self.conn);
    }

    /// Hand one packet to the relay and keep what it answers.
    fn packet(self: *Peer, frames: []const u8) !void {
        var out: [1200]u8 = undefined;
        const n = bind.onPacket(self.conn, frames, &out);
        try self.keep(out[0..n]);
    }

    /// Read everything the relay still has queued for this peer.
    fn drain(self: *Peer) !void {
        while (true) {
            const n = self.conn.send_len;
            try self.keep(self.conn.send_buf[0..n]);
            self.conn.send_len = 0;
            const before = self.pieces.items.len;
            try self.packet(&.{0x01});
            if (n == 0 and self.conn.send_len == 0 and self.pieces.items.len == before) return;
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

fn mint(dst: []u8, identity: []const u8) ![]const u8 {
    var scratch: [512]u8 = undefined;
    var body: [128]u8 = undefined;
    const text = try std.fmt.bufPrint(&body, "{{\"room\":\"demo\",\"identity\":\"{s}\"}}", .{identity});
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
