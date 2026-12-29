const std = @import("std");
const udp = @import("../udp.zig");
const stun = @import("stun.zig");

/// The TURN port. It answers a STUN Binding request. Anything else gets no reply.
pub const Server = struct {
    pub fn onPacket(_: *Server, fd: std.posix.fd_t, packet: []const u8, from: udp.Peer) void {
        var buf: [256]u8 = undefined;
        const reply = answer(packet, .{ .ip4 = .{
            .bytes = @bitCast(from.addr),
            .port = std.mem.bigToNative(u16, from.port),
        } }, &buf) orelse return;
        udp.send(fd, reply, from);
    }
};

fn answer(packet: []const u8, from: stun.Address, buf: []u8) ?[]const u8 {
    const msg = stun.read(packet) catch return null;
    if (msg.class != .request or msg.method != stun.binding) return null;
    return bindingReply(&msg, from, buf) catch null;
}

fn bindingReply(msg: *const stun.Message, from: stun.Address, buf: []u8) stun.Error![]const u8 {
    // An attribute below 0x8000 has to be understood (RFC 8489 §6.3.1).
    var unknown: [16]u8 = undefined;
    var n: usize = 0;
    var it = msg.attrs();
    while (it.next()) |attr| {
        if (attr.type_id >= 0x8000 or known(attr.type_id) or n == unknown.len) continue;
        std.mem.writeInt(u16, unknown[n..][0..2], attr.type_id, .big);
        n += 2;
    }
    var out = try stun.Writer.init(buf, if (n == 0) .success else .failure, stun.binding, msg.transaction);
    if (n == 0) {
        try out.xorAddress(stun.attr_xor_address, from);
    } else {
        try out.errorCode(420, "Unknown Attribute");
        try out.attr(stun.attr_unknown, unknown[0..n]);
    }
    if (msg.find(stun.attr_fingerprint) != null) try out.fingerprint();
    return out.bytes();
}

fn known(type_id: u16) bool {
    return switch (type_id) {
        stun.attr_username, stun.attr_integrity, stun.attr_realm, stun.attr_nonce => true,
        else => false,
    };
}

test "a binding request returns the sender address" {
    var server: Server = .{};
    var listener: udp.Listener(Server) = .{ .context = &server };
    try listener.start("127.0.0.1", 0);
    defer listener.stop();
    var client = try udp.TestClient.init();
    defer client.deinit();

    const id: [12]u8 = "zstreamkit-1".*;
    var buf: [128]u8 = undefined;
    var out = try stun.Writer.init(&buf, .request, stun.binding, id);
    try out.fingerprint();
    // The malformed packet goes first. The only reply has to be for the good one.
    client.sendTo(listener.port, out.bytes()[0..21]);
    client.sendTo(listener.port, out.bytes());

    var got: [256]u8 = undefined;
    const reply = (try client.reply(&got, 2000)) orelse return error.NoReply;
    const msg = try stun.read(reply);
    try std.testing.expectEqual(stun.Class.success, msg.class);
    try std.testing.expectEqual(id, msg.transaction);
    try std.testing.expect(msg.find(stun.attr_fingerprint) != null);
    const address = (try msg.xorAddress(stun.attr_xor_address)).?;
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, address.ip4.bytes);
    try std.testing.expectEqual(client.port, address.ip4.port);
    try std.testing.expect(try client.reply(&got, 50) == null);
}

test "an unknown required attribute is 420 and other messages get no reply" {
    const from: stun.Address = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 9 } };
    const id: [12]u8 = @splat(7);
    var buf: [128]u8 = undefined;
    var reply_buf: [256]u8 = undefined;
    var out = try stun.Writer.init(&buf, .request, stun.binding, id);
    try out.attr(0x7abc, "x");
    const msg = try stun.read(answer(out.bytes(), from, &reply_buf).?);
    try std.testing.expectEqual(stun.Class.failure, msg.class);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 4, 20 }, msg.find(stun.attr_error).?.value[0..4]);
    try std.testing.expectEqualSlices(u8, &.{ 0x7a, 0xbc }, msg.find(stun.attr_unknown).?.value);

    // Replying to a response would let two servers answer each other forever.
    const success = try stun.Writer.init(&buf, .success, stun.binding, id);
    try std.testing.expect(answer(success.bytes(), from, &reply_buf) == null);
    const other = try stun.Writer.init(&buf, .request, 0x003, id);
    try std.testing.expect(answer(other.bytes(), from, &reply_buf) == null);
}
