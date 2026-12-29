const std = @import("std");
const udp = @import("../udp.zig");

pub const Kind = enum { stun, dtls, rtp, unknown };

/// The first byte tells the protocols on one socket apart (RFC 7983 §7).
pub fn classify(packet: []const u8) Kind {
    if (packet.len == 0) return .unknown;
    return switch (packet[0]) {
        0...3 => .stun,
        20...63 => .dtls,
        128...191 => .rtp,
        else => .unknown,
    };
}

/// The media socket. ICE, DTLS, and SRTP attach here. Until they do, a packet is only counted.
pub const Media = struct {
    counts: std.EnumArray(Kind, std.atomic.Value(u64)) = .initFill(.init(0)),

    pub fn onPacket(self: *Media, _: std.posix.fd_t, packet: []const u8, _: udp.Peer) void {
        _ = self.counts.getPtr(classify(packet)).fetchAdd(1, .monotonic);
    }

    pub fn count(self: *Media, kind: Kind) u64 {
        return self.counts.getPtr(kind).load(.monotonic);
    }
};

test "the first byte picks the protocol" {
    try std.testing.expectEqual(Kind.unknown, classify(""));
    const cases = [_]struct { u8, Kind }{
        .{ 0, .stun },  .{ 3, .stun },  .{ 4, .unknown },   .{ 19, .unknown },
        .{ 20, .dtls }, .{ 63, .dtls }, .{ 64, .unknown },  .{ 127, .unknown },
        .{ 128, .rtp }, .{ 191, .rtp }, .{ 192, .unknown }, .{ 255, .unknown },
    };
    for (cases) |case| try std.testing.expectEqual(case[1], classify(&.{case[0]}));
}

test "the media socket counts each class" {
    var media: Media = .{};
    var listener: udp.Listener(Media) = .{ .context = &media };
    try listener.start("127.0.0.1", 0);
    defer listener.stop();
    var client = try udp.TestClient.init();
    defer client.deinit();

    for ([_]u8{ 0, 22, 128, 255 }) |first| client.sendTo(listener.port, &.{ first, 0, 0, 0 });
    // The unknown packet is last, and one socket keeps loopback order.
    var none: [1]u8 = undefined;
    var tries: u8 = 0;
    while (media.count(.unknown) == 0 and tries < 100) : (tries += 1) {
        try std.testing.expect(try client.reply(&none, 20) == null);
    }
    for (std.enums.values(Kind)) |kind| try std.testing.expectEqual(@as(u64, 1), media.count(kind));
}
