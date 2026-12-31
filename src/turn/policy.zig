//! Which peers an allocation may exchange packets with. A TURN client picks the peer, so without this
//! it could reach services behind the relay.
const std = @import("std");
const stun = @import("stun.zig");

pub const max_allow = 8;

pub const Range = struct {
    base: u32,
    bits: u6,

    /// `10.0.0.0/8`, or one address.
    pub fn parse(text: []const u8) error{BadRange}!Range {
        const slash = std.mem.findScalar(u8, text, '/') orelse text.len;
        const ip4 = std.Io.net.Ip4Address.parse(text[0..slash], 0) catch return error.BadRange;
        const bits = if (slash == text.len) 32 else std.fmt.parseInt(u6, text[slash + 1 ..], 10) catch return error.BadRange;
        if (bits > 32) return error.BadRange;
        const range: Range = .{ .base = std.mem.readInt(u32, &ip4.bytes, .big), .bits = bits };
        // 10.1.2.3/8 is more likely a mistake than a request for all of 10/8.
        if (range.base & ~range.mask() != 0) return error.BadRange;
        return range;
    }

    fn mask(self: Range) u32 {
        return if (self.bits == 0) 0 else ~@as(u32, 0) << @intCast(32 - self.bits);
    }

    fn has(self: Range, ip: u32) bool {
        return ip & self.mask() == self.base;
    }
};

const blocked = blk: {
    const texts = [_][]const u8{
        "0.0.0.0/8",      "10.0.0.0/8",    "100.64.0.0/10", "127.0.0.0/8",
        // Holds 169.254.169.254, the metadata address of most clouds.
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",  "192.168.0.0/16",
        "198.18.0.0/15",  "224.0.0.0/4",   "240.0.0.0/4",
        // The Azure platform address. It is a public one.
          "168.63.129.16/32",
    };
    var out: [texts.len]Range = undefined;
    @setEvalBranchQuota(20_000);
    for (texts, &out) |text, *range| range.* = Range.parse(text) catch unreachable;
    break :blk out;
};

pub const Peer = struct {
    bytes: [4]u8,
    port: u16,

    pub fn eql(a: Peer, b: Peer) bool {
        return @as(u32, @bitCast(a.bytes)) == @as(u32, @bitCast(b.bytes)) and a.port == b.port;
    }
};

pub const Policy = struct {
    /// The address clients are told. It is this host, so only the media port on it is a peer.
    own: [4]u8,
    /// Where the media socket really listens. It differs from `own` behind NAT.
    local: [4]u8,
    media_port: ?u16 = null,
    allow: [max_allow]Range = undefined,
    allow_len: u8 = 0,

    pub const Verdict = enum { any_port, media_port, no };

    pub fn check(self: *const Policy, bytes: [4]u8) Verdict {
        const ip = std.mem.readInt(u32, &bytes, .big);
        for (self.allow[0..self.allow_len]) |range| if (range.has(ip)) return .any_port;
        if (std.mem.eql(u8, &bytes, &self.own)) return if (self.media_port == null) .no else .media_port;
        for (blocked) |range| if (range.has(ip)) return .no;
        return .any_port;
    }

    pub fn allows(self: *const Policy, peer: Peer) bool {
        return switch (self.check(peer.bytes)) {
            .any_port => peer.port != 0,
            .media_port => peer.port == self.media_port.?,
            .no => false,
        };
    }

    /// The media socket is reached on its local address, so it works without a hairpin at the NAT.
    pub fn outward(self: *const Policy, peer: Peer) Peer {
        if (peer.port == self.media_port and std.mem.eql(u8, &peer.bytes, &self.own)) return .{ .bytes = self.local, .port = peer.port };
        return peer;
    }

    pub fn inward(self: *const Policy, peer: Peer) Peer {
        if (peer.port == self.media_port and std.mem.eql(u8, &peer.bytes, &self.local)) return .{ .bytes = self.own, .port = peer.port };
        return peer;
    }
};

/// An allocation is IPv4 only. A mapped address is judged by the IPv4 address in it, and is still not a peer.
pub fn blockedIp6(policy: *const Policy, bytes: [16]u8) bool {
    const mapped = [_]u8{0} ** 10 ++ [_]u8{ 0xff, 0xff };
    if (std.mem.eql(u8, bytes[0..12], &mapped)) return policy.check(bytes[12..16].*) == .no;
    // Unspecified, loopback, and IPv4-compatible.
    if (std.mem.allEqual(u8, bytes[0..12], 0)) return true;
    // Unique local, link-local, and multicast.
    return bytes[0] & 0xfe == 0xfc or (bytes[0] == 0xfe and bytes[1] & 0xc0 == 0x80) or bytes[0] == 0xff;
}

const test_policy: Policy = .{ .own = .{ 203, 0, 113, 5 }, .local = .{ 127, 0, 0, 1 }, .media_port = 7000 };

test "each blocked class is refused and public addresses pass" {
    const refused = [_][4]u8{
        .{ 127, 0, 0, 1 },       .{ 10, 1, 2, 3 },  .{ 172, 31, 0, 1 },      .{ 192, 168, 1, 1 },
        .{ 169, 254, 1, 1 },     .{ 224, 0, 0, 1 }, .{ 169, 254, 169, 254 }, .{ 168, 63, 129, 16 },
        .{ 100, 100, 100, 200 }, .{ 0, 0, 0, 0 },   .{ 255, 255, 255, 255 },
    };
    for (refused) |bytes| {
        try std.testing.expectEqual(Policy.Verdict.no, test_policy.check(bytes));
        try std.testing.expect(blockedIp6(&test_policy, [_]u8{0} ** 10 ++ [_]u8{ 0xff, 0xff } ++ bytes));
    }
    for ([_][4]u8{ .{ 8, 8, 8, 8 }, .{ 172, 32, 0, 1 }, .{ 100, 128, 0, 1 } }) |bytes| {
        try std.testing.expectEqual(Policy.Verdict.any_port, test_policy.check(bytes));
    }
    const loop6 = [_]u8{0} ** 15 ++ [_]u8{1};
    const unique = [_]u8{0xfd} ++ [_]u8{0} ** 15;
    const link = [_]u8{ 0xfe, 0x80 } ++ [_]u8{0} ** 14;
    const multi = [_]u8{ 0xff, 0x02 } ++ [_]u8{0} ** 14;
    for ([_][16]u8{ loop6, unique, link, multi }) |bytes| try std.testing.expect(blockedIp6(&test_policy, bytes));
    try std.testing.expect(!blockedIp6(&test_policy, [_]u8{ 0x20, 0x01, 0x0d, 0xb8 } ++ [_]u8{0} ** 12));
}

test "the relay itself is a peer on the media port only" {
    const own = test_policy.own;
    try std.testing.expect(test_policy.allows(.{ .bytes = own, .port = 7000 }));
    try std.testing.expect(!test_policy.allows(.{ .bytes = own, .port = 22 }));
    // The local address is translated, never named by the client.
    try std.testing.expect(!test_policy.allows(.{ .bytes = .{ 127, 0, 0, 1 }, .port = 7000 }));
    const out = test_policy.outward(.{ .bytes = own, .port = 7000 });
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, out.bytes);
    try std.testing.expectEqual(own, test_policy.inward(out).bytes);
    var closed = test_policy;
    closed.media_port = null;
    try std.testing.expect(!closed.allows(.{ .bytes = own, .port = 7000 }));
}

test "an allowed range opens only that range" {
    var policy = test_policy;
    policy.allow[0] = try .parse("10.1.0.0/16");
    policy.allow_len = 1;
    try std.testing.expect(policy.allows(.{ .bytes = .{ 10, 1, 9, 9 }, .port = 5 }));
    try std.testing.expect(!policy.allows(.{ .bytes = .{ 10, 2, 0, 1 }, .port = 5 }));
    for ([_][]const u8{ "", "10.0.0.0/33", "10.0.0.1/8", "10.0.0.0/", "host/8", "10.0.0.0/8/8" }) |text| {
        try std.testing.expectError(error.BadRange, Range.parse(text));
    }
    try std.testing.expectEqual(@as(u6, 32), (try Range.parse("192.0.2.1")).bits);
}
