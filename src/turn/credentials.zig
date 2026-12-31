//! Time-limited TURN credentials, as in draft-uberti-behave-turn-rest-00. The username names its own expiry,
//! and the password is an HMAC of it, so the server keeps no user list.
const std = @import("std");
const stun = @import("stun.zig");

const HmacSha1 = std.crypto.auth.hmac.HmacSha1;
const base64 = std.base64.standard.Encoder;

pub const realm = "zstreamkit";
pub const username_max = 128;
pub const password_len = base64.calcSize(HmacSha1.mac_length);

pub fn username(dst: []u8, expires: i64, room: []const u8, identity: []const u8) error{NoSpace}![]const u8 {
    return std.fmt.bufPrint(dst, "{d}:{s}/{s}", .{ expires, room, identity }) catch error.NoSpace;
}

pub fn password(secret: []const u8, name: []const u8) [password_len]u8 {
    var mac: [HmacSha1.mac_length]u8 = undefined;
    HmacSha1.create(&mac, name, secret);
    var out: [password_len]u8 = undefined;
    _ = base64.encode(&out, &mac);
    return out;
}

/// The room and identity of a username. Null when it is malformed or has expired.
pub fn account(name: []const u8, unix: i64) ?[]const u8 {
    if (name.len > username_max) return null;
    const colon = std.mem.findScalar(u8, name, ':') orelse return null;
    if (colon == 0 or colon + 1 == name.len) return null;
    for (name[0..colon]) |c| if (!std.ascii.isDigit(c)) return null;
    const expires = std.fmt.parseInt(i64, name[0..colon], 10) catch return null;
    return if (unix < expires) name[colon + 1 ..] else null;
}

/// The key that signs every message of this username.
pub fn key(secret: []const u8, name: []const u8) [16]u8 {
    return stun.longTermKey(name, realm, &password(secret, name));
}

test "a password belongs to one username and one secret" {
    var buf: [username_max]u8 = undefined;
    const name = try username(&buf, 1000, "demo", "alice");
    try std.testing.expectEqualStrings("1000:demo/alice", name);
    const good = password("secret", name);
    // openssl dgst -sha1 -hmac secret -binary | base64
    try std.testing.expectEqualStrings("VLLmZOLqDwUs/YxCzP9YAz7WoHQ=", &good);
    try std.testing.expect(!std.mem.eql(u8, &good, &password("other", name)));
    try std.testing.expect(!std.mem.eql(u8, &good, &password("secret", "2000:demo/alice")));
}

test "a username works until its expiry" {
    try std.testing.expectEqualStrings("demo/alice", account("1000:demo/alice", 999).?);
    for ([_][]const u8{ "1000:demo/alice", "demo/alice", ":demo/alice", "1000:", "+2000:demo/alice", "" }) |name| {
        try std.testing.expect(account(name, 1000) == null);
    }
}
