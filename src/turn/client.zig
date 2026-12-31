//! The client half of TURN, as much as the probe and the tests need.
const std = @import("std");
const bolt = @import("bolt");
const stun = @import("stun.zig");

pub const Client = struct {
    username: []const u8,
    password: []const u8,
    realm: [64]u8 = undefined,
    realm_len: usize = 0,
    nonce: [128]u8 = undefined,
    nonce_len: usize = 0,

    /// Take the realm and the nonce of a 401 or 438.
    pub fn learn(self: *Client, msg: *const stun.Message) error{Malformed}!void {
        const realm = (msg.find(stun.attr_realm) orelse return error.Malformed).value;
        const nonce = (msg.find(stun.attr_nonce) orelse return error.Malformed).value;
        if (realm.len > self.realm.len or nonce.len > self.nonce.len) return error.Malformed;
        @memcpy(self.realm[0..realm.len], realm);
        @memcpy(self.nonce[0..nonce.len], nonce);
        self.realm_len = realm.len;
        self.nonce_len = nonce.len;
    }

    pub fn key(self: *const Client) [16]u8 {
        return stun.longTermKey(self.username, self.realm[0..self.realm_len], self.password);
    }

    /// Before the first `learn` the request leaves unsigned, which is how the nonce is asked for.
    pub fn sign(self: *const Client, out: *stun.Writer) stun.Error!void {
        if (self.nonce_len == 0) return;
        try out.attr(stun.attr_username, self.username);
        try out.attr(stun.attr_realm, self.realm[0..self.realm_len]);
        try out.attr(stun.attr_nonce, self.nonce[0..self.nonce_len]);
        try out.integrity(&self.key());
    }

    pub fn allocate(self: *const Client, buf: []u8) stun.Error![]const u8 {
        var out = try begin(buf, .request, stun.allocate);
        try out.attr(stun.attr_transport, &.{ 17, 0, 0, 0 });
        try self.sign(&out);
        return out.bytes();
    }

    pub fn refresh(self: *const Client, buf: []u8, seconds: u32) stun.Error![]const u8 {
        var out = try begin(buf, .request, stun.refresh);
        var value: [4]u8 = undefined;
        std.mem.writeInt(u32, &value, seconds, .big);
        try out.attr(stun.attr_lifetime, &value);
        try self.sign(&out);
        return out.bytes();
    }

    pub fn permit(self: *const Client, buf: []u8, peer: stun.Address) stun.Error![]const u8 {
        var out = try begin(buf, .request, stun.create_permission);
        try out.xorAddress(stun.attr_xor_peer, peer);
        try self.sign(&out);
        return out.bytes();
    }

    pub fn bind(self: *const Client, buf: []u8, number: u16, peer: stun.Address) stun.Error![]const u8 {
        var out = try begin(buf, .request, stun.channel_bind);
        var value: [4]u8 = @splat(0);
        std.mem.writeInt(u16, value[0..2], number, .big);
        try out.attr(stun.attr_channel, &value);
        try out.xorAddress(stun.attr_xor_peer, peer);
        try self.sign(&out);
        return out.bytes();
    }
};

pub fn sendTo(buf: []u8, peer: stun.Address, payload: []const u8) stun.Error![]const u8 {
    var out = try begin(buf, .indication, stun.send);
    try out.xorAddress(stun.attr_xor_peer, peer);
    try out.attr(stun.attr_data, payload);
    return out.bytes();
}

pub fn begin(buf: []u8, class: stun.Class, method: u12) stun.Error!stun.Writer {
    var id: [12]u8 = undefined;
    bolt.quic.randomBytes(&id);
    return .init(buf, class, method, id);
}

/// The code of an error response.
pub fn errorOf(msg: *const stun.Message) ?u16 {
    const value = (msg.find(stun.attr_error) orelse return null).value;
    if (value.len < 4) return null;
    return @as(u16, value[2] & 7) * 100 + value[3];
}
