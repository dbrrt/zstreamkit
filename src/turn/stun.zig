const std = @import("std");

const HmacSha1 = std.crypto.auth.hmac.HmacSha1;

pub const Error = error{
    NoSpace,
    Truncated,
    Malformed,
    Cookie,
    Fingerprint,
    Integrity,
};

pub const cookie: u32 = 0x2112a442;
pub const header_len = 20;
const fingerprint_xor: u32 = 0x5354554e;

pub const Class = enum(u2) { request = 0, indication = 1, success = 2, failure = 3 };

pub const binding: u12 = 0x001;
/// The TURN methods of RFC 8656 §17.
pub const allocate: u12 = 0x003;
pub const refresh: u12 = 0x004;
pub const send: u12 = 0x006;
pub const data: u12 = 0x007;
pub const create_permission: u12 = 0x008;
pub const channel_bind: u12 = 0x009;

pub const attr_username: u16 = 0x0006;
pub const attr_integrity: u16 = 0x0008;
pub const attr_error: u16 = 0x0009;
pub const attr_unknown: u16 = 0x000a;
pub const attr_channel: u16 = 0x000c;
pub const attr_lifetime: u16 = 0x000d;
pub const attr_xor_peer: u16 = 0x0012;
pub const attr_data: u16 = 0x0013;
pub const attr_realm: u16 = 0x0014;
pub const attr_nonce: u16 = 0x0015;
pub const attr_xor_relayed: u16 = 0x0016;
pub const attr_family: u16 = 0x0017;
pub const attr_transport: u16 = 0x0019;
pub const attr_xor_address: u16 = 0x0020;
pub const attr_fingerprint: u16 = 0x8028;

pub const Address = union(enum) {
    ip4: struct { bytes: [4]u8, port: u16 },
    ip6: struct { bytes: [16]u8, port: u16 },
};

pub const Attr = struct {
    type_id: u16,
    value: []const u8,
    /// Offset of the attribute header from the start of the message.
    at: usize,
};

/// Attributes after MESSAGE-INTEGRITY are not covered by it, so only FINGERPRINT is returned there.
pub const Attrs = struct {
    raw: []const u8,
    pos: usize = header_len,
    sealed: bool = false,

    pub fn next(self: *Attrs) ?Attr {
        while (self.pos + 4 <= self.raw.len) {
            const at = self.pos;
            const type_id = std.mem.readInt(u16, self.raw[at..][0..2], .big);
            const len = std.mem.readInt(u16, self.raw[at + 2 ..][0..2], .big);
            const end = at + 4 + std.mem.alignForward(usize, len, 4);
            if (end > self.raw.len) return null;
            self.pos = end;
            if (self.sealed and type_id != attr_fingerprint) continue;
            if (type_id == attr_integrity) self.sealed = true;
            return .{ .type_id = type_id, .value = self.raw[at + 4 ..][0..len], .at = at };
        }
        return null;
    }
};

pub const Message = struct {
    class: Class,
    method: u12,
    transaction: [12]u8,
    raw: []const u8,

    pub fn attrs(self: *const Message) Attrs {
        return .{ .raw = self.raw };
    }

    pub fn find(self: *const Message, type_id: u16) ?Attr {
        var it = self.attrs();
        while (it.next()) |attr| if (attr.type_id == type_id) return attr;
        return null;
    }

    pub fn xorAddress(self: *const Message, type_id: u16) Error!?Address {
        const attr = self.find(type_id) orelse return null;
        return try readXorAddress(attr.value, self.transaction);
    }

    /// MESSAGE-INTEGRITY (RFC 8489 §14.5). A missing attribute fails.
    pub fn checkIntegrity(self: *const Message, key: []const u8) Error!void {
        const attr = self.find(attr_integrity) orelse return error.Integrity;
        if (attr.value.len != HmacSha1.mac_length) return error.Integrity;
        const want = mac(self.raw[0..attr.at], key);
        if (!std.crypto.timing_safe.eql([HmacSha1.mac_length]u8, want, attr.value[0..HmacSha1.mac_length].*)) return error.Integrity;
    }
};

/// One whole STUN message (RFC 8489 §5). A FINGERPRINT, when present, has to match and come last.
pub fn read(packet: []const u8) Error!Message {
    if (packet.len < header_len) return error.Truncated;
    const head = std.mem.readInt(u16, packet[0..2], .big);
    if (head & 0xc000 != 0) return error.Malformed;
    if (std.mem.readInt(u32, packet[4..8], .big) != cookie) return error.Cookie;
    const len = std.mem.readInt(u16, packet[2..4], .big);
    if (len % 4 != 0) return error.Malformed;
    if (packet.len < header_len + @as(usize, len)) return error.Truncated;
    if (packet.len > header_len + @as(usize, len)) return error.Malformed;

    var pos: usize = header_len;
    while (pos < packet.len) {
        // The length is a multiple of four, so a header always fits here.
        const type_id = std.mem.readInt(u16, packet[pos..][0..2], .big);
        const n = std.mem.readInt(u16, packet[pos + 2 ..][0..2], .big);
        const end = pos + 4 + std.mem.alignForward(usize, n, 4);
        if (end > packet.len) return error.Truncated;
        if (type_id == attr_fingerprint) {
            if (n != 4 or end != packet.len) return error.Fingerprint;
            const got = std.mem.readInt(u32, packet[pos + 4 ..][0..4], .big);
            if (got != std.hash.Crc32.hash(packet[0..pos]) ^ fingerprint_xor) return error.Fingerprint;
        }
        pos = end;
    }

    return .{
        .class = @enumFromInt(@as(u2, @intCast((head >> 4 & 1) | (head >> 7 & 2)))),
        .method = @intCast((head & 0x000f) | (head >> 1 & 0x0070) | (head >> 2 & 0x0f80)),
        .transaction = packet[8..20].*,
        .raw = packet,
    };
}

pub const Writer = struct {
    buf: []u8,
    len: usize,
    /// Padding is ignored on read. The RFC 5769 vectors use a space.
    pad: u8 = 0,

    pub fn init(buf: []u8, class: Class, method: u12, transaction: [12]u8) Error!Writer {
        if (buf.len < header_len) return error.NoSpace;
        const m: u16 = method;
        const c: u16 = @intFromEnum(class);
        const head = (m & 0x000f) | (m & 0x0070) << 1 | (m & 0x0f80) << 2 | (c & 1) << 4 | (c & 2) << 7;
        std.mem.writeInt(u16, buf[0..2], head, .big);
        std.mem.writeInt(u16, buf[2..4], 0, .big);
        std.mem.writeInt(u32, buf[4..8], cookie, .big);
        buf[8..20].* = transaction;
        return .{ .buf = buf, .len = header_len };
    }

    pub fn attr(self: *Writer, type_id: u16, value: []const u8) Error!void {
        const padded = std.mem.alignForward(usize, value.len, 4);
        const end = self.len + 4 + padded;
        if (end > self.buf.len or end - header_len > std.math.maxInt(u16)) return error.NoSpace;
        const at = self.buf[self.len..end];
        std.mem.writeInt(u16, at[0..2], type_id, .big);
        std.mem.writeInt(u16, at[2..4], @intCast(value.len), .big);
        @memcpy(at[4..][0..value.len], value);
        @memset(at[4 + value.len ..], self.pad);
        self.len = end;
        std.mem.writeInt(u16, self.buf[2..4], @intCast(end - header_len), .big);
    }

    pub fn xorAddress(self: *Writer, type_id: u16, address: Address) Error!void {
        var value: [20]u8 = undefined;
        const mask = xorMask(self.buf[8..20].*);
        value[0] = 0;
        const port, const raw: []const u8 = switch (address) {
            .ip4 => |*a| .{ a.port, &a.bytes },
            .ip6 => |*a| .{ a.port, &a.bytes },
        };
        value[1] = if (address == .ip4) 1 else 2;
        std.mem.writeInt(u16, value[2..4], port ^ @as(u16, cookie >> 16), .big);
        for (raw, 0..) |b, i| value[4 + i] = b ^ mask[i];
        try self.attr(type_id, value[0 .. 4 + raw.len]);
    }

    pub fn errorCode(self: *Writer, code: u16, reason: []const u8) Error!void {
        var value: [4 + 128]u8 = undefined;
        if (code < 300 or code > 699 or reason.len > 128) return error.Malformed;
        value[0..4].* = .{ 0, 0, @intCast(code / 100), @intCast(code % 100) };
        @memcpy(value[4..][0..reason.len], reason);
        try self.attr(attr_error, value[0 .. 4 + reason.len]);
    }

    /// Covers every attribute written so far. Only FINGERPRINT may follow.
    pub fn integrity(self: *Writer, key: []const u8) Error!void {
        const sum = mac(self.buf[0..self.len], key);
        try self.attr(attr_integrity, &sum);
    }

    pub fn fingerprint(self: *Writer) Error!void {
        const at = self.len;
        try self.attr(attr_fingerprint, &.{ 0, 0, 0, 0 });
        const sum = std.hash.Crc32.hash(self.buf[0..at]) ^ fingerprint_xor;
        std.mem.writeInt(u32, self.buf[at + 4 ..][0..4], sum, .big);
    }

    pub fn bytes(self: *const Writer) []const u8 {
        return self.buf[0..self.len];
    }
};

/// The TURN key: MD5 of `username:realm:password` (RFC 8489 §9.2.2). An ICE key is the password itself.
pub fn longTermKey(username: []const u8, realm: []const u8, password: []const u8) [16]u8 {
    var md5 = std.crypto.hash.Md5.init(.{});
    md5.update(username);
    md5.update(":");
    md5.update(realm);
    md5.update(":");
    md5.update(password);
    var out: [16]u8 = undefined;
    md5.final(&out);
    return out;
}

/// The hashed length counts MESSAGE-INTEGRITY itself, and nothing after it.
fn mac(prefix: []const u8, key: []const u8) [HmacSha1.mac_length]u8 {
    var len: [2]u8 = undefined;
    std.mem.writeInt(u16, &len, @truncate(prefix.len - header_len + 4 + HmacSha1.mac_length), .big);
    var ctx = HmacSha1.init(key);
    ctx.update(prefix[0..2]);
    ctx.update(&len);
    ctx.update(prefix[4..]);
    var out: [HmacSha1.mac_length]u8 = undefined;
    ctx.final(&out);
    return out;
}

fn xorMask(transaction: [12]u8) [16]u8 {
    var mask: [16]u8 = undefined;
    std.mem.writeInt(u32, mask[0..4], cookie, .big);
    mask[4..16].* = transaction;
    return mask;
}

pub fn readXorAddress(value: []const u8, transaction: [12]u8) Error!Address {
    if (value.len < 4) return error.Malformed;
    const port = std.mem.readInt(u16, value[2..4], .big) ^ @as(u16, cookie >> 16);
    const mask = xorMask(transaction);
    switch (value[1]) {
        1 => {
            if (value.len != 8) return error.Malformed;
            var out: [4]u8 = undefined;
            for (&out, value[4..8], mask[0..4]) |*o, v, m| o.* = v ^ m;
            return .{ .ip4 = .{ .bytes = out, .port = port } };
        },
        2 => {
            if (value.len != 20) return error.Malformed;
            var out: [16]u8 = undefined;
            for (&out, value[4..20], mask) |*o, v, m| o.* = v ^ m;
            return .{ .ip6 = .{ .bytes = out, .port = port } };
        },
        else => return error.Malformed,
    }
}

fn hex(comptime text: []const u8) [text.len / 2]u8 {
    @setEvalBranchQuota(10_000);
    var out: [text.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    return out;
}

const vector_id = hex("b7e7a701bc34d686fa87dfae");
const vector_password = "VOkJxbRl1RmTxUk/WvJxBt";

/// RFC 5769 §2.1.
const vector_request = hex("000100582112a442b7e7a701bc34d686fa87dfae" ++
    "802200105354554e207465737420636c69656e74" ++
    "002400046e0001ff" ++
    "80290008932ff9b151263b36" ++
    "000600096576746a3a68367659202020" ++
    "000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a2" ++
    "80280004e57a3bcf");

/// RFC 5769 §2.2.
const vector_response = hex("0101003c2112a442b7e7a701bc34d686fa87dfae" ++
    "8022000b7465737420766563746f7220" ++
    "002000080001a147e112a643" ++
    "000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7" ++
    "80280004c07d4c96");

/// RFC 5769 §2.4.
const vector_long_term = hex("000100602112a44278ad3433c6ad72c029da412e" ++
    "00060012e3839ee38388e383aae38383e382afe382b90000" ++
    "0015001c662f2f3439396b39353464364f4c33346f4c39465354767936347341" ++
    "0014000b6578616d706c652e6f726700" ++
    "00080014f67024656dd64a3e02b8e0712e85c9a28ca89666");

test "the RFC 5769 request reads, verifies, and writes back" {
    const msg = try read(&vector_request);
    try std.testing.expectEqual(Class.request, msg.class);
    try std.testing.expectEqual(binding, msg.method);
    try std.testing.expectEqualStrings("evtj:h6vY", msg.find(attr_username).?.value);
    try msg.checkIntegrity(vector_password);
    try std.testing.expectError(error.Integrity, msg.checkIntegrity("wrong"));

    var buf: [256]u8 = undefined;
    var out = try Writer.init(&buf, .request, binding, vector_id);
    out.pad = ' ';
    try out.attr(0x8022, "STUN test client");
    try out.attr(0x0024, &.{ 0x6e, 0x00, 0x01, 0xff });
    try out.attr(0x8029, &.{ 0x93, 0x2f, 0xf9, 0xb1, 0x51, 0x26, 0x3b, 0x36 });
    try out.attr(attr_username, "evtj:h6vY");
    try out.integrity(vector_password);
    try out.fingerprint();
    try std.testing.expectEqualSlices(u8, &vector_request, out.bytes());
}

test "the RFC 5769 response carries the mapped address" {
    const msg = try read(&vector_response);
    try std.testing.expectEqual(Class.success, msg.class);
    try msg.checkIntegrity(vector_password);
    const address = (try msg.xorAddress(attr_xor_address)).?;
    try std.testing.expectEqual([4]u8{ 192, 0, 2, 1 }, address.ip4.bytes);
    try std.testing.expectEqual(@as(u16, 32853), address.ip4.port);

    var buf: [256]u8 = undefined;
    var out = try Writer.init(&buf, .success, binding, vector_id);
    out.pad = ' ';
    try out.attr(0x8022, "test vector");
    try out.xorAddress(attr_xor_address, address);
    try out.integrity(vector_password);
    try out.fingerprint();
    try std.testing.expectEqualSlices(u8, &vector_response, out.bytes());
}

test "the RFC 5769 long-term request verifies with the derived key" {
    const msg = try read(&vector_long_term);
    const username = msg.find(attr_username).?.value;
    const realm = msg.find(attr_realm).?.value;
    const key = longTermKey(username, realm, "TheMatrIX");
    try msg.checkIntegrity(&key);

    var changed = vector_long_term;
    changed[24] ^= 1;
    const bad = try read(&changed);
    try std.testing.expectError(error.Integrity, bad.checkIntegrity(&key));
}

test "a bad length, cookie, or fingerprint is refused" {
    var i: usize = 0;
    while (i < vector_request.len) : (i += 1) {
        try std.testing.expectError(error.Truncated, read(vector_request[0..i]));
    }
    var cut = vector_request;
    cut[4] ^= 1;
    try std.testing.expectError(error.Cookie, read(&cut));
    cut = vector_request;
    cut[30] ^= 1;
    try std.testing.expectError(error.Fingerprint, read(&cut));
    cut = vector_request;
    cut[0] = 0x80;
    try std.testing.expectError(error.Malformed, read(&cut));
    try std.testing.expectError(error.Malformed, read(&(vector_request ++ [_]u8{0} ** 4)));

    // An attribute that claims more bytes than the message holds.
    var long = vector_long_term;
    long[22] = 0xff;
    try std.testing.expectError(error.Truncated, read(&long));
}

test "an attribute after message integrity is not returned" {
    var buf: [128]u8 = undefined;
    var out = try Writer.init(&buf, .request, binding, vector_id);
    try out.integrity("key");
    try out.attr(attr_username, "mallory");
    const msg = try read(out.bytes());
    try msg.checkIntegrity("key");
    try std.testing.expect(msg.find(attr_username) == null);
}

test "methods, classes, and IPv6 addresses round-trip" {
    var buf: [128]u8 = undefined;
    for ([_]u12{ 0x001, 0x003, 0x009, 0x7ff, 0xfff }) |method| {
        for ([_]Class{ .request, .indication, .success, .failure }) |class| {
            const out = try Writer.init(&buf, class, method, vector_id);
            const msg = try read(out.bytes());
            try std.testing.expectEqual(method, msg.method);
            try std.testing.expectEqual(class, msg.class);
        }
    }
    const address: Address = .{ .ip6 = .{ .bytes = hex("20010db81234567800112233445566ff"), .port = 443 } };
    var out = try Writer.init(&buf, .success, binding, vector_id);
    try out.xorAddress(attr_xor_address, address);
    const msg = try read(out.bytes());
    try std.testing.expectEqualDeep(address, (try msg.xorAddress(attr_xor_address)).?);

    var small: [22]u8 = undefined;
    var full = try Writer.init(&small, .request, binding, vector_id);
    try std.testing.expectError(error.NoSpace, full.attr(attr_username, "a"));
}
