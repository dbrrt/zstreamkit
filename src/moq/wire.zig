const std = @import("std");

pub const Error = error{
    NoSpace,
    Truncated,
    Malformed,
    Overflow,
    FieldLength,
    InvalidNamespace,
    InvalidHeader,
};

/// Byte length of the shortest legal encoding of `value`.
pub fn viLen(value: u64) usize {
    if (value < 128) return 1;
    if (value < 16_384) return 2;
    if (value < 2_097_152) return 3;
    if (value < 268_435_456) return 4;
    if (value < 34_359_738_368) return 5;
    if (value < 4_398_046_511_104) return 6;
    if (value < 562_949_953_421_312) return 7;
    if (value < 72_057_594_037_927_936) return 8;
    return 9;
}

/// MoQT variable-length integer (draft-23 §8.1). This is not a QUIC varint.
pub fn writeVi(dst: []u8, value: u64) Error!usize {
    const len = viLen(value);
    if (dst.len < len) return error.NoSpace;
    if (len == 9) {
        dst[0] = 0xff;
        var rest = value;
        var i: usize = 8;
        while (i > 0) {
            i -= 1;
            dst[1 + i] = @truncate(rest);
            rest >>= 8;
        }
        return 9;
    }
    const n = len;
    const prefix: u8 = if (n == 1) 0 else @as(u8, 0xff) << @intCast(9 - n);
    const first_bits: u6 = @intCast(8 - n);
    var first = prefix;
    if (first_bits > 0) {
        const shift: u6 = @intCast((n - 1) * 8);
        first |= @as(u8, @truncate(value >> shift));
    }
    dst[0] = first;
    var rest = value;
    var i: usize = n - 1;
    while (i > 0) {
        i -= 1;
        dst[1 + i] = @truncate(rest);
        rest >>= 8;
    }
    return n;
}

pub fn readVi(buf: []const u8, pos: *usize) Error!u64 {
    if (pos.* >= buf.len) return error.Truncated;
    const first = buf[pos.*];
    var ones: usize = 0;
    var probe: u8 = 0x80;
    while (ones < 8 and first & probe != 0) {
        ones += 1;
        probe >>= 1;
    }
    if (ones == 8) {
        if (pos.* + 9 > buf.len) return error.Truncated;
        var value: u64 = 0;
        for (buf[pos.* + 1 ..][0..8]) |b| value = (value << 8) | b;
        pos.* += 9;
        return value;
    }
    const len = ones + 1;
    if (pos.* + len > buf.len) return error.Truncated;
    var value: u64 = if (ones == 7) 0 else first & (@as(u8, 0xff) >> @intCast(ones + 1));
    var i: usize = 1;
    while (i < len) : (i += 1) value = (value << 8) | buf[pos.* + i];
    pos.* += len;
    return value;
}

pub fn writeBytes(dst: []u8, bytes: []const u8) Error!usize {
    const n = try writeVi(dst, bytes.len);
    if (dst.len - n < bytes.len) return error.NoSpace;
    @memcpy(dst[n..][0..bytes.len], bytes);
    return n + bytes.len;
}

pub fn readBytes(buf: []const u8, pos: *usize, max: usize) Error![]const u8 {
    const len = try readVi(buf, pos);
    if (len > max) return error.FieldLength;
    const n: usize = @intCast(len);
    if (pos.* + n > buf.len) return error.Truncated;
    const out = buf[pos.*..][0..n];
    pos.* += n;
    return out;
}

pub const max_namespace_fields = 32;
pub const max_full_name = 4096;

pub fn writeNamespace(dst: []u8, fields: []const []const u8) Error!usize {
    if (fields.len > max_namespace_fields) return error.InvalidNamespace;
    var total: usize = 0;
    for (fields) |field| {
        if (field.len == 0) return error.InvalidNamespace;
        total += field.len;
    }
    if (total > max_full_name) return error.FieldLength;
    var n = try writeVi(dst, fields.len);
    for (fields) |field| n += try writeBytes(dst[n..], field);
    return n;
}

pub const Namespace = struct {
    fields: [max_namespace_fields][]const u8 = .{""} ** max_namespace_fields,
    len: u8 = 0,
    bytes: usize = 0,
};

pub fn readNamespace(buf: []const u8, pos: *usize) Error!Namespace {
    const count = try readVi(buf, pos);
    if (count > max_namespace_fields) return error.InvalidNamespace;
    var ns: Namespace = .{ .len = @intCast(count) };
    var i: usize = 0;
    while (i < count) : (i += 1) {
        const field = try readBytes(buf, pos, max_full_name);
        if (field.len == 0) return error.InvalidNamespace;
        ns.bytes += field.len;
        if (ns.bytes > max_full_name) return error.FieldLength;
        ns.fields[i] = field;
    }
    return ns;
}

/// One key-value pair. Odd types carry bytes; even types carry an integer.
/// `prev` is the last type, or 0 before the first pair. Types are delta-coded.
pub const Kvp = struct {
    type_id: u64,
    int: u64 = 0,
    bytes: []const u8 = &.{},
    odd: bool,
};

pub fn writeKvpInt(dst: []u8, prev: *u64, type_id: u64, value: u64) Error!usize {
    if (type_id & 1 != 0 or type_id <= prev.*) return error.Malformed;
    const n = try writeVi(dst, type_id - prev.*);
    const m = try writeVi(dst[n..], value);
    prev.* = type_id;
    return n + m;
}

pub fn writeKvpBytes(dst: []u8, prev: *u64, type_id: u64, value: []const u8) Error!usize {
    if (type_id & 1 == 0 or type_id <= prev.*) return error.Malformed;
    if (value.len > 65535) return error.FieldLength;
    var n = try writeVi(dst, type_id - prev.*);
    n += try writeVi(dst[n..], value.len);
    if (dst.len - n < value.len) return error.NoSpace;
    @memcpy(dst[n..][0..value.len], value);
    prev.* = type_id;
    return n + value.len;
}

pub fn readKvp(buf: []const u8, pos: *usize, prev: *u64) Error!Kvp {
    const delta = try readVi(buf, pos);
    const type_id = std.math.add(u64, prev.*, delta) catch return error.Overflow;
    prev.* = type_id;
    if (type_id & 1 == 1) {
        return .{
            .type_id = type_id,
            .bytes = try readBytes(buf, pos, 65535),
            .odd = true,
        };
    }
    return .{
        .type_id = type_id,
        .int = try readVi(buf, pos),
        .odd = false,
    };
}

pub fn writeReason(dst: []u8, phrase: []const u8) Error!usize {
    if (phrase.len > 1024) return error.FieldLength;
    return writeBytes(dst, phrase);
}

pub fn readReason(buf: []const u8, pos: *usize) Error![]const u8 {
    return readBytes(buf, pos, 1024);
}

fn expectVi(encoded: []const u8, value: u64) !void {
    var pos: usize = 0;
    try std.testing.expectEqual(value, try readVi(encoded, &pos));
    try std.testing.expectEqual(encoded.len, pos);
    var buf: [16]u8 = undefined;
    const n = try writeVi(&buf, value);
    try std.testing.expectEqualSlices(u8, encoded, buf[0..n]);
}

test "vi64 matches the draft-23 examples" {
    try expectVi(&.{0x25}, 37);
    try expectVi(&.{ 0xbb, 0xbd }, 15_293);
    try expectVi(&.{ 0xed, 0x7f, 0x3e, 0x7d }, 226_442_877);
    try expectVi(&.{ 0xfa, 0xa1, 0xa0, 0xe4, 0x03, 0xd8 }, 2_893_212_287_960);

    var pos: usize = 0;
    try std.testing.expectEqual(@as(u64, 37), try readVi(&.{ 0x80, 0x25 }, &pos));

    var maxbuf: [9]u8 = .{0xff} ** 9;
    pos = 0;
    try std.testing.expectEqual(std.math.maxInt(u64), try readVi(&maxbuf, &pos));
    try std.testing.expectEqual(@as(usize, 9), try writeVi(&maxbuf, std.math.maxInt(u64)));
}

test "namespace rejects an empty field and round-trips" {
    var buf: [64]u8 = undefined;
    const n = try writeNamespace(&buf, &.{ "demo", "alice" });
    var pos: usize = 0;
    const ns = try readNamespace(buf[0..n], &pos);
    try std.testing.expectEqual(@as(u8, 2), ns.len);
    try std.testing.expectEqualStrings("demo", ns.fields[0]);
    try std.testing.expectEqualStrings("alice", ns.fields[1]);
    try std.testing.expectEqual(n, pos);
    try std.testing.expectError(error.InvalidNamespace, writeNamespace(&buf, &.{""}));
}

test "key-value pairs are delta coded" {
    var buf: [64]u8 = undefined;
    var prev: u64 = 0;
    var n = try writeKvpBytes(&buf, &prev, 0x01, "/demo");
    n += try writeKvpInt(buf[n..], &prev, 0x04, 0);
    n += try writeKvpBytes(buf[n..], &prev, 0x07, "zstreamkit/0.1");

    prev = 0;
    var pos: usize = 0;
    const path = try readKvp(buf[0..n], &pos, &prev);
    try std.testing.expectEqual(@as(u64, 0x01), path.type_id);
    try std.testing.expectEqualStrings("/demo", path.bytes);
    const cache = try readKvp(buf[0..n], &pos, &prev);
    try std.testing.expectEqual(@as(u64, 0), cache.int);
    const impl = try readKvp(buf[0..n], &pos, &prev);
    try std.testing.expectEqualStrings("zstreamkit/0.1", impl.bytes);
    try std.testing.expectEqual(n, pos);
}
