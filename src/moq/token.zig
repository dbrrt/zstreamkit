//! Authorization Token of draft-ietf-moq-transport-23, section 8.9, and the aliases one session registered.
const std = @import("std");
const wire = @import("wire.zig");

/// The Token Type is not kept. The relay reads every value as one of its own tokens.
pub const Token = union(enum) {
    delete: u64,
    register: struct { alias: u64, value: []const u8 },
    use: u64,
    value: []const u8,
};

pub fn read(bytes: []const u8) wire.Error!Token {
    var pos: usize = 0;
    const kind = try wire.readVi(bytes, &pos);
    if (kind == 3) {
        _ = try wire.readVi(bytes, &pos);
        return .{ .value = bytes[pos..] };
    }
    if (kind > 3) return error.Malformed;
    const alias = try wire.readVi(bytes, &pos);
    if (kind == 1) {
        _ = try wire.readVi(bytes, &pos);
        return .{ .register = .{ .alias = alias, .value = bytes[pos..] } };
    }
    if (pos != bytes.len) return error.Malformed;
    return if (kind == 0) .{ .delete = alias } else .{ .use = alias };
}

pub fn write(dst: []u8, token: Token) wire.Error!usize {
    var n = try wire.writeVi(dst, switch (token) {
        .delete => 0,
        .register => 1,
        .use => 2,
        .value => 3,
    });
    const value = switch (token) {
        .delete, .use => |alias| return n + try wire.writeVi(dst[n..], alias),
        .register => |entry| blk: {
            n += try wire.writeVi(dst[n..], entry.alias);
            break :blk entry.value;
        },
        .value => |value| value,
    };
    n += try wire.writeVi(dst[n..], 0);
    if (dst.len - n < value.len) return error.NoSpace;
    @memcpy(dst[n..][0..value.len], value);
    return n + value.len;
}

/// Bytes the relay announces in SETUP. The draft counts 16 for each token besides its value.
pub const cache_size = 2048;
const entry_cost = 16;
const head = 10;

/// Entries are packed: alias, value length, value. One takes less room than the draft counts for it.
pub const Cache = struct {
    len: u16 = 0,
    size: u16 = 0,
    bytes: [cache_size]u8 = undefined,

    const Entry = struct { at: usize, end: usize };

    fn find(self: *const Cache, alias: u64) ?Entry {
        var at: usize = 0;
        while (at < self.len) {
            const end = at + head + std.mem.readInt(u16, self.bytes[at + 8 ..][0..2], .big);
            if (std.mem.readInt(u64, self.bytes[at..][0..8], .big) == alias) return .{ .at = at, .end = end };
            at = end;
        }
        return null;
    }

    pub fn get(self: *const Cache, alias: u64) ?[]const u8 {
        const entry = self.find(alias) orelse return null;
        return self.bytes[entry.at + head .. entry.end];
    }

    pub fn register(self: *Cache, alias: u64, value: []const u8) error{ Duplicate, Overflow }!void {
        if (self.find(alias) != null) return error.Duplicate;
        const cost = entry_cost + value.len;
        if (cost > cache_size - self.size) return error.Overflow;
        std.mem.writeInt(u64, self.bytes[self.len..][0..8], alias, .big);
        std.mem.writeInt(u16, self.bytes[self.len + 8 ..][0..2], @intCast(value.len), .big);
        @memcpy(self.bytes[self.len + head ..][0..value.len], value);
        self.len += @intCast(head + value.len);
        self.size += @intCast(cost);
    }

    /// False when the alias was not registered.
    pub fn delete(self: *Cache, alias: u64) bool {
        const entry = self.find(alias) orelse return false;
        std.mem.copyForwards(u8, self.bytes[entry.at..], self.bytes[entry.end..self.len]);
        const taken = entry.end - entry.at;
        self.len -= @intCast(taken);
        self.size -= @intCast(taken - head + entry_cost);
        return true;
    }
};

test "tokens round-trip and an unknown alias type is refused" {
    var buf: [32]u8 = undefined;
    var n = try write(&buf, .{ .register = .{ .alias = 7, .value = "abc" } });
    const got = (try read(buf[0..n])).register;
    try std.testing.expectEqual(@as(u64, 7), got.alias);
    try std.testing.expectEqualStrings("abc", got.value);
    n = try write(&buf, .{ .use = 7 });
    try std.testing.expectEqual(@as(u64, 7), (try read(buf[0..n])).use);
    n = try write(&buf, .{ .delete = 7 });
    try std.testing.expectEqual(@as(u64, 7), (try read(buf[0..n])).delete);
    try std.testing.expectError(error.Malformed, read(&.{ 4, 0 }));
    try std.testing.expectError(error.Malformed, read(&.{ 2, 7, 1 }));
}

test "the cache counts 16 bytes a token and reuses what a delete frees" {
    var cache: Cache = .{};
    const big = [_]u8{'x'} ** 1000;
    try cache.register(1, &big);
    try cache.register(2, "two");
    try cache.register(3, big[0..900]);
    try std.testing.expectError(error.Duplicate, cache.register(2, "again"));
    try std.testing.expectError(error.Overflow, cache.register(4, big[0..200]));
    try std.testing.expect(cache.delete(1));
    try std.testing.expect(!cache.delete(1));
    try std.testing.expectEqual(@as(?[]const u8, null), cache.get(1));
    try std.testing.expectEqualStrings("two", cache.get(2).?);
    try std.testing.expectEqual(@as(usize, 900), cache.get(3).?.len);
    try cache.register(4, big[0..200]);
    try std.testing.expectEqual(@as(usize, 200), cache.get(4).?.len);
}
