const std = @import("std");
const wire = @import("wire.zig");

pub const Error = wire.Error;

/// Subgroup header bits from draft-23 §11.3.1.
const subgroup_marker: u64 = 0x10;
const subgroup_default_priority: u64 = 0x20;
const subgroup_first_object: u64 = 0x40;
const subgroup_known: u64 = 0x7f;

/// Datagram bits from draft-23 §11.2.1.
const datagram_properties: u64 = 0x01;
const datagram_end_of_group: u64 = 0x02;
const datagram_zero_object_id: u64 = 0x04;
const datagram_default_priority: u64 = 0x08;
const datagram_status: u64 = 0x20;
const datagram_known: u64 = datagram_properties | datagram_end_of_group | datagram_zero_object_id | datagram_default_priority | datagram_status;

pub const Subgroup = struct {
    alias: u64,
    group: u64,
    subgroup: u64,
    object_id: u64,
    payload: []const u8,
    end_of_group: bool,
    first_object: bool,
};

pub fn writeSubgroup(dst: []u8, alias: u64, group: u64, object_id: u64, payload: []const u8) Error!usize {
    var flags: u64 = subgroup_marker | subgroup_default_priority;
    if (object_id == 0) flags |= subgroup_first_object;
    var n = try wire.writeVi(dst, flags);
    n += try wire.writeVi(dst[n..], alias);
    n += try wire.writeVi(dst[n..], group);
    n += try wire.writeVi(dst[n..], object_id);
    n += try wire.writeVi(dst[n..], payload.len);
    if (dst.len - n < payload.len) return error.NoSpace;
    @memcpy(dst[n..][0..payload.len], payload);
    return n + payload.len;
}

pub fn readSubgroup(buf: []const u8) Error!Subgroup {
    var pos: usize = 0;
    const flags = try wire.readVi(buf, &pos);
    if (flags > 127 or flags & ~subgroup_known != 0 or flags & subgroup_marker == 0) return error.InvalidHeader;
    const mode = (flags >> 1) & 0x3;
    if (mode == 0b11) return error.InvalidHeader;

    const alias = try wire.readVi(buf, &pos);
    const group = try wire.readVi(buf, &pos);
    var subgroup: u64 = 0;
    if (mode == 0b10) subgroup = try wire.readVi(buf, &pos);
    if (flags & subgroup_default_priority == 0) {
        if (pos >= buf.len) return error.Truncated;
        pos += 1;
    }
    const has_properties = flags & 0x01 != 0;
    const delta = try wire.readVi(buf, &pos);
    if (mode == 0b01) subgroup = delta;
    if (has_properties) {
        const plen = try wire.readVi(buf, &pos);
        if (plen > buf.len - pos) return error.Truncated;
        pos += @intCast(plen);
    }
    const payload_len = try wire.readVi(buf, &pos);
    if (payload_len == 0) {
        _ = try wire.readVi(buf, &pos);
        if (pos != buf.len) return error.Malformed;
        return .{
            .alias = alias,
            .group = group,
            .subgroup = subgroup,
            .object_id = delta,
            .payload = buf[pos..pos],
            .end_of_group = flags & 0x08 != 0,
            .first_object = flags & subgroup_first_object != 0,
        };
    }
    if (payload_len > buf.len - pos) return error.Truncated;
    const start = pos;
    pos += @intCast(payload_len);
    if (pos != buf.len) return error.Malformed;
    return .{
        .alias = alias,
        .group = group,
        .subgroup = subgroup,
        .object_id = delta,
        .payload = buf[start..pos],
        .end_of_group = flags & 0x08 != 0,
        .first_object = flags & subgroup_first_object != 0,
    };
}

pub const Datagram = struct {
    alias: u64,
    group: u64,
    object_id: u64,
    payload: []const u8,
    end_of_group: bool,
    status: ?u64 = null,
};

pub fn writeDatagram(dst: []u8, alias: u64, group: u64, object_id: u64, payload: []const u8) Error!usize {
    var flags: u64 = datagram_default_priority;
    if (object_id == 0) flags |= datagram_zero_object_id;
    var n = try wire.writeVi(dst, flags);
    n += try wire.writeVi(dst[n..], alias);
    n += try wire.writeVi(dst[n..], group);
    if (object_id != 0) n += try wire.writeVi(dst[n..], object_id);
    if (dst.len - n < payload.len) return error.NoSpace;
    @memcpy(dst[n..][0..payload.len], payload);
    return n + payload.len;
}

pub fn readDatagram(buf: []const u8) Error!Datagram {
    var pos: usize = 0;
    const flags = try wire.readVi(buf, &pos);
    if (flags > 127 or flags & ~datagram_known != 0) return error.InvalidHeader;
    if (flags & datagram_status != 0 and flags & datagram_end_of_group != 0) return error.InvalidHeader;
    const alias = try wire.readVi(buf, &pos);
    const group = try wire.readVi(buf, &pos);
    const object_id = if (flags & datagram_zero_object_id != 0) 0 else try wire.readVi(buf, &pos);
    if (flags & datagram_default_priority == 0) {
        if (pos >= buf.len) return error.Truncated;
        pos += 1;
    }
    if (flags & datagram_properties != 0) {
        const plen = try wire.readVi(buf, &pos);
        if (plen == 0 or plen > buf.len - pos) return error.Malformed;
        pos += @intCast(plen);
    }
    if (flags & datagram_status != 0) {
        const status = try wire.readVi(buf, &pos);
        if (pos != buf.len) return error.Malformed;
        return .{
            .alias = alias,
            .group = group,
            .object_id = object_id,
            .payload = buf[pos..pos],
            .end_of_group = false,
            .status = status,
        };
    }
    return .{
        .alias = alias,
        .group = group,
        .object_id = object_id,
        .payload = buf[pos..],
        .end_of_group = flags & datagram_end_of_group != 0,
    };
}

test "one subgroup object round-trips" {
    var buf: [64]u8 = undefined;
    const n = try writeSubgroup(&buf, 9, 4, 0, "frame");
    const got = try readSubgroup(buf[0..n]);
    try std.testing.expectEqual(@as(u64, 9), got.alias);
    try std.testing.expectEqual(@as(u64, 4), got.group);
    try std.testing.expectEqual(@as(u64, 0), got.object_id);
    try std.testing.expect(got.first_object);
    try std.testing.expectEqualStrings("frame", got.payload);

    const later = try writeSubgroup(&buf, 9, 4, 5, "next");
    const skip = try readSubgroup(buf[0..later]);
    try std.testing.expectEqual(@as(u64, 5), skip.object_id);
    try std.testing.expect(!skip.first_object);
    try std.testing.expectError(error.InvalidHeader, readSubgroup(&.{0x00}));
}

test "object datagram round-trips" {
    var buf: [64]u8 = undefined;
    const n = try writeDatagram(&buf, 3, 1, 0, "pcm");
    const got = try readDatagram(buf[0..n]);
    try std.testing.expectEqual(@as(u64, 3), got.alias);
    try std.testing.expectEqual(@as(u64, 0), got.object_id);
    try std.testing.expectEqualStrings("pcm", got.payload);

    const m = try writeDatagram(&buf, 3, 1, 8, "pcm");
    const later = try readDatagram(buf[0..m]);
    try std.testing.expectEqual(@as(u64, 8), later.object_id);
    try std.testing.expectError(error.InvalidHeader, readDatagram(&.{0x10}));
}
