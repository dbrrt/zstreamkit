const std = @import("std");
const wire = @import("wire.zig");

pub const Error = wire.Error;

/// Subgroup header bits from draft-23 §11.3.1.
const subgroup_properties: u64 = 0x01;
/// The two mode bits hold 0b10: the header names the subgroup id.
const subgroup_explicit: u64 = 0x04;
const subgroup_end_of_group: u64 = 0x08;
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

pub const status_normal: u64 = 0x0;
pub const status_end_of_group: u64 = 0x3;
pub const status_end_of_track: u64 = 0x4;

/// One object, whether it came on a subgroup stream or in a datagram.
pub const Object = struct {
    alias: u64,
    group: u64,
    subgroup: u64 = 0,
    object_id: u64,
    /// The Key-Value-Pairs without their length. The relay does not read them.
    properties: []const u8 = &.{},
    payload: []const u8 = &.{},
    /// On a stream every object without a payload has one. In a datagram it is there only with the status bit.
    status: ?u64 = null,
    /// The largest object of its group.
    end_of_group: bool = false,
    /// The first object its publisher sent in the subgroup.
    first_object: bool = false,
};

/// SUBGROUP_HEADER. The objects of the stream follow it.
pub const Header = struct {
    alias: u64,
    group: u64,
    /// Null until the first object names it.
    subgroup: ?u64,
    properties: bool,
    end_of_group: bool,
    first_object: bool,
};

pub fn readHeader(buf: []const u8, pos: *usize) Error!Header {
    const flags = try wire.readVi(buf, pos);
    if (flags & ~subgroup_known != 0 or flags & subgroup_marker == 0) return error.InvalidHeader;
    const mode = (flags >> 1) & 0x3;
    if (mode == 0b11) return error.InvalidHeader;
    const alias = try wire.readVi(buf, pos);
    const group = try wire.readVi(buf, pos);
    const subgroup: ?u64 = switch (mode) {
        0b00 => 0,
        0b01 => null,
        else => try wire.readVi(buf, pos),
    };
    if (flags & subgroup_default_priority == 0) {
        if (pos.* >= buf.len) return error.Truncated;
        pos.* += 1;
    }
    return .{
        .alias = alias,
        .group = group,
        .subgroup = subgroup,
        .properties = flags & subgroup_properties != 0,
        .end_of_group = flags & subgroup_end_of_group != 0,
        .first_object = flags & subgroup_first_object != 0,
    };
}

/// The next object of a subgroup stream. `prior` is the object id before it on the stream.
/// `end_of_group` stays false: only the end of the stream tells which object is the last.
pub fn readNext(buf: []const u8, pos: *usize, header: *Header, prior: ?u64) Error!Object {
    const delta = try wire.readVi(buf, pos);
    const object_id = if (prior) |last|
        std.math.add(u64, last, std.math.add(u64, delta, 1) catch return error.Overflow) catch return error.Overflow
    else
        delta;
    const properties = if (header.properties) try take(buf, pos) else buf[0..0];
    const payload = try take(buf, pos);
    const status: ?u64 = if (payload.len == 0) try readStatus(buf, pos, properties) else null;
    if (header.subgroup == null) header.subgroup = object_id;
    return .{
        .alias = header.alias,
        .group = header.group,
        .subgroup = header.subgroup.?,
        .object_id = object_id,
        .properties = properties,
        .payload = payload,
        .status = status,
        .first_object = header.first_object and prior == null,
    };
}

fn take(buf: []const u8, pos: *usize) Error![]const u8 {
    const len = try wire.readVi(buf, pos);
    if (len > buf.len - pos.*) return error.Truncated;
    defer pos.* += @intCast(len);
    return buf[pos.*..][0..@intCast(len)];
}

fn readStatus(buf: []const u8, pos: *usize, properties: []const u8) Error!u64 {
    const status = try wire.readVi(buf, pos);
    switch (status) {
        status_normal => {},
        status_end_of_group, status_end_of_track => if (properties.len != 0) return error.Malformed,
        else => return error.Malformed,
    }
    return status;
}

/// A subgroup stream that carries `obj` alone.
pub fn writeStream(dst: []u8, obj: Object) Error!usize {
    var flags: u64 = subgroup_marker | subgroup_default_priority;
    if (obj.properties.len != 0) flags |= subgroup_properties;
    if (obj.subgroup != 0) flags |= subgroup_explicit;
    if (obj.end_of_group) flags |= subgroup_end_of_group;
    if (obj.first_object) flags |= subgroup_first_object;
    var n = try wire.writeVi(dst, flags);
    n += try wire.writeVi(dst[n..], obj.alias);
    n += try wire.writeVi(dst[n..], obj.group);
    if (obj.subgroup != 0) n += try wire.writeVi(dst[n..], obj.subgroup);
    n += try wire.writeVi(dst[n..], obj.object_id);
    if (obj.properties.len != 0) n += try wire.writeBytes(dst[n..], obj.properties);
    n += try wire.writeBytes(dst[n..], obj.payload);
    if (obj.payload.len == 0) n += try wire.writeVi(dst[n..], obj.status orelse status_normal);
    return n;
}

/// Set the end-of-group bit of a stream `writeStream` wrote.
pub fn markEnd(stream: []u8) void {
    if (stream.len != 0) stream[0] |= @intCast(subgroup_end_of_group);
}

pub fn writeSubgroup(dst: []u8, alias: u64, group: u64, object_id: u64, payload: []const u8) Error!usize {
    return writeStream(dst, .{
        .alias = alias,
        .group = group,
        .object_id = object_id,
        .payload = payload,
        .first_object = object_id == 0,
    });
}

/// A whole subgroup stream that carries one object.
pub fn readSubgroup(buf: []const u8) Error!Object {
    var pos: usize = 0;
    var header = try readHeader(buf, &pos);
    var obj = try readNext(buf, &pos, &header, null);
    if (pos != buf.len) return error.Malformed;
    obj.end_of_group = header.end_of_group;
    return obj;
}

pub fn writeObjectDatagram(dst: []u8, obj: Object) Error!usize {
    var flags: u64 = datagram_default_priority;
    if (obj.properties.len != 0) flags |= datagram_properties;
    if (obj.object_id == 0) flags |= datagram_zero_object_id;
    if (obj.status != null) flags |= datagram_status else if (obj.end_of_group) flags |= datagram_end_of_group;
    var n = try wire.writeVi(dst, flags);
    n += try wire.writeVi(dst[n..], obj.alias);
    n += try wire.writeVi(dst[n..], obj.group);
    if (obj.object_id != 0) n += try wire.writeVi(dst[n..], obj.object_id);
    if (obj.properties.len != 0) n += try wire.writeBytes(dst[n..], obj.properties);
    if (obj.status) |status| return n + try wire.writeVi(dst[n..], status);
    if (dst.len - n < obj.payload.len) return error.NoSpace;
    @memcpy(dst[n..][0..obj.payload.len], obj.payload);
    return n + obj.payload.len;
}

pub fn writeDatagram(dst: []u8, alias: u64, group: u64, object_id: u64, payload: []const u8) Error!usize {
    return writeObjectDatagram(dst, .{ .alias = alias, .group = group, .object_id = object_id, .payload = payload });
}

pub fn readDatagram(buf: []const u8) Error!Object {
    var pos: usize = 0;
    const flags = try wire.readVi(buf, &pos);
    if (flags & ~datagram_known != 0) return error.InvalidHeader;
    if (flags & datagram_status != 0 and flags & datagram_end_of_group != 0) return error.InvalidHeader;
    var obj: Object = .{
        .alias = try wire.readVi(buf, &pos),
        .group = try wire.readVi(buf, &pos),
        .object_id = if (flags & datagram_zero_object_id != 0) 0 else try wire.readVi(buf, &pos),
        .end_of_group = flags & datagram_end_of_group != 0,
    };
    if (flags & datagram_default_priority == 0) {
        if (pos >= buf.len) return error.Truncated;
        pos += 1;
    }
    if (flags & datagram_properties != 0) {
        obj.properties = try take(buf, &pos);
        if (obj.properties.len == 0) return error.Malformed;
    }
    if (flags & datagram_status != 0) {
        obj.status = try readStatus(buf, &pos, obj.properties);
        if (pos != buf.len) return error.Malformed;
    }
    obj.payload = buf[pos..];
    return obj;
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

test "two objects on one stream, with properties and a subgroup named by the first" {
    // Flags 0x33: default priority, properties, subgroup id from the first object, no end of group.
    const bytes = [_]u8{ 0x33, 9, 4, 5, 2, 0xAA, 0xBB, 1, 'a', 1, 0, 1, 'b' };
    var pos: usize = 0;
    var header = try readHeader(&bytes, &pos);
    const first = try readNext(&bytes, &pos, &header, null);
    try std.testing.expectEqual(@as(u64, 5), first.subgroup);
    try std.testing.expectEqualSlices(u8, &.{ 0xAA, 0xBB }, first.properties);
    const second = try readNext(&bytes, &pos, &header, first.object_id);
    try std.testing.expectEqual(@as(u64, 7), second.object_id);
    try std.testing.expectEqual(@as(u64, 5), second.subgroup);
    try std.testing.expectEqualStrings("b", second.payload);
    try std.testing.expectEqual(bytes.len, pos);

    var buf: [64]u8 = undefined;
    const n = try writeStream(&buf, first);
    markEnd(buf[0..n]);
    const again = try readSubgroup(buf[0..n]);
    try std.testing.expect(again.end_of_group);
    try std.testing.expectEqual(@as(u64, 5), again.subgroup);
    try std.testing.expectEqualSlices(u8, first.properties, again.properties);
}

test "a status goes without properties and without the end-of-group bit" {
    var buf: [64]u8 = undefined;
    const n = try writeObjectDatagram(&buf, .{ .alias = 3, .group = 1, .object_id = 6, .status = status_end_of_group });
    try std.testing.expectEqual(@as(?u64, status_end_of_group), (try readDatagram(buf[0..n])).status);
    buf[0] |= 0x02;
    try std.testing.expectError(error.InvalidHeader, readDatagram(buf[0..n]));
    try std.testing.expectError(error.Malformed, readDatagram(&.{ 0x2C, 3, 1, 9 }));
    try std.testing.expectError(error.Malformed, readDatagram(&.{ 0x2D, 3, 1, 1, 7, 3 }));
}
