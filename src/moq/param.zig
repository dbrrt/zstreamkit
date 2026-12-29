//! Message parameters of draft-ietf-moq-transport-23, section 9.19.
//! Types are delta coded and ascending. Each type has its own value encoding, so an unknown one is refused.
const std = @import("std");
const wire = @import("wire.zig");

pub const Error = wire.Error || error{Filter};

pub const object_timeout_type: u64 = 0x02;
pub const token_type: u64 = 0x03;
pub const rendezvous_type: u64 = 0x04;
pub const subgroup_timeout_type: u64 = 0x06;
pub const expires_type: u64 = 0x08;
pub const largest_type: u64 = 0x09;
pub const fill_timeout_type: u64 = 0x0A;
pub const paused_type: u64 = 0x11;
pub const priority_type: u64 = 0x20;
pub const location_type: u64 = 0x21;
pub const order_type: u64 = 0x22;
pub const fill_type: u64 = 0x23;
pub const subgroups_type: u64 = 0x25;
pub const object_ids_type: u64 = 0x26;
pub const priority_filter_type: u64 = 0x27;
pub const property_filter_type: u64 = 0x28;
pub const track_filter_type: u64 = 0x29;
pub const new_group_type: u64 = 0x32;
pub const include_properties_type: u64 = 0x35;
pub const tracks_id_type: u64 = 0x36;

pub const default_priority: u8 = 128;
/// Ranges one request may carry, over all of its range filters. SETUP announces it.
pub const max_ranges = 8;

pub const Location = struct {
    group: u64,
    object: u64,

    pub fn before(self: Location, other: Location) bool {
        return self.group < other.group or (self.group == other.group and self.object < other.object);
    }
};

pub const Order = enum(u8) { ascending = 1, descending = 2 };

pub const Filter = union(enum) {
    none,
    /// Groups back from the next one. 1 is the current group.
    relative: u64,
    start: Location,
    /// Through the last object of `end`.
    groups: struct { start: Location, end: u64 },
    range: struct { start: Location, end: Location },
    next,
};

pub const Span = struct { start: u64, end: u64 };

/// Inclusive ranges of one integer. With no range every value passes.
pub const Ranges = struct {
    set: u8 = 0,
    len: u8 = 0,
    items: [max_ranges]Span = undefined,

    pub fn of(spans: []const Span) Ranges {
        var ranges: Ranges = .{ .len = @intCast(spans.len) };
        @memcpy(ranges.items[0..spans.len], spans);
        return ranges;
    }

    pub fn pass(self: *const Ranges, value: u64) bool {
        if (self.len == 0) return true;
        for (self.items[0..self.len]) |span| {
            if (value >= span.start and value <= span.end) return true;
        }
        return false;
    }
};

/// The settings of a fill fetch that differ from its subscription.
pub const Fill = struct {
    fill_timeout: ?u64 = null,
    priority: ?u8 = null,
    location: ?Filter = null,
    order: ?Order = null,
    subgroups: ?Ranges = null,
    object_ids: ?Ranges = null,
};

pub const Params = struct {
    object_timeout: ?u64 = null,
    /// The Token structure. `message.readToken` decodes it.
    token: ?[]const u8 = null,
    rendezvous: ?u64 = null,
    subgroup_timeout: ?u64 = null,
    expires: ?u64 = null,
    largest: ?Location = null,
    fill_timeout: ?u64 = null,
    paused: ?bool = null,
    priority: ?u8 = null,
    location: ?Filter = null,
    order: ?Order = null,
    fill: ?Fill = null,
    /// Null leaves the filter as it is. No ranges removes it.
    subgroups: ?Ranges = null,
    object_ids: ?Ranges = null,
    new_group: ?u64 = null,
    include_properties: ?bool = null,
    tracks_id: ?u64 = null,
};

pub fn write(dst: []u8, params: Params) Error!usize {
    return writeSet(Params, dst, params);
}

pub fn read(buf: []const u8, pos: *usize) Error!Params {
    return readSet(Params, buf, pos);
}

fn writeSet(comptime T: type, dst: []u8, params: T) Error!usize {
    var count: u64 = 0;
    inline for (@typeInfo(T).@"struct".fields) |field| {
        if (@field(params, field.name) != null) count += 1;
    }
    var out: Writer = .{ .dst = dst };
    try out.vi(count);
    if (T == Params) {
        if (params.object_timeout) |v| try out.int(object_timeout_type, v);
        if (params.token) |v| {
            try out.key(token_type);
            try out.bytes(v);
        }
        if (params.rendezvous) |v| try out.int(rendezvous_type, v);
        if (params.subgroup_timeout) |v| try out.int(subgroup_timeout_type, v);
        if (params.expires) |v| try out.int(expires_type, v);
        if (params.largest) |v| {
            try out.key(largest_type);
            try out.vi(v.group);
            try out.vi(v.object);
        }
    }
    if (params.fill_timeout) |v| try out.int(fill_timeout_type, v);
    if (T == Params) if (params.paused) |v| try out.octet(paused_type, @intFromBool(v));
    if (params.priority) |v| try out.octet(priority_type, v);
    if (params.location) |v| {
        try out.key(location_type);
        try out.filter(v);
    }
    if (params.order) |v| try out.octet(order_type, @intFromEnum(v));
    if (T == Params) if (params.fill) |v| {
        try out.key(fill_type);
        out.n += try writeSet(Fill, out.dst[out.n..], v);
    };
    if (params.subgroups) |v| try out.ranges(subgroups_type, v);
    if (params.object_ids) |v| try out.ranges(object_ids_type, v);
    if (T == Params) {
        if (params.new_group) |v| try out.int(new_group_type, v);
        if (params.include_properties) |v| try out.octet(include_properties_type, @intFromBool(v));
        if (params.tracks_id) |v| try out.int(tracks_id_type, v);
    }
    return out.n;
}

const Writer = struct {
    dst: []u8,
    n: usize = 0,
    prev: u64 = 0,

    fn vi(self: *Writer, value: u64) Error!void {
        self.n += try wire.writeVi(self.dst[self.n..], value);
    }

    fn key(self: *Writer, type_id: u64) Error!void {
        try self.vi(type_id - self.prev);
        self.prev = type_id;
    }

    fn int(self: *Writer, type_id: u64, value: u64) Error!void {
        try self.key(type_id);
        try self.vi(value);
    }

    fn octet(self: *Writer, type_id: u64, value: u8) Error!void {
        try self.key(type_id);
        if (self.n == self.dst.len) return error.NoSpace;
        self.dst[self.n] = value;
        self.n += 1;
    }

    fn bytes(self: *Writer, value: []const u8) Error!void {
        self.n += try wire.writeBytes(self.dst[self.n..], value);
    }

    fn filter(self: *Writer, value: Filter) Error!void {
        switch (value) {
            .none => try self.vi(0),
            .relative => |back| {
                try self.vi(1);
                try self.vi(back);
            },
            .start => |loc| {
                try self.vi(2);
                try self.vi(loc.group);
                try self.vi(loc.object);
            },
            .groups => |span| {
                if (span.end < span.start.group) return error.Malformed;
                try self.vi(3);
                try self.vi(span.start.group);
                try self.vi(span.start.object);
                try self.vi(span.end - span.start.group);
            },
            .range => |span| {
                if (span.end.group < span.start.group) return error.Malformed;
                try self.vi(4);
                try self.vi(span.start.group);
                try self.vi(span.start.object);
                try self.vi(span.end.group - span.start.group);
                try self.vi(span.end.object);
            },
            .next => try self.vi(5),
        }
    }

    fn ranges(self: *Writer, type_id: u64, value: Ranges) Error!void {
        try self.key(type_id);
        if (value.len == 0) return self.vi(0);
        var body: [1 + max_ranges * 18]u8 = undefined;
        var inner: Writer = .{ .dst = &body };
        body[0] = value.set;
        inner.n = 1;
        var end: u64 = 0;
        for (value.items[0..value.len]) |span| {
            if (span.start < end or span.end < span.start) return error.Filter;
            try inner.vi(span.start - end);
            // Only the last range may be open-ended.
            if (span.end == std.math.maxInt(u64)) break;
            try inner.vi(span.end - span.start);
            end = span.end;
        }
        try self.bytes(body[0..inner.n]);
    }
};

fn readSet(comptime T: type, buf: []const u8, pos: *usize) Error!T {
    var params: T = .{};
    const count = try wire.readVi(buf, pos);
    var prev: u64 = 0;
    var ranges_left: usize = max_ranges;
    var i: u64 = 0;
    while (i < count) : (i += 1) {
        const delta = try wire.readVi(buf, pos);
        if (i != 0 and delta == 0) return error.Malformed;
        prev = std.math.add(u64, prev, delta) catch return error.Overflow;
        switch (prev) {
            fill_timeout_type => params.fill_timeout = try wire.readVi(buf, pos),
            priority_type => params.priority = try octet(buf, pos),
            location_type => params.location = try readFilter(buf, pos),
            order_type => params.order = switch (try octet(buf, pos)) {
                1 => .ascending,
                2 => .descending,
                else => return error.Malformed,
            },
            subgroups_type => params.subgroups = try readRanges(buf, pos, &ranges_left),
            object_ids_type => params.object_ids = try readRanges(buf, pos, &ranges_left),
            // The relay does not filter on these. It refuses the request rather than ignore them.
            priority_filter_type, property_filter_type, track_filter_type => {
                if ((try wire.readBytes(buf, pos, 65535)).len != 0) return error.Filter;
            },
            else => if (T == Params) switch (prev) {
                object_timeout_type => params.object_timeout = try wire.readVi(buf, pos),
                token_type => params.token = try wire.readBytes(buf, pos, 65535),
                rendezvous_type => params.rendezvous = try wire.readVi(buf, pos),
                subgroup_timeout_type => params.subgroup_timeout = try wire.readVi(buf, pos),
                expires_type => params.expires = try wire.readVi(buf, pos),
                largest_type => {
                    const group = try wire.readVi(buf, pos);
                    params.largest = .{ .group = group, .object = try wire.readVi(buf, pos) };
                },
                paused_type => params.paused = try flag(buf, pos),
                fill_type => params.fill = try readSet(Fill, buf, pos),
                new_group_type => params.new_group = try wire.readVi(buf, pos),
                include_properties_type => params.include_properties = try flag(buf, pos),
                tracks_id_type => params.tracks_id = try wire.readVi(buf, pos),
                else => return error.Malformed,
            } else return error.Malformed,
        }
    }
    // One set only: filters of different sets would be alternatives.
    if (params.subgroups) |a| if (params.object_ids) |b| {
        if (a.len != 0 and b.len != 0 and a.set != b.set) return error.Filter;
    };
    return params;
}

fn octet(buf: []const u8, pos: *usize) Error!u8 {
    if (pos.* >= buf.len) return error.Truncated;
    defer pos.* += 1;
    return buf[pos.*];
}

fn flag(buf: []const u8, pos: *usize) Error!bool {
    return switch (try octet(buf, pos)) {
        0 => false,
        1 => true,
        else => error.Malformed,
    };
}

fn readFilter(buf: []const u8, pos: *usize) Error!Filter {
    const kind = try wire.readVi(buf, pos);
    switch (kind) {
        0 => return .none,
        1 => return .{ .relative = try wire.readVi(buf, pos) },
        5 => return .next,
        2, 3, 4 => {},
        else => return error.Malformed,
    }
    const group = try wire.readVi(buf, pos);
    const start: Location = .{ .group = group, .object = try wire.readVi(buf, pos) };
    if (kind == 2) return .{ .start = start };
    const end = std.math.add(u64, group, try wire.readVi(buf, pos)) catch return error.Overflow;
    if (kind == 3) return .{ .groups = .{ .start = start, .end = end } };
    return .{ .range = .{ .start = start, .end = .{ .group = end, .object = try wire.readVi(buf, pos) } } };
}

fn readRanges(buf: []const u8, pos: *usize, left: *usize) Error!Ranges {
    const body = try wire.readBytes(buf, pos, 65535);
    var ranges: Ranges = .{};
    if (body.len == 0) return ranges;
    if (body.len == 1) return error.Filter;
    ranges.set = body[0];
    var at: usize = 1;
    var end: u64 = 0;
    while (at < body.len) {
        if (left.* == 0) return error.Filter;
        left.* -= 1;
        const start = std.math.add(u64, end, wire.readVi(body, &at) catch return error.Filter) catch return error.Filter;
        end = std.math.maxInt(u64);
        if (at < body.len) end = std.math.add(u64, start, wire.readVi(body, &at) catch return error.Filter) catch return error.Filter;
        ranges.items[ranges.len] = .{ .start = start, .end = end };
        ranges.len += 1;
    }
    return ranges;
}

test "parameters round-trip with their own encodings" {
    var buf: [512]u8 = undefined;
    const sent: Params = .{
        .object_timeout = 40,
        .token = "\x03\x00abc",
        .expires = 9,
        .largest = .{ .group = 3, .object = 1 },
        .paused = true,
        .priority = 200,
        .location = .{ .range = .{ .start = .{ .group = 2, .object = 5 }, .end = .{ .group = 4, .object = 1 } } },
        .order = .descending,
        .fill = .{ .location = .{ .relative = 1 }, .priority = 7 },
        .subgroups = Ranges.of(&.{ .{ .start = 3, .end = 5 }, .{ .start = 10, .end = 15 } }),
        .object_ids = Ranges.of(&.{.{ .start = 8, .end = std.math.maxInt(u64) }}),
        .tracks_id = 12,
    };
    const n = try write(&buf, sent);
    var pos: usize = 0;
    const got = try read(buf[0..n], &pos);
    try std.testing.expectEqual(n, pos);
    try std.testing.expectEqualStrings(sent.token.?, got.token.?);
    try std.testing.expectEqual(sent.largest, got.largest);
    try std.testing.expectEqual(sent.location, got.location);
    try std.testing.expectEqual(@as(?u8, 200), got.priority);
    try std.testing.expectEqual(sent.order, got.order);
    try std.testing.expectEqual(sent.fill.?.location, got.fill.?.location);
    try std.testing.expectEqual(@as(?u8, 7), got.fill.?.priority);
    try std.testing.expectEqual(@as(?u64, 12), got.tracks_id);
    try std.testing.expect(got.subgroups.?.pass(4) and got.subgroups.?.pass(10));
    try std.testing.expect(!got.subgroups.?.pass(6) and !got.subgroups.?.pass(16));
    try std.testing.expect(!got.object_ids.?.pass(7) and got.object_ids.?.pass(1 << 40));
}

test "the draft's example ranges and refused parameters" {
    var buf: [64]u8 = undefined;
    const n = try write(&buf, .{ .subgroups = Ranges.of(&.{ .{ .start = 3, .end = 5 }, .{ .start = 10, .end = 15 } }) });
    try std.testing.expectEqualSlices(u8, &.{ 1, 0x25, 5, 0, 3, 2, 5, 5 }, buf[0..n]);
    var pos: usize = 0;
    try std.testing.expectError(error.Malformed, read(&.{ 1, 0x7f, 0 }, &pos));
    pos = 0;
    try std.testing.expectError(error.Malformed, read(&.{ 1, 0x22, 3 }, &pos));
    pos = 0;
    try std.testing.expectError(error.Filter, read(&.{ 1, 0x27, 2, 0, 1 }, &pos));
    pos = 0;
    const cleared = try read(&.{ 1, 0x25, 0 }, &pos);
    try std.testing.expect(cleared.subgroups.?.pass(99));
}
