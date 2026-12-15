const std = @import("std");
const wire = @import("wire.zig");

pub const Error = wire.Error;

pub const setup_type: u64 = 0x2F00;
pub const goaway_type: u64 = 0x10;
pub const subscribe_type: u64 = 0x03;
pub const subscribe_ok_type: u64 = 0x04;
pub const request_error_type: u64 = 0x05;
pub const request_ok_type: u64 = 0x07;
pub const publish_done_type: u64 = 0x0B;
pub const publish_type: u64 = 0x1D;

pub const path_option: u64 = 0x01;
pub const max_auth_cache_option: u64 = 0x04;
pub const authority_option: u64 = 0x05;
pub const max_filter_ranges_option: u64 = 0x06;
pub const implementation_option: u64 = 0x07;
pub const max_request_updates_option: u64 = 0x08;
pub const max_control_message_size_option: u64 = 0x0A;

pub const subscriber_priority_param: u64 = 0x20;
pub const expires_param: u64 = 0x08;
pub const largest_object_param: u64 = 0x09;

pub const implementation_name = "zstreamkit/0.1";
pub const default_max_control: u64 = 65535;

pub const Message = struct {
    type_id: u64,
    body: []const u8,
    consumed: usize,
};

pub fn readMessage(buf: []const u8) Error!Message {
    var pos: usize = 0;
    const type_id = try wire.readVi(buf, &pos);
    const len = try wire.readVi(buf, &pos);
    if (len > default_max_control) return error.FieldLength;
    const n: usize = @intCast(len);
    if (pos + n > buf.len) return error.Truncated;
    return .{
        .type_id = type_id,
        .body = buf[pos..][0..n],
        .consumed = pos + n,
    };
}

fn frame(dst: []u8, type_id: u64, body: []const u8) Error!usize {
    if (body.len > default_max_control) return error.FieldLength;
    var n = try wire.writeVi(dst, type_id);
    n += try wire.writeVi(dst[n..], body.len);
    if (dst.len - n < body.len) return error.NoSpace;
    @memcpy(dst[n..][0..body.len], body);
    return n + body.len;
}

pub const Setup = struct {
    authority: []const u8 = "",
    path: []const u8 = "",
    implementation: []const u8 = implementation_name,
    max_request_updates: u64 = 0,
    max_filter_ranges: u64 = 0,
    max_auth_cache: u64 = 0,
    max_control_message_size: u64 = default_max_control,
    /// A server SETUP must not carry PATH or AUTHORITY.
    server: bool = false,
};

pub fn writeSetup(dst: []u8, setup: Setup) Error!usize {
    if (setup.server and (setup.path.len != 0 or setup.authority.len != 0)) return error.Malformed;
    if (setup.max_control_message_size < default_max_control) return error.Malformed;
    var body: [2048]u8 = undefined;
    var n: usize = 0;
    var prev: u64 = 0;
    if (!setup.server and setup.path.len != 0) {
        n += try wire.writeKvpBytes(body[n..], &prev, path_option, setup.path);
    }
    if (setup.max_auth_cache != 0) {
        n += try wire.writeKvpInt(body[n..], &prev, max_auth_cache_option, setup.max_auth_cache);
    }
    if (!setup.server and setup.authority.len != 0) {
        n += try wire.writeKvpBytes(body[n..], &prev, authority_option, setup.authority);
    }
    if (setup.max_filter_ranges != 0) {
        n += try wire.writeKvpInt(body[n..], &prev, max_filter_ranges_option, setup.max_filter_ranges);
    }
    if (setup.implementation.len != 0) {
        n += try wire.writeKvpBytes(body[n..], &prev, implementation_option, setup.implementation);
    }
    if (setup.max_request_updates != 0) {
        n += try wire.writeKvpInt(body[n..], &prev, max_request_updates_option, setup.max_request_updates);
    }
    if (setup.max_control_message_size != default_max_control) {
        n += try wire.writeKvpInt(body[n..], &prev, max_control_message_size_option, setup.max_control_message_size);
    }
    return frame(dst, setup_type, body[0..n]);
}

pub const SetupView = struct {
    authority: []const u8 = "",
    path: []const u8 = "",
    implementation: []const u8 = "",
    max_request_updates: u64 = 0,
    max_filter_ranges: u64 = 0,
    max_auth_cache: u64 = 0,
    max_control_message_size: u64 = default_max_control,
};

pub fn readSetup(body: []const u8, from_server: bool) Error!SetupView {
    var view: SetupView = .{};
    var pos: usize = 0;
    var prev: u64 = 0;
    while (pos < body.len) {
        const kvp = try wire.readKvp(body, &pos, &prev);
        switch (kvp.type_id) {
            path_option => {
                if (!kvp.odd) return error.Malformed;
                if (from_server) return error.Malformed;
                view.path = kvp.bytes;
            },
            authority_option => {
                if (!kvp.odd) return error.Malformed;
                if (from_server) return error.Malformed;
                view.authority = kvp.bytes;
            },
            implementation_option => {
                if (!kvp.odd) return error.Malformed;
                view.implementation = kvp.bytes;
            },
            max_auth_cache_option => view.max_auth_cache = kvp.int,
            max_filter_ranges_option => view.max_filter_ranges = kvp.int,
            max_request_updates_option => view.max_request_updates = kvp.int,
            max_control_message_size_option => {
                if (kvp.int < default_max_control) return error.Malformed;
                view.max_control_message_size = kvp.int;
            },
            else => {},
        }
    }
    return view;
}

pub const TrackView = struct {
    request_id: u64 = 0,
    fields: [wire.max_namespace_fields][]const u8 = .{""} ** wire.max_namespace_fields,
    field_count: u8 = 0,
    track: []const u8 = "",
    alias: u64 = 0,
    priority: ?u64 = null,
    properties: []const u8 = &.{},
};

fn writeTrackName(dst: []u8, fields: []const []const u8, track: []const u8) Error!usize {
    var total: usize = track.len;
    for (fields) |field| total += field.len;
    if (total > wire.max_full_name) return error.FieldLength;
    var n = try wire.writeNamespace(dst, fields);
    n += try wire.writeBytes(dst[n..], track);
    return n;
}

fn readTrackName(buf: []const u8, pos: *usize) Error!TrackView {
    const ns = try wire.readNamespace(buf, pos);
    var view: TrackView = .{ .field_count = ns.len };
    view.fields = ns.fields;
    view.track = try wire.readBytes(buf, pos, wire.max_full_name);
    if (ns.bytes + view.track.len > wire.max_full_name) return error.FieldLength;
    return view;
}

fn writeParamCount(dst: []u8, priority: ?u64) Error!usize {
    var n = try wire.writeVi(dst, if (priority == null) 0 else 1);
    if (priority) |p| {
        var prev: u64 = 0;
        n += try wire.writeKvpInt(dst[n..], &prev, subscriber_priority_param, p);
    }
    return n;
}

fn readParams(buf: []const u8, pos: *usize, priority: *?u64) Error!void {
    const count = try wire.readVi(buf, pos);
    var prev: u64 = 0;
    var i: u64 = 0;
    while (i < count) : (i += 1) {
        const kvp = try wire.readKvp(buf, pos, &prev);
        if (kvp.type_id == subscriber_priority_param) priority.* = kvp.int;
    }
}

pub fn writeSubscribe(dst: []u8, request_id: u64, fields: []const []const u8, track: []const u8, priority: ?u64) Error!usize {
    var body: [2048]u8 = undefined;
    var n = try wire.writeVi(&body, request_id);
    n += try writeTrackName(body[n..], fields, track);
    n += try writeParamCount(body[n..], priority);
    return frame(dst, subscribe_type, body[0..n]);
}

pub fn readSubscribe(body: []const u8) Error!TrackView {
    var pos: usize = 0;
    const request_id = try wire.readVi(body, &pos);
    var view = try readTrackName(body, &pos);
    view.request_id = request_id;
    try readParams(body, &pos, &view.priority);
    if (pos != body.len) return error.Malformed;
    return view;
}

pub const Location = struct {
    group: u64,
    object: u64,
};

pub fn writeSubscribeOk(dst: []u8, alias: u64, expires: ?u64, largest: ?Location) Error!usize {
    var body: [256]u8 = undefined;
    var n = try wire.writeVi(&body, alias);
    const count: u64 = @as(u64, if (expires != null) 1 else 0) + @as(u64, if (largest != null) 1 else 0);
    n += try wire.writeVi(body[n..], count);
    var prev: u64 = 0;
    if (expires) |exp| n += try wire.writeKvpInt(body[n..], &prev, expires_param, exp);
    if (largest) |loc| {
        var loc_buf: [32]u8 = undefined;
        var ln = try wire.writeVi(&loc_buf, loc.group);
        ln += try wire.writeVi(loc_buf[ln..], loc.object);
        n += try wire.writeKvpBytes(body[n..], &prev, largest_object_param, loc_buf[0..ln]);
    }
    return frame(dst, subscribe_ok_type, body[0..n]);
}

pub const SubscribeOk = struct {
    alias: u64,
    expires: ?u64 = null,
    largest: ?Location = null,
    properties: []const u8 = &.{},
};

pub fn readSubscribeOk(body: []const u8) Error!SubscribeOk {
    var pos: usize = 0;
    var ok: SubscribeOk = .{ .alias = try wire.readVi(body, &pos) };
    const count = try wire.readVi(body, &pos);
    var prev: u64 = 0;
    var i: u64 = 0;
    while (i < count) : (i += 1) {
        const kvp = try wire.readKvp(body, &pos, &prev);
        switch (kvp.type_id) {
            expires_param => ok.expires = kvp.int,
            largest_object_param => {
                if (!kvp.odd) return error.Malformed;
                var lp: usize = 0;
                const group = try wire.readVi(kvp.bytes, &lp);
                const object = try wire.readVi(kvp.bytes, &lp);
                if (lp != kvp.bytes.len) return error.Malformed;
                ok.largest = .{ .group = group, .object = object };
            },
            else => {},
        }
    }
    ok.properties = body[pos..];
    return ok;
}

pub fn writePublish(dst: []u8, request_id: u64, fields: []const []const u8, track: []const u8, alias: u64) Error!usize {
    var body: [2048]u8 = undefined;
    var n = try wire.writeVi(&body, request_id);
    n += try writeTrackName(body[n..], fields, track);
    n += try wire.writeVi(body[n..], alias);
    n += try wire.writeVi(body[n..], 0);
    return frame(dst, publish_type, body[0..n]);
}

pub fn readPublish(body: []const u8) Error!TrackView {
    var pos: usize = 0;
    const request_id = try wire.readVi(body, &pos);
    var view = try readTrackName(body, &pos);
    view.request_id = request_id;
    view.alias = try wire.readVi(body, &pos);
    try readParams(body, &pos, &view.priority);
    view.properties = body[pos..];
    return view;
}

pub fn writeRequestOk(dst: []u8) Error!usize {
    var body: [8]u8 = undefined;
    const n = try wire.writeVi(&body, 0);
    return frame(dst, request_ok_type, body[0..n]);
}

pub fn writeRequestError(dst: []u8, code: u64, retry_ms: u64, reason: []const u8) Error!usize {
    var body: [1200]u8 = undefined;
    var n = try wire.writeVi(&body, code);
    n += try wire.writeVi(body[n..], retry_ms);
    n += try wire.writeReason(body[n..], reason);
    return frame(dst, request_error_type, body[0..n]);
}

pub const RequestError = struct {
    code: u64,
    retry_ms: u64,
    reason: []const u8,
};

pub fn readRequestError(body: []const u8) Error!RequestError {
    var pos: usize = 0;
    const code = try wire.readVi(body, &pos);
    const retry_ms = try wire.readVi(body, &pos);
    const reason = try wire.readReason(body, &pos);
    return .{ .code = code, .retry_ms = retry_ms, .reason = reason };
}

pub fn writePublishDone(dst: []u8, status: u64, stream_count: u64, reason: []const u8) Error!usize {
    var body: [1200]u8 = undefined;
    var n = try wire.writeVi(&body, status);
    n += try wire.writeVi(body[n..], stream_count);
    n += try wire.writeReason(body[n..], reason);
    return frame(dst, publish_done_type, body[0..n]);
}

pub const PublishDone = struct {
    status: u64,
    stream_count: u64,
    reason: []const u8,
};

pub fn readPublishDone(body: []const u8) Error!PublishDone {
    var pos: usize = 0;
    const status = try wire.readVi(body, &pos);
    const stream_count = try wire.readVi(body, &pos);
    const reason = try wire.readReason(body, &pos);
    return .{ .status = status, .stream_count = stream_count, .reason = reason };
}

pub fn writeGoaway(dst: []u8, uri: []const u8, timeout_ms: u64) Error!usize {
    if (uri.len > 8192) return error.FieldLength;
    var body: [8300]u8 = undefined;
    var n = try wire.writeBytes(&body, uri);
    n += try wire.writeVi(body[n..], timeout_ms);
    return frame(dst, goaway_type, body[0..n]);
}

test "client and server SETUP round-trip" {
    var buf: [512]u8 = undefined;
    const cn = try writeSetup(&buf, .{
        .authority = "127.0.0.1",
        .path = "/demo",
    });
    const client_msg = try readMessage(buf[0..cn]);
    try std.testing.expectEqual(setup_type, client_msg.type_id);
    const client = try readSetup(client_msg.body, false);
    try std.testing.expectEqualStrings("127.0.0.1", client.authority);
    try std.testing.expectEqualStrings("/demo", client.path);
    try std.testing.expectEqualStrings(implementation_name, client.implementation);

    const sn = try writeSetup(buf[cn..], .{ .server = true });
    const server_msg = try readMessage(buf[cn..][0..sn]);
    const server = try readSetup(server_msg.body, true);
    try std.testing.expectEqual(@as(usize, 0), server.path.len);
    try std.testing.expectEqualStrings(implementation_name, server.implementation);
    try std.testing.expectError(error.Malformed, writeSetup(&buf, .{
        .server = true,
        .path = "/demo",
    }));
}

test "SUBSCRIBE and PUBLISH round-trip a room track" {
    const fields = [_][]const u8{ "demo", "alice" };
    var buf: [512]u8 = undefined;
    const sn = try writeSubscribe(&buf, 7, &fields, "camera", 2);
    const sub_msg = try readMessage(buf[0..sn]);
    try std.testing.expectEqual(subscribe_type, sub_msg.type_id);
    const sub = try readSubscribe(sub_msg.body);
    try std.testing.expectEqual(@as(u64, 7), sub.request_id);
    try std.testing.expectEqualStrings("demo", sub.fields[0]);
    try std.testing.expectEqualStrings("alice", sub.fields[1]);
    try std.testing.expectEqualStrings("camera", sub.track);
    try std.testing.expectEqual(@as(u64, 2), sub.priority.?);

    const pn = try writePublish(&buf, 4, &fields, "camera", 9);
    const pub_msg = try readMessage(buf[0..pn]);
    const announced = try readPublish(pub_msg.body);
    try std.testing.expectEqual(@as(u64, 9), announced.alias);
    try std.testing.expectEqualStrings("camera", announced.track);
    try std.testing.expectEqual(@as(usize, 0), announced.properties.len);

    const on = try writeSubscribeOk(&buf, 9, 1_000, .{ .group = 3, .object = 1 });
    const ok_msg = try readMessage(buf[0..on]);
    const ok = try readSubscribeOk(ok_msg.body);
    try std.testing.expectEqual(@as(u64, 9), ok.alias);
    try std.testing.expectEqual(@as(u64, 1_000), ok.expires.?);
    try std.testing.expectEqual(@as(u64, 3), ok.largest.?.group);
    try std.testing.expectEqual(@as(u64, 1), ok.largest.?.object);
}
