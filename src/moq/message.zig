const std = @import("std");
const wire = @import("wire.zig");
const param = @import("param.zig");
const auth = @import("token.zig");
const Object = @import("object.zig").Object;

pub const Error = param.Error;
pub const Params = param.Params;
pub const Location = param.Location;

pub const setup_type: u64 = 0x2F00;
pub const goaway_type: u64 = 0x10;
pub const request_update_type: u64 = 0x02;
pub const subscribe_type: u64 = 0x03;
pub const subscribe_ok_type: u64 = 0x04;
pub const request_error_type: u64 = 0x05;
pub const request_ok_type: u64 = 0x07;
pub const publish_done_type: u64 = 0x0B;
pub const track_status_type: u64 = 0x0D;
pub const publish_namespace_type: u64 = 0x06;
pub const namespace_type: u64 = 0x08;
pub const namespace_done_type: u64 = 0x0E;
pub const publish_skipped_type: u64 = 0x0F;
pub const publish_state_notify_type: u64 = 0x22;
pub const subscribe_namespace_type: u64 = 0x50;
pub const subscribe_tracks_type: u64 = 0x51;
pub const fetch_type: u64 = 0x16;
pub const publish_type: u64 = 0x1D;
pub const fetch_header_type: u64 = 0x05;

pub const path_option: u64 = 0x01;
pub const authorization_option: u64 = 0x03;
pub const max_auth_cache_option: u64 = 0x04;
pub const authority_option: u64 = 0x05;
pub const max_filter_ranges_option: u64 = 0x06;
pub const implementation_option: u64 = 0x07;
pub const max_request_updates_option: u64 = 0x08;
pub const max_control_message_size_option: u64 = 0x09;

/// What a new subscriber receives from objects already published.
/// `latest` is the default. `current_group` is LOCATION_FILTER 0x01 with StartGroup 1.
pub const SubscribeFilter = enum { latest, current_group };

pub const err_internal: u64 = 0x0;
pub const err_unauthorized: u64 = 0x1;
pub const err_not_supported: u64 = 0x3;
pub const err_malformed_token: u64 = 0x4;
pub const err_going_away: u64 = 0x6;
pub const err_unavailable: u64 = 0xA;
pub const err_does_not_exist: u64 = 0x10;
pub const err_invalid_range: u64 = 0x11;
pub const err_malformed_track: u64 = 0x12;
pub const err_excessive_load: u64 = 0x9;
pub const err_namespace_too_large: u64 = 0x31;
pub const err_invalid_filter: u64 = 0x36;

/// Codes that close the session.
pub const close_none: u64 = 0x0;
pub const close_protocol: u64 = 0x3;
pub const close_token_overflow: u64 = 0x13;
pub const close_token_duplicate: u64 = 0x14;
pub const close_token_malformed: u64 = 0x16;
pub const close_role: u64 = 0x304;
pub const close_field_length: u64 = 0x401;

/// PUBLISH_DONE status when the publisher ended the track.
pub const done_track_ended: u64 = 0x2;
/// PUBLISH_DONE stream count when the sender did not count them.
pub const streams_unknown: u64 = std.math.maxInt(u64);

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
    /// Join token carried as an AUTHORIZATION TOKEN option.
    token: []const u8 = "",
    /// Register the token under this alias. Null sends it as USE_VALUE.
    token_alias: ?u64 = null,
    /// A server SETUP must not carry PATH, AUTHORITY, or a token.
    server: bool = false,
};

pub fn writeSetup(dst: []u8, setup: Setup) Error!usize {
    if (setup.server and (setup.path.len != 0 or setup.authority.len != 0 or setup.token.len != 0)) return error.Malformed;
    if (setup.max_control_message_size < default_max_control) return error.Malformed;
    var body: [4096]u8 = undefined;
    var n: usize = 0;
    var prev: u64 = 0;
    if (!setup.server and setup.path.len != 0) {
        n += try wire.writeKvpBytes(body[n..], &prev, path_option, setup.path);
    }
    if (!setup.server and setup.token.len != 0) {
        var raw: [768]u8 = undefined;
        const tn = try auth.write(&raw, if (setup.token_alias) |alias|
            .{ .register = .{ .alias = alias, .value = setup.token } }
        else
            .{ .value = setup.token });
        n += try wire.writeKvpBytes(body[n..], &prev, authorization_option, raw[0..tn]);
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
        // An odd option is a byte field, so the integer gets a length in front.
        var raw: [9]u8 = undefined;
        const rn = try wire.writeVi(&raw, setup.max_control_message_size);
        n += try wire.writeKvpBytes(body[n..], &prev, max_control_message_size_option, raw[0..rn]);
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
    token: []const u8 = "",
    /// The client registered `token` under this alias.
    token_alias: ?u64 = null,
};

/// `error.Role` is a token alias used before any could be registered.
pub fn readSetup(body: []const u8, from_server: bool) (Error || error{Role})!SetupView {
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
            authorization_option => {
                if (!kvp.odd) return error.Malformed;
                if (from_server) return error.Malformed;
                switch (try auth.read(kvp.bytes)) {
                    .value => |value| view.token = value,
                    .register => |entry| {
                        view.token = entry.value;
                        view.token_alias = entry.alias;
                    },
                    .delete, .use => return error.Role,
                }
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
                var at: usize = 0;
                const size = try wire.readVi(kvp.bytes, &at);
                if (at != kvp.bytes.len or size < default_max_control) return error.Malformed;
                view.max_control_message_size = size;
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
    priority: ?u8 = null,
    filter: SubscribeFilter = .latest,
    params: Params = .{},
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

pub const FetchRange = struct {
    start_group: u64 = 0,
    start_object: u64 = 0,
    /// Null ends at the largest object.
    end_group: ?u64 = null,
    /// Null with an end group means the whole of that group.
    end_object: ?u64 = null,
    /// Groups back from the next one. Set when the start depends on the largest object.
    relative: ?u64 = null,

    pub fn of(filter: param.Filter) FetchRange {
        return switch (filter) {
            .none => .{},
            .relative => |back| .{ .relative = back },
            .next => .{ .relative = 0 },
            .start => |loc| .{ .start_group = loc.group, .start_object = loc.object },
            .groups => |span| .{ .start_group = span.start.group, .start_object = span.start.object, .end_group = span.end, .end_object = std.math.maxInt(u64) },
            .range => |span| .{ .start_group = span.start.group, .start_object = span.start.object, .end_group = span.end.group, .end_object = span.end.object },
        };
    }

    /// Fix a relative start to the largest object of the track.
    pub fn resolve(self: FetchRange, largest: ?Location) FetchRange {
        const back = self.relative orelse return self;
        const next = if (largest) |loc| loc.group +| 1 else 0;
        return .{ .start_group = next -| back, .end_group = self.end_group, .end_object = self.end_object };
    }
};

fn readParams(buf: []const u8, pos: *usize, view: *TrackView) Error!void {
    view.params = try param.read(buf, pos);
    view.priority = view.params.priority;
    if (view.params.location) |filter| {
        if (filter == .relative and filter.relative == 1) view.filter = .current_group;
    }
}

pub fn writeSubscribe(dst: []u8, request_id: u64, fields: []const []const u8, track: []const u8, priority: ?u8) Error!usize {
    return writeSubscribeWith(dst, request_id, fields, track, .{ .priority = priority });
}

/// LOCATION_FILTER relative start 1: the first object of the current group, then the live tail.
pub fn writeSubscribeGroup(dst: []u8, request_id: u64, fields: []const []const u8, track: []const u8) Error!usize {
    return writeSubscribeWith(dst, request_id, fields, track, .{ .location = .{ .relative = 1 } });
}

pub fn writeSubscribeWith(dst: []u8, request_id: u64, fields: []const []const u8, track: []const u8, params: Params) Error!usize {
    return writeRequest(dst, subscribe_type, request_id, fields, track, params);
}

fn writeRequest(dst: []u8, type_id: u64, request_id: u64, fields: []const []const u8, track: []const u8, params: Params) Error!usize {
    var body: [2048]u8 = undefined;
    var n = try wire.writeVi(&body, request_id);
    n += try writeTrackName(body[n..], fields, track);
    n += try param.write(body[n..], params);
    return frame(dst, type_id, body[0..n]);
}

pub fn readSubscribe(body: []const u8) Error!TrackView {
    var pos: usize = 0;
    const request_id = try wire.readVi(body, &pos);
    var view = try readTrackName(body, &pos);
    view.request_id = request_id;
    try readParams(body, &pos, &view);
    if (pos != body.len) return error.Malformed;
    return view;
}

pub fn writeSubscribeOk(dst: []u8, alias: u64, expires: ?u64, largest: ?Location) Error!usize {
    var body: [256]u8 = undefined;
    var n = try wire.writeVi(&body, alias);
    n += try param.write(body[n..], .{ .expires = expires, .largest = largest });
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
    const alias = try wire.readVi(body, &pos);
    const params = try param.read(body, &pos);
    return .{ .alias = alias, .expires = params.expires, .largest = params.largest, .properties = body[pos..] };
}

pub fn writePublish(dst: []u8, request_id: u64, fields: []const []const u8, track: []const u8, alias: u64) Error!usize {
    return writePublishWith(dst, request_id, fields, track, alias, .{});
}

pub fn writePublishWith(dst: []u8, request_id: u64, fields: []const []const u8, track: []const u8, alias: u64, params: Params) Error!usize {
    var body: [2048]u8 = undefined;
    var n = try wire.writeVi(&body, request_id);
    n += try writeTrackName(body[n..], fields, track);
    n += try wire.writeVi(body[n..], alias);
    n += try param.write(body[n..], params);
    return frame(dst, publish_type, body[0..n]);
}

pub fn readPublish(body: []const u8) Error!TrackView {
    var pos: usize = 0;
    const request_id = try wire.readVi(body, &pos);
    var view = try readTrackName(body, &pos);
    view.request_id = request_id;
    view.alias = try wire.readVi(body, &pos);
    try readParams(body, &pos, &view);
    view.properties = body[pos..];
    return view;
}

pub fn writeRequestOk(dst: []u8) Error!usize {
    return writeRequestOkLargest(dst, null);
}

pub fn writeRequestOkLargest(dst: []u8, largest: ?Location) Error!usize {
    var body: [64]u8 = undefined;
    const n = try param.write(&body, .{ .largest = largest });
    return frame(dst, request_ok_type, body[0..n]);
}

pub fn readRequestOk(body: []const u8) Error!?Location {
    var pos: usize = 0;
    return (try param.read(body, &pos)).largest;
}

/// The largest object and the pause state of a subscription, sent without a request.
pub fn writeStateNotify(dst: []u8, largest: ?Location, paused: ?bool) Error!usize {
    var body: [64]u8 = undefined;
    const n = try param.write(&body, .{ .largest = largest, .paused = paused });
    return frame(dst, publish_state_notify_type, body[0..n]);
}

pub fn readStateNotify(body: []const u8) Error!Params {
    var pos: usize = 0;
    return param.read(body, &pos);
}

pub const NamespaceRequest = struct {
    request_id: u64,
    prefix: wire.Namespace,
    /// The prefix as it was encoded.
    raw: []const u8,
    params: Params,
};

/// PUBLISH_NAMESPACE, SUBSCRIBE_NAMESPACE, or SUBSCRIBE_TRACKS. They share one layout.
pub fn writeNamespaceRequest(dst: []u8, type_id: u64, request_id: u64, fields: []const []const u8, params: Params) Error!usize {
    var body: [2048]u8 = undefined;
    var n = try wire.writeVi(&body, request_id);
    n += try wire.writeNamespace(body[n..], fields);
    n += try param.write(body[n..], params);
    return frame(dst, type_id, body[0..n]);
}

pub fn readNamespaceRequest(body: []const u8) Error!NamespaceRequest {
    var pos: usize = 0;
    const request_id = try wire.readVi(body, &pos);
    const start = pos;
    const prefix = try wire.readNamespace(body, &pos);
    const raw = body[start..pos];
    const params = try param.read(body, &pos);
    if (pos != body.len) return error.Malformed;
    return .{ .request_id = request_id, .prefix = prefix, .raw = raw, .params = params };
}

/// NAMESPACE or NAMESPACE_DONE. `suffix` is what follows the subscribed prefix.
pub fn writeNamespaceNotice(dst: []u8, done: bool, suffix: []const []const u8) Error!usize {
    var body: [2048]u8 = undefined;
    var n = try wire.writeNamespace(&body, suffix);
    if (!done) n += try wire.writeVi(body[n..], 0);
    return frame(dst, if (done) namespace_done_type else namespace_type, body[0..n]);
}

pub fn readNamespaceNotice(body: []const u8) Error!wire.Namespace {
    var pos: usize = 0;
    return wire.readNamespace(body, &pos);
}

pub fn writePublishSkipped(dst: []u8, suffix: []const []const u8, track: []const u8) Error!usize {
    var body: [2048]u8 = undefined;
    const n = try writeTrackName(&body, suffix, track);
    return frame(dst, publish_skipped_type, body[0..n]);
}

pub fn readPublishSkipped(body: []const u8) Error!TrackView {
    var pos: usize = 0;
    return readTrackName(body, &pos);
}

pub const RequestUpdate = struct {
    request_id: u64,
    params: Params,
};

pub fn writeRequestUpdate(dst: []u8, request_id: u64, priority: ?u8, filter: ?SubscribeFilter, paused: ?bool) Error!usize {
    return writeRequestUpdateWith(dst, request_id, .{
        .priority = priority,
        .paused = paused,
        .location = if (filter) |kind| if (kind == .current_group) .{ .relative = 1 } else .none else null,
    });
}

pub fn writeRequestUpdateWith(dst: []u8, request_id: u64, params: Params) Error!usize {
    var body: [512]u8 = undefined;
    var n = try wire.writeVi(&body, request_id);
    n += try param.write(body[n..], params);
    return frame(dst, request_update_type, body[0..n]);
}

pub fn readRequestUpdate(body: []const u8) Error!RequestUpdate {
    var pos: usize = 0;
    const request_id = try wire.readVi(body, &pos);
    const params = try param.read(body, &pos);
    if (pos != body.len) return error.Malformed;
    return .{ .request_id = request_id, .params = params };
}

pub fn writeTrackStatus(dst: []u8, request_id: u64, fields: []const []const u8, track: []const u8) Error!usize {
    return writeRequest(dst, track_status_type, request_id, fields, track, .{});
}

pub fn readTrackStatus(body: []const u8) Error!TrackView {
    return readSubscribe(body);
}

pub fn writeFetch(dst: []u8, request_id: u64, fields: []const []const u8, track: []const u8, range: ?FetchRange) Error!usize {
    return writeFetchWith(dst, request_id, fields, track, .{
        .location = if (range) |got| .{ .range = .{
            .start = .{ .group = got.start_group, .object = got.start_object },
            .end = .{ .group = got.end_group orelse got.start_group, .object = got.end_object orelse 0 },
        } } else null,
    });
}

pub fn writeFetchWith(dst: []u8, request_id: u64, fields: []const []const u8, track: []const u8, params: Params) Error!usize {
    return writeRequest(dst, fetch_type, request_id, fields, track, params);
}

pub const FetchView = struct {
    params: Params,
    request_id: u64,
    fields: [wire.max_namespace_fields][]const u8,
    field_count: u8,
    track: []const u8,
    range: FetchRange,
};

pub fn readFetch(body: []const u8) Error!FetchView {
    var pos: usize = 0;
    const request_id = try wire.readVi(body, &pos);
    const track = try readTrackName(body, &pos);
    const params = try param.read(body, &pos);
    if (pos != body.len) return error.Malformed;
    return .{
        .params = params,
        .request_id = request_id,
        .fields = track.fields,
        .field_count = track.field_count,
        .track = track.track,
        .range = FetchRange.of(params.location orelse .none),
    };
}

pub fn writeFetchHeader(dst: []u8, request_id: u64) Error!usize {
    var n = try wire.writeVi(dst, fetch_header_type);
    n += try wire.writeVi(dst[n..], request_id);
    return n;
}

/// Fetch object flags from draft-23 §11.4.1.1.
/// The entry names its subgroup id. Without these bits it is 0.
const fetch_subgroup: u64 = 0x03;
const fetch_object_delta: u64 = 0x04;
const fetch_group_delta: u64 = 0x08;
const fetch_priority: u64 = 0x10;
const fetch_properties: u64 = 0x20;
const fetch_unknown_range: u64 = 0x10C;

/// Objects of one FETCH stream in ascending order. Every entry after the first is coded against the one before it.
pub const FetchWriter = struct {
    prior: ?Location = null,

    pub fn object(self: *FetchWriter, dst: []u8, obj: Object) Error!usize {
        const group = obj.group;
        const object_id = obj.object_id;
        // The priority is always explicit.
        var flags = fetch_priority;
        if (obj.subgroup != 0) flags |= fetch_subgroup;
        if (obj.properties.len != 0) flags |= fetch_properties;
        var group_delta = group;
        var object_delta = object_id;
        if (self.prior) |prior| {
            if (group < prior.group or (group == prior.group and object_id <= prior.object)) return error.Malformed;
            if (group == prior.group) {
                if (object_id != prior.object + 1) flags |= fetch_object_delta;
                object_delta = object_id -| (prior.object + 2);
            } else {
                flags |= fetch_group_delta | fetch_object_delta;
                group_delta = group - prior.group - 1;
            }
        } else flags |= fetch_group_delta | fetch_object_delta;
        var n = try wire.writeVi(dst, flags);
        if (flags & fetch_group_delta != 0) n += try wire.writeVi(dst[n..], group_delta);
        if (obj.subgroup != 0) n += try wire.writeVi(dst[n..], obj.subgroup);
        if (flags & fetch_object_delta != 0) n += try wire.writeVi(dst[n..], object_delta);
        if (dst.len - n < 1) return error.NoSpace;
        dst[n] = 0;
        n += 1;
        if (obj.properties.len != 0) n += try wire.writeBytes(dst[n..], obj.properties);
        n += try wire.writeBytes(dst[n..], obj.payload);
        self.prior = .{ .group = group, .object = object_id };
        return n;
    }

    /// Every object after the prior one, up to and including this location, is Unknown to the relay.
    pub fn unknown(self: *FetchWriter, dst: []u8, group: u64, object_id: u64) Error!usize {
        const prior = self.prior orelse return error.Malformed;
        if (group != prior.group or object_id <= prior.object) return error.Malformed;
        var n = try wire.writeVi(dst, fetch_unknown_range);
        n += try wire.writeVi(dst[n..], 0);
        n += try wire.writeVi(dst[n..], object_id - prior.object - 1);
        self.prior = .{ .group = group, .object = object_id };
        return n;
    }
};

pub const FetchEntry = struct {
    group: u64,
    object_id: u64,
    subgroup: u64 = 0,
    properties: []const u8 = &.{},
    payload: []const u8 = &.{},
    /// The entry is the end of an Unknown range, not an object.
    unknown: bool = false,
};

pub const FetchReader = struct {
    buf: []const u8,
    pos: usize = 0,
    prior: ?Location = null,

    pub fn next(self: *FetchReader) Error!?FetchEntry {
        if (self.pos == self.buf.len) return null;
        const flags = try wire.readVi(self.buf, &self.pos);
        if (flags == fetch_unknown_range) {
            const group_delta = try wire.readVi(self.buf, &self.pos);
            const object_delta = try wire.readVi(self.buf, &self.pos);
            const loc: Location = if (self.prior) |prior| .{
                .group = try add(prior.group, group_delta),
                .object = if (group_delta == 0) try add(prior.object, try add(object_delta, 1)) else object_delta,
            } else .{ .group = group_delta, .object = object_delta };
            self.prior = loc;
            return .{ .group = loc.group, .object_id = loc.object, .unknown = true };
        }
        const needed = fetch_group_delta | fetch_object_delta;
        if (flags & ~(needed | fetch_priority | fetch_subgroup | fetch_properties) != 0) return error.InvalidHeader;
        const mode = flags & fetch_subgroup;
        // The relay never codes a subgroup id against the one before it.
        if (mode != 0 and mode != fetch_subgroup) return error.InvalidHeader;
        if (self.prior == null and flags & needed != needed) return error.InvalidHeader;
        var loc: Location = self.prior orelse .{ .group = 0, .object = 0 };
        const new_group = flags & fetch_group_delta != 0;
        if (new_group) {
            const delta = try wire.readVi(self.buf, &self.pos);
            loc.group = if (self.prior == null) delta else try add(loc.group, try add(delta, 1));
        }
        const subgroup = if (mode != 0) try wire.readVi(self.buf, &self.pos) else 0;
        if (flags & fetch_object_delta != 0) {
            const delta = try wire.readVi(self.buf, &self.pos);
            loc.object = if (new_group) delta else try add(loc.object, try add(delta, 2));
        } else loc.object = try add(loc.object, 1);
        if (flags & fetch_priority != 0) {
            if (self.pos == self.buf.len) return error.Truncated;
            self.pos += 1;
        }
        const properties = if (flags & fetch_properties != 0) try wire.readBytes(self.buf, &self.pos, self.buf.len) else self.buf[0..0];
        const payload = try wire.readBytes(self.buf, &self.pos, self.buf.len);
        self.prior = loc;
        return .{ .group = loc.group, .object_id = loc.object, .subgroup = subgroup, .properties = properties, .payload = payload };
    }
};

fn add(a: u64, b: u64) Error!u64 {
    return std.math.add(u64, a, b) catch error.Overflow;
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

pub fn readGoaway(body: []const u8) Error!struct { uri: []const u8, timeout_ms: u64 } {
    var pos: usize = 0;
    const uri = try wire.readBytes(body, &pos, 8192);
    const timeout_ms = try wire.readVi(body, &pos);
    if (pos != body.len) return error.Malformed;
    return .{ .uri = uri, .timeout_ms = timeout_ms };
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
    const tokened = try writeSetup(&buf, .{ .authority = "127.0.0.1", .path = "/demo", .token = "zsk1.abc" });
    const token_msg = try readMessage(buf[0..tokened]);
    const with_token = try readSetup(token_msg.body, false);
    try std.testing.expectEqualStrings("/demo", with_token.path);
    try std.testing.expectEqualStrings("zsk1.abc", with_token.token);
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
    try std.testing.expectEqual(@as(u8, 2), sub.priority.?);
    try std.testing.expectEqual(SubscribeFilter.latest, sub.filter);

    const gn = try writeSubscribeGroup(&buf, 8, &fields, "camera");
    const group_msg = try readMessage(buf[0..gn]);
    const grouped = try readSubscribe(group_msg.body);
    try std.testing.expectEqual(SubscribeFilter.current_group, grouped.filter);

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

    const un = try writeRequestUpdate(&buf, 9, 3, .current_group, true);
    const update_msg = try readMessage(buf[0..un]);
    const update = try readRequestUpdate(update_msg.body);
    try std.testing.expectEqual(@as(u64, 9), update.request_id);
    try std.testing.expectEqual(@as(u8, 3), update.params.priority.?);
    try std.testing.expectEqual(@as(u64, 1), update.params.location.?.relative);
    try std.testing.expect(update.params.paused.?);

    const fn_ = try writeFetch(&buf, 4, &fields, "camera", .{ .start_group = 2, .start_object = 0, .end_group = 2, .end_object = 1 });
    const fetch_msg = try readMessage(buf[0..fn_]);
    const fetched = try readFetch(fetch_msg.body);
    try std.testing.expectEqual(@as(u64, 2), fetched.range.start_group);
    try std.testing.expectEqual(@as(u64, 1), fetched.range.end_object.?);
}

test "FETCH objects are coded against the entry before them" {
    var buf: [128]u8 = undefined;
    var writer: FetchWriter = .{};
    var n = try writer.object(&buf, .{ .alias = 0, .group = 4, .object_id = 0, .payload = "key" });
    n += try writer.unknown(buf[n..], 4, 6);
    n += try writer.object(buf[n..], .{ .alias = 0, .group = 4, .object_id = 7, .payload = "seven" });
    n += try writer.object(buf[n..], .{ .alias = 0, .group = 4, .object_id = 9, .payload = "nine" });
    n += try writer.object(buf[n..], .{ .alias = 0, .group = 6, .object_id = 0, .payload = "next" });
    try std.testing.expectError(error.Malformed, writer.object(buf[n..], .{ .alias = 0, .group = 6, .object_id = 0, .payload = "again" }));

    var reader: FetchReader = .{ .buf = buf[0..n] };
    const want = [_]FetchEntry{
        .{ .group = 4, .object_id = 0, .payload = "key" },
        .{ .group = 4, .object_id = 6, .unknown = true },
        .{ .group = 4, .object_id = 7, .payload = "seven" },
        .{ .group = 4, .object_id = 9, .payload = "nine" },
        .{ .group = 6, .object_id = 0, .payload = "next" },
    };
    for (want) |entry| {
        const got = (try reader.next()).?;
        try std.testing.expectEqual(entry.group, got.group);
        try std.testing.expectEqual(entry.object_id, got.object_id);
        try std.testing.expectEqual(entry.unknown, got.unknown);
        try std.testing.expectEqualStrings(entry.payload, got.payload);
    }
    try std.testing.expect((try reader.next()) == null);
}
