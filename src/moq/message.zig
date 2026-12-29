const std = @import("std");
const wire = @import("wire.zig");

pub const Error = wire.Error;

pub const setup_type: u64 = 0x2F00;
pub const goaway_type: u64 = 0x10;
pub const request_update_type: u64 = 0x02;
pub const subscribe_type: u64 = 0x03;
pub const subscribe_ok_type: u64 = 0x04;
pub const request_error_type: u64 = 0x05;
pub const request_ok_type: u64 = 0x07;
pub const publish_done_type: u64 = 0x0B;
pub const track_status_type: u64 = 0x0D;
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
pub const max_control_message_size_option: u64 = 0x0A;

pub const subscriber_priority_param: u64 = 0x20;
pub const location_filter_param: u64 = 0x21;
pub const paused_param: u64 = 0x11;
pub const expires_param: u64 = 0x08;
pub const largest_object_param: u64 = 0x09;

/// What a new subscriber receives from objects already published.
/// `latest` is the default. `current_group` is LOCATION_FILTER 0x01 with StartGroup 1.
pub const SubscribeFilter = enum { latest, current_group };

pub const err_internal: u64 = 0x0;
pub const err_unauthorized: u64 = 0x1;
pub const err_not_supported: u64 = 0x3;
pub const err_going_away: u64 = 0x6;
pub const err_unavailable: u64 = 0xA;
pub const err_does_not_exist: u64 = 0x10;
pub const err_invalid_range: u64 = 0x11;
pub const err_malformed_track: u64 = 0x12;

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
    /// Join token carried as an AUTHORIZATION TOKEN option, Alias Type USE_VALUE.
    token: []const u8 = "",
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
        const tn = try writeToken(&raw, setup.token);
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
    token: []const u8 = "",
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
            authorization_option => {
                if (!kvp.odd) return error.Malformed;
                if (from_server) return error.Malformed;
                view.token = try readToken(kvp.bytes);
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
    filter: SubscribeFilter = .latest,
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

pub const Params = struct {
    priority: ?u64 = null,
    filter: SubscribeFilter = .latest,
    filter_set: bool = false,
    paused: ?bool = null,
    range: FetchRange = .{},
};

pub const FetchRange = struct {
    start_group: u64 = 0,
    start_object: u64 = 0,
    end_group: ?u64 = null,
    end_object: ?u64 = null,
};

fn readParams(buf: []const u8, pos: *usize, priority: *?u64, filter: *SubscribeFilter) Error!void {
    var params: Params = .{ .priority = priority.*, .filter = filter.* };
    try readParamSet(buf, pos, &params);
    priority.* = params.priority;
    filter.* = params.filter;
}

fn readParamSet(buf: []const u8, pos: *usize, params: *Params) Error!void {
    const count = try wire.readVi(buf, pos);
    var prev: u64 = 0;
    var i: u64 = 0;
    while (i < count) : (i += 1) {
        const kvp = try wire.readKvp(buf, pos, &prev);
        if (kvp.type_id == subscriber_priority_param) params.priority = kvp.int;
        if (kvp.type_id == paused_param and kvp.odd and kvp.bytes.len == 1) params.paused = kvp.bytes[0] != 0;
        if (kvp.type_id == location_filter_param and kvp.odd) {
            params.filter = readLocationFilter(kvp.bytes);
            params.filter_set = true;
            params.range = readFetchRange(kvp.bytes);
        }
    }
}

fn readFetchRange(bytes: []const u8) FetchRange {
    var pos: usize = 0;
    const kind = wire.readVi(bytes, &pos) catch return .{};
    if (kind == 0x04) {
        const start_group = wire.readVi(bytes, &pos) catch return .{};
        const start_object = wire.readVi(bytes, &pos) catch return .{};
        const end_delta = wire.readVi(bytes, &pos) catch return .{};
        const end_object = wire.readVi(bytes, &pos) catch return .{};
        return .{
            .start_group = start_group,
            .start_object = start_object,
            .end_group = start_group + end_delta,
            .end_object = end_object,
        };
    }
    if (kind == 0x02) {
        const start_group = wire.readVi(bytes, &pos) catch return .{};
        const start_object = wire.readVi(bytes, &pos) catch return .{};
        return .{ .start_group = start_group, .start_object = start_object };
    }
    return .{};
}

fn readLocationFilter(bytes: []const u8) SubscribeFilter {
    var pos: usize = 0;
    const kind = wire.readVi(bytes, &pos) catch return .latest;
    if (kind != 0x01) return .latest;
    const start = wire.readVi(bytes, &pos) catch return .latest;
    if (start == 1) return .current_group;
    return .latest;
}

pub fn writeSubscribe(dst: []u8, request_id: u64, fields: []const []const u8, track: []const u8, priority: ?u64) Error!usize {
    var body: [2048]u8 = undefined;
    var n = try wire.writeVi(&body, request_id);
    n += try writeTrackName(body[n..], fields, track);
    n += try writeParamCount(body[n..], priority);
    return frame(dst, subscribe_type, body[0..n]);
}

/// LOCATION_FILTER relative start 1: the first object of the current group, then the live tail.
pub fn writeSubscribeGroup(dst: []u8, request_id: u64, fields: []const []const u8, track: []const u8) Error!usize {
    var body: [2048]u8 = undefined;
    var n = try wire.writeVi(&body, request_id);
    n += try writeTrackName(body[n..], fields, track);
    var filt: [16]u8 = undefined;
    var fnn = try wire.writeVi(&filt, 0x01);
    fnn += try wire.writeVi(filt[fnn..], 1);
    var param: [32]u8 = undefined;
    var pn = try wire.writeVi(&param, 1);
    var prev: u64 = 0;
    pn += try wire.writeKvpBytes(param[pn..], &prev, location_filter_param, filt[0..fnn]);
    @memcpy(body[n..][0..pn], param[0..pn]);
    n += pn;
    return frame(dst, subscribe_type, body[0..n]);
}

pub fn readSubscribe(body: []const u8) Error!TrackView {
    var pos: usize = 0;
    const request_id = try wire.readVi(body, &pos);
    var view = try readTrackName(body, &pos);
    view.request_id = request_id;
    try readParams(body, &pos, &view.priority, &view.filter);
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
    try readParams(body, &pos, &view.priority, &view.filter);
    view.properties = body[pos..];
    return view;
}

pub fn writeRequestOk(dst: []u8) Error!usize {
    var body: [8]u8 = undefined;
    const n = try wire.writeVi(&body, 0);
    return frame(dst, request_ok_type, body[0..n]);
}

pub fn writeRequestOkLargest(dst: []u8, largest: ?Location) Error!usize {
    var body: [64]u8 = undefined;
    var n = try wire.writeVi(&body, if (largest == null) 0 else 1);
    if (largest) |loc| {
        var loc_buf: [32]u8 = undefined;
        var ln = try wire.writeVi(&loc_buf, loc.group);
        ln += try wire.writeVi(loc_buf[ln..], loc.object);
        var prev: u64 = 0;
        n += try wire.writeKvpBytes(body[n..], &prev, largest_object_param, loc_buf[0..ln]);
    }
    return frame(dst, request_ok_type, body[0..n]);
}

pub fn readRequestOk(body: []const u8) Error!?Location {
    var pos: usize = 0;
    const count = try wire.readVi(body, &pos);
    var prev: u64 = 0;
    var largest: ?Location = null;
    var i: u64 = 0;
    while (i < count) : (i += 1) {
        const kvp = try wire.readKvp(body, &pos, &prev);
        if (kvp.type_id != largest_object_param) continue;
        var lp: usize = 0;
        const group = try wire.readVi(kvp.bytes, &lp);
        largest = .{ .group = group, .object = try wire.readVi(kvp.bytes, &lp) };
    }
    return largest;
}

pub const RequestUpdate = struct {
    request_id: u64,
    params: Params,
};

pub fn writeRequestUpdate(dst: []u8, request_id: u64, priority: ?u64, filter: ?SubscribeFilter, paused: ?bool) Error!usize {
    var body: [128]u8 = undefined;
    var n = try wire.writeVi(&body, request_id);
    var count: u64 = 0;
    if (paused != null) count += 1;
    if (priority != null) count += 1;
    if (filter != null) count += 1;
    n += try wire.writeVi(body[n..], count);
    var prev: u64 = 0;
    if (paused) |on| n += try wire.writeKvpBytes(body[n..], &prev, paused_param, if (on) &[_]u8{1} else &[_]u8{0});
    if (priority) |p| n += try wire.writeKvpInt(body[n..], &prev, subscriber_priority_param, p);
    if (filter) |kind| {
        var filt: [16]u8 = undefined;
        var fnn: usize = 0;
        if (kind == .current_group) {
            fnn = try wire.writeVi(&filt, 0x01);
            fnn += try wire.writeVi(filt[fnn..], 1);
        } else {
            fnn = try wire.writeVi(&filt, 0x00);
        }
        n += try wire.writeKvpBytes(body[n..], &prev, location_filter_param, filt[0..fnn]);
    }
    return frame(dst, request_update_type, body[0..n]);
}

pub fn readRequestUpdate(body: []const u8) Error!RequestUpdate {
    var pos: usize = 0;
    const request_id = try wire.readVi(body, &pos);
    var params: Params = .{};
    try readParamSet(body, &pos, &params);
    if (pos != body.len) return error.Malformed;
    return .{ .request_id = request_id, .params = params };
}

pub fn writeTrackStatus(dst: []u8, request_id: u64, fields: []const []const u8, track: []const u8) Error!usize {
    var body: [2048]u8 = undefined;
    var n = try wire.writeVi(&body, request_id);
    n += try writeTrackName(body[n..], fields, track);
    n += try wire.writeVi(body[n..], 0);
    return frame(dst, track_status_type, body[0..n]);
}

pub fn readTrackStatus(body: []const u8) Error!TrackView {
    return readSubscribe(body);
}

pub fn writeFetch(dst: []u8, request_id: u64, fields: []const []const u8, track: []const u8, range: ?FetchRange) Error!usize {
    var body: [2048]u8 = undefined;
    var n = try wire.writeVi(&body, request_id);
    n += try writeTrackName(body[n..], fields, track);
    if (range) |got| {
        n += try wire.writeVi(body[n..], 1);
        var filt: [48]u8 = undefined;
        var fnn = try wire.writeVi(&filt, 0x04);
        fnn += try wire.writeVi(filt[fnn..], got.start_group);
        fnn += try wire.writeVi(filt[fnn..], got.start_object);
        const end_group = got.end_group orelse got.start_group;
        fnn += try wire.writeVi(filt[fnn..], end_group - got.start_group);
        fnn += try wire.writeVi(filt[fnn..], got.end_object orelse 0);
        var prev: u64 = 0;
        n += try wire.writeKvpBytes(body[n..], &prev, location_filter_param, filt[0..fnn]);
    } else {
        n += try wire.writeVi(body[n..], 0);
    }
    return frame(dst, fetch_type, body[0..n]);
}

pub const FetchView = struct {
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
    var params: Params = .{};
    try readParamSet(body, &pos, &params);
    if (pos != body.len) return error.Malformed;
    return .{
        .request_id = request_id,
        .fields = track.fields,
        .field_count = track.field_count,
        .track = track.track,
        .range = params.range,
    };
}

pub fn writeFetchHeader(dst: []u8, request_id: u64) Error!usize {
    var n = try wire.writeVi(dst, fetch_header_type);
    n += try wire.writeVi(dst[n..], request_id);
    return n;
}

/// Fetch object flags from draft-23 §11.4.1.1.
const fetch_object_delta: u64 = 0x04;
const fetch_group_delta: u64 = 0x08;
const fetch_priority: u64 = 0x10;
const fetch_unknown_range: u64 = 0x10C;

/// Objects of one FETCH stream in ascending order. Every entry after the first is coded against the one before it.
pub const FetchWriter = struct {
    prior: ?Location = null,

    pub fn object(self: *FetchWriter, dst: []u8, group: u64, object_id: u64, payload: []const u8) Error!usize {
        // The priority is always explicit. The subgroup is 0.
        var flags = fetch_priority;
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
        if (flags & fetch_object_delta != 0) n += try wire.writeVi(dst[n..], object_delta);
        if (dst.len - n < 1) return error.NoSpace;
        dst[n] = 0;
        n += 1;
        n += try wire.writeBytes(dst[n..], payload);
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
        if (flags & ~(needed | fetch_priority) != 0) return error.InvalidHeader;
        if (self.prior == null and flags & needed != needed) return error.InvalidHeader;
        var loc: Location = self.prior orelse .{ .group = 0, .object = 0 };
        const new_group = flags & fetch_group_delta != 0;
        if (new_group) {
            const delta = try wire.readVi(self.buf, &self.pos);
            loc.group = if (self.prior == null) delta else try add(loc.group, try add(delta, 1));
        }
        if (flags & fetch_object_delta != 0) {
            const delta = try wire.readVi(self.buf, &self.pos);
            loc.object = if (new_group) delta else try add(loc.object, try add(delta, 2));
        } else loc.object = try add(loc.object, 1);
        if (flags & fetch_priority != 0) {
            if (self.pos == self.buf.len) return error.Truncated;
            self.pos += 1;
        }
        const payload = try wire.readBytes(self.buf, &self.pos, self.buf.len);
        self.prior = loc;
        return .{ .group = loc.group, .object_id = loc.object, .payload = payload };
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

fn writeToken(dst: []u8, value: []const u8) Error!usize {
    var n = try wire.writeVi(dst, 0x03);
    n += try wire.writeVi(dst[n..], 0);
    if (dst.len - n < value.len) return error.NoSpace;
    @memcpy(dst[n..][0..value.len], value);
    return n + value.len;
}

fn readToken(bytes: []const u8) Error![]const u8 {
    var pos: usize = 0;
    const alias = try wire.readVi(bytes, &pos);
    if (alias != 0x03) return error.Malformed;
    _ = try wire.readVi(bytes, &pos);
    return bytes[pos..];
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
    try std.testing.expectEqual(@as(u64, 2), sub.priority.?);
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
    try std.testing.expectEqual(@as(u64, 3), update.params.priority.?);
    try std.testing.expectEqual(SubscribeFilter.current_group, update.params.filter);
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
    var n = try writer.object(&buf, 4, 0, "key");
    n += try writer.unknown(buf[n..], 4, 6);
    n += try writer.object(buf[n..], 4, 7, "seven");
    n += try writer.object(buf[n..], 4, 9, "nine");
    n += try writer.object(buf[n..], 6, 0, "next");
    try std.testing.expectError(error.Malformed, writer.object(buf[n..], 6, 0, "again"));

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
