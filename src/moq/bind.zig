const std = @import("std");
const bolt = @import("bolt");
const message = @import("message.zig");
const object = @import("object.zig");
const param = @import("param.zig");
const wire_codec = @import("wire.zig");
const auth = @import("token.zig");
const relay = @import("../relay.zig");
const udp = @import("../udp.zig");

pub const Subscribed = struct {
    alias: u64,
    largest: ?message.Location = null,
    track: u16 = 0,
};

pub const Ingested = struct {
    subscribers: usize,
    wire_len: usize,
    /// The alias subscribers know the track by.
    alias: u64,
    /// Where the relay keeps the object.
    held: relay.Held,
};

pub const Fetched = struct {
    /// Bytes of fetch objects written. 0 means the relay holds nothing in the range.
    len: usize,
    /// Set when the largest object falls inside the range.
    largest: ?message.Location = null,
};

pub const Hooks = struct {
    admit: *const fn (token: []const u8, room_name: []const u8) anyerror!u32,
    /// `alias` is the one the publisher chose for its own objects.
    announce: *const fn (session: u32, track: []const u8, alias: u64) anyerror!void,
    subscribe: *const fn (session: u32, publisher: []const u8, track: []const u8) anyerror!Subscribed,
    stored: *const fn (track: u16, range: ?message.FetchRange, order: param.Order, subgroups: param.Ranges, object_ids: param.Ranges, out: *[relay.ring + 1]relay.StoredRef) u8,
    copyStored: *const fn (track: u16, ref: relay.StoredRef, dst: []u8) ?[]u8,
    /// The object `held` names, while the ring still has it.
    copyHeld: *const fn (held: relay.Held, dst: []u8) ?[]u8,
    pause: *const fn (session: u32, paused: bool) anyerror!void,
    status: *const fn (session: u32, publisher: []const u8, track: []const u8) anyerror!?message.Location,
    fetch: *const fn (session: u32, publisher: []const u8, track: []const u8, range: message.FetchRange, subgroups: param.Ranges, object_ids: param.Ranges, dst: []u8) anyerror!Fetched,
    /// `obj.alias` is the track alias from the subgroup header or object datagram.
    ingestAlias: *const fn (session: u32, obj: object.Object, subs: []u32, wire: []u8) anyerror!Ingested,
    /// The subgroup stream that ended the group is done. This was its last object.
    endGroup: *const fn (session: u32, alias: u64, group: u64, object_id: u64) void,
    /// PUBLISH_DONE on the request stream that announced `track`.
    endTrack: *const fn (session: u32, track: []const u8) anyerror!void,
    /// STOP_SENDING or RESET_STREAM on the SUBSCRIBE request stream.
    unsubscribe: *const fn (session: u32, publisher: []const u8, track: []const u8) anyerror!void,
    /// The QUIC connection is about to be wiped. `session` already joined.
    depart: *const fn (session: u32) void,
    grants: *const fn (session: u32) anyerror!Grants,
    /// Add what `token` grants to the session. The token names the same room and identity.
    authorize: *const fn (session: u32, token: []const u8) anyerror!void,
    /// Call `syncTracks` for the room of `session`.
    tracks: *const fn (session: u32) void,
};

pub const Grants = struct { publish: bool, subscribe: bool, identity: []const u8 };

const BoundPub = struct {
    used: bool = false,
    stream: u64 = 0,
    name: [relay.name_max]u8 = [_]u8{0} ** relay.name_max,
    len: u8 = 0,
};

const BoundSub = struct {
    used: bool = false,
    stream: u64 = 0,
    request_id: u64 = 0,
    alias: u64 = 0,
    track: u16 = 0,
    publisher: [relay.name_max]u8 = [_]u8{0} ** relay.name_max,
    publisher_len: u8 = 0,
    name: [relay.name_max]u8 = [_]u8{0} ** relay.name_max,
    len: u8 = 0,
    filter: message.SubscribeFilter = .latest,
    start: ?param.Location = null,
    end: ?param.Location = null,
    order: param.Order = .ascending,
    priority: u8 = param.default_priority,
    subgroups: param.Ranges = .{},
    object_ids: param.Ranges = .{},
    timeout_ms: ?u64 = null,
    paused: bool = false,
};

const BoundFetch = struct {
    used: bool = false,
    stream: u64 = 0,
    data_stream: u64 = 0,
};

/// An encoded namespace. Two equal namespaces have equal bytes.
const Space = struct {
    len: u16 = 0,
    bytes: [space_cap]u8 = undefined,

    fn of(fields: []const []const u8) ?Space {
        var space: Space = .{};
        space.len = @intCast(wire_codec.writeNamespace(&space.bytes, fields) catch return null);
        return space;
    }

    fn slice(self: *const Space) []const u8 {
        return self.bytes[0..self.len];
    }

    fn read(self: *const Space) wire_codec.Namespace {
        var pos: usize = 0;
        return wire_codec.readNamespace(self.slice(), &pos) catch .{};
    }

    /// The fields of `name` after this prefix. Null when it is not a prefix.
    fn suffix(self: *const Space, name: *const wire_codec.Namespace) ?[]const []const u8 {
        const prefix = self.read();
        if (prefix.len > name.len) return null;
        for (prefix.fields[0..prefix.len], name.fields[0..prefix.len]) |a, b| {
            if (!std.mem.eql(u8, a, b)) return null;
        }
        return name.fields[prefix.len..name.len];
    }
};

/// PUBLISH_NAMESPACE from one session.
const Offer = struct {
    used: bool = false,
    stream: u64 = 0,
    name: Space = .{},
};

/// SUBSCRIBE_NAMESPACE, or SUBSCRIBE_TRACKS when `tracks` is set.
const Watch = struct {
    used: bool = false,
    stream: u64 = 0,
    tracks: bool = false,
    prefix: Space = .{},
    /// Relay aliases only grow. Tracks below this one were already published or skipped.
    next: u64 = 0,
};

const space_cap = 256;
const max_links = 128;
/// A session with every subscription and publication open still has room for objects.
const max_streams = 48;
const done_streams = 64;
const no_stream = std.math.maxInt(u64);
/// One whole object, and what one more packet can add behind it.
const stream_cap = relay.max_payload + 128 + 1500;
/// One QUIC packet can carry about this much STREAM payload. The rest waits for the next packet.
const quic_chunk = 1000;
/// Packets `push` sends to each connection.
const push_packets = 32;

const Stream = struct {
    used: bool = false,
    id: u64 = 0,
    len: u16 = 0,
    expect: u64 = 0,
    /// Bytes already sent back on this stream, so each reply continues the one before it.
    sent: u64 = 0,
    /// The peer finished the stream at `expect`.
    fin: bool = false,
    /// A message on this stream was already handled.
    begun: bool = false,
    /// Set once a subgroup header was read. The objects behind it follow in `bytes`.
    head: ?object.Header = null,
    /// The object id last read from a subgroup stream.
    last: ?u64 = null,
    bytes: [stream_cap]u8 = undefined,
};

const Outbox = struct {
    used: bool = false,
    /// A complete MoQ datagram. It is not a STREAM and is not split across packets.
    datagram: bool = false,
    /// True for object deliveries (eligible for priority eviction and delivery timeout).
    object: bool = false,
    /// True for an unsent PUBLISH_STATE_NOTIFY box that may be replaced in place.
    notify: bool = false,
    priority: u8 = param.default_priority,
    /// Monotonic millisecond deadline (0 = no timeout).
    deadline_ms: i64 = 0,
    id: u64 = 0,
    /// Stream offset of `bytes`. It is 0 unless a FETCH stream needs more than one box.
    base: u64 = 0,
    fin: bool = true,
    off: u32 = 0,
    len: u32 = 0,
    bytes: [relay.slot_size]u8 = undefined,
};

/// An object that found the queue full. Its bytes stay in the ring until a box frees.
const Waiting = struct {
    held: relay.Held = .{},
    priority: u8 = param.default_priority,
    deadline_ms: i64 = 0,
};

/// Objects waiting on one connection. The head is the object in flight.
const out_queue: u8 = 16;
/// Control messages may use these boxes after objects have filled `out_queue`.
const out_boxes: u8 = out_queue + 4;
/// SUBSCRIBE and relay PUBLISH share this cap.
const max_subs = 16;

const Link = struct {
    used: bool = false,
    cid: [8]u8 = [_]u8{0} ** 8,
    conn: ?*bolt.quic.QuicConn = null,
    session: u32 = 0,
    joined: bool = false,
    setup_sent: bool = false,
    /// GOAWAY went out.
    told: bool = false,
    /// A close frame went out. The worker frees the connection on its next datagram.
    closing: bool = false,
    tokens: auth.Cache = .{},
    /// Bytes already sent on the server control stream, so GOAWAY continues it.
    control_off: u64 = 0,
    next_uni: u64 = 7,
    next_bidi: u64 = 1,
    next_request: u64 = 1,
    room: [relay.name_max]u8 = [_]u8{0} ** relay.name_max,
    room_len: u8 = 0,
    offers: [8]Offer = [_]Offer{.{}} ** 8,
    watches: [4]Watch = [_]Watch{.{}} ** 4,
    /// SUBSCRIBE_TRACKS has tracks left that did not fit in the queue.
    behind: bool = false,
    streams: [max_streams]Stream = [_]Stream{.{}} ** max_streams,
    /// Streams that ended, newest overwriting oldest, so a retransmit does not open one again.
    done: [done_streams]u64 = [_]u64{no_stream} ** done_streams,
    done_at: u8 = 0,
    pubs: [16]BoundPub = [_]BoundPub{.{}} ** 16,
    subs: [max_subs]BoundSub = [_]BoundSub{.{}} ** max_subs,
    fetches: [4]BoundFetch = [_]BoundFetch{.{}} ** 4,
    outq: [out_boxes]Outbox = [_]Outbox{.{}} ** out_boxes,
    out_head: u8 = 0,
    out_tail: u8 = 0,
    out_count: u8 = 0,
    out_objects: u8 = 0,
    /// In arrival order. Empty unless the queue is full. One ring slot stays free for a refused publish.
    waiting: [relay.ring - 1]Waiting = [_]Waiting{.{}} ** (relay.ring - 1),
    wait_count: u8 = 0,
};

var hooks: ?Hooks = null;
var draining: bool = false;
/// Mapped by `reset`. A page is only touched once a connection uses its link.
var links: []Link = &.{};
var by_session: [relay.max_sessions]?*bolt.quic.QuicConn = .{null} ** relay.max_sessions;

pub fn install(next: Hooks) void {
    hooks = next;
}

var dropped_objects: u64 = 0;
var sent_datagrams: u64 = 0;
var clock_offset_ms: i64 = 0;

pub fn advanceClock(ms: i64) void {
    clock_offset_ms += ms;
}

fn nowMs() i64 {
    var ts: std.posix.timespec = undefined;
    const base: i64 = switch (std.posix.errno(std.posix.system.clock_gettime(.MONOTONIC, &ts))) {
        .SUCCESS => @as(i64, @intCast(ts.sec)) * 1000 + @divTrunc(@as(i64, @intCast(ts.nsec)), 1_000_000),
        else => 0,
    };
    return base + clock_offset_ms;
}

fn deadlineFor(timeout_ms: ?u64) i64 {
    const ms = timeout_ms orelse return 0;
    if (ms == 0) return 0;
    return nowMs() +| @as(i64, @intCast(@min(ms, std.math.maxInt(i64))));
}

pub fn dropped() u64 {
    return dropped_objects;
}

pub fn datagrams() u64 {
    return sent_datagrams;
}

pub fn reset() !void {
    if (links.len == 0) {
        // The raw call skips the debug fill, which would touch every page. Fresh pages are zero.
        const size = max_links * @sizeOf(Link);
        const mem = std.heap.page_allocator.rawAlloc(size, .of(Link), @returnAddress()) orelse return error.OutOfMemory;
        const table: [*]Link = @ptrCast(@alignCast(mem));
        links = table[0..max_links];
    }
    for (links) |*link| link.used = false;
    for (&by_session) |*slot| slot.* = null;
    dropped_objects = 0;
    sent_datagrams = 0;
    clock_offset_ms = 0;
    draining = false;
}

/// Drop a departed participant so later objects are not queued on their connection.
pub fn forget(session: u32) void {
    if (session < by_session.len) by_session[session] = null;
    for (links) |*link| {
        if (!link.used or !link.joined or link.session != session) continue;
        link.joined = false;
        clearOut(link);
        withdrawAll(link);
    }
}

/// Queue GOAWAY on every joined control stream. The next packet carries it.
pub fn goaway() void {
    draining = true;
    var msg: [32]u8 = undefined;
    const n = message.writeGoaway(&msg, "", 0) catch return;
    for (links) |*link| {
        if (!link.used or !link.joined or link.told or link.closing) continue;
        const conn = link.conn orelse continue;
        var frame: [64]u8 = undefined;
        const framed = bolt.quic.writeStream(&frame, 3, link.control_off, msg[0..n], false) catch continue;
        if (!bolt.quic.queueFrames(conn, frame[0..framed])) continue;
        link.control_off += n;
        link.told = true;
    }
}

pub const Drain = enum {
    /// GOAWAY, then what is queued.
    announce,
    /// Also close each connection that has nothing left to send.
    finish,
    /// Close every connection.
    force,
};

/// One step of a shutdown. Returns how many connections are still open.
pub fn drain(step: Drain) usize {
    goaway();
    var open: usize = 0;
    for (links) |*link| {
        if (!link.used or link.closing) continue;
        const conn = link.conn orelse continue;
        // What went out in the step before has had time to arrive.
        const empty = link.out_count == 0 and link.wait_count == 0 and conn.send_len == 0;
        if (step == .force or (step == .finish and empty)) closeLink(link, message.close_none) else open += 1;
    }
    flushAll();
    return open;
}

/// Send what is queued without waiting for a datagram to arrive. `fd` is the UDP socket of the worker.
pub fn push(fd: std.posix.fd_t) void {
    for (0..push_packets) |_| {
        flushAll();
        for (links) |*link| {
            if (!link.used) continue;
            const conn = link.conn orelse continue;
            if (conn.send_len == 0 or !conn.levels[2].installed or conn.peer_cid_count == 0 or !conn.path.verified) continue;
            var packet: [2048]u8 = undefined;
            const pn = conn.spaces[2].next_send;
            const n = bolt.quic.writeShortPacket(&packet, conn.peer_cids[0].slice(), conn.send_buf[0..conn.send_len], conn.levels[2].server, pn) catch continue;
            conn.spaces[2].next_send = pn + 1;
            conn.send_len = 0;
            conn.want_send = false;
            udp.send(fd, packet[0..n], .{ .port = conn.path.port, .addr = @bitCast(conn.path.addr) });
        }
    }
}

/// Close a session from outside its own packet.
fn closeLink(link: *Link, code: u64) void {
    const conn = link.conn orelse return;
    clearOut(link);
    if (link.joined and link.session < by_session.len) by_session[link.session] = null;
    var frame: [16]u8 = undefined;
    const n = closeFrame(&frame, code);
    if (!bolt.quic.queueFrames(conn, frame[0..n])) {
        conn.send_len = 0;
        _ = bolt.quic.queueFrames(conn, frame[0..n]);
    }
    link.closing = true;
    conn.discard = true;
}

/// Close the session whose packet is being read. The reply carries the close.
fn closeSession(visit: anytype, code: u64) void {
    const conn = visit.link.conn orelse return;
    var frame: [16]u8 = undefined;
    const n = closeFrame(&frame, code);
    if (visit.wrote.* + n > visit.out.len) visit.wrote.* = 0;
    @memcpy(visit.out[visit.wrote.*..][0..n], frame[0..n]);
    visit.wrote.* += n;
    visit.link.closing = true;
    conn.discard = true;
}

/// CONNECTION_CLOSE from the application, with no reason.
fn closeFrame(dst: *[16]u8, code: u64) usize {
    dst[0] = 0x1d;
    const n = 1 + (bolt.quic.writeVarint(dst[1..], code) catch unreachable);
    dst[n] = 0;
    return n + 1;
}

/// The worker is about to wipe `conn`. Drop the participant when this connection had joined.
pub fn onClose(conn: *bolt.quic.QuicConn) void {
    const link = linkByConn(conn) orelse return;
    const session = link.session;
    const joined = link.joined;
    withdrawAll(link);
    link.used = false;
    link.joined = false;
    link.conn = null;
    clearOut(link);
    if (session < by_session.len) by_session[session] = null;
    if (!joined) return;
    const api = hooks orelse return;
    api.depart(session);
}

pub fn onPacket(conn: *bolt.quic.QuicConn, payload: []const u8, out: []u8) usize {
    const api = hooks orelse return 0;
    flushAll();
    const link = linkFor(conn);
    if (link.closing) return 0;
    var wrote: usize = 0;
    const Visit = struct {
        link: *Link,
        api: Hooks,
        out: []u8,
        wrote: *usize,
    };
    var visit = Visit{ .link = link, .api = api, .out = out, .wrote = &wrote };
    walk(&visit, payload);
    if (link.behind and link.joined and link.out_count < out_queue / 2) api.tracks(link.session);
    flushAll();
    return wrote;
}

fn walk(visit: anytype, payload: []const u8) void {
    var pos: usize = 0;
    while (pos < payload.len and !visit.link.closing) {
        const b = payload[pos];
        if (b & 0xf8 == 0x08) {
            pos += 1;
            const id = bolt.quic.readVarint(payload, &pos) catch return;
            var off: u64 = 0;
            if (b & 0x04 != 0) off = bolt.quic.readVarint(payload, &pos) catch return;
            const len: u64 = if (b & 0x02 != 0) bolt.quic.readVarint(payload, &pos) catch return else payload.len - pos;
            if (pos + len > payload.len) return;
            const n: usize = @intCast(len);
            onStream(visit, .{
                .id = id,
                .offset = off,
                .data = payload[pos..][0..n],
                .fin = b & 0x01 != 0,
            });
            pos += n;
            continue;
        }
        if (b == 0x30 or b == 0x31) {
            pos += 1;
            const data = if (b == 0x31) blk: {
                const len = bolt.quic.readVarint(payload, &pos) catch return;
                if (pos + len > payload.len) return;
                const n: usize = @intCast(len);
                const bytes = payload[pos..][0..n];
                pos += n;
                break :blk bytes;
            } else blk: {
                const bytes = payload[pos..];
                pos = payload.len;
                break :blk bytes;
            };
            onDatagram(visit, data);
            continue;
        }
        // Draft-23 cancels a request with RESET_STREAM (0x04) or STOP_SENDING (0x05). A FIN does not.
        if (b == 0x04 or b == 0x05) {
            pos += 1;
            const id = bolt.quic.readVarint(payload, &pos) catch return;
            _ = bolt.quic.readVarint(payload, &pos) catch return;
            if (b == 0x04) _ = bolt.quic.readVarint(payload, &pos) catch return;
            cancelStream(visit, id);
            continue;
        }
        if (!(bolt.quic.skipAuxFrame(payload, &pos) catch return)) return;
    }
}

fn onStream(visit: anytype, slice: bolt.quic.StreamSlice) void {
    const stream = streamFor(visit.link, slice.id) orelse return;
    if (slice.offset > stream.expect) return;
    const end = slice.offset + slice.data.len;
    if (slice.fin and end >= stream.expect) stream.fin = true;
    if (end < stream.expect or (end == stream.expect and !slice.fin)) return;
    const skip: usize = @intCast(stream.expect - slice.offset);
    const chunk = slice.data[skip..];
    if (stream.len + chunk.len > stream.bytes.len) return;
    @memcpy(stream.bytes[stream.len..][0..chunk.len], chunk);
    stream.len += @intCast(chunk.len);
    stream.expect += chunk.len;
    pull(visit, stream);
    if (stream.used and stream.fin and stream.id % 4 == 2) endStream(visit.link, stream.id);
}

fn onDatagram(visit: anytype, data: []const u8) void {
    if (!visit.link.joined) return;
    const got = object.readDatagram(data) catch return;
    deliver(visit, got, true);
}

fn pull(visit: anytype, stream: *Stream) void {
    const id = stream.id;
    if (id % 4 == 2 and (stream.head != null or stream.len == 0 or stream.bytes[0] < 128)) {
        pullObject(visit, stream);
        return;
    }
    if (id % 4 != 3) pullControl(visit, stream);
}

fn pullControl(visit: anytype, stream: *Stream) void {
    while (stream.len > 0) {
        const msg = message.readMessage(stream.bytes[0..stream.len]) catch |err| {
            if (err == error.Truncated and !stream.fin) return;
            if (err == error.FieldLength) return closeSession(visit, message.close_field_length);
            if (stream.id % 4 == 0 and !stream.begun) closeRequest(visit, stream.id, message.err_malformed_track, "message");
            return;
        };
        handle(visit, stream.id, msg);
        stream.begun = true;
        if (!stream.used or visit.link.closing) return;
        const rest = stream.len - msg.consumed;
        std.mem.copyForwards(u8, stream.bytes[0..rest], stream.bytes[msg.consumed..stream.len]);
        stream.len = @intCast(rest);
    }
}

fn handle(visit: anytype, stream_id: u64, msg: message.Message) void {
    if (draining and visit.link.joined) switch (msg.type_id) {
        message.subscribe_type,
        message.publish_type,
        message.fetch_type,
        message.track_status_type,
        message.publish_namespace_type,
        message.subscribe_namespace_type,
        message.subscribe_tracks_type,
        => return closeRequest(visit, stream_id, message.err_going_away, "goaway"),
        else => {},
    };
    switch (msg.type_id) {
        message.setup_type => handleSetup(visit, msg.body),
        message.subscribe_type => handleSubscribe(visit, stream_id, msg.body),
        message.publish_type => handlePublish(visit, stream_id, msg.body),
        message.publish_done_type => handlePublishDone(visit, stream_id, msg.body),
        message.request_update_type => handleUpdate(visit, stream_id, msg.body),
        message.track_status_type => handleStatus(visit, stream_id, msg.body),
        message.fetch_type => handleFetch(visit, stream_id, msg.body),
        message.publish_namespace_type => handleOffer(visit, stream_id, msg.body),
        message.namespace_done_type => withdraw(visit.link, stream_id, true),
        message.subscribe_namespace_type => handleWatch(visit, stream_id, msg.body, false),
        message.subscribe_tracks_type => handleWatch(visit, stream_id, msg.body, true),
        // The subscriber refused a track the relay published to it.
        message.request_error_type => if (stream_id % 4 == 1) cancelStream(visit, stream_id),
        else => {
            if (stream_id % 4 == 0) replyError(visit, stream_id, message.err_not_supported, "unknown");
        },
    }
}

fn handleSetup(visit: anytype, body: []const u8) void {
    if (draining) return;
    if (visit.link.joined) return;
    const view = message.readSetup(body, false) catch |err| {
        return closeSession(visit, if (err == error.Role) message.close_role else message.close_protocol);
    };
    const parsed = credentials(view) orelse return;
    const session = visit.api.admit(parsed.token, parsed.room) catch return;
    visit.link.joined = true;
    visit.link.session = session;
    const room_len = @min(parsed.room.len, visit.link.room.len);
    @memcpy(visit.link.room[0..room_len], parsed.room[0..room_len]);
    visit.link.room_len = @intCast(room_len);
    // An alias that does not fit is dropped here. The token still joined the session.
    if (view.token_alias) |alias| visit.link.tokens.register(alias, view.token) catch {};
    if (session < by_session.len) by_session[session] = visit.link.conn;
    if (visit.link.setup_sent) return;
    var setup_buf: [256]u8 = undefined;
    const n = message.writeSetup(&setup_buf, .{
        .server = true,
        .max_auth_cache = auth.cache_size,
        .max_filter_ranges = param.max_ranges,
    }) catch return;
    if (emit(visit, 3, 0, setup_buf[0..n], false)) {
        visit.link.setup_sent = true;
        visit.link.control_off = n;
    }
}

/// Resolve the token of a request and add what it grants to the session. False when that refused it.
fn authorize(visit: anytype, stream_id: u64, raw: ?[]const u8) bool {
    const cache = &visit.link.tokens;
    const token = auth.read(raw orelse return true) catch {
        closeSession(visit, message.close_token_malformed);
        return false;
    };
    const value = switch (token) {
        .value => |value| value,
        .use => |alias| cache.get(alias) orelse return refuseToken(visit, stream_id, message.err_malformed_token),
        .register => |entry| blk: {
            cache.register(entry.alias, entry.value) catch |err| {
                closeSession(visit, if (err == error.Duplicate) message.close_token_duplicate else message.close_token_overflow);
                return false;
            };
            break :blk entry.value;
        },
        .delete => |alias| return cache.delete(alias) or refuseToken(visit, stream_id, message.err_malformed_token),
    };
    visit.api.authorize(visit.link.session, value) catch return refuseToken(visit, stream_id, message.err_unauthorized);
    return true;
}

fn refuseToken(visit: anytype, stream_id: u64, code: u64) bool {
    // A refused REQUEST_UPDATE leaves its subscription as it was.
    if (subAt(visit.link, stream_id) != null) replyError(visit, stream_id, code, "token") else closeRequest(visit, stream_id, code, "token");
    return false;
}

fn handleSubscribe(visit: anytype, stream_id: u64, body: []const u8) void {
    if (!visit.link.joined) return replyError(visit, stream_id, message.err_unauthorized, "setup");
    const view = message.readSubscribe(body) catch |err| return closeRequest(visit, stream_id, readCode(err), "subscribe");
    if (view.field_count < 2) return closeRequest(visit, stream_id, message.err_malformed_track, "subscribe");
    if (!authorize(visit, stream_id, view.params.token)) return;
    var publisher: [relay.name_max]u8 = undefined;
    var track: [relay.name_max]u8 = undefined;
    if (view.fields[1].len > publisher.len or view.track.len > track.len) return closeRequest(visit, stream_id, message.err_malformed_track, "subscribe");
    const pub_slice = publisher[0..view.fields[1].len];
    const track_slice = track[0..view.track.len];
    @memcpy(pub_slice, view.fields[1]);
    @memcpy(track_slice, view.track);
    if (!subRoom(visit.link, stream_id)) return closeRequest(visit, stream_id, message.err_excessive_load, "subscriptions");
    const sub = visit.api.subscribe(visit.link.session, pub_slice, track_slice) catch |err| {
        return replyError(visit, stream_id, requestCode(err), "track");
    };
    const slot = rememberSub(visit.link, stream_id, view.request_id, sub.alias, sub.track, pub_slice, track_slice, view.filter);
    slot.priority = view.params.priority orelse param.default_priority;
    slot.order = view.params.order orelse .ascending;
    slot.subgroups = view.params.subgroups orelse .{};
    slot.object_ids = view.params.object_ids orelse .{};
    slot.timeout_ms = if (view.params.object_timeout) |ms| (if (ms == 0) null else ms) else null;
    slot.paused = view.params.paused orelse false;
    applyLocation(slot, view.params.location, sub.largest);
    syncSessionPause(visit);
    var ok_buf: [128]u8 = undefined;
    const n = message.writeSubscribeOk(&ok_buf, sub.alias, null, sub.largest) catch return;
    reply(visit, stream_id, ok_buf[0..n], false);
    if (view.params.fill) |fill| {
        startFill(visit, stream_id, view.request_id, pub_slice, track_slice, slot, view.params.location, fill);
        return;
    }
    if (!slot.paused) {
        deliverStored(visit, slot, view.params.location);
    }
}

fn applyLocation(sub: *BoundSub, location: ?param.Filter, largest: ?message.Location) void {
    const filter = location orelse {
        sub.start = null;
        sub.end = null;
        return;
    };
    switch (filter) {
        .none, .relative => {
            sub.start = null;
            sub.end = null;
        },
        .next => {
            sub.start = if (largest) |loc| .{ .group = loc.group +| 1, .object = 0 } else null;
            sub.end = null;
        },
        .start => |loc| {
            sub.start = loc;
            sub.end = null;
        },
        .groups => |span| {
            sub.start = span.start;
            sub.end = .{ .group = span.end, .object = std.math.maxInt(u64) };
        },
        .range => |span| {
            sub.start = span.start;
            sub.end = span.end;
        },
    }
}

fn deliverStored(visit: anytype, sub: *const BoundSub, location: ?param.Filter) void {
    const range: ?message.FetchRange = switch (location orelse .none) {
        .none => null,
        else => |filter| message.FetchRange.of(filter),
    };
    var refs: [relay.ring + 1]relay.StoredRef = undefined;
    const count = visit.api.stored(sub.track, range, sub.order, sub.subgroups, sub.object_ids, &refs);
    var wire: [relay.slot_size]u8 = undefined;
    for (refs[0..count]) |ref| {
        const bytes = visit.api.copyStored(sub.track, ref, &wire) orelse continue;
        _ = sendObjectTo(visit, visit.link, bytes, sub.priority, sub.timeout_ms, null);
    }
}

fn startFill(
    visit: anytype,
    stream_id: u64,
    request_id: u64,
    publisher: []const u8,
    track: []const u8,
    sub: *const BoundSub,
    sub_location: ?param.Filter,
    fill: param.Fill,
) void {
    const fill_loc = fill.location orelse sub_location orelse .none;
    const fill_subgroups = fill.subgroups orelse sub.subgroups;
    const fill_object_ids = fill.object_ids orelse sub.object_ids;
    const header_n = message.writeFetchHeader(&fetch_wire, request_id) catch return;
    const got = visit.api.fetch(
        visit.link.session,
        publisher,
        track,
        message.FetchRange.of(fill_loc),
        fill_subgroups,
        fill_object_ids,
        fetch_wire[header_n..],
    ) catch return;
    if (got.len == 0) return;
    const wire = fetch_wire[0 .. header_n + got.len];
    if (boxesFor(wire.len) + visit.link.out_count > out_boxes) return;
    const data_id = visit.link.next_uni;
    visit.link.next_uni += 4;
    rememberFetch(visit.link, stream_id, data_id);
    sendFetch(visit, data_id, wire);
}

fn syncSessionPause(visit: anytype) void {
    var any = false;
    var all_paused = true;
    for (&visit.link.subs) |*sub| {
        if (!sub.used) continue;
        any = true;
        if (!sub.paused) all_paused = false;
    }
    visit.api.pause(visit.link.session, any and all_paused) catch {};
}

fn handlePublish(visit: anytype, stream_id: u64, body: []const u8) void {
    if (!visit.link.joined) return replyError(visit, stream_id, message.err_unauthorized, "setup");
    const view = message.readPublish(body) catch return closeRequest(visit, stream_id, message.err_malformed_track, "publish");
    if (!authorize(visit, stream_id, view.params.token)) return;
    var track: [relay.name_max]u8 = undefined;
    if (view.track.len > track.len) return replyError(visit, stream_id, message.err_malformed_track, "publish");
    @memcpy(track[0..view.track.len], view.track);
    if (!pubRoom(visit.link, stream_id)) return replyError(visit, stream_id, message.err_unavailable, "publish");
    visit.api.announce(visit.link.session, track[0..view.track.len], view.alias) catch |err| {
        return replyError(visit, stream_id, requestCode(err), if (err == error.Alias) "alias" else "publish");
    };
    rememberPub(visit.link, stream_id, track[0..view.track.len]);
    var ok_buf: [16]u8 = undefined;
    const n = message.writeRequestOk(&ok_buf) catch return;
    reply(visit, stream_id, ok_buf[0..n], false);
}

fn sameRoom(a: *const Link, b: *const Link) bool {
    return a.used and a.joined and std.mem.eql(u8, a.room[0..a.room_len], b.room[0..b.room_len]);
}

/// PUBLISH_NAMESPACE. The namespace starts with the room, then the publisher when it names one.
fn handleOffer(visit: anytype, stream_id: u64, body: []const u8) void {
    const link = visit.link;
    if (!link.joined) return closeRequest(visit, stream_id, message.err_unauthorized, "setup");
    const view = message.readNamespaceRequest(body) catch |err| return closeRequest(visit, stream_id, readCode(err), "namespace");
    if (!authorize(visit, stream_id, view.params.token)) return;
    const who = visit.api.grants(link.session) catch return closeRequest(visit, stream_id, message.err_unauthorized, "namespace");
    const fields = view.prefix.fields[0..view.prefix.len];
    const own = fields.len > 0 and std.mem.eql(u8, fields[0], link.room[0..link.room_len]) and (fields.len == 1 or std.mem.eql(u8, fields[1], who.identity));
    if (!who.publish or !own) return closeRequest(visit, stream_id, message.err_unauthorized, "namespace");
    const name = Space.of(fields) orelse return closeRequest(visit, stream_id, message.err_namespace_too_large, "namespace");
    var free: ?*Offer = null;
    for (&link.offers) |*offer| {
        if (!offer.used) {
            if (free == null) free = offer;
        } else if (offer.stream == stream_id or std.mem.eql(u8, offer.name.slice(), name.slice())) {
            return closeRequest(visit, stream_id, message.err_not_supported, "duplicate");
        }
    }
    const slot = free orelse return closeRequest(visit, stream_id, message.err_excessive_load, "namespaces");
    const fresh = !offered(link, &name);
    slot.* = .{ .used = true, .stream = stream_id, .name = name };
    var ok_buf: [16]u8 = undefined;
    const n = message.writeRequestOk(&ok_buf) catch return;
    reply(visit, stream_id, ok_buf[0..n], false);
    if (fresh) tellNamespace(link, &name, false);
}

/// Whether some session of the room offers this namespace.
fn offered(link: *const Link, name: *const Space) bool {
    for (links) |*peer| {
        if (!sameRoom(peer, link)) continue;
        for (&peer.offers) |*offer| {
            if (offer.used and std.mem.eql(u8, offer.name.slice(), name.slice())) return true;
        }
    }
    return false;
}

/// NAMESPACE or NAMESPACE_DONE on every SUBSCRIBE_NAMESPACE stream of the room that covers `name`.
fn tellNamespace(link: *const Link, name: *const Space, done: bool) void {
    const parsed = name.read();
    for (links) |*peer| {
        if (!sameRoom(peer, link)) continue;
        for (&peer.watches) |*watch| {
            if (watch.used and !watch.tracks) sayNamespace(peer, watch, &parsed, done);
        }
    }
}

fn sayNamespace(link: *Link, watch: *const Watch, name: *const wire_codec.Namespace, done: bool) void {
    const suffix = watch.prefix.suffix(name) orelse return;
    var buf: [space_cap + 16]u8 = undefined;
    const n = message.writeNamespaceNotice(&buf, done, suffix) catch return;
    _ = say(link, watch.stream, buf[0..n], false);
}

/// The publisher is done with the namespace it offered on `stream_id`.
fn withdraw(link: *Link, stream_id: u64, finish: bool) void {
    for (&link.offers) |*offer| {
        if (!offer.used or offer.stream != stream_id) continue;
        offer.used = false;
        const name = offer.name;
        if (!offered(link, &name)) tellNamespace(link, &name, true);
        if (!finish) return;
        _ = say(link, stream_id, "", true);
        endStream(link, stream_id);
        return;
    }
}

/// The session is gone. Its namespaces go too, and it is told nothing more.
fn withdrawAll(link: *Link) void {
    for (&link.watches) |*watch| watch.used = false;
    link.behind = false;
    for (&link.offers) |*offer| {
        if (!offer.used) continue;
        offer.used = false;
        if (!offered(link, &offer.name)) tellNamespace(link, &offer.name, true);
    }
}

/// SUBSCRIBE_NAMESPACE or SUBSCRIBE_TRACKS. An empty prefix means the whole room.
fn handleWatch(visit: anytype, stream_id: u64, body: []const u8, tracks: bool) void {
    const link = visit.link;
    if (!link.joined) return closeRequest(visit, stream_id, message.err_unauthorized, "setup");
    const view = message.readNamespaceRequest(body) catch |err| return closeRequest(visit, stream_id, readCode(err), "namespace");
    if (!authorize(visit, stream_id, view.params.token)) return;
    const who = visit.api.grants(link.session) catch return closeRequest(visit, stream_id, message.err_unauthorized, "namespace");
    const fields = view.prefix.fields[0..view.prefix.len];
    const inside = fields.len == 0 or std.mem.eql(u8, fields[0], link.room[0..link.room_len]);
    if (!who.subscribe or !inside) return closeRequest(visit, stream_id, message.err_unauthorized, "namespace");
    const prefix = Space.of(fields) orelse return closeRequest(visit, stream_id, message.err_namespace_too_large, "namespace");
    const watch = for (&link.watches) |*slot| {
        if (!slot.used) break slot;
    } else return closeRequest(visit, stream_id, message.err_excessive_load, "namespaces");
    watch.* = .{ .used = true, .stream = stream_id, .tracks = tracks, .prefix = prefix };
    var ok_buf: [16]u8 = undefined;
    const n = message.writeRequestOk(&ok_buf) catch return;
    reply(visit, stream_id, ok_buf[0..n], false);
    if (tracks) return visit.api.tracks(link.session);
    for (links, 0..) |*peer, p| {
        if (!sameRoom(peer, link)) continue;
        next: for (&peer.offers, 0..) |*offer, o| {
            if (!offer.used) continue;
            for (links[0 .. p + 1], 0..) |*prior, q| {
                if (!sameRoom(prior, link)) continue;
                for (prior.offers[0..if (q == p) o else prior.offers.len]) |*same| {
                    if (same.used and std.mem.eql(u8, same.name.slice(), offer.name.slice())) continue :next;
                }
            }
            const parsed = offer.name.read();
            sayNamespace(link, watch, &parsed, false);
        }
    }
}

/// The tracks of a room changed. End the subscriptions of tracks that are gone, and publish new
/// ones to the SUBSCRIBE_TRACKS subscribers. The caller holds the lock of `tracks`.
pub fn syncTracks(tracks: *relay.Relay, room_name: []const u8) void {
    for (links) |*link| {
        if (!link.used or !link.joined or !std.mem.eql(u8, link.room[0..link.room_len], room_name)) continue;
        for (&link.subs) |*sub| {
            if (!sub.used or tracks.findTrack(room_name, sub.publisher[0..sub.publisher_len], sub.name[0..sub.len]) != null) continue;
            sub.used = false;
            var buf: [64]u8 = undefined;
            const n = message.writePublishDone(&buf, message.done_track_ended, message.streams_unknown, "") catch continue;
            _ = say(link, sub.stream, buf[0..n], true);
            endStream(link, sub.stream);
        }
        link.behind = false;
        for (&link.watches) |*watch| {
            if (watch.used and watch.tracks) publishNew(link, watch, tracks, room_name);
        }
    }
}

fn publishNew(link: *Link, watch: *Watch, tracks: *relay.Relay, room_name: []const u8) void {
    while (true) {
        var found: ?u16 = null;
        for (&tracks.tracks, 0..) |*track, i| {
            if (!track.used or track.alias < watch.next or !std.mem.eql(u8, track.room[0..track.room_len], room_name)) continue;
            if (found == null or track.alias < tracks.tracks[found.?].alias) found = @intCast(i);
        }
        const idx = found orelse return;
        const track = &tracks.tracks[idx];
        const publisher = track.publisher[0..track.publisher_len];
        const name = track.name[0..track.name_len];
        var full: wire_codec.Namespace = .{ .len = 2 };
        full.fields[0] = room_name;
        full.fields[1] = publisher;
        const suffix = watch.prefix.suffix(&full);
        const known = std.mem.indexOfScalar(u32, track.subs[0..track.sub_count], link.session) != null;
        if (suffix == null or known or track.owner == link.session) {
            watch.next = track.alias + 1;
            continue;
        }
        // One box for PUBLISH and one for the latest object.
        if (link.out_objects + 2 > out_queue or link.out_count + 2 > out_boxes) {
            link.behind = true;
            return;
        }
        watch.next = track.alias + 1;
        const id = link.next_bidi;
        var buf: [512]u8 = undefined;
        if (!subRoom(link, id) or !publishTo(link, tracks, idx, id, &buf)) {
            const n = message.writePublishSkipped(&buf, suffix.?, name) catch continue;
            _ = say(link, watch.stream, buf[0..n], false);
        }
    }
}

/// PUBLISH one track on a new relay stream, then its latest object. False leaves the subscriber as it was.
fn publishTo(link: *Link, tracks: *relay.Relay, idx: u16, id: u64, buf: []u8) bool {
    const track = &tracks.tracks[idx];
    const publisher = track.publisher[0..track.publisher_len];
    const name = track.name[0..track.name_len];
    const n = message.writePublishWith(buf, link.next_request, &.{ link.room[0..link.room_len], publisher }, name, track.alias, .{
        .largest = tracks.largest(idx),
    }) catch return false;
    _ = tracks.subscribe(link.session, publisher, name, .latest) catch return false;
    if (!say(link, id, buf[0..n], false)) {
        tracks.unsubscribe(link.session, publisher, name) catch {};
        return false;
    }
    link.next_bidi += 4;
    link.next_request += 2;
    _ = rememberSub(link, id, link.next_request - 2, track.alias, idx, publisher, name, .latest);
    var wire: [relay.slot_size]u8 = undefined;
    if (tracks.copyLatest(idx, &wire)) |bytes| _ = enqueueObject(link, bytes, param.default_priority, null, null);
    return true;
}

fn handlePublishDone(visit: anytype, stream_id: u64, body: []const u8) void {
    if (!visit.link.joined) return;
    _ = message.readPublishDone(body) catch return;
    const name = pubName(visit.link, stream_id) orelse return;
    var copy: [relay.name_max]u8 = undefined;
    @memcpy(copy[0..name.len], name);
    visit.api.endTrack(visit.link.session, copy[0..name.len]) catch return;
    clearPub(visit.link, stream_id);
}

/// Fan out every whole object the stream holds. The rest of one waits for more bytes.
fn pullObject(visit: anytype, stream: *Stream) void {
    if (!visit.link.joined) return;
    const bytes = stream.bytes[0..stream.len];
    var at: usize = 0;
    pullObjects(visit, stream, bytes, &at) catch |err| {
        // Nothing behind an unreadable object can be read.
        if (err != error.Truncated) return endStream(visit.link, stream.id);
    };
    std.mem.copyForwards(u8, stream.bytes[0 .. bytes.len - at], bytes[at..]);
    stream.len = @intCast(bytes.len - at);
}

fn pullObjects(visit: anytype, stream: *Stream, bytes: []const u8, at: *usize) object.Error!void {
    if (stream.head == null) {
        var pos: usize = 0;
        stream.head = try object.readHeader(bytes, &pos);
        at.* = pos;
    }
    const head = &stream.head.?;
    while (at.* < bytes.len) {
        var pos = at.*;
        var obj = try object.readNext(bytes, &pos, head, stream.last);
        at.* = pos;
        stream.last = obj.object_id;
        obj.end_of_group = head.end_of_group and stream.fin and pos == bytes.len;
        deliver(visit, obj, false);
        if (obj.end_of_group) return;
    }
    // The end came after the last object went out. A later subscriber or HTTP poll still sees it.
    if (stream.fin and head.end_of_group) if (stream.last) |last| {
        visit.api.endGroup(visit.link.session, head.alias, head.group, last);
    };
}

fn deliver(visit: anytype, obj: object.Object, as_datagram: bool) void {
    var subs: [16]u32 = undefined;
    var wire: [relay.slot_size]u8 = undefined;
    const ingested = visit.api.ingestAlias(visit.link.session, obj, &subs, &wire) catch return;
    var dgram: [1100]u8 = undefined;
    var dgram_len: usize = 0;
    if (as_datagram) {
        var own = obj;
        own.alias = ingested.alias;
        if (object.writeObjectDatagram(&dgram, own)) |n| dgram_len = n else |_| {}
    }
    const loc: message.Location = .{ .group = obj.group, .object = obj.object_id };
    for (subs[0..ingested.subscribers]) |session| {
        const dest = if (session < by_session.len) by_session[session] else null;
        const conn = dest orelse continue;
        const peer = linkFor(conn);
        var matched = false;
        for (&peer.subs) |*sub| {
            if (!sub.used or sub.alias != ingested.alias) continue;
            matched = true;
            if (sub.paused) continue;
            if (!subPasses(sub, obj)) continue;
            if (dgram_len != 0) {
                _ = sendDatagramTo(visit, peer, dgram[0..dgram_len], sub.priority, sub.timeout_ms);
            } else {
                _ = sendObjectTo(visit, peer, wire[0..ingested.wire_len], sub.priority, sub.timeout_ms, ingested.held);
            }
            notifyState(peer, sub, loc, null);
        }
        if (!matched) {
            if (dgram_len != 0) {
                _ = sendDatagramTo(visit, peer, dgram[0..dgram_len], param.default_priority, null);
            } else {
                _ = sendObjectTo(visit, peer, wire[0..ingested.wire_len], param.default_priority, null, ingested.held);
            }
        }
    }
}

fn subPasses(sub: *const BoundSub, obj: object.Object) bool {
    const loc: param.Location = .{ .group = obj.group, .object = obj.object_id };
    if (sub.start) |start| if (loc.before(start)) return false;
    if (sub.end) |end| if (end.before(loc)) return false;
    if (!sub.subgroups.pass(obj.subgroup)) return false;
    if (!sub.object_ids.pass(obj.object_id)) return false;
    return true;
}

fn notifyState(link: *Link, sub: *const BoundSub, largest: ?message.Location, paused: ?bool) void {
    var buf: [64]u8 = undefined;
    const n = message.writeStateNotify(&buf, largest, paused) catch return;
    sayNotify(link, sub.stream, buf[0..n]);
}

/// Queue a notify. One that still waits on the same stream is replaced, so a burst sends only the newest.
fn sayNotify(link: *Link, stream_id: u64, data: []const u8) void {
    const stream = streamFor(link, stream_id) orelse return;
    var i: u8 = 0;
    while (i < link.out_count) : (i += 1) {
        const box = &link.outq[(link.out_head + i) % out_boxes];
        if (!box.used or !box.notify or box.id != stream_id or box.off != 0 or box.base + box.len != stream.sent) continue;
        @memcpy(box.bytes[0..data.len], data);
        box.len = @intCast(data.len);
        stream.sent = box.base + data.len;
        return;
    }
    // A notify is optional. The last boxes stay free for replies.
    if (link.out_count + 2 > out_boxes) return;
    const before = link.out_count;
    if (say(link, stream_id, data, false) and link.out_count > before) {
        link.outq[(link.out_tail + out_boxes - 1) % out_boxes].notify = true;
    }
}

/// Queue one already-encoded subgroup on a subscriber connection.
/// Objects already waiting go out first. A full queue keeps those and drops this one.
pub fn queue(session: u32, wire: []const u8) void {
    if (wire.len == 0 or wire.len > relay.slot_size) return;
    const dest = if (session < by_session.len) by_session[session] else null;
    const conn = dest orelse return;
    const peer = linkFor(conn);
    if (enqueueObject(peer, wire, param.default_priority, null, null) == null) return;
    flushOut(peer);
}

fn sendObjectTo(visit: anytype, peer: *Link, wire: []const u8, priority: u8, timeout_ms: ?u64, held: ?relay.Held) bool {
    if (wire.len == 0 or wire.len > relay.slot_size) return false;
    if (outFull(peer)) expireOut(peer);
    refill(visit.api, peer);
    const box = enqueueObject(peer, wire, priority, timeout_ms, held) orelse return false;
    if (peer.conn == visit.link.conn and peer.out_count == 1) {
        box.off = emitChunk(visit, box);
        if (box.off >= box.len) popOut(peer);
    }
    return true;
}

fn sendDatagramTo(visit: anytype, peer: *Link, dgram: []const u8, priority: u8, timeout_ms: ?u64) bool {
    const box = enqueueDatagram(peer, dgram, priority, timeout_ms) orelse return false;
    if (peer.conn == visit.link.conn and peer.out_count == 1 and emitDatagram(visit, box)) popOut(peer);
    return true;
}

/// Null when the object did not get a box. One the ring holds waits there. Any other is dropped.
fn enqueueObject(link: *Link, wire: []const u8, priority: u8, timeout_ms: ?u64, held: ?relay.Held) ?*Outbox {
    const deadline_ms = deadlineFor(timeout_ms);
    if (outFull(link)) expireOut(link);
    if (outFull(link)) {
        if (held) |ref| {
            if (!wait(link, .{ .held = ref, .priority = priority, .deadline_ms = deadline_ms })) return null;
        } else if (!evictLowerPriority(link, priority)) {
            dropped_objects += 1;
            return null;
        }
    }
    const slot = objectBox(link, priority, deadline_ms);
    slot.len = @intCast(wire.len);
    @memcpy(slot.bytes[0..wire.len], wire);
    return slot;
}

fn outFull(link: *const Link) bool {
    return link.out_objects >= out_queue or link.out_count >= out_boxes;
}

/// The next free box, set up for one object on a new stream. The caller writes `bytes` and `len`.
fn objectBox(link: *Link, priority: u8, deadline_ms: i64) *Outbox {
    const slot = &link.outq[link.out_tail];
    slot.used = true;
    slot.datagram = false;
    slot.object = true;
    slot.notify = false;
    slot.priority = priority;
    slot.deadline_ms = deadline_ms;
    slot.id = link.next_uni;
    slot.base = 0;
    slot.fin = true;
    slot.off = 0;
    slot.len = 0;
    link.next_uni += 4;
    link.out_tail = (link.out_tail + 1) % out_boxes;
    link.out_count += 1;
    link.out_objects += 1;
    return slot;
}

/// Remember an object until a box frees. True when an older box was evicted and `item` should take it now.
fn wait(link: *Link, item: Waiting) bool {
    var s: u8 = 0;
    while (s < link.wait_count) {
        const other = link.waiting[s].held;
        if (other.track == item.held.track and other.slot == item.held.slot and other.gen != item.held.gen) {
            unwait(link, s);
            dropped_objects += 1;
        } else {
            s += 1;
        }
    }
    if (link.wait_count < link.waiting.len) {
        link.waiting[link.wait_count] = item;
        link.wait_count += 1;
        return false;
    }
    var out_victim: ?u8 = null;
    var worst: u8 = item.priority;
    var i: u8 = 0;
    while (i < link.out_count) : (i += 1) {
        const box = &link.outq[(link.out_head + i) % out_boxes];
        if (!box.object or box.off != 0) continue;
        if (box.priority > worst or (out_victim != null and box.priority == worst)) {
            worst = box.priority;
            out_victim = i;
        }
    }
    var wait_victim: ?u8 = null;
    for (link.waiting[0..link.wait_count], 0..) |other, w| {
        if (other.priority > worst or (other.priority == worst and other.priority > item.priority)) {
            worst = other.priority;
            wait_victim = @intCast(w);
        }
    }
    if (wait_victim) |at| {
        unwait(link, at);
        dropped_objects += 1;
        link.waiting[link.wait_count] = item;
        link.wait_count += 1;
        return false;
    }
    if (out_victim) |at| {
        removeOutAt(link, at);
        dropped_objects += 1;
        if (hooks) |api| {
            var best: u8 = 0;
            for (link.waiting[0..link.wait_count], 0..) |other, w| {
                if (other.priority < link.waiting[best].priority) best = @intCast(w);
            }
            if (link.waiting[best].priority <= item.priority) {
                refill(api, link);
                if (link.wait_count < link.waiting.len) {
                    link.waiting[link.wait_count] = item;
                    link.wait_count += 1;
                    return false;
                }
            }
        }
        return true;
    }
    dropped_objects += 1;
    return false;
}

fn unwait(link: *Link, at: u8) void {
    std.mem.copyForwards(Waiting, link.waiting[at .. link.wait_count - 1], link.waiting[at + 1 .. link.wait_count]);
    link.wait_count -= 1;
}

/// Move waiting objects into the boxes that are free, the highest priority first.
/// It reads the ring, so the caller must not hold the lock of the relay.
fn refill(api: Hooks, link: *Link) void {
    while (link.wait_count > 0 and !outFull(link)) {
        var best: u8 = 0;
        for (link.waiting[0..link.wait_count], 0..) |other, i| {
            if (other.priority < link.waiting[best].priority) best = @intCast(i);
        }
        const item = link.waiting[best];
        unwait(link, best);
        const late = item.deadline_ms != 0 and nowMs() >= item.deadline_ms;
        const free = &link.outq[link.out_tail];
        const bytes = if (late) null else api.copyHeld(item.held, &free.bytes);
        if (bytes) |wire| {
            objectBox(link, item.priority, item.deadline_ms).len = @intCast(wire.len);
        } else dropped_objects += 1;
    }
}

fn enqueueDatagram(link: *Link, dgram: []const u8, priority: u8, timeout_ms: ?u64) ?*Outbox {
    if (dgram.len > 1000) return null;
    if (link.out_objects >= out_queue or link.out_count >= out_boxes) expireOut(link);
    if (link.out_objects >= out_queue or link.out_count >= out_boxes) {
        if (!evictLowerPriority(link, priority)) {
            dropped_objects += 1;
            return null;
        }
    }
    const slot = &link.outq[link.out_tail];
    slot.used = true;
    slot.datagram = true;
    slot.object = true;
    slot.notify = false;
    slot.priority = priority;
    slot.deadline_ms = deadlineFor(timeout_ms);
    slot.id = 0;
    slot.off = 0;
    slot.len = @intCast(dgram.len);
    @memcpy(slot.bytes[0..dgram.len], dgram);
    sent_datagrams += 1;
    link.out_tail = (link.out_tail + 1) % out_boxes;
    link.out_count += 1;
    link.out_objects += 1;
    return slot;
}

fn enqueueFetchBox(link: *Link, stream_id: u64, base: u64, data: []const u8, fin: bool) ?*Outbox {
    if (link.out_count >= out_boxes or data.len > relay.slot_size) return null;
    const slot = &link.outq[link.out_tail];
    slot.used = true;
    slot.datagram = false;
    slot.object = false;
    slot.notify = false;
    slot.priority = param.default_priority;
    slot.deadline_ms = 0;
    slot.id = stream_id;
    slot.base = base;
    slot.fin = fin;
    slot.off = 0;
    slot.len = @intCast(data.len);
    @memcpy(slot.bytes[0..data.len], data);
    link.out_tail = (link.out_tail + 1) % out_boxes;
    link.out_count += 1;
    return slot;
}

fn evictLowerPriority(link: *Link, priority: u8) bool {
    var victim: ?u8 = null;
    var worst: u8 = priority;
    var i: u8 = 0;
    while (i < link.out_count) : (i += 1) {
        const box = &link.outq[(link.out_head + i) % out_boxes];
        if (!box.object or box.off != 0) continue;
        if (box.priority > worst or (victim != null and box.priority == worst and box.priority > priority)) {
            worst = box.priority;
            victim = i;
        }
    }
    const at = victim orelse return false;
    removeOutAt(link, at);
    dropped_objects += 1;
    return true;
}

fn expireOut(link: *Link) void {
    const now = nowMs();
    var i: u8 = 0;
    while (i < link.out_count) {
        const box = &link.outq[(link.out_head + i) % out_boxes];
        if (box.object and box.off == 0 and box.deadline_ms != 0 and now >= box.deadline_ms) {
            removeOutAt(link, i);
            dropped_objects += 1;
        } else {
            i += 1;
        }
    }
    var w: u8 = 0;
    while (w < link.wait_count) {
        if (link.waiting[w].deadline_ms != 0 and now >= link.waiting[w].deadline_ms) {
            unwait(link, w);
            dropped_objects += 1;
        } else {
            w += 1;
        }
    }
}

fn dropOutStream(link: *Link, stream_id: u64) void {
    var i: u8 = 0;
    while (i < link.out_count) {
        const box = &link.outq[(link.out_head + i) % out_boxes];
        if (!box.datagram and box.id == stream_id) {
            removeOutAt(link, i);
        } else {
            i += 1;
        }
    }
}

fn removeOutAt(link: *Link, pos: u8) void {
    if (pos >= link.out_count) return;
    if (pos == 0) return popOut(link);
    const target = &link.outq[(link.out_head + pos) % out_boxes];
    if (target.object and link.out_objects > 0) link.out_objects -= 1;
    var i: u8 = pos;
    while (i + 1 < link.out_count) : (i += 1) {
        const dst = (link.out_head + i) % out_boxes;
        const src = (link.out_head + i + 1) % out_boxes;
        link.outq[dst] = link.outq[src];
    }
    link.out_count -= 1;
    link.out_tail = (link.out_head + link.out_count) % out_boxes;
    link.outq[link.out_tail].used = false;
}

fn emitDatagram(visit: anytype, box: *Outbox) bool {
    var frame: [1100]u8 = undefined;
    const n = writeDatagramFrame(&frame, box.bytes[0..box.len]) orelse return false;
    if (visit.wrote.* + n > visit.out.len) return false;
    @memcpy(visit.out[visit.wrote.*..][0..n], frame[0..n]);
    visit.wrote.* += n;
    return true;
}

fn writeDatagramFrame(dst: []u8, dgram: []const u8) ?usize {
    if (dst.len < 2 or dgram.len > 1000) return null;
    dst[0] = 0x31;
    const ln = bolt.quic.writeVarint(dst[1..], dgram.len) catch return null;
    if (1 + ln + dgram.len > dst.len) return null;
    @memcpy(dst[1 + ln ..][0..dgram.len], dgram);
    return 1 + ln + dgram.len;
}

fn popOut(link: *Link) void {
    if (link.out_count == 0) return;
    const head = &link.outq[link.out_head];
    if (head.object and link.out_objects > 0) link.out_objects -= 1;
    head.used = false;
    link.out_head = (link.out_head + 1) % out_boxes;
    link.out_count -= 1;
}

fn clearOut(link: *Link) void {
    link.out_head = 0;
    link.out_tail = 0;
    link.out_count = 0;
    link.out_objects = 0;
    link.wait_count = 0;
}

fn emitChunk(visit: anytype, box: *Outbox) u32 {
    var off = box.off;
    while (off < box.len) {
        const remain = box.len - off;
        const take: u32 = @min(remain, quic_chunk);
        const fin = box.fin and off + take == box.len;
        const data = box.bytes[off..][0..take];
        if (!emit(visit, box.id, box.base + off, data, fin)) break;
        off += take;
    }
    return off;
}

/// One box from each connection in turn, so a long queue does not hold the others.
/// It reads the ring, so the caller must not hold the lock of the relay.
fn flushAll() void {
    const api = hooks orelse return;
    for (links) |*link| if (link.used) expireOut(link);
    var moved = true;
    while (moved) {
        moved = false;
        for (links) |*link| {
            if (!link.used) continue;
            refill(api, link);
            if (flushOne(link)) moved = true;
        }
    }
}

fn flushOut(link: *Link) void {
    expireOut(link);
    while (flushOne(link)) {}
}

/// Hand the box at the head to QUIC. False when none is left or the packet is full.
fn flushOne(link: *Link) bool {
    const conn = link.conn orelse {
        clearOut(link);
        return false;
    };
    if (link.out_count == 0) return false;
    const box = &link.outq[link.out_head];
    if (box.datagram) {
        var frame: [1200]u8 = undefined;
        if (writeDatagramFrame(&frame, box.bytes[0..box.len])) |n| {
            if (!bolt.quic.queueFrames(conn, frame[0..n])) return false;
        }
        popOut(link);
        return true;
    }
    while (box.off < box.len) {
        const remain = box.len - box.off;
        const take: u32 = @min(remain, quic_chunk);
        const fin = box.fin and box.off + take == box.len;
        var frame: [quic_chunk + 64]u8 = undefined;
        const n = bolt.quic.writeStream(&frame, box.id, box.base + box.off, box.bytes[box.off..][0..take], fin) catch return false;
        if (!bolt.quic.queueFrames(conn, frame[0..n])) return false;
        box.off += take;
    }
    popOut(link);
    return true;
}

fn emit(visit: anytype, id: u64, offset: u64, data: []const u8, fin: bool) bool {
    const n = bolt.quic.writeStream(visit.out[visit.wrote.*..], id, offset, data, fin) catch return false;
    visit.wrote.* += n;
    return true;
}

fn cancelStream(visit: anytype, stream_id: u64) void {
    if (!visit.link.joined) return;
    // STOP_SENDING on a server-initiated uni stream (e.g. a fill FETCH stream) stops only that stream.
    if (stream_id % 4 == 3) {
        dropOutStream(visit.link, stream_id);
        clearFetchData(visit.link, stream_id);
        return;
    }
    defer endStream(visit.link, stream_id);
    for (&visit.link.watches) |*watch| {
        if (watch.used and watch.stream == stream_id) watch.used = false;
    }
    withdraw(visit.link, stream_id, false);
    if (subAt(visit.link, stream_id)) |sub| {
        var publisher: [relay.name_max]u8 = undefined;
        var track: [relay.name_max]u8 = undefined;
        const plen = sub.publisher_len;
        const tlen = sub.len;
        @memcpy(publisher[0..plen], sub.publisher[0..plen]);
        @memcpy(track[0..tlen], sub.name[0..tlen]);
        clearFetch(visit.link, stream_id);
        clearSub(visit.link, stream_id);
        syncSessionPause(visit);
        visit.api.unsubscribe(visit.link.session, publisher[0..plen], track[0..tlen]) catch {};
        return;
    }
    const name = pubName(visit.link, stream_id) orelse {
        clearFetch(visit.link, stream_id);
        return;
    };
    var copy: [relay.name_max]u8 = undefined;
    const n = name.len;
    @memcpy(copy[0..n], name);
    clearPub(visit.link, stream_id);
    visit.api.endTrack(visit.link.session, copy[0..n]) catch {};
}

fn rememberSub(
    link: *Link,
    stream: u64,
    request_id: u64,
    alias: u64,
    track: u16,
    publisher: []const u8,
    name: []const u8,
    filter: message.SubscribeFilter,
) *BoundSub {
    for (&link.subs) |*slot| {
        if (!slot.used or slot.stream != stream) continue;
        slot.request_id = request_id;
        slot.alias = alias;
        slot.track = track;
        slot.filter = filter;
        @memcpy(slot.publisher[0..publisher.len], publisher);
        slot.publisher_len = @intCast(publisher.len);
        @memcpy(slot.name[0..name.len], name);
        slot.len = @intCast(name.len);
        return slot;
    }
    for (&link.subs) |*slot| {
        if (slot.used) continue;
        slot.* = .{};
        slot.used = true;
        slot.stream = stream;
        slot.request_id = request_id;
        slot.alias = alias;
        slot.track = track;
        slot.filter = filter;
        @memcpy(slot.publisher[0..publisher.len], publisher);
        slot.publisher_len = @intCast(publisher.len);
        @memcpy(slot.name[0..name.len], name);
        slot.len = @intCast(name.len);
        return slot;
    }
    return &link.subs[0];
}

fn handleUpdate(visit: anytype, stream_id: u64, body: []const u8) void {
    if (!visit.link.joined) return replyError(visit, stream_id, message.err_unauthorized, "setup");
    const update = message.readRequestUpdate(body) catch |err| return replyError(visit, stream_id, readCode(err), "update");
    if (!authorize(visit, stream_id, update.params.token)) return;
    const sub = subAtMut(visit.link, stream_id) orelse return replyError(visit, stream_id, message.err_does_not_exist, "update");
    if (update.params.priority) |p| sub.priority = p;
    if (update.params.order) |o| sub.order = o;
    if (update.params.subgroups) |r| sub.subgroups = r;
    if (update.params.object_ids) |r| sub.object_ids = r;
    if (update.params.object_timeout) |ms| sub.timeout_ms = if (ms == 0) null else ms;
    if (update.params.paused) |paused| {
        sub.paused = paused;
        syncSessionPause(visit);
    }
    const largest = visit.api.status(visit.link.session, sub.publisher[0..sub.publisher_len], sub.name[0..sub.len]) catch null;
    if (update.params.location) |loc| {
        const prev_filter = sub.filter;
        applyLocation(sub, loc, largest);
        if (loc == .relative and loc.relative == 1) sub.filter = .current_group else if (loc == .none) sub.filter = .latest;
        const deliver_now = switch (loc) {
            .relative => |back| back >= 1 and !(back == 1 and prev_filter == .current_group),
            .start, .groups, .range => true,
            .none, .next => false,
        };
        if (deliver_now and !sub.paused) deliverStored(visit, sub, loc);
    }
    var ok_buf: [64]u8 = undefined;
    const n = message.writeRequestOkLargest(&ok_buf, largest) catch return;
    reply(visit, stream_id, ok_buf[0..n], false);
    if (update.params.paused) |paused| {
        var note_buf: [64]u8 = undefined;
        const nn = message.writeStateNotify(&note_buf, largest, paused) catch return;
        reply(visit, stream_id, note_buf[0..nn], false);
    }
}

fn handleStatus(visit: anytype, stream_id: u64, body: []const u8) void {
    if (!visit.link.joined) return replyError(visit, stream_id, message.err_unauthorized, "setup");
    const view = message.readTrackStatus(body) catch return closeRequest(visit, stream_id, message.err_malformed_track, "status");
    if (view.field_count < 2) return closeRequest(visit, stream_id, message.err_malformed_track, "status");
    if (!authorize(visit, stream_id, view.params.token)) return;
    const largest = visit.api.status(visit.link.session, view.fields[1], view.track) catch |err| {
        return replyError(visit, stream_id, requestCode(err), "status");
    };
    var ok_buf: [64]u8 = undefined;
    const n = message.writeRequestOkLargest(&ok_buf, largest) catch return;
    reply(visit, stream_id, ok_buf[0..n], true);
    endStream(visit.link, stream_id);
}

fn handleFetch(visit: anytype, stream_id: u64, body: []const u8) void {
    if (!visit.link.joined) return replyError(visit, stream_id, message.err_unauthorized, "setup");
    const view = message.readFetch(body) catch |err| return closeRequest(visit, stream_id, readCode(err), "fetch");
    if (view.field_count < 2) return closeRequest(visit, stream_id, message.err_malformed_track, "fetch");
    if (!authorize(visit, stream_id, view.params.token)) return;
    const header_n = message.writeFetchHeader(&fetch_wire, view.request_id) catch return;
    const got = visit.api.fetch(
        visit.link.session,
        view.fields[1],
        view.track,
        view.range,
        view.params.subgroups orelse .{},
        view.params.object_ids orelse .{},
        fetch_wire[header_n..],
    ) catch |err| {
        const code = if (err == error.NotFound) message.err_does_not_exist else if (err == error.Payload) message.err_invalid_range else requestCode(err);
        return replyError(visit, stream_id, code, "fetch");
    };
    if (got.len == 0) return replyError(visit, stream_id, message.err_invalid_range, "fetch");
    const wire = fetch_wire[0 .. header_n + got.len];
    if (boxesFor(wire.len) + visit.link.out_count > out_boxes) return replyError(visit, stream_id, message.err_unavailable, "fetch");
    var ok_buf: [64]u8 = undefined;
    const ok_n = message.writeRequestOkLargest(&ok_buf, got.largest) catch return;
    reply(visit, stream_id, ok_buf[0..ok_n], false);
    const data_id = visit.link.next_uni;
    visit.link.next_uni += 4;
    rememberFetch(visit.link, stream_id, data_id);
    sendFetch(visit, data_id, wire);
}

/// FETCH_HEADER and the stored objects of one FETCH. A range can hold the origin and a full ring.
threadlocal var fetch_wire: [(relay.ring + 1) * relay.slot_size]u8 = undefined;

fn boxesFor(len: usize) usize {
    return (len + relay.slot_size - 1) / relay.slot_size;
}

fn sendFetch(visit: anytype, stream_id: u64, wire: []const u8) void {
    var at: usize = 0;
    while (at < wire.len) {
        const take = @min(wire.len - at, relay.slot_size);
        const fin = at + take == wire.len;
        const box = enqueueFetchBox(visit.link, stream_id, at, wire[at..][0..take], fin) orelse return;
        at += take;
        if (visit.link.out_count == 1) {
            box.off = emitChunk(visit, box);
            if (box.off >= box.len) popOut(visit.link);
        }
    }
}

fn rememberFetch(link: *Link, stream: u64, data_stream: u64) void {
    for (&link.fetches) |*slot| {
        if (slot.used) continue;
        slot.* = .{ .used = true, .stream = stream, .data_stream = data_stream };
        return;
    }
}

fn clearFetch(link: *Link, stream: u64) void {
    for (&link.fetches) |*slot| {
        if (!slot.used or slot.stream != stream) continue;
        dropOutStream(link, slot.data_stream);
        slot.used = false;
    }
}

fn clearFetchData(link: *Link, data_stream: u64) void {
    for (&link.fetches) |*slot| {
        if (slot.used and slot.data_stream == data_stream) slot.used = false;
    }
}

fn subAtMut(link: *Link, stream: u64) ?*BoundSub {
    for (&link.subs) |*slot| {
        if (slot.used and slot.stream == stream) return slot;
    }
    return null;
}

fn subAt(link: *const Link, stream: u64) ?*const BoundSub {
    for (&link.subs) |*slot| {
        if (slot.used and slot.stream == stream) return slot;
    }
    return null;
}

fn clearSub(link: *Link, stream: u64) void {
    for (&link.subs) |*slot| {
        if (slot.used and slot.stream == stream) slot.used = false;
    }
}

fn rememberPub(link: *Link, stream: u64, name: []const u8) void {
    for (&link.pubs) |*slot| {
        if (!slot.used or slot.stream != stream) continue;
        @memcpy(slot.name[0..name.len], name);
        slot.len = @intCast(name.len);
        return;
    }
    for (&link.pubs) |*slot| {
        if (slot.used) continue;
        slot.used = true;
        slot.stream = stream;
        @memcpy(slot.name[0..name.len], name);
        slot.len = @intCast(name.len);
        return;
    }
}

fn subRoom(link: *const Link, stream: u64) bool {
    for (link.subs) |slot| {
        if (!slot.used or slot.stream == stream) return true;
    }
    return false;
}

fn pubRoom(link: *const Link, stream: u64) bool {
    for (link.pubs) |slot| {
        if (!slot.used or slot.stream == stream) return true;
    }
    return false;
}

fn pubName(link: *const Link, stream: u64) ?[]const u8 {
    for (link.pubs) |slot| {
        if (slot.used and slot.stream == stream) return slot.name[0..slot.len];
    }
    return null;
}

fn clearPub(link: *Link, stream: u64) void {
    for (&link.pubs) |*slot| {
        if (slot.used and slot.stream == stream) slot.used = false;
    }
}

fn linkByConn(conn: *bolt.quic.QuicConn) ?*Link {
    for (links) |*link| {
        if (!link.used) continue;
        if (link.conn == conn or std.mem.eql(u8, &link.cid, &conn.local_cid)) return link;
    }
    return null;
}

fn linkFor(conn: *bolt.quic.QuicConn) *Link {
    for (links) |*link| {
        if (link.used and std.mem.eql(u8, &link.cid, &conn.local_cid)) {
            link.conn = conn;
            return link;
        }
    }
    for (links) |*link| {
        if (link.used) continue;
        link.* = .{};
        link.used = true;
        link.cid = conn.local_cid;
        link.conn = conn;
        return link;
    }
    return &links[0];
}

/// Free the slot. Later bytes on this stream are ignored.
fn endStream(link: *Link, id: u64) void {
    for (&link.streams) |*stream| {
        if (!stream.used or stream.id != id) continue;
        stream.used = false;
        link.done[link.done_at] = id;
        link.done_at = (link.done_at + 1) % done_streams;
        return;
    }
}

fn streamFor(link: *Link, id: u64) ?*Stream {
    if (std.mem.indexOfScalar(u64, &link.done, id) != null) return null;
    for (&link.streams) |*stream| {
        if (stream.used and stream.id == id) return stream;
    }
    for (&link.streams) |*stream| {
        if (stream.used) continue;
        stream.* = .{};
        stream.used = true;
        stream.id = id;
        return stream;
    }
    return null;
}

fn replyError(visit: anytype, stream_id: u64, code: u64, reason: []const u8) void {
    var buf: [256]u8 = undefined;
    const n = message.writeRequestError(&buf, code, 0, reason) catch return;
    reply(visit, stream_id, buf[0..n], false);
}

/// Answer an unreadable first request and finish its stream. The session stays up.
fn closeRequest(visit: anytype, stream_id: u64, code: u64, reason: []const u8) void {
    var buf: [256]u8 = undefined;
    const n = message.writeRequestError(&buf, code, 0, reason) catch return;
    reply(visit, stream_id, buf[0..n], true);
    endStream(visit.link, stream_id);
}

fn reply(visit: anytype, stream_id: u64, data: []const u8, fin: bool) void {
    const stream = streamFor(visit.link, stream_id) orelse return;
    if (emit(visit, stream_id, stream.sent, data, fin)) {
        stream.sent += data.len;
    } else _ = say(visit.link, stream_id, data, fin);
}

/// Queue control bytes on any connection, after what waits there. The next flush sends them.
fn say(link: *Link, stream_id: u64, data: []const u8, fin: bool) bool {
    const stream = streamFor(link, stream_id) orelse return false;
    if (link.out_count > 0) {
        const tail = &link.outq[(link.out_tail + out_boxes - 1) % out_boxes];
        const joins = !tail.datagram and !tail.fin and tail.id == stream_id and tail.base + tail.len == stream.sent;
        if (joins and tail.len + data.len <= tail.bytes.len) {
            @memcpy(tail.bytes[tail.len..][0..data.len], data);
            tail.len += @intCast(data.len);
            tail.fin = fin;
            tail.notify = false;
            stream.sent += data.len;
            return true;
        }
    }
    if (link.out_count == out_boxes or data.len > relay.slot_size) return false;
    const box = &link.outq[link.out_tail];
    box.used = true;
    box.datagram = false;
    box.object = false;
    box.notify = false;
    box.priority = param.default_priority;
    box.deadline_ms = 0;
    box.id = stream_id;
    box.base = stream.sent;
    box.fin = fin;
    box.off = 0;
    box.len = @intCast(data.len);
    @memcpy(box.bytes[0..data.len], data);
    link.out_tail = (link.out_tail + 1) % out_boxes;
    link.out_count += 1;
    stream.sent += data.len;
    return true;
}

fn readCode(err: anyerror) u64 {
    return if (err == error.Filter) message.err_invalid_filter else message.err_malformed_track;
}

fn requestCode(err: anyerror) u64 {
    return switch (err) {
        error.NotFound => message.err_does_not_exist,
        error.Forbidden => message.err_unauthorized,
        error.Name, error.Alias => message.err_malformed_track,
        error.Full => message.err_unavailable,
        else => message.err_internal,
    };
}

const Admission = struct { room: []const u8, token: []const u8 };

fn credentials(view: message.SetupView) ?Admission {
    if (splitPath(view.path)) |parsed| return parsed;
    if (view.token.len == 0 or view.path.len < 2 or view.path[0] != '/') return null;
    const room = view.path[1..];
    if (room.len == 0 or std.mem.indexOfScalar(u8, room, '/') != null or std.mem.indexOfScalar(u8, room, '?') != null) return null;
    return .{ .room = room, .token = view.token };
}

fn splitPath(path: []const u8) ?Admission {
    if (path.len < 2 or path[0] != '/') return null;
    const rest = path[1..];
    const mark = std.mem.indexOf(u8, rest, "?t=") orelse return null;
    if (mark == 0 or mark + 3 >= rest.len) return null;
    return .{ .room = rest[0..mark], .token = rest[mark + 3 ..] };
}
