const std = @import("std");
const bolt = @import("bolt");
const message = @import("message.zig");
const object = @import("object.zig");
const relay = @import("../relay.zig");

pub const Subscribed = struct {
    alias: u64,
    wire_len: usize,
};

pub const Ingested = struct {
    subscribers: usize,
    wire_len: usize,
};

pub const Hooks = struct {
    admit: *const fn (token: []const u8, room_name: []const u8) anyerror!u32,
    announce: *const fn (session: u32, track: []const u8) anyerror!u64,
    subscribe: *const fn (session: u32, publisher: []const u8, track: []const u8, wire: []u8) anyerror!Subscribed,
    /// `alias` is the track alias from the subgroup header or object datagram.
    ingestAlias: *const fn (session: u32, alias: u64, group: u64, object_id: u64, payload: []const u8, subs: []u32, wire: []u8) anyerror!Ingested,
    /// PUBLISH_DONE on the request stream that announced `track`.
    endTrack: *const fn (session: u32, track: []const u8) anyerror!void,
};

const BoundPub = struct {
    used: bool = false,
    stream: u64 = 0,
    name: [relay.name_max]u8 = [_]u8{0} ** relay.name_max,
    len: u8 = 0,
};

const max_links = 32;
const max_streams = 8;
const stream_cap = relay.max_payload + 128;
/// One QUIC packet can carry about this much STREAM payload. The rest waits for the next packet.
const quic_chunk = 1000;

const Stream = struct {
    used: bool = false,
    id: u64 = 0,
    len: u16 = 0,
    expect: u64 = 0,
    bytes: [stream_cap]u8 = undefined,
};

const Outbox = struct {
    used: bool = false,
    id: u64 = 0,
    off: u32 = 0,
    len: u32 = 0,
    bytes: [relay.slot_size]u8 = undefined,
};

const Link = struct {
    used: bool = false,
    cid: [8]u8 = [_]u8{0} ** 8,
    conn: ?*bolt.quic.QuicConn = null,
    session: u32 = 0,
    joined: bool = false,
    setup_sent: bool = false,
    next_uni: u64 = 7,
    streams: [max_streams]Stream = [_]Stream{.{}} ** max_streams,
    pubs: [4]BoundPub = [_]BoundPub{.{}} ** 4,
    outbox: Outbox = .{},
};

var hooks: ?Hooks = null;
var links: [max_links]Link = [_]Link{.{}} ** max_links;
var by_session: [relay.max_sessions]?*bolt.quic.QuicConn = .{null} ** relay.max_sessions;

pub fn install(next: Hooks) void {
    hooks = next;
}

pub fn reset() void {
    for (&links) |*link| link.* = .{};
    for (&by_session) |*slot| slot.* = null;
}

/// Drop a departed participant so later objects are not queued on their connection.
pub fn forget(session: u32) void {
    if (session < by_session.len) by_session[session] = null;
    for (&links) |*link| {
        if (!link.used or !link.joined or link.session != session) continue;
        link.joined = false;
        link.outbox.used = false;
    }
}

pub fn onPacket(conn: *bolt.quic.QuicConn, payload: []const u8, out: []u8) usize {
    const api = hooks orelse return 0;
    flushAll();
    const link = linkFor(conn);
    var wrote: usize = 0;
    const Visit = struct {
        link: *Link,
        api: Hooks,
        out: []u8,
        wrote: *usize,
    };
    var visit = Visit{ .link = link, .api = api, .out = out, .wrote = &wrote };
    walk(&visit, payload);
    flushAll();
    return wrote;
}

fn walk(visit: anytype, payload: []const u8) void {
    var pos: usize = 0;
    while (pos < payload.len) {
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
        if (!(bolt.quic.skipAuxFrame(payload, &pos) catch return)) return;
    }
}

fn onStream(visit: anytype, slice: bolt.quic.StreamSlice) void {
    const stream = streamFor(visit.link, slice.id) orelse return;
    if (slice.offset + slice.data.len <= stream.expect) return;
    if (slice.offset > stream.expect) return;
    const skip: usize = @intCast(stream.expect - slice.offset);
    const chunk = slice.data[skip..];
    if (stream.len + chunk.len > stream.bytes.len) return;
    @memcpy(stream.bytes[stream.len..][0..chunk.len], chunk);
    stream.len += @intCast(chunk.len);
    stream.expect += chunk.len;
    pull(visit, stream);
}

fn onDatagram(visit: anytype, data: []const u8) void {
    if (!visit.link.joined) return;
    const got = object.readDatagram(data) catch return;
    deliver(visit, got.alias, got.group, got.object_id, got.payload);
}

fn pull(visit: anytype, stream: *Stream) void {
    const id = stream.id;
    if (id % 4 == 2 and (stream.len == 0 or stream.bytes[0] < 128)) {
        pullObject(visit, stream);
        return;
    }
    if (id % 4 == 2 or id % 4 == 0) pullControl(visit, stream);
}

fn pullControl(visit: anytype, stream: *Stream) void {
    while (stream.len > 0) {
        const msg = message.readMessage(stream.bytes[0..stream.len]) catch return;
        handle(visit, stream.id, msg);
        const rest = stream.len - msg.consumed;
        std.mem.copyForwards(u8, stream.bytes[0..rest], stream.bytes[msg.consumed..stream.len]);
        stream.len = @intCast(rest);
    }
}

fn handle(visit: anytype, stream_id: u64, msg: message.Message) void {
    switch (msg.type_id) {
        message.setup_type => handleSetup(visit, msg.body),
        message.subscribe_type => handleSubscribe(visit, stream_id, msg.body),
        message.publish_type => handlePublish(visit, stream_id, msg.body),
        message.publish_done_type => handlePublishDone(visit, stream_id, msg.body),
        else => {},
    }
}

fn handleSetup(visit: anytype, body: []const u8) void {
    if (visit.link.joined) return;
    const view = message.readSetup(body, false) catch return;
    const parsed = splitPath(view.path) orelse return;
    const session = visit.api.admit(parsed.token, parsed.room) catch return;
    visit.link.joined = true;
    visit.link.session = session;
    if (session < by_session.len) by_session[session] = visit.link.conn;
    if (visit.link.setup_sent) return;
    var setup_buf: [256]u8 = undefined;
    const n = message.writeSetup(&setup_buf, .{ .server = true }) catch return;
    if (emit(visit, 3, 0, setup_buf[0..n], false)) visit.link.setup_sent = true;
}

fn handleSubscribe(visit: anytype, stream_id: u64, body: []const u8) void {
    if (!visit.link.joined) return;
    const view = message.readSubscribe(body) catch return;
    if (view.field_count < 2) return;
    var publisher: [relay.name_max]u8 = undefined;
    var track: [relay.name_max]u8 = undefined;
    if (view.fields[1].len > publisher.len or view.track.len > track.len) return;
    @memcpy(publisher[0..view.fields[1].len], view.fields[1]);
    @memcpy(track[0..view.track.len], view.track);
    var wire: [relay.slot_size]u8 = undefined;
    const sub = visit.api.subscribe(
        visit.link.session,
        publisher[0..view.fields[1].len],
        track[0..view.track.len],
        &wire,
    ) catch return;
    var ok_buf: [64]u8 = undefined;
    const n = message.writeSubscribeOk(&ok_buf, sub.alias, null, null) catch return;
    _ = emit(visit, stream_id, 0, ok_buf[0..n], false);
    if (sub.wire_len != 0) sendObject(visit, &.{visit.link.session}, wire[0..sub.wire_len]);
}

fn handlePublish(visit: anytype, stream_id: u64, body: []const u8) void {
    if (!visit.link.joined) return;
    const view = message.readPublish(body) catch return;
    var track: [relay.name_max]u8 = undefined;
    if (view.track.len > track.len) return;
    @memcpy(track[0..view.track.len], view.track);
    const alias = visit.api.announce(visit.link.session, track[0..view.track.len]) catch return;
    _ = alias;
    rememberPub(visit.link, stream_id, track[0..view.track.len]);
    var ok_buf: [16]u8 = undefined;
    const n = message.writeRequestOk(&ok_buf) catch return;
    _ = emit(visit, stream_id, 0, ok_buf[0..n], false);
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

fn pullObject(visit: anytype, stream: *Stream) void {
    if (!visit.link.joined) return;
    const got = object.readSubgroup(stream.bytes[0..stream.len]) catch return;
    stream.len = 0;
    deliver(visit, got.alias, got.group, got.object_id, got.payload);
}

fn deliver(visit: anytype, alias: u64, group: u64, object_id: u64, payload: []const u8) void {
    var subs: [16]u32 = undefined;
    var wire: [relay.slot_size]u8 = undefined;
    const ingested = visit.api.ingestAlias(
        visit.link.session,
        alias,
        group,
        object_id,
        payload,
        &subs,
        &wire,
    ) catch return;
    sendObject(visit, subs[0..ingested.subscribers], wire[0..ingested.wire_len]);
}

/// Queue one already-encoded subgroup on a subscriber connection.
/// A busy outbox keeps the object already in flight; the relay still stored this one.
pub fn queue(session: u32, wire: []const u8) void {
    if (wire.len == 0 or wire.len > relay.slot_size) return;
    const dest = if (session < by_session.len) by_session[session] else null;
    const conn = dest orelse return;
    const peer = linkFor(conn);
    if (peer.outbox.used and peer.outbox.off < peer.outbox.len) return;
    peer.outbox = .{
        .used = true,
        .id = peer.next_uni,
        .off = 0,
        .len = @intCast(wire.len),
    };
    @memcpy(peer.outbox.bytes[0..wire.len], wire);
    peer.next_uni += 4;
    flushOut(peer);
}

fn sendObject(visit: anytype, subs: []const u32, wire: []const u8) void {
    if (wire.len == 0 or wire.len > relay.slot_size) return;
    var i: usize = 0;
    while (i < subs.len) : (i += 1) {
        const session = subs[i];
        const dest = if (session < by_session.len) by_session[session] else null;
        const conn = dest orelse continue;
        const peer = linkFor(conn);
        if (peer.outbox.used and peer.outbox.off < peer.outbox.len) continue;
        peer.outbox = .{
            .used = true,
            .id = peer.next_uni,
            .off = 0,
            .len = @intCast(wire.len),
        };
        @memcpy(peer.outbox.bytes[0..wire.len], wire);
        peer.next_uni += 4;
        if (conn == visit.link.conn) {
            const took = emitChunk(visit, &peer.outbox);
            peer.outbox.off = took;
            if (peer.outbox.off >= peer.outbox.len) peer.outbox.used = false;
        }
    }
}

fn emitChunk(visit: anytype, box: *Outbox) u32 {
    var off = box.off;
    while (off < box.len) {
        const remain = box.len - off;
        const take: u32 = @min(remain, quic_chunk);
        const fin = off + take == box.len;
        const data = box.bytes[off..][0..take];
        if (!emit(visit, box.id, off, data, fin)) break;
        off += take;
    }
    return off;
}

fn flushAll() void {
    for (&links) |*link| flushOut(link);
}

fn flushOut(link: *Link) void {
    const box = &link.outbox;
    if (!box.used or box.off >= box.len) {
        box.used = false;
        return;
    }
    const conn = link.conn orelse return;
    while (box.off < box.len) {
        const remain = box.len - box.off;
        const take: u32 = @min(remain, quic_chunk);
        const fin = box.off + take == box.len;
        var frame: [quic_chunk + 64]u8 = undefined;
        const n = bolt.quic.writeStream(&frame, box.id, box.off, box.bytes[box.off..][0..take], fin) catch return;
        if (!bolt.quic.queueFrames(conn, frame[0..n])) return;
        box.off += take;
    }
    box.used = false;
}

fn emit(visit: anytype, id: u64, offset: u64, data: []const u8, fin: bool) bool {
    const n = bolt.quic.writeStream(visit.out[visit.wrote.*..], id, offset, data, fin) catch return false;
    visit.wrote.* += n;
    return true;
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

fn linkFor(conn: *bolt.quic.QuicConn) *Link {
    for (&links) |*link| {
        if (link.used and std.mem.eql(u8, &link.cid, &conn.local_cid)) {
            link.conn = conn;
            return link;
        }
    }
    for (&links) |*link| {
        if (link.used) continue;
        link.* = .{};
        link.used = true;
        link.cid = conn.local_cid;
        link.conn = conn;
        return link;
    }
    return &links[0];
}

fn streamFor(link: *Link, id: u64) ?*Stream {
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

fn splitPath(path: []const u8) ?struct { room: []const u8, token: []const u8 } {
    if (path.len < 2 or path[0] != '/') return null;
    const rest = path[1..];
    const mark = std.mem.indexOf(u8, rest, "?t=") orelse return null;
    if (mark == 0 or mark + 3 >= rest.len) return null;
    return .{ .room = rest[0..mark], .token = rest[mark + 3 ..] };
}
