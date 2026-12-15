const std = @import("std");
const bolt = @import("bolt");
const bind = @import("moq/bind.zig");
const relay_mod = @import("relay.zig");

const name_max = relay_mod.name_max;
const max_rooms = 32;
const max_people = 32;

const Person = struct {
    used: bool = false,
    identity: [name_max]u8 = [_]u8{0} ** name_max,
    identity_len: u8 = 0,
    session: u32 = 0,
    can_publish: bool = false,
    can_subscribe: bool = false,

    fn identitySlice(self: *const Person) []const u8 {
        return self.identity[0..self.identity_len];
    }
};

const room_publisher = "room";
const catalog_track = "catalog";

const Room = struct {
    used: bool = false,
    name: [name_max]u8 = [_]u8{0} ** name_max,
    name_len: u8 = 0,
    people: [max_people]Person = [_]Person{.{}} ** max_people,
    catalog_on: bool = false,
    catalog_session: u32 = 0,
    catalog_seq: u64 = 0,

    fn nameSlice(self: *const Room) []const u8 {
        return self.name[0..self.name_len];
    }
};

const Grant = struct {
    room: [name_max]u8 = [_]u8{0} ** name_max,
    room_len: u8 = 0,
    identity: [name_max]u8 = [_]u8{0} ** name_max,
    identity_len: u8 = 0,
    publish: bool = false,
    subscribe: bool = false,
    exp: i64 = 0,

    fn roomSlice(self: *const Grant) []const u8 {
        return self.room[0..self.room_len];
    }

    fn identitySlice(self: *const Grant) []const u8 {
        return self.identity[0..self.identity_len];
    }
};

const Hub = struct {
    mu: std.atomic.Mutex = .unlocked,
    live: bool = false,
    gpa: std.mem.Allocator = std.heap.page_allocator,
    rooms: [max_rooms]Room = [_]Room{.{}} ** max_rooms,
    relay: relay_mod.Relay = .{},
    api_key: [128]u8 = [_]u8{0} ** 128,
    api_key_len: u8 = 0,
    mac_key: [32]u8 = [_]u8{0} ** 32,
    host: [128]u8 = [_]u8{0} ** 128,
    host_len: u8 = 0,
    port: u16 = 0,
};

var hub: Hub = .{};

pub const Config = struct {
    address: []const u8,
    port: u16,
    http3: bool = false,
    cert_pem: []const u8 = "",
    key_pem: []const u8 = "",
    api_key: []const u8,
};

pub fn start(config: Config) !void {
    try boot(std.heap.page_allocator, config.api_key, config.address, config.port);
    var limits: bolt.Limits = .{};
    if (config.http3) {
        if (config.cert_pem.len == 0 or config.key_pem.len == 0) return error.Crypto;
        limits.http3 = true;
        limits.http3_cert_pem = config.cert_pem;
        limits.http3_key_pem = config.key_pem;
        // One worker owns every QUIC connection, so a publish can queue a packet on a subscriber.
        limits.workers = 1;
    }
    var server = bolt.Server.init(config.address, config.port, &Web.handler, limits);
    if (config.http3) {
        bind.install(quicHooks());
        server.quic_alpn = &moq_alpn;
        server.quic_app = bind.onPacket;
    }
    try server.run();
}

const moq_alpn = [_][]const u8{"moqt-23"};

fn quicHooks() bind.Hooks {
    return .{
        .admit = admitHook,
        .announce = announceHook,
        .subscribe = subscribeHook,
        .ingestAlias = ingestAliasHook,
        .endTrack = endTrackHook,
    };
}

fn endTrackHook(session: u32, track: []const u8) anyerror!void {
    lock();
    defer unlock();
    try hub.relay.unpublish(session, track);
    if (roomBySession(session)) |room| noteCatalog(room);
}

fn roomBySession(session: u32) ?*Room {
    for (&hub.rooms) |*room| {
        if (!room.used) continue;
        for (room.people) |person| {
            if (person.used and person.session == session) return room;
        }
    }
    return null;
}

fn ensureCatalog(room: *Room) ?u32 {
    if (room.catalog_on) return room.catalog_session;
    const session = hub.relay.openSession(room.nameSlice(), room_publisher, true, false) catch return null;
    _ = hub.relay.publishTrack(session, catalog_track) catch {
        hub.relay.closeSession(session);
        return null;
    };
    room.catalog_session = session;
    room.catalog_on = true;
    return session;
}

const catalog_cap = relay_mod.max_tracks * (name_max + 1 + name_max + 1);
threadlocal var catalog_text: [catalog_cap]u8 = undefined;
threadlocal var catalog_wire: [relay_mod.slot_size]u8 = undefined;

fn noteCatalog(room: *Room) void {
    const session = ensureCatalog(room) orelse return;
    const body = writeCatalog(room.nameSlice(), &catalog_text);
    const idx = hub.relay.findOwned(session, catalog_track) catch return;
    room.catalog_seq += 1;
    hub.relay.writePayload(session, idx, 1, room.catalog_seq, body) catch return;
    const wire = hub.relay.copyLatest(idx, &catalog_wire) orelse return;
    var n: u8 = 0;
    while (hub.relay.subscriberAt(idx, n)) |id| : (n += 1) bind.queue(id, wire);
}

fn writeCatalog(room_name: []const u8, dst: []u8) []const u8 {
    var n: usize = 0;
    for (hub.relay.tracks) |track| {
        if (!track.used) continue;
        if (!std.mem.eql(u8, track.room[0..track.room_len], room_name)) continue;
        if (std.mem.eql(u8, track.publisher[0..track.publisher_len], room_publisher)) continue;
        const line = track.publisher_len + 1 + track.name_len + 1;
        if (n + line > dst.len) break;
        @memcpy(dst[n..][0..track.publisher_len], track.publisher[0..track.publisher_len]);
        n += track.publisher_len;
        dst[n] = '/';
        n += 1;
        @memcpy(dst[n..][0..track.name_len], track.name[0..track.name_len]);
        n += track.name_len;
        dst[n] = '\n';
        n += 1;
    }
    if (n == 0) {
        dst[0] = '\n';
        return dst[0..1];
    }
    return dst[0..n];
}

fn admitHook(token: []const u8, room_name: []const u8) anyerror!u32 {
    if (!hub.live) return error.NotFound;
    const grant = openToken(token) catch return error.Unauthorized;
    if (!std.mem.eql(u8, grant.roomSlice(), room_name)) return error.Forbidden;
    if (std.mem.eql(u8, grant.identitySlice(), room_publisher)) return error.Forbidden;
    lock();
    defer unlock();
    const room = findRoom(room_name) orelse return error.NotFound;
    const person = personFor(room, grant.identitySlice()) orelse return error.Full;
    if (!person.used) {
        person.used = true;
        @memcpy(person.identity[0..grant.identity_len], grant.identitySlice());
        person.identity_len = grant.identity_len;
        person.can_publish = grant.publish;
        person.can_subscribe = grant.subscribe;
        person.session = hub.relay.openSession(room_name, grant.identitySlice(), grant.publish, grant.subscribe) catch {
            person.used = false;
            return error.Full;
        };
    }
    return person.session;
}

fn announceHook(session: u32, track: []const u8) anyerror!u64 {
    lock();
    defer unlock();
    const created = if (hub.relay.findOwned(session, track)) |_| false else |_| true;
    const idx = try hub.relay.publishTrack(session, track);
    if (created) if (roomBySession(session)) |room| noteCatalog(room);
    return hub.relay.tracks[idx].alias;
}

fn subscribeHook(session: u32, publisher: []const u8, track: []const u8, wire: []u8) anyerror!bind.Subscribed {
    lock();
    defer unlock();
    const idx = try hub.relay.subscribe(session, publisher, track);
    const copied = hub.relay.copyLatest(idx, wire);
    return .{
        .alias = hub.relay.tracks[idx].alias,
        .wire_len = if (copied) |bytes| bytes.len else 0,
    };
}

fn ingestAliasHook(session: u32, alias: u64, group: u64, object_id: u64, payload: []const u8, subs: []u32, wire: []u8) anyerror!bind.Ingested {
    lock();
    defer unlock();
    const idx = hub.relay.findOwnedAlias(session, alias) orelse return error.NotFound;
    try hub.relay.writePayload(session, idx, group, object_id, payload);
    const copied = hub.relay.copyLatest(idx, wire) orelse return error.NotFound;
    var n: usize = 0;
    var i: u8 = 0;
    while (hub.relay.subscriberAt(idx, i)) |id| : (i += 1) {
        if (id == session or n == subs.len) continue;
        subs[n] = id;
        n += 1;
    }
    return .{ .subscribers = n, .wire_len = copied.len };
}

fn boot(gpa: std.mem.Allocator, api_key: []const u8, host: []const u8, port: u16) !void {
    if (hub.live) shutdown();
    if (api_key.len == 0 or api_key.len > hub.api_key.len) return error.InvalidArgument;
    if (host.len == 0 or host.len > hub.host.len) return error.InvalidArgument;
    hub = .{};
    @memcpy(hub.api_key[0..api_key.len], api_key);
    hub.api_key_len = @intCast(api_key.len);
    std.crypto.hash.sha2.Sha256.hash(api_key, &hub.mac_key, .{});
    @memcpy(hub.host[0..host.len], host);
    hub.host_len = @intCast(host.len);
    hub.port = port;
    hub.gpa = gpa;
    bind.reset();
    try hub.relay.alloc(gpa);
    hub.live = true;
}

fn shutdown() void {
    if (!hub.live) return;
    hub.relay.deinit(hub.gpa);
    hub.live = false;
}

fn lock() void {
    while (!hub.mu.tryLock()) std.atomic.spinLoopHint();
}

fn unlock() void {
    hub.mu.unlock();
}

fn cors(req: *const bolt.Request, resp: *bolt.Response, next: bolt.Next) void {
    resp.setHeader("access-control-allow-origin", "*") catch {};
    resp.setHeader("access-control-allow-headers", "authorization, content-type") catch {};
    if (req.method == .OPTIONS) {
        resp.setHeader("access-control-allow-methods", "GET, POST, DELETE, OPTIONS") catch {};
        resp.status = 204;
        resp.body = "";
        return;
    }
    next(req, resp);
}

const index_body =
    "{\"name\":\"zstreamkit\",\"moq\":\"draft-23\",\"alpn\":\"moqt-23\"," ++
    "\"routes\":[\"GET /v1/health\",\"POST /v1/rooms\",\"POST /v1/token\"," ++
    "\"POST /v1/rooms/:name/join\",\"POST /v1/rooms/:name/tracks\"," ++
    "\"POST /v1/rooms/:name/subscribe\",\"POST /v1/rooms/:name/objects\"," ++
    "\"GET /v1/rooms/:name/poll\",\"POST /v1/rooms/:name/leave\"," ++
    "\"DELETE /v1/rooms/:name/tracks/:track\"]}";

fn index(_: *const bolt.Request, resp: *bolt.Response, _: *const bolt.Params) void {
    resp.setHeader("content-type", "application/json") catch {};
    resp.body = index_body;
}

fn health(_: *const bolt.Request, resp: *bolt.Response, _: *const bolt.Params) void {
    sendJson(resp, "{{\"ok\":true,\"moq\":\"draft-23\",\"alpn\":\"moqt-23\"}}", .{});
}

fn createRoom(req: *const bolt.Request, resp: *bolt.Response, _: *const bolt.Params) void {
    if (!hub.live) return fail(resp, 503, "{\"error\":\"starting\"}");
    if (!requireApi(req, resp)) return;
    var name_buf: [name_max]u8 = undefined;
    const name = jsonString(req.body, "name", &name_buf) orelse return fail(resp, 400, "{\"error\":\"name\"}");
    relay_mod.validName(name) catch return fail(resp, 400, "{\"error\":\"name\"}");

    lock();
    defer unlock();
    var fresh = false;
    const room = findRoom(name) orelse blk: {
        const created = freeRoom() orelse return fail(resp, 503, "{\"error\":\"full\"}");
        created.used = true;
        @memcpy(created.name[0..name.len], name);
        created.name_len = @intCast(name.len);
        fresh = true;
        break :blk created;
    };
    if (fresh) noteCatalog(room);
    sendJson(resp, "{{\"name\":\"{s}\",\"moqt\":\"moqt://{s}:{d}/{s}\"}}", .{
        name,
        hub.host[0..hub.host_len],
        hub.port,
        name,
    });
}

fn getRoom(req: *const bolt.Request, resp: *bolt.Response, params: *const bolt.Params) void {
    if (!hub.live) return fail(resp, 503, "{\"error\":\"starting\"}");
    if (!requireApi(req, resp)) return;
    const name = params.get("name") orelse return fail(resp, 400, "{\"error\":\"name\"}");
    lock();
    defer unlock();
    const room = findRoom(name) orelse return fail(resp, 404, "{\"error\":\"room\"}");
    if (writeMembers(room, resp.scratch)) |body| {
        resp.setHeader("content-type", "application/json") catch return fail(resp, 500, "{\"error\":\"response\"}");
        resp.body = body;
        return;
    }
    sendJson(resp, "{{\"name\":\"{s}\",\"participants\":{d},\"tracks\":{d}}}", .{
        name,
        countPeople(room),
        userTrackCount(name),
    });
}

fn deleteRoom(req: *const bolt.Request, resp: *bolt.Response, params: *const bolt.Params) void {
    if (!hub.live) return fail(resp, 503, "{\"error\":\"starting\"}");
    if (!requireApi(req, resp)) return;
    const name = params.get("name") orelse return fail(resp, 400, "{\"error\":\"name\"}");
    lock();
    defer unlock();
    const room = findRoom(name) orelse return fail(resp, 404, "{\"error\":\"room\"}");
    clearRoom(room);
    sendJson(resp, "{{\"deleted\":\"{s}\"}}", .{name});
}

fn createToken(req: *const bolt.Request, resp: *bolt.Response, _: *const bolt.Params) void {
    if (!hub.live) return fail(resp, 503, "{\"error\":\"starting\"}");
    if (!requireApi(req, resp)) return;
    var room_buf: [name_max]u8 = undefined;
    var id_buf: [name_max]u8 = undefined;
    const room = jsonString(req.body, "room", &room_buf) orelse return fail(resp, 400, "{\"error\":\"room\"}");
    const identity = jsonString(req.body, "identity", &id_buf) orelse return fail(resp, 400, "{\"error\":\"identity\"}");
    relay_mod.validName(room) catch return fail(resp, 400, "{\"error\":\"room\"}");
    relay_mod.validName(identity) catch return fail(resp, 400, "{\"error\":\"identity\"}");
    if (std.mem.eql(u8, identity, room_publisher)) return fail(resp, 400, "{\"error\":\"identity\"}");
    const allow_publish = jsonBool(req.body, "publish") orelse true;
    const allow_subscribe = jsonBool(req.body, "subscribe") orelse true;
    const ttl = (jsonUint(req.body, "ttl") catch return fail(resp, 400, "{\"error\":\"ttl\"}")) orelse 3600;
    if (ttl == 0 or ttl > 86_400) return fail(resp, 400, "{\"error\":\"ttl\"}");

    lock();
    defer unlock();
    if (findRoom(room) == null) return fail(resp, 404, "{\"error\":\"room\"}");
    var token_buf: [256]u8 = undefined;
    const token = issue(&token_buf, room, identity, allow_publish, allow_subscribe, @intCast(ttl)) catch {
        return fail(resp, 500, "{\"error\":\"token\"}");
    };
    sendJson(resp, "{{\"token\":\"{s}\",\"room\":\"{s}\",\"identity\":\"{s}\",\"publish\":{s},\"subscribe\":{s}}}", .{
        token,
        room,
        identity,
        if (allow_publish) "true" else "false",
        if (allow_subscribe) "true" else "false",
    });
}

fn join(req: *const bolt.Request, resp: *bolt.Response, params: *const bolt.Params) void {
    if (!hub.live) return fail(resp, 503, "{\"error\":\"starting\"}");
    const name = params.get("name") orelse return fail(resp, 400, "{\"error\":\"name\"}");
    var grant: Grant = .{};
    if (!requireGrant(req, resp, name, &grant)) return;
    lock();
    defer unlock();
    const room = findRoom(name) orelse return fail(resp, 404, "{\"error\":\"room\"}");
    const person = personFor(room, grant.identitySlice()) orelse return fail(resp, 503, "{\"error\":\"full\"}");
    if (!person.used) {
        person.used = true;
        @memcpy(person.identity[0..grant.identity_len], grant.identitySlice());
        person.identity_len = grant.identity_len;
        person.can_publish = grant.publish;
        person.can_subscribe = grant.subscribe;
        person.session = hub.relay.openSession(name, grant.identitySlice(), grant.publish, grant.subscribe) catch {
            person.used = false;
            return fail(resp, 503, "{\"error\":\"full\"}");
        };
    }
    sendJson(resp, "{{\"session\":{d},\"identity\":\"{s}\",\"room\":\"{s}\"}}", .{
        person.session,
        person.identitySlice(),
        name,
    });
}

fn leave(req: *const bolt.Request, resp: *bolt.Response, params: *const bolt.Params) void {
    if (!hub.live) return fail(resp, 503, "{\"error\":\"starting\"}");
    const name = params.get("name") orelse return fail(resp, 400, "{\"error\":\"name\"}");
    var grant: Grant = .{};
    if (!requireGrant(req, resp, name, &grant)) return;
    var session: u32 = 0;
    var found = false;
    {
        lock();
        defer unlock();
        const room = findRoom(name) orelse return fail(resp, 404, "{\"error\":\"room\"}");
        const person = findPerson(room, grant.identitySlice()) orelse return fail(resp, 409, "{\"error\":\"join\"}");
        session = person.session;
        found = true;
        hub.relay.closeSession(session);
        person.* = .{};
        noteCatalog(room);
    }
    if (found) bind.forget(session);
    sendJson(resp, "{{\"left\":\"{s}\"}}", .{grant.identitySlice()});
}

fn removeTrack(req: *const bolt.Request, resp: *bolt.Response, params: *const bolt.Params) void {
    if (!hub.live) return fail(resp, 503, "{\"error\":\"starting\"}");
    const name = params.get("name") orelse return fail(resp, 400, "{\"error\":\"name\"}");
    const track = params.get("track") orelse return fail(resp, 400, "{\"error\":\"track\"}");
    var grant: Grant = .{};
    if (!requireGrant(req, resp, name, &grant)) return;
    if (!grant.publish) return fail(resp, 403, "{\"error\":\"publish\"}");
    lock();
    defer unlock();
    const room = findRoom(name) orelse return fail(resp, 404, "{\"error\":\"room\"}");
    const person = findPerson(room, grant.identitySlice()) orelse return fail(resp, 409, "{\"error\":\"join\"}");
    hub.relay.unpublish(person.session, track) catch return fail(resp, 404, "{\"error\":\"track\"}");
    noteCatalog(room);
    sendJson(resp, "{{\"track\":\"{s}\",\"removed\":true}}", .{track});
}

fn addTrack(req: *const bolt.Request, resp: *bolt.Response, params: *const bolt.Params) void {
    if (!hub.live) return fail(resp, 503, "{\"error\":\"starting\"}");
    const name = params.get("name") orelse return fail(resp, 400, "{\"error\":\"name\"}");
    var grant: Grant = .{};
    if (!requireGrant(req, resp, name, &grant)) return;
    if (!grant.publish) return fail(resp, 403, "{\"error\":\"publish\"}");
    var track_buf: [name_max]u8 = undefined;
    const track = jsonString(req.body, "track", &track_buf) orelse return fail(resp, 400, "{\"error\":\"track\"}");
    relay_mod.validName(track) catch return fail(resp, 400, "{\"error\":\"track\"}");

    lock();
    defer unlock();
    const room = findRoom(name) orelse return fail(resp, 404, "{\"error\":\"room\"}");
    const person = findPerson(room, grant.identitySlice()) orelse return fail(resp, 409, "{\"error\":\"join\"}");
    const created = if (hub.relay.findOwned(person.session, track)) |_| false else |_| true;
    const idx = hub.relay.publishTrack(person.session, track) catch |err| switch (err) {
        error.Forbidden => return fail(resp, 403, "{\"error\":\"publish\"}"),
        error.Busy => return fail(resp, 409, "{\"error\":\"track\"}"),
        error.Full => return fail(resp, 503, "{\"error\":\"full\"}"),
        else => return fail(resp, 400, "{\"error\":\"track\"}"),
    };
    const alias = hub.relay.tracks[idx].alias;
    if (created) noteCatalog(room);
    sendJson(resp, "{{\"track\":\"{s}\",\"alias\":{d}}}", .{ track, alias });
}

fn subscribe(req: *const bolt.Request, resp: *bolt.Response, params: *const bolt.Params) void {
    if (!hub.live) return fail(resp, 503, "{\"error\":\"starting\"}");
    const name = params.get("name") orelse return fail(resp, 400, "{\"error\":\"name\"}");
    var grant: Grant = .{};
    if (!requireGrant(req, resp, name, &grant)) return;
    if (!grant.subscribe) return fail(resp, 403, "{\"error\":\"subscribe\"}");
    var pub_buf: [name_max]u8 = undefined;
    var track_buf: [name_max]u8 = undefined;
    const publisher = jsonString(req.body, "publisher", &pub_buf) orelse return fail(resp, 400, "{\"error\":\"publisher\"}");
    const track = jsonString(req.body, "track", &track_buf) orelse return fail(resp, 400, "{\"error\":\"track\"}");

    lock();
    defer unlock();
    const room = findRoom(name) orelse return fail(resp, 404, "{\"error\":\"room\"}");
    const person = findPerson(room, grant.identitySlice()) orelse return fail(resp, 409, "{\"error\":\"join\"}");
    _ = hub.relay.subscribe(person.session, publisher, track) catch |err| switch (err) {
        error.NotFound => return fail(resp, 404, "{\"error\":\"track\"}"),
        error.Forbidden => return fail(resp, 403, "{\"error\":\"subscribe\"}"),
        error.Full => return fail(resp, 503, "{\"error\":\"full\"}"),
        else => return fail(resp, 400, "{\"error\":\"track\"}"),
    };
    sendJson(resp, "{{\"publisher\":\"{s}\",\"track\":\"{s}\"}}", .{ publisher, track });
}

threadlocal var object_buf: [relay_mod.slot_size]u8 = undefined;
threadlocal var group_hdr: [32]u8 = undefined;
threadlocal var object_hdr: [32]u8 = undefined;
threadlocal var track_hdr: [name_max]u8 = undefined;

fn postObject(req: *const bolt.Request, resp: *bolt.Response, params: *const bolt.Params) void {
    if (!hub.live) return fail(resp, 503, "{\"error\":\"starting\"}");
    const name = params.get("name") orelse return fail(resp, 400, "{\"error\":\"name\"}");
    var grant: Grant = .{};
    if (!requireGrant(req, resp, name, &grant)) return;
    if (!grant.publish) return fail(resp, 403, "{\"error\":\"publish\"}");
    const track = queryParam(req.target, "track") orelse return fail(resp, 400, "{\"error\":\"track\"}");
    const group = queryUint(req.target, "group") orelse 0;
    const object_id = queryUint(req.target, "object") orelse 0;
    if (req.body.len == 0 or req.body.len > relay_mod.max_payload) return fail(resp, 400, "{\"error\":\"payload\"}");

    lock();
    defer unlock();
    const room = findRoom(name) orelse return fail(resp, 404, "{\"error\":\"room\"}");
    const person = findPerson(room, grant.identitySlice()) orelse return fail(resp, 409, "{\"error\":\"join\"}");
    const idx = hub.relay.findOwned(person.session, track) catch return fail(resp, 404, "{\"error\":\"track\"}");
    hub.relay.writePayload(person.session, idx, group, object_id, req.body) catch {
        return fail(resp, 400, "{\"error\":\"payload\"}");
    };
    sendJson(resp, "{{\"track\":\"{s}\",\"group\":{d},\"object\":{d},\"bytes\":{d}}}", .{
        track,
        group,
        object_id,
        req.body.len,
    });
}

fn poll(req: *const bolt.Request, resp: *bolt.Response, params: *const bolt.Params) void {
    if (!hub.live) return fail(resp, 503, "{\"error\":\"starting\"}");
    const name = params.get("name") orelse return fail(resp, 400, "{\"error\":\"name\"}");
    var grant: Grant = .{};
    if (!requireGrant(req, resp, name, &grant)) return;

    lock();
    defer unlock();
    const room = findRoom(name) orelse return fail(resp, 404, "{\"error\":\"room\"}");
    const person = findPerson(room, grant.identitySlice()) orelse return fail(resp, 409, "{\"error\":\"join\"}");
    const got = hub.relay.poll(person.session, &object_buf) catch return fail(resp, 500, "{\"error\":\"poll\"}");
    const polled = got orelse {
        resp.status = 204;
        resp.body = "";
        return;
    };
    const gn = std.fmt.bufPrint(&group_hdr, "{d}", .{polled.group}) catch return fail(resp, 500, "{\"error\":\"poll\"}");
    const on = std.fmt.bufPrint(&object_hdr, "{d}", .{polled.object_id}) catch return fail(resp, 500, "{\"error\":\"poll\"}");
    if (polled.name.len > track_hdr.len) return fail(resp, 500, "{\"error\":\"poll\"}");
    @memcpy(track_hdr[0..polled.name.len], polled.name);
    resp.setHeader("content-type", "application/moqt") catch {};
    resp.setHeader("x-moq-track", track_hdr[0..polled.name.len]) catch {};
    resp.setHeader("x-moq-group", gn) catch {};
    resp.setHeader("x-moq-object", on) catch {};
    resp.body = polled.wire;
}

const Web = bolt.App(&.{cors}, &.{
    bolt.Route.get("/v1", index),
    bolt.Route.get("/v1/health", health),
    bolt.Route.post("/v1/rooms", createRoom),
    bolt.Route.get("/v1/rooms/:name", getRoom),
    bolt.Route.delete("/v1/rooms/:name", deleteRoom),
    bolt.Route.post("/v1/token", createToken),
    bolt.Route.post("/v1/rooms/:name/join", join),
    bolt.Route.post("/v1/rooms/:name/tracks", addTrack),
    bolt.Route.post("/v1/rooms/:name/subscribe", subscribe),
    bolt.Route.post("/v1/rooms/:name/objects", postObject),
    bolt.Route.get("/v1/rooms/:name/poll", poll),
    bolt.Route.post("/v1/rooms/:name/leave", leave),
    bolt.Route.delete("/v1/rooms/:name/tracks/:track", removeTrack),
});

fn issue(dst: []u8, room_name: []const u8, identity: []const u8, allow_publish: bool, allow_subscribe: bool, ttl: i64) ![]const u8 {
    var payload: [128]u8 = undefined;
    var n: usize = 0;
    payload[n] = @intCast(room_name.len);
    n += 1;
    @memcpy(payload[n..][0..room_name.len], room_name);
    n += room_name.len;
    payload[n] = @intCast(identity.len);
    n += 1;
    @memcpy(payload[n..][0..identity.len], identity);
    n += identity.len;
    payload[n] = @as(u8, if (allow_publish) 1 else 0) | @as(u8, if (allow_subscribe) 2 else 0);
    n += 1;
    writeU64(payload[n..][0..8], @bitCast(unixNow() + ttl));
    n += 8;

    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, payload[0..n], &hub.mac_key);
    const b64 = std.base64.url_safe_no_pad;
    const pn = b64.Encoder.calcSize(n);
    const mn = b64.Encoder.calcSize(mac.len);
    if (dst.len < 5 + pn + 1 + mn) return error.NoSpace;
    @memcpy(dst[0..5], "zsk1.");
    _ = b64.Encoder.encode(dst[5..][0..pn], payload[0..n]);
    dst[5 + pn] = '.';
    _ = b64.Encoder.encode(dst[5 + pn + 1 ..][0..mn], &mac);
    return dst[0 .. 5 + pn + 1 + mn];
}

fn openToken(token: []const u8) !Grant {
    if (token.len < 8 or !std.mem.startsWith(u8, token, "zsk1.")) return error.Unauthorized;
    const rest = token[5..];
    const dot = std.mem.findScalar(u8, rest, '.') orelse return error.Unauthorized;
    const b64 = std.base64.url_safe_no_pad;
    var payload: [128]u8 = undefined;
    const pn = b64.Decoder.calcSizeForSlice(rest[0..dot]) catch return error.Unauthorized;
    if (pn > payload.len or pn < 11) return error.Unauthorized;
    b64.Decoder.decode(payload[0..pn], rest[0..dot]) catch return error.Unauthorized;
    var mac_buf: [32]u8 = undefined;
    const mn = b64.Decoder.calcSizeForSlice(rest[dot + 1 ..]) catch return error.Unauthorized;
    if (mn != mac_buf.len) return error.Unauthorized;
    b64.Decoder.decode(&mac_buf, rest[dot + 1 ..]) catch return error.Unauthorized;

    var expect: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&expect, payload[0..pn], &hub.mac_key);
    var diff: u8 = 0;
    for (expect, mac_buf) |a, b| diff |= a ^ b;
    if (diff != 0) return error.Unauthorized;

    var pos: usize = 0;
    const room_len = payload[pos];
    pos += 1;
    if (room_len == 0 or pos + room_len > pn) return error.Unauthorized;
    const room_name = payload[pos..][0..room_len];
    pos += room_len;
    if (pos >= pn) return error.Unauthorized;
    const id_len = payload[pos];
    pos += 1;
    if (id_len == 0 or pos + id_len + 1 + 8 != pn) return error.Unauthorized;
    const identity = payload[pos..][0..id_len];
    pos += id_len;
    const flags = payload[pos];
    pos += 1;
    const exp: i64 = @bitCast(readU64(payload[pos..][0..8]));
    if (unixNow() >= exp) return error.Unauthorized;
    relay_mod.validName(room_name) catch return error.Unauthorized;
    relay_mod.validName(identity) catch return error.Unauthorized;

    var grant: Grant = .{
        .publish = flags & 1 != 0,
        .subscribe = flags & 2 != 0,
        .exp = exp,
        .room_len = room_len,
        .identity_len = id_len,
    };
    @memcpy(grant.room[0..room_len], room_name);
    @memcpy(grant.identity[0..id_len], identity);
    return grant;
}

fn requireApi(req: *const bolt.Request, resp: *bolt.Response) bool {
    const presented = bearer(req) orelse {
        fail(resp, 401, "{\"error\":\"unauthorized\"}");
        return false;
    };
    if (!ctEql(presented, hub.api_key[0..hub.api_key_len])) {
        fail(resp, 401, "{\"error\":\"unauthorized\"}");
        return false;
    }
    return true;
}

fn requireGrant(req: *const bolt.Request, resp: *bolt.Response, room_name: []const u8, out: *Grant) bool {
    const presented = bearer(req) orelse {
        fail(resp, 401, "{\"error\":\"unauthorized\"}");
        return false;
    };
    const grant = openToken(presented) catch {
        fail(resp, 401, "{\"error\":\"unauthorized\"}");
        return false;
    };
    if (!std.mem.eql(u8, grant.roomSlice(), room_name)) {
        fail(resp, 403, "{\"error\":\"room\"}");
        return false;
    }
    out.* = grant;
    return true;
}

fn findRoom(name: []const u8) ?*Room {
    for (&hub.rooms) |*room| {
        if (room.used and std.mem.eql(u8, room.nameSlice(), name)) return room;
    }
    return null;
}

fn freeRoom() ?*Room {
    for (&hub.rooms) |*room| {
        if (!room.used) return room;
    }
    return null;
}

fn findPerson(room: *Room, identity: []const u8) ?*Person {
    for (&room.people) |*person| {
        if (person.used and std.mem.eql(u8, person.identitySlice(), identity)) return person;
    }
    return null;
}

fn personFor(room: *Room, identity: []const u8) ?*Person {
    if (findPerson(room, identity)) |person| return person;
    for (&room.people) |*person| {
        if (!person.used) return person;
    }
    return null;
}

fn userTrackCount(room_name: []const u8) u16 {
    var n: u16 = 0;
    for (hub.relay.tracks) |track| {
        if (!track.used) continue;
        if (!std.mem.eql(u8, track.room[0..track.room_len], room_name)) continue;
        if (std.mem.eql(u8, track.publisher[0..track.publisher_len], room_publisher)) continue;
        n += 1;
    }
    return n;
}

fn countPeople(room: *const Room) usize {
    var n: usize = 0;
    for (room.people) |person| if (person.used) {
        n += 1;
    };
    return n;
}

fn writeMembers(room: *const Room, dst: []u8) ?[]u8 {
    var n: usize = 0;
    if (!put(dst, &n, "{\"name\":\"")) return null;
    if (!put(dst, &n, room.nameSlice())) return null;
    if (!put(dst, &n, "\",\"participants\":")) return null;
    var num: [16]u8 = undefined;
    const people = std.fmt.bufPrint(&num, "{d}", .{countPeople(room)}) catch return null;
    if (!put(dst, &n, people)) return null;
    if (!put(dst, &n, ",\"tracks\":")) return null;
    const tracks = std.fmt.bufPrint(&num, "{d}", .{userTrackCount(room.nameSlice())}) catch return null;
    if (!put(dst, &n, tracks)) return null;
    if (!put(dst, &n, ",\"members\":[")) return null;
    var first_person = true;
    for (room.people) |person| {
        if (!person.used) continue;
        if (!first_person and !put(dst, &n, ",")) return null;
        first_person = false;
        if (!put(dst, &n, "{\"id\":\"")) return null;
        if (!put(dst, &n, person.identitySlice())) return null;
        if (!put(dst, &n, "\",\"tracks\":[")) return null;
        var first_track = true;
        for (hub.relay.tracks) |track| {
            if (!track.used) continue;
            if (!std.mem.eql(u8, track.room[0..track.room_len], room.nameSlice())) continue;
            if (!std.mem.eql(u8, track.publisher[0..track.publisher_len], person.identitySlice())) continue;
            if (!first_track and !put(dst, &n, ",")) return null;
            first_track = false;
            if (!put(dst, &n, "\"")) return null;
            if (!put(dst, &n, track.name[0..track.name_len])) return null;
            if (!put(dst, &n, "\"")) return null;
        }
        if (!put(dst, &n, "]}")) return null;
    }
    if (!put(dst, &n, "]}")) return null;
    return dst[0..n];
}

fn put(dst: []u8, used: *usize, text: []const u8) bool {
    if (used.* + text.len > dst.len) return false;
    @memcpy(dst[used.*..][0..text.len], text);
    used.* += text.len;
    return true;
}

fn clearRoom(room: *Room) void {
    for (&room.people) |*person| {
        if (!person.used) continue;
        const session = person.session;
        hub.relay.closeSession(session);
        bind.forget(session);
    }
    if (room.catalog_on) {
        hub.relay.closeSession(room.catalog_session);
        bind.forget(room.catalog_session);
    }
    room.* = .{};
}

fn bearer(req: *const bolt.Request) ?[]const u8 {
    const header = req.header("authorization") orelse return null;
    const prefix = "Bearer ";
    if (!std.mem.startsWith(u8, header, prefix)) return null;
    const token = header[prefix.len..];
    if (token.len == 0) return null;
    return token;
}

fn fail(resp: *bolt.Response, status: u16, body: []const u8) void {
    resp.status = status;
    resp.setHeader("content-type", "application/json") catch {};
    resp.body = body;
}

fn sendJson(resp: *bolt.Response, comptime fmt: []const u8, args: anytype) void {
    const out = std.fmt.bufPrint(resp.scratch, fmt, args) catch {
        resp.status = 500;
        resp.body = "{\"error\":\"response\"}";
        return;
    };
    resp.setHeader("content-type", "application/json") catch {
        resp.status = 500;
        return;
    };
    resp.body = out;
}

fn ctEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| diff |= x ^ y;
    return diff == 0;
}

fn unixNow() i64 {
    var ts: std.posix.timespec = undefined;
    switch (std.posix.errno(std.posix.system.clock_gettime(.REALTIME, &ts))) {
        .SUCCESS => return @intCast(ts.sec),
        else => return 0,
    }
}

fn writeU64(dst: *[8]u8, value: u64) void {
    var x = value;
    var i: usize = 8;
    while (i > 0) {
        i -= 1;
        dst[i] = @truncate(x);
        x >>= 8;
    }
}

fn readU64(src: *const [8]u8) u64 {
    var value: u64 = 0;
    for (src) |b| value = (value << 8) | b;
    return value;
}

fn findKey(body: []const u8, key: []const u8) ?usize {
    var i: usize = 0;
    while (i + key.len + 3 <= body.len) : (i += 1) {
        if (body[i] != '"') continue;
        if (!std.mem.startsWith(u8, body[i + 1 ..], key)) continue;
        var j = i + 1 + key.len;
        if (j >= body.len or body[j] != '"') continue;
        j += 1;
        while (j < body.len and std.ascii.isWhitespace(body[j])) j += 1;
        if (j >= body.len or body[j] != ':') continue;
        j += 1;
        while (j < body.len and std.ascii.isWhitespace(body[j])) j += 1;
        if (j >= body.len) return null;
        return j;
    }
    return null;
}

fn jsonString(body: []const u8, key: []const u8, dst: []u8) ?[]u8 {
    var j = findKey(body, key) orelse return null;
    if (body[j] != '"') return null;
    j += 1;
    const from = j;
    while (j < body.len and body[j] != '"') : (j += 1) {
        if (body[j] == '\\') return null;
    }
    if (j >= body.len) return null;
    const n = j - from;
    if (n > dst.len) return null;
    @memcpy(dst[0..n], body[from..j]);
    return dst[0..n];
}

fn jsonBool(body: []const u8, key: []const u8) ?bool {
    const j = findKey(body, key) orelse return null;
    if (std.mem.startsWith(u8, body[j..], "true")) return true;
    if (std.mem.startsWith(u8, body[j..], "false")) return false;
    return null;
}

fn jsonUint(body: []const u8, key: []const u8) !?u64 {
    const j = findKey(body, key) orelse return null;
    if (j >= body.len or body[j] < '0' or body[j] > '9') return error.BadJson;
    var v: u64 = 0;
    var k = j;
    while (k < body.len and body[k] >= '0' and body[k] <= '9') : (k += 1) {
        v = std.math.mul(u64, v, 10) catch return error.BadJson;
        v = std.math.add(u64, v, body[k] - '0') catch return error.BadJson;
    }
    return v;
}

fn queryParam(target: []const u8, key: []const u8) ?[]const u8 {
    const q = std.mem.findScalar(u8, target, '?') orelse return null;
    var rest = target[q + 1 ..];
    while (rest.len > 0) {
        const amp = std.mem.findScalar(u8, rest, '&') orelse rest.len;
        const pair = rest[0..amp];
        rest = if (amp == rest.len) "" else rest[amp + 1 ..];
        const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..eq], key)) return pair[eq + 1 ..];
    }
    return null;
}

fn queryUint(target: []const u8, key: []const u8) ?u64 {
    const raw = queryParam(target, key) orelse return null;
    if (raw.len == 0) return null;
    var v: u64 = 0;
    for (raw) |c| {
        if (c < '0' or c > '9') return null;
        v = std.math.mul(u64, v, 10) catch return null;
        v = std.math.add(u64, v, c - '0') catch return null;
    }
    return v;
}

fn call(scratch: []u8, method: bolt.Method, target: []const u8, headers: []const bolt.Header, body: []const u8) bolt.Response {
    var resp: bolt.Response = .{ .scratch = scratch };
    const req: bolt.Request = .{
        .method = method,
        .target = target,
        .version = .http_1_1,
        .headers = headers,
        .body = body,
        .keep_alive = true,
    };
    Web.handler(&req, &resp);
    return resp;
}

test "room api fans a subgroup object out to a subscriber" {
    const gpa = std.testing.allocator;
    try boot(gpa, "dev", "127.0.0.1", 8080);
    defer shutdown();

    var scratch: [512]u8 = undefined;
    const api = [_]bolt.Header{.{ .name = "authorization", .value = "Bearer dev" }};
    const denied = call(&scratch, .POST, "/v1/rooms", &.{.{ .name = "authorization", .value = "Bearer nope" }}, "{\"name\":\"demo\"}");
    try std.testing.expectEqual(@as(u16, 401), denied.status);

    const created = call(&scratch, .POST, "/v1/rooms", &api, "{\"name\":\"demo\"}");
    try std.testing.expectEqual(@as(u16, 200), created.status);
    try std.testing.expect(std.mem.indexOf(u8, created.body, "moqt://127.0.0.1:8080/demo") != null);

    const minted = call(&scratch, .POST, "/v1/token", &api, "{\"room\":\"demo\",\"identity\":\"alice\",\"publish\":true,\"subscribe\":true}");
    try std.testing.expectEqual(@as(u16, 200), minted.status);
    var alice_tok: [256]u8 = undefined;
    const alice = jsonString(minted.body, "token", &alice_tok).?;
    var alice_auth_buf: [300]u8 = undefined;
    const alice_auth = std.fmt.bufPrint(&alice_auth_buf, "Bearer {s}", .{alice}) catch unreachable;

    const bob_minted = call(&scratch, .POST, "/v1/token", &api, "{\"room\":\"demo\",\"identity\":\"bob\",\"publish\":false,\"subscribe\":true}");
    var bob_tok: [256]u8 = undefined;
    const bob = jsonString(bob_minted.body, "token", &bob_tok).?;
    var bob_auth_buf: [300]u8 = undefined;
    const bob_auth = std.fmt.bufPrint(&bob_auth_buf, "Bearer {s}", .{bob}) catch unreachable;

    var expired_buf: [256]u8 = undefined;
    const expired = try issue(&expired_buf, "demo", "eve", true, true, 0);
    try std.testing.expectError(error.Unauthorized, openToken(expired));

    const alice_h = [_]bolt.Header{.{ .name = "authorization", .value = alice_auth }};
    const joined = call(&scratch, .POST, "/v1/rooms/demo/join", &alice_h, "");
    try std.testing.expectEqual(@as(u16, 200), joined.status);

    const tracked = call(&scratch, .POST, "/v1/rooms/demo/tracks", &alice_h, "{\"track\":\"camera\"}");
    try std.testing.expectEqual(@as(u16, 200), tracked.status);

    const posted = call(&scratch, .POST, "/v1/rooms/demo/objects?track=camera&group=2&object=0", &alice_h, "idr");
    try std.testing.expectEqual(@as(u16, 200), posted.status);

    const bob_h = [_]bolt.Header{.{ .name = "authorization", .value = bob_auth }};
    const bob_joined = call(&scratch, .POST, "/v1/rooms/demo/join", &bob_h, "");
    try std.testing.expectEqual(@as(u16, 200), bob_joined.status);
    const sub = call(&scratch, .POST, "/v1/rooms/demo/subscribe", &bob_h, "{\"publisher\":\"alice\",\"track\":\"camera\"}");
    try std.testing.expectEqual(@as(u16, 200), sub.status);

    const got = call(&scratch, .GET, "/v1/rooms/demo/poll", &bob_h, "");
    try std.testing.expectEqual(@as(u16, 200), got.status);
    const decoded = try @import("moq/object.zig").readSubgroup(got.body);
    try std.testing.expectEqualStrings("idr", decoded.payload);
    try std.testing.expectEqual(@as(u64, 2), decoded.group);

    const empty = call(&scratch, .GET, "/v1/rooms/demo/poll", &bob_h, "");
    try std.testing.expectEqual(@as(u16, 204), empty.status);

    const refused = call(&scratch, .POST, "/v1/rooms/demo/objects?track=camera", &bob_h, "nope");
    try std.testing.expectEqual(@as(u16, 403), refused.status);

    const listed = call(&scratch, .GET, "/v1/rooms/demo", &api, "");
    try std.testing.expectEqual(@as(u16, 200), listed.status);
    try std.testing.expect(std.mem.indexOf(u8, listed.body, "\"participants\":2") != null);

    const removed = call(&scratch, .DELETE, "/v1/rooms/demo", &api, "");
    try std.testing.expectEqual(@as(u16, 200), removed.status);
    const missing = call(&scratch, .GET, "/v1/rooms/demo", &api, "");
    try std.testing.expectEqual(@as(u16, 404), missing.status);
}

test "moqt-23 payload joins and fans a subgroup object over quic frames" {
    const gpa = std.testing.allocator;
    try boot(gpa, "dev", "127.0.0.1", 8080);
    defer shutdown();
    bind.install(quicHooks());

    var scratch: [512]u8 = undefined;
    const api = [_]bolt.Header{.{ .name = "authorization", .value = "Bearer dev" }};
    _ = call(&scratch, .POST, "/v1/rooms", &api, "{\"name\":\"demo\"}");
    const alice_http = call(&scratch, .POST, "/v1/token", &api, "{\"room\":\"demo\",\"identity\":\"alice\"}");
    var alice_tok: [256]u8 = undefined;
    const alice = jsonString(alice_http.body, "token", &alice_tok).?;
    const bob_http = call(&scratch, .POST, "/v1/token", &api, "{\"room\":\"demo\",\"identity\":\"bob\",\"publish\":false}");
    var bob_tok: [256]u8 = undefined;
    const bob = jsonString(bob_http.body, "token", &bob_tok).?;

    const alice_conn = try bolt.quic.create(gpa);
    defer bolt.quic.destroy(gpa, alice_conn);
    alice_conn.used = true;
    alice_conn.local_cid = .{ 1, 0, 0, 0, 0, 0, 0, 1 };
    const bob_conn = try bolt.quic.create(gpa);
    defer bolt.quic.destroy(gpa, bob_conn);
    bob_conn.used = true;
    bob_conn.local_cid = .{ 2, 0, 0, 0, 0, 0, 0, 2 };

    const moq_message = @import("moq/message.zig");
    const moq_object = @import("moq/object.zig");
    const fields = [_][]const u8{ "demo", "alice" };

    var alice_path: [320]u8 = undefined;
    const alice_path_s = std.fmt.bufPrint(&alice_path, "/demo?t={s}", .{alice}) catch unreachable;
    var body: [400]u8 = undefined;
    const setup_n = try moq_message.writeSetup(&body, .{ .authority = "127.0.0.1", .path = alice_path_s });
    var packet: [512]u8 = undefined;
    var out: [1024]u8 = undefined;
    const setup_pkt = try bolt.quic.writeStream(&packet, 2, 0, body[0..setup_n], false);
    try std.testing.expect(bind.onPacket(alice_conn, packet[0..setup_pkt], &out) > 0);

    var bob_path: [320]u8 = undefined;
    const bob_path_s = std.fmt.bufPrint(&bob_path, "/demo?t={s}", .{bob}) catch unreachable;
    const bob_setup_n = try moq_message.writeSetup(&body, .{ .authority = "127.0.0.1", .path = bob_path_s });
    const bob_setup_pkt = try bolt.quic.writeStream(&packet, 2, 0, body[0..bob_setup_n], false);
    try std.testing.expect(bind.onPacket(bob_conn, packet[0..bob_setup_pkt], &out) > 0);

    const pub_n = try moq_message.writePublish(&body, 1, &fields, "camera", 1);
    const pub_pkt = try bolt.quic.writeStream(&packet, 0, 0, body[0..pub_n], false);
    try std.testing.expect(bind.onPacket(alice_conn, packet[0..pub_pkt], &out) > 0);

    const camera_alias = trackAlias("camera").?;
    var encoded: [64]u8 = undefined;
    const enc_n = try moq_object.writeSubgroup(&encoded, camera_alias, 4, 0, "idr");
    const obj_pkt = try bolt.quic.writeStream(&packet, 6, 0, encoded[0..enc_n], true);
    _ = bind.onPacket(alice_conn, packet[0..obj_pkt], &out);

    const sub_n = try moq_message.writeSubscribe(&body, 1, &fields, "camera", null);
    const sub_pkt = try bolt.quic.writeStream(&packet, 0, 0, body[0..sub_n], false);
    const sub_reply = bind.onPacket(bob_conn, packet[0..sub_pkt], &out);
    const Catch = struct {
        var payload: []const u8 = "";
        fn see(_: *anyopaque, slice: bolt.quic.StreamSlice) void {
            if (slice.data.len > 4) payload = slice.data;
        }
    };
    bolt.quic.readStreams(out[0..sub_reply], undefined, Catch.see);
    const caught = try moq_object.readSubgroup(Catch.payload);
    try std.testing.expectEqualStrings("idr", caught.payload);

    const enc2 = try moq_object.writeSubgroup(&encoded, camera_alias, 4, 1, "next");
    const obj2 = try bolt.quic.writeStream(&packet, 6, enc_n, encoded[0..enc2], true);
    _ = bind.onPacket(alice_conn, packet[0..obj2], &out);
    try std.testing.expect(bob_conn.send_len > 0);
    Catch.payload = "";
    bolt.quic.readStreams(bob_conn.send_buf[0..bob_conn.send_len], undefined, Catch.see);
    const forwarded = try moq_object.readSubgroup(Catch.payload);
    try std.testing.expectEqualStrings("next", forwarded.payload);
}

fn trackAlias(name: []const u8) ?u64 {
    for (hub.relay.tracks) |track| {
        if (!track.used) continue;
        if (std.mem.eql(u8, track.name[0..track.name_len], name)) return track.alias;
    }
    return null;
}

fn collectObject(frames: []const u8, dst: []u8) usize {
    const Box = struct {
        var buf: []u8 = &.{};
        var len: usize = 0;
        fn see(_: *anyopaque, slice: bolt.quic.StreamSlice) void {
            if (slice.id % 4 != 3) return;
            if (len + slice.data.len > buf.len) return;
            @memcpy(buf[len..][0..slice.data.len], slice.data);
            len += slice.data.len;
        }
    };
    Box.buf = dst;
    Box.len = 0;
    bolt.quic.readStreams(frames, undefined, Box.see);
    return Box.len;
}

fn collectWire(frames: []const u8, dst: []u8) usize {
    const Box = struct {
        var buf: []u8 = &.{};
        var len: usize = 0;
        fn see(_: *anyopaque, slice: bolt.quic.StreamSlice) void {
            if (len + slice.data.len > buf.len) return;
            @memcpy(buf[len..][0..slice.data.len], slice.data);
            len += slice.data.len;
        }
    };
    Box.buf = dst;
    Box.len = 0;
    bolt.quic.readStreams(frames, undefined, Box.see);
    return Box.len;
}

test "alias routes each track and a large object is sent in chunks" {
    const gpa = std.testing.allocator;
    try boot(gpa, "dev", "127.0.0.1", 8080);
    defer shutdown();
    bind.install(quicHooks());

    var scratch: [512]u8 = undefined;
    const api = [_]bolt.Header{.{ .name = "authorization", .value = "Bearer dev" }};
    _ = call(&scratch, .POST, "/v1/rooms", &api, "{\"name\":\"demo\"}");
    const alice_http = call(&scratch, .POST, "/v1/token", &api, "{\"room\":\"demo\",\"identity\":\"alice\"}");
    var alice_tok: [256]u8 = undefined;
    const alice = jsonString(alice_http.body, "token", &alice_tok).?;
    const bob_http = call(&scratch, .POST, "/v1/token", &api, "{\"room\":\"demo\",\"identity\":\"bob\",\"publish\":false}");
    var bob_tok: [256]u8 = undefined;
    const bob = jsonString(bob_http.body, "token", &bob_tok).?;

    const alice_conn = try bolt.quic.create(gpa);
    defer bolt.quic.destroy(gpa, alice_conn);
    alice_conn.used = true;
    alice_conn.local_cid = .{ 3, 0, 0, 0, 0, 0, 0, 3 };
    const bob_conn = try bolt.quic.create(gpa);
    defer bolt.quic.destroy(gpa, bob_conn);
    bob_conn.used = true;
    bob_conn.local_cid = .{ 4, 0, 0, 0, 0, 0, 0, 4 };

    const moq_message = @import("moq/message.zig");
    const moq_object = @import("moq/object.zig");
    var body: [512]u8 = undefined;
    var packet: [256]u8 = undefined;
    var out: [256]u8 = undefined;

    var path: [320]u8 = undefined;
    const alice_path = std.fmt.bufPrint(&path, "/demo?t={s}", .{alice}) catch unreachable;
    const setup_n = try moq_message.writeSetup(&body, .{ .authority = "127.0.0.1", .path = alice_path });
    const setup_pkt = try bolt.quic.writeStream(&packet, 2, 0, body[0..setup_n], false);
    _ = bind.onPacket(alice_conn, packet[0..setup_pkt], &out);
    var bob_path_buf: [320]u8 = undefined;
    const bob_path = std.fmt.bufPrint(&bob_path_buf, "/demo?t={s}", .{bob}) catch unreachable;
    const bob_setup_n = try moq_message.writeSetup(&body, .{ .authority = "127.0.0.1", .path = bob_path });
    const bob_setup_pkt = try bolt.quic.writeStream(&packet, 2, 0, body[0..bob_setup_n], false);
    _ = bind.onPacket(bob_conn, packet[0..bob_setup_pkt], &out);

    const camera_n = try moq_message.writePublish(&body, 1, &.{ "demo", "alice" }, "camera", 1);
    const camera_pkt = try bolt.quic.writeStream(&packet, 0, 0, body[0..camera_n], false);
    _ = bind.onPacket(alice_conn, packet[0..camera_pkt], &out);
    const mic_n = try moq_message.writePublish(&body, 2, &.{ "demo", "alice" }, "mic", 2);
    const mic_pkt = try bolt.quic.writeStream(&packet, 4, 0, body[0..mic_n], false);
    _ = bind.onPacket(alice_conn, packet[0..mic_pkt], &out);
    const camera_alias = trackAlias("camera").?;
    const mic_alias = trackAlias("mic").?;
    try std.testing.expect(camera_alias != mic_alias);

    const sub_n = try moq_message.writeSubscribe(&body, 1, &.{ "demo", "alice" }, "mic", null);
    const sub_pkt = try bolt.quic.writeStream(&packet, 0, 0, body[0..sub_n], false);
    _ = bind.onPacket(bob_conn, packet[0..sub_pkt], &out);

    var encoded: [64]u8 = undefined;
    const cam_n = try moq_object.writeSubgroup(&encoded, camera_alias, 1, 0, "pic");
    const cam_pkt = try bolt.quic.writeStream(&packet, 6, 0, encoded[0..cam_n], true);
    bob_conn.send_len = 0;
    _ = bind.onPacket(alice_conn, packet[0..cam_pkt], &out);
    try std.testing.expectEqual(@as(u16, 0), bob_conn.send_len);

    const mic_obj = try moq_object.writeSubgroup(&encoded, mic_alias, 1, 0, "beep");
    const mic_obj_pkt = try bolt.quic.writeStream(&packet, 10, 0, encoded[0..mic_obj], true);
    _ = bind.onPacket(alice_conn, packet[0..mic_obj_pkt], &out);
    var got_buf: [128]u8 = undefined;
    const got_n = collectWire(bob_conn.send_buf[0..bob_conn.send_len], &got_buf);
    const beep = try moq_object.readSubgroup(got_buf[0..got_n]);
    try std.testing.expectEqualStrings("beep", beep.payload);

    var dgram_body: [32]u8 = undefined;
    const dgram_n = try moq_object.writeDatagram(&dgram_body, mic_alias, 2, 0, "pcm");
    var dgram_pkt: [64]u8 = undefined;
    dgram_pkt[0] = 0x31;
    const len_n = try bolt.quic.writeVarint(dgram_pkt[1..], dgram_n);
    @memcpy(dgram_pkt[1 + len_n ..][0..dgram_n], dgram_body[0..dgram_n]);
    bob_conn.send_len = 0;
    _ = bind.onPacket(alice_conn, dgram_pkt[0 .. 1 + len_n + dgram_n], &out);
    const pcm_n = collectWire(bob_conn.send_buf[0..bob_conn.send_len], &got_buf);
    const pcm = try moq_object.readSubgroup(got_buf[0..pcm_n]);
    try std.testing.expectEqualStrings("pcm", pcm.payload);

    var big: [2000]u8 = undefined;
    @memset(&big, 'x');
    var big_wire: [2064]u8 = undefined;
    const big_n = try moq_object.writeSubgroup(&big_wire, mic_alias, 3, 0, &big);
    var big_pkt: [2200]u8 = undefined;
    const big_pkt_n = try bolt.quic.writeStream(&big_pkt, 14, 0, big_wire[0..big_n], true);
    bob_conn.send_len = 0;
    _ = bind.onPacket(alice_conn, big_pkt[0..big_pkt_n], &out);
    var part_a: [1200]u8 = undefined;
    const a_n = collectWire(bob_conn.send_buf[0..bob_conn.send_len], &part_a);
    try std.testing.expect(a_n > 0);
    try std.testing.expect(a_n < big_n);
    bob_conn.send_len = 0;
    _ = bind.onPacket(bob_conn, &.{0x01}, &out);
    var part_b: [1200]u8 = undefined;
    const b_n = collectWire(bob_conn.send_buf[0..bob_conn.send_len], &part_b);
    var joined: [2200]u8 = undefined;
    @memcpy(joined[0..a_n], part_a[0..a_n]);
    @memcpy(joined[a_n..][0..b_n], part_b[0..b_n]);
    const wide = try moq_object.readSubgroup(joined[0 .. a_n + b_n]);
    try std.testing.expectEqual(@as(usize, 2000), wide.payload.len);
    try std.testing.expect(std.mem.allEqual(u8, wide.payload, 'x'));
}

test "leave and publish done remove the participant and the track" {
    const gpa = std.testing.allocator;
    try boot(gpa, "dev", "127.0.0.1", 8080);
    defer shutdown();
    bind.install(quicHooks());

    var scratch: [512]u8 = undefined;
    const api = [_]bolt.Header{.{ .name = "authorization", .value = "Bearer dev" }};
    _ = call(&scratch, .POST, "/v1/rooms", &api, "{\"name\":\"demo\"}");
    const minted = call(&scratch, .POST, "/v1/token", &api, "{\"room\":\"demo\",\"identity\":\"alice\"}");
    var tok: [256]u8 = undefined;
    const token = jsonString(minted.body, "token", &tok).?;
    var auth_buf: [300]u8 = undefined;
    const auth = std.fmt.bufPrint(&auth_buf, "Bearer {s}", .{token}) catch unreachable;
    const alice_h = [_]bolt.Header{.{ .name = "authorization", .value = auth }};

    const joined = call(&scratch, .POST, "/v1/rooms/demo/join", &alice_h, "");
    try std.testing.expectEqual(@as(u16, 200), joined.status);
    const published = call(&scratch, .POST, "/v1/rooms/demo/tracks", &alice_h, "{\"track\":\"camera\"}");
    try std.testing.expectEqual(@as(u16, 200), published.status);
    const listed = call(&scratch, .GET, "/v1/rooms/demo", &api, "");
    try std.testing.expect(std.mem.indexOf(u8, listed.body, "\"id\":\"alice\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, listed.body, "\"camera\"") != null);

    const removed = call(&scratch, .DELETE, "/v1/rooms/demo/tracks/camera", &alice_h, "");
    try std.testing.expectEqual(@as(u16, 200), removed.status);
    const after = call(&scratch, .GET, "/v1/rooms/demo", &api, "");
    try std.testing.expect(std.mem.indexOf(u8, after.body, "\"camera\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, after.body, "\"tracks\":[]") != null);

    const left = call(&scratch, .POST, "/v1/rooms/demo/leave", &alice_h, "");
    try std.testing.expectEqual(@as(u16, 200), left.status);
    const empty = call(&scratch, .GET, "/v1/rooms/demo", &api, "");
    try std.testing.expect(std.mem.indexOf(u8, empty.body, "\"participants\":0") != null);

    const bob_http = call(&scratch, .POST, "/v1/token", &api, "{\"room\":\"demo\",\"identity\":\"bob\",\"publish\":false}");
    var bob_tok: [256]u8 = undefined;
    const bob = jsonString(bob_http.body, "token", &bob_tok).?;
    const alice_conn = try bolt.quic.create(gpa);
    defer bolt.quic.destroy(gpa, alice_conn);
    alice_conn.used = true;
    alice_conn.local_cid = .{ 9, 0, 0, 0, 0, 0, 0, 9 };
    const bob_conn = try bolt.quic.create(gpa);
    defer bolt.quic.destroy(gpa, bob_conn);
    bob_conn.used = true;
    bob_conn.local_cid = .{ 8, 0, 0, 0, 0, 0, 0, 8 };

    const moq_message = @import("moq/message.zig");
    const moq_object = @import("moq/object.zig");
    var body: [400]u8 = undefined;
    var packet: [512]u8 = undefined;
    var out: [256]u8 = undefined;
    var path: [320]u8 = undefined;
    const alice_path = std.fmt.bufPrint(&path, "/demo?t={s}", .{token}) catch unreachable;
    const setup_n = try moq_message.writeSetup(&body, .{ .authority = "127.0.0.1", .path = alice_path });
    const setup_pkt = try bolt.quic.writeStream(&packet, 2, 0, body[0..setup_n], false);
    _ = bind.onPacket(alice_conn, packet[0..setup_pkt], &out);

    const pub_n = try moq_message.writePublish(&body, 1, &.{ "demo", "alice" }, "camera", 1);
    const pub_pkt = try bolt.quic.writeStream(&packet, 0, 0, body[0..pub_n], false);
    _ = bind.onPacket(alice_conn, packet[0..pub_pkt], &out);
    const alias = trackAlias("camera").?;

    var bob_path_buf: [320]u8 = undefined;
    const bob_path = std.fmt.bufPrint(&bob_path_buf, "/demo?t={s}", .{bob}) catch unreachable;
    const bob_setup_n = try moq_message.writeSetup(&body, .{ .authority = "127.0.0.1", .path = bob_path });
    const bob_setup_pkt = try bolt.quic.writeStream(&packet, 2, 0, body[0..bob_setup_n], false);
    _ = bind.onPacket(bob_conn, packet[0..bob_setup_pkt], &out);
    const sub_n = try moq_message.writeSubscribe(&body, 1, &.{ "demo", "alice" }, "camera", null);
    const sub_pkt = try bolt.quic.writeStream(&packet, 0, 0, body[0..sub_n], false);
    _ = bind.onPacket(bob_conn, packet[0..sub_pkt], &out);

    const done_n = try moq_message.writePublishDone(&body, 0, 0, "");
    const done_pkt = try bolt.quic.writeStream(&packet, 0, pub_n, body[0..done_n], false);
    _ = bind.onPacket(alice_conn, packet[0..done_pkt], &out);
    try std.testing.expect(trackAlias("camera") == null);

    var encoded: [64]u8 = undefined;
    const obj_n = try moq_object.writeSubgroup(&encoded, alias, 1, 0, "late");
    const obj_pkt = try bolt.quic.writeStream(&packet, 6, 0, encoded[0..obj_n], true);
    bob_conn.send_len = 0;
    _ = bind.onPacket(alice_conn, packet[0..obj_pkt], &out);
    try std.testing.expectEqual(@as(u16, 0), bob_conn.send_len);
}

test "catalog track lists publishers as tracks come and go" {
    const gpa = std.testing.allocator;
    try boot(gpa, "dev", "127.0.0.1", 8080);
    defer shutdown();

    var scratch: [512]u8 = undefined;
    const api = [_]bolt.Header{.{ .name = "authorization", .value = "Bearer dev" }};
    _ = call(&scratch, .POST, "/v1/rooms", &api, "{\"name\":\"demo\"}");
    const alice_http = call(&scratch, .POST, "/v1/token", &api, "{\"room\":\"demo\",\"identity\":\"alice\"}");
    var alice_tok: [256]u8 = undefined;
    const alice = jsonString(alice_http.body, "token", &alice_tok).?;
    const bob_http = call(&scratch, .POST, "/v1/token", &api, "{\"room\":\"demo\",\"identity\":\"bob\",\"publish\":false}");
    var bob_tok: [256]u8 = undefined;
    const bob = jsonString(bob_http.body, "token", &bob_tok).?;
    var alice_auth_buf: [300]u8 = undefined;
    var bob_auth_buf: [300]u8 = undefined;
    const alice_auth = std.fmt.bufPrint(&alice_auth_buf, "Bearer {s}", .{alice}) catch unreachable;
    const bob_auth = std.fmt.bufPrint(&bob_auth_buf, "Bearer {s}", .{bob}) catch unreachable;
    const alice_h = [_]bolt.Header{.{ .name = "authorization", .value = alice_auth }};
    const bob_h = [_]bolt.Header{.{ .name = "authorization", .value = bob_auth }};

    try std.testing.expectEqual(@as(u16, 200), call(&scratch, .POST, "/v1/rooms/demo/join", &alice_h, "").status);
    try std.testing.expectEqual(@as(u16, 200), call(&scratch, .POST, "/v1/rooms/demo/join", &bob_h, "").status);
    const reserved = call(&scratch, .POST, "/v1/token", &api, "{\"room\":\"demo\",\"identity\":\"room\"}");
    try std.testing.expectEqual(@as(u16, 400), reserved.status);

    try std.testing.expectEqual(@as(u16, 200), call(&scratch, .POST, "/v1/rooms/demo/tracks", &alice_h, "{\"track\":\"camera\"}").status);
    const sub = call(&scratch, .POST, "/v1/rooms/demo/subscribe", &bob_h, "{\"publisher\":\"room\",\"track\":\"catalog\"}");
    try std.testing.expectEqual(@as(u16, 200), sub.status);
    const listed = call(&scratch, .GET, "/v1/rooms/demo/poll", &bob_h, "");
    try std.testing.expectEqual(@as(u16, 200), listed.status);
    const moq_object = @import("moq/object.zig");
    const first = try moq_object.readSubgroup(listed.body);
    try std.testing.expectEqualStrings("alice/camera\n", first.payload);

    try std.testing.expectEqual(@as(u16, 200), call(&scratch, .POST, "/v1/rooms/demo/tracks", &alice_h, "{\"track\":\"mic\"}").status);
    const both = call(&scratch, .GET, "/v1/rooms/demo/poll", &bob_h, "");
    const second = try moq_object.readSubgroup(both.body);
    try std.testing.expect(std.mem.indexOf(u8, second.payload, "alice/camera\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, second.payload, "alice/mic\n") != null);

    try std.testing.expectEqual(@as(u16, 200), call(&scratch, .DELETE, "/v1/rooms/demo/tracks/camera", &alice_h, "").status);
    const left = call(&scratch, .GET, "/v1/rooms/demo/poll", &bob_h, "");
    const third = try moq_object.readSubgroup(left.body);
    try std.testing.expect(std.mem.indexOf(u8, third.payload, "camera") == null);
    try std.testing.expectEqualStrings("alice/mic\n", third.payload);
}

test "a moq subscriber hears catalog updates" {
    const gpa = std.testing.allocator;
    try boot(gpa, "dev", "127.0.0.1", 8080);
    defer shutdown();
    bind.install(quicHooks());

    var scratch: [512]u8 = undefined;
    const api = [_]bolt.Header{.{ .name = "authorization", .value = "Bearer dev" }};
    _ = call(&scratch, .POST, "/v1/rooms", &api, "{\"name\":\"demo\"}");
    const alice_http = call(&scratch, .POST, "/v1/token", &api, "{\"room\":\"demo\",\"identity\":\"alice\"}");
    var alice_tok: [256]u8 = undefined;
    const alice = jsonString(alice_http.body, "token", &alice_tok).?;
    const bob_http = call(&scratch, .POST, "/v1/token", &api, "{\"room\":\"demo\",\"identity\":\"bob\",\"publish\":false}");
    var bob_tok: [256]u8 = undefined;
    const bob = jsonString(bob_http.body, "token", &bob_tok).?;

    const alice_conn = try bolt.quic.create(gpa);
    defer bolt.quic.destroy(gpa, alice_conn);
    alice_conn.used = true;
    alice_conn.local_cid = .{ 5, 0, 0, 0, 0, 0, 0, 5 };
    const bob_conn = try bolt.quic.create(gpa);
    defer bolt.quic.destroy(gpa, bob_conn);
    bob_conn.used = true;
    bob_conn.local_cid = .{ 6, 0, 0, 0, 0, 0, 0, 6 };

    const moq_message = @import("moq/message.zig");
    const moq_object = @import("moq/object.zig");
    var body: [400]u8 = undefined;
    var packet: [512]u8 = undefined;
    var out: [512]u8 = undefined;

    var path: [320]u8 = undefined;
    const alice_path = std.fmt.bufPrint(&path, "/demo?t={s}", .{alice}) catch unreachable;
    const setup_n = try moq_message.writeSetup(&body, .{ .authority = "127.0.0.1", .path = alice_path });
    const setup_pkt = try bolt.quic.writeStream(&packet, 2, 0, body[0..setup_n], false);
    _ = bind.onPacket(alice_conn, packet[0..setup_pkt], &out);
    var bob_path_buf: [320]u8 = undefined;
    const bob_path = std.fmt.bufPrint(&bob_path_buf, "/demo?t={s}", .{bob}) catch unreachable;
    const bob_setup_n = try moq_message.writeSetup(&body, .{ .authority = "127.0.0.1", .path = bob_path });
    const bob_setup_pkt = try bolt.quic.writeStream(&packet, 2, 0, body[0..bob_setup_n], false);
    _ = bind.onPacket(bob_conn, packet[0..bob_setup_pkt], &out);

    const sub_n = try moq_message.writeSubscribe(&body, 1, &.{ "demo", "room" }, "catalog", null);
    const sub_pkt = try bolt.quic.writeStream(&packet, 0, 0, body[0..sub_n], false);
    const sub_reply = bind.onPacket(bob_conn, packet[0..sub_pkt], &out);
    var snap: [128]u8 = undefined;
    const snap_n = collectObject(out[0..sub_reply], &snap);
    const empty = try moq_object.readSubgroup(snap[0..snap_n]);
    try std.testing.expectEqualStrings("\n", empty.payload);

    bob_conn.send_len = 0;
    const pub_n = try moq_message.writePublish(&body, 1, &.{ "demo", "alice" }, "camera", 1);
    const pub_pkt = try bolt.quic.writeStream(&packet, 0, 0, body[0..pub_n], false);
    _ = bind.onPacket(alice_conn, packet[0..pub_pkt], &out);
    var got: [128]u8 = undefined;
    const got_n = collectObject(bob_conn.send_buf[0..bob_conn.send_len], &got);
    const listed = try moq_object.readSubgroup(got[0..got_n]);
    try std.testing.expectEqualStrings("alice/camera\n", listed.payload);
}
