const std = @import("std");
const message = @import("moq/message.zig");
const object = @import("moq/object.zig");
const wire = @import("moq/wire.zig");

pub const max_tracks = 64;
pub const max_sessions = 128;
pub const ring = 4;
pub const max_subs = 16;
pub const inbox = 16;
pub const max_payload = 16 * 1024;
pub const slot_size = max_payload + 64;
pub const name_max = 48;

pub const Error = error{
    Full,
    Name,
    NotFound,
    Forbidden,
    Busy,
    Payload,
    NoSpace,
} || wire.Error;

const Notice = struct {
    track: u16 = 0,
    slot: u8 = 0,
    gen: u32 = 0,
};

const Session = struct {
    used: bool = false,
    can_publish: bool = false,
    can_subscribe: bool = false,
    room: [name_max]u8 = [_]u8{0} ** name_max,
    room_len: u8 = 0,
    identity: [name_max]u8 = [_]u8{0} ** name_max,
    identity_len: u8 = 0,
    head: u8 = 0,
    tail: u8 = 0,
    notes: [inbox]Notice = [_]Notice{.{}} ** inbox,
};

const Track = struct {
    used: bool = false,
    room: [name_max]u8 = [_]u8{0} ** name_max,
    room_len: u8 = 0,
    publisher: [name_max]u8 = [_]u8{0} ** name_max,
    publisher_len: u8 = 0,
    name: [name_max]u8 = [_]u8{0} ** name_max,
    name_len: u8 = 0,
    owner: u32 = 0,
    alias: u64 = 0,
    subs: [max_subs]u32 = [_]u32{0} ** max_subs,
    sub_count: u8 = 0,
    slot_gen: [ring]u32 = [_]u32{0} ** ring,
    slot_len: [ring]u32 = [_]u32{0} ** ring,
    slot_group: [ring]u64 = [_]u64{0} ** ring,
    slot_object: [ring]u64 = [_]u64{0} ** ring,
    write_at: u8 = 0,
    publish_len: u16 = 0,
    publish_bytes: [512]u8 = [_]u8{0} ** 512,
};

pub const Relay = struct {
    sessions: [max_sessions]Session = [_]Session{.{}} ** max_sessions,
    tracks: [max_tracks]Track = [_]Track{.{}} ** max_tracks,
    next_alias: u64 = 1,
    arena: []u8 = &.{},

    pub fn alloc(self: *Relay, gpa: std.mem.Allocator) !void {
        if (self.arena.len != 0) return;
        self.arena = try gpa.alloc(u8, max_tracks * ring * slot_size);
        @memset(self.arena, 0);
    }

    pub fn deinit(self: *Relay, gpa: std.mem.Allocator) void {
        if (self.arena.len != 0) gpa.free(self.arena);
        self.arena = &.{};
    }

    pub fn openSession(self: *Relay, room_name: []const u8, identity: []const u8, can_publish: bool, can_subscribe: bool) Error!u32 {
        try validName(room_name);
        try validName(identity);
        var i: u32 = 0;
        while (i < max_sessions) : (i += 1) {
            if (self.sessions[i].used) continue;
            const s = &self.sessions[i];
            s.* = .{};
            s.used = true;
            s.can_publish = can_publish;
            s.can_subscribe = can_subscribe;
            copyName(&s.room, &s.room_len, room_name);
            copyName(&s.identity, &s.identity_len, identity);
            return i;
        }
        return error.Full;
    }

    pub fn unpublish(self: *Relay, session: u32, track_name: []const u8) Error!void {
        const owner = try self.take(session);
        const idx = self.find(owner.room[0..owner.room_len], owner.identity[0..owner.identity_len], track_name) orelse return error.NotFound;
        if (self.tracks[idx].owner != session) return error.Forbidden;
        self.tracks[idx].used = false;
    }

    pub fn closeSession(self: *Relay, id: u32) void {
        if (id >= max_sessions or !self.sessions[id].used) return;
        var t: usize = 0;
        while (t < max_tracks) : (t += 1) {
            const track = &self.tracks[t];
            if (!track.used) continue;
            if (track.owner == id) {
                track.used = false;
                continue;
            }
            var n: u8 = 0;
            var s: u8 = 0;
            while (s < track.sub_count) : (s += 1) {
                if (track.subs[s] == id) continue;
                track.subs[n] = track.subs[s];
                n += 1;
            }
            track.sub_count = n;
        }
        self.sessions[id] = .{};
    }

    pub fn publishTrack(self: *Relay, session: u32, track_name: []const u8) Error!u16 {
        try validName(track_name);
        const owner = try self.take(session);
        if (!owner.can_publish) return error.Forbidden;
        if (self.find(owner.room[0..owner.room_len], owner.identity[0..owner.identity_len], track_name)) |idx| {
            if (self.tracks[idx].owner != session) return error.Busy;
            return idx;
        }
        var i: u16 = 0;
        while (i < max_tracks) : (i += 1) {
            if (self.tracks[i].used) continue;
            const track = &self.tracks[i];
            track.* = .{};
            track.used = true;
            track.owner = session;
            track.alias = self.next_alias;
            self.next_alias += 1;
            copyName(&track.room, &track.room_len, owner.room[0..owner.room_len]);
            copyName(&track.publisher, &track.publisher_len, owner.identity[0..owner.identity_len]);
            copyName(&track.name, &track.name_len, track_name);
            const fields = [_][]const u8{
                track.room[0..track.room_len],
                track.publisher[0..track.publisher_len],
            };
            const n = try message.writePublish(&track.publish_bytes, track.alias, &fields, track.name[0..track.name_len], track.alias);
            track.publish_len = @intCast(n);
            return i;
        }
        return error.Full;
    }

    pub fn subscribe(self: *Relay, session: u32, publisher: []const u8, track_name: []const u8) Error!u16 {
        const sub = try self.take(session);
        if (!sub.can_subscribe) return error.Forbidden;
        const idx = self.find(sub.room[0..sub.room_len], publisher, track_name) orelse return error.NotFound;
        const track = &self.tracks[idx];
        var s: u8 = 0;
        while (s < track.sub_count) : (s += 1) {
            if (track.subs[s] == session) return idx;
        }
        if (track.sub_count == max_subs) return error.Full;
        track.subs[track.sub_count] = session;
        track.sub_count += 1;
        if (latest(track)) |slot| self.push(session, idx, slot);
        return idx;
    }

    pub fn writePayload(self: *Relay, session: u32, track_index: u16, group: u64, object_id: u64, payload: []const u8) Error!void {
        if (payload.len > max_payload) return error.Payload;
        if (track_index >= max_tracks or !self.tracks[track_index].used) return error.NotFound;
        const track = &self.tracks[track_index];
        if (track.owner != session) return error.Forbidden;
        const slot: u8 = track.write_at;
        const mem = self.slotSlice(track_index, slot);
        const n = try object.writeSubgroup(mem, track.alias, group, object_id, payload);
        track.slot_len[slot] = @intCast(n);
        track.slot_group[slot] = group;
        track.slot_object[slot] = object_id;
        track.slot_gen[slot] +%= 1;
        if (track.slot_gen[slot] == 0) track.slot_gen[slot] = 1;
        track.write_at = (slot + 1) % ring;
        var s: u8 = 0;
        while (s < track.sub_count) : (s += 1) self.push(track.subs[s], track_index, slot);
    }

    pub const Polled = struct {
        track: u16,
        group: u64,
        object_id: u64,
        name: []const u8,
        wire: []u8,
    };

    pub fn poll(self: *Relay, session: u32, dst: []u8) Error!?Polled {
        const sub = try self.take(session);
        while (sub.tail != sub.head) {
            const note = sub.notes[sub.tail];
            sub.tail = (sub.tail + 1) % inbox;
            const track = &self.tracks[note.track];
            if (!track.used or track.slot_gen[note.slot] != note.gen) continue;
            const len = track.slot_len[note.slot];
            if (len > dst.len) return error.NoSpace;
            @memcpy(dst[0..len], self.slotSlice(note.track, note.slot)[0..len]);
            return .{
                .track = note.track,
                .group = track.slot_group[note.slot],
                .object_id = track.slot_object[note.slot],
                .name = track.name[0..track.name_len],
                .wire = dst[0..len],
            };
        }
        return null;
    }

    pub fn findOwned(self: *Relay, session: u32, track_name: []const u8) Error!u16 {
        const owner = try self.take(session);
        return self.find(owner.room[0..owner.room_len], owner.identity[0..owner.identity_len], track_name) orelse error.NotFound;
    }

    /// The subgroup header names the track by alias. The alias has to belong to `session`.
    pub fn findOwnedAlias(self: *Relay, session: u32, alias: u64) ?u16 {
        var i: u16 = 0;
        while (i < max_tracks) : (i += 1) {
            const track = &self.tracks[i];
            if (track.used and track.owner == session and track.alias == alias) return i;
        }
        return null;
    }

    pub fn copyLatest(self: *Relay, track: u16, dst: []u8) ?[]u8 {
        if (track >= max_tracks or !self.tracks[track].used or self.arena.len == 0) return null;
        const slot = latest(&self.tracks[track]) orelse return null;
        const len = self.tracks[track].slot_len[slot];
        if (len > dst.len) return null;
        const off = (@as(usize, track) * ring + slot) * slot_size;
        @memcpy(dst[0..len], self.arena[off..][0..len]);
        return dst[0..len];
    }

    pub fn subscriberAt(self: *const Relay, track: u16, index: u8) ?u32 {
        if (track >= max_tracks or !self.tracks[track].used) return null;
        if (index >= self.tracks[track].sub_count) return null;
        return self.tracks[track].subs[index];
    }

    pub fn countTracks(self: *const Relay, room_name: []const u8) u16 {
        var n: u16 = 0;
        for (self.tracks) |track| {
            if (track.used and eql(track.room[0..track.room_len], room_name)) n += 1;
        }
        return n;
    }

    pub fn publishMessage(self: *const Relay, track_index: u16) Error![]const u8 {
        if (track_index >= max_tracks or !self.tracks[track_index].used) return error.NotFound;
        const track = &self.tracks[track_index];
        return track.publish_bytes[0..track.publish_len];
    }

    fn take(self: *Relay, id: u32) Error!*Session {
        if (id >= max_sessions or !self.sessions[id].used) return error.NotFound;
        return &self.sessions[id];
    }

    fn find(self: *Relay, room_name: []const u8, publisher: []const u8, track_name: []const u8) ?u16 {
        var i: u16 = 0;
        while (i < max_tracks) : (i += 1) {
            const track = &self.tracks[i];
            if (!track.used) continue;
            if (!eql(track.room[0..track.room_len], room_name)) continue;
            if (!eql(track.publisher[0..track.publisher_len], publisher)) continue;
            if (!eql(track.name[0..track.name_len], track_name)) continue;
            return i;
        }
        return null;
    }

    fn push(self: *Relay, session: u32, track_index: u16, slot: u8) void {
        const sub = &self.sessions[session];
        if (!sub.used) return;
        const next = (sub.head + 1) % inbox;
        if (next == sub.tail) sub.tail = (sub.tail + 1) % inbox;
        sub.notes[sub.head] = .{
            .track = track_index,
            .slot = slot,
            .gen = self.tracks[track_index].slot_gen[slot],
        };
        sub.head = next;
    }

    fn slotSlice(self: *Relay, track_index: u16, slot: u8) []u8 {
        const off = (@as(usize, track_index) * ring + slot) * slot_size;
        return self.arena[off..][0..slot_size];
    }
};

fn latest(track: *const Track) ?u8 {
    var any = false;
    for (track.slot_gen) |gen| if (gen != 0) {
        any = true;
    };
    if (!any) return null;
    return (track.write_at + ring - 1) % ring;
}

pub fn validName(name: []const u8) Error!void {
    if (name.len == 0 or name.len > name_max) return error.Name;
    for (name) |c| {
        const ok = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '_' or c == '-';
        if (!ok) return error.Name;
    }
}

fn copyName(dst: *[name_max]u8, len: *u8, src: []const u8) void {
    @memcpy(dst[0..src.len], src);
    len.* = @intCast(src.len);
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

test "a subscriber receives the publisher's subgroup object" {
    const gpa = std.testing.allocator;
    var relay: Relay = .{};
    try relay.alloc(gpa);
    defer relay.deinit(gpa);

    const alice = try relay.openSession("demo", "alice", true, true);
    const bob = try relay.openSession("demo", "bob", false, true);
    const camera = try relay.publishTrack(alice, "camera");
    try relay.writePayload(alice, camera, 2, 0, "idr");

    const joined = try relay.subscribe(bob, "alice", "camera");
    try std.testing.expectEqual(camera, joined);

    var buf: [128]u8 = undefined;
    const polled = (try relay.poll(bob, &buf)).?;
    try std.testing.expectEqual(@as(u64, 2), polled.group);
    const decoded = try object.readSubgroup(polled.wire);
    try std.testing.expectEqualStrings("idr", decoded.payload);

    const published = try relay.publishMessage(camera);
    const msg = try message.readMessage(published);
    const view = try message.readPublish(msg.body);
    try std.testing.expectEqualStrings("camera", view.track);
    try std.testing.expectEqualStrings("alice", view.fields[1]);

    const late = try relay.openSession("demo", "cara", false, true);
    _ = try relay.subscribe(late, "alice", "camera");
    const again = (try relay.poll(late, &buf)).?;
    try std.testing.expectEqualStrings("idr", (try object.readSubgroup(again.wire)).payload);

    try std.testing.expectError(error.Forbidden, relay.publishTrack(bob, "mic"));
}
