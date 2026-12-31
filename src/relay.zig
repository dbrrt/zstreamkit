const std = @import("std");
const message = @import("moq/message.zig");
const object = @import("moq/object.zig");
const param = @import("moq/param.zig");
const wire = @import("moq/wire.zig");

pub const StoredRef = struct {
    origin: bool = false,
    slot: u8 = 0,
    group: u64 = 0,
    object_id: u64 = 0,
};

/// A ring slot at the time one object was written to it.
pub const Held = struct {
    track: u16 = 0,
    slot: u8 = 0,
    gen: u32 = 0,
    alias: u64 = 0,
};

pub const max_tracks = 64;
pub const max_sessions = 128;
pub const ring = 16;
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
    Alias,
    Payload,
    NoSpace,
} || message.Error;

const Notice = struct {
    track: u16 = 0,
    slot: u8 = 0,
    gen: u32 = 0,
    origin: bool = false,
};

const Session = struct {
    used: bool = false,
    can_publish: bool = false,
    can_subscribe: bool = false,
    paused: bool = false,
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
    /// The alias the publisher chose in PUBLISH. Its objects name the track with it.
    wire_alias: ?u64 = null,
    subs: [max_subs]u32 = [_]u32{0} ** max_subs,
    sub_count: u8 = 0,
    slot_gen: [ring]u32 = [_]u32{0} ** ring,
    slot_len: [ring]u32 = [_]u32{0} ** ring,
    slot_group: [ring]u64 = [_]u64{0} ** ring,
    slot_subgroup: [ring]u64 = [_]u64{0} ** ring,
    slot_object: [ring]u64 = [_]u64{0} ** ring,
    write_at: u8 = 0,
    publish_len: u16 = 0,
    publish_bytes: [512]u8 = [_]u8{0} ** 512,
    origin_set: bool = false,
    origin_len: u32 = 0,
    origin_group: u64 = 0,
    origin_subgroup: u64 = 0,
    origin_object: u64 = 0,
    origin_gen: u32 = 0,
    largest_set: bool = false,
    largest_group: u64 = 0,
    largest_object: u64 = 0,
};

pub const Relay = struct {
    sessions: [max_sessions]Session = [_]Session{.{}} ** max_sessions,
    tracks: [max_tracks]Track = [_]Track{.{}} ** max_tracks,
    next_alias: u64 = 1,
    objects: u64 = 0,
    arena: []u8 = &.{},
    /// First object of the current group, one slot per track, outside the ring.
    origin: []u8 = &.{},

    pub fn alloc(self: *Relay, gpa: std.mem.Allocator) !void {
        if (self.arena.len != 0) return;
        self.arena = try gpa.alloc(u8, max_tracks * ring * slot_size);
        errdefer {
            gpa.free(self.arena);
            self.arena = &.{};
        }
        self.origin = try gpa.alloc(u8, max_tracks * slot_size);
        @memset(self.arena, 0);
        @memset(self.origin, 0);
    }

    pub fn deinit(self: *Relay, gpa: std.mem.Allocator) void {
        if (self.arena.len != 0) gpa.free(self.arena);
        if (self.origin.len != 0) gpa.free(self.origin);
        self.arena = &.{};
        self.origin = &.{};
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
        try validTrack(track_name);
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

    /// Publish `track_name` under the alias its publisher chose. Another live track of the room may not own it.
    pub fn publishAlias(self: *Relay, session: u32, track_name: []const u8, alias: u64) Error!u16 {
        const owner = try self.take(session);
        const room_name = owner.room[0..owner.room_len];
        const own = self.find(room_name, owner.identity[0..owner.identity_len], track_name);
        for (&self.tracks, 0..) |*track, i| {
            if (!track.used or track.wire_alias != alias or !eql(track.room[0..track.room_len], room_name)) continue;
            if (own != @as(?u16, @intCast(i))) return error.Alias;
        }
        const idx = try self.publishTrack(session, track_name);
        self.tracks[idx].wire_alias = alias;
        return idx;
    }

    pub fn subscribe(self: *Relay, session: u32, publisher: []const u8, track_name: []const u8, filter: message.SubscribeFilter) Error!u16 {
        const sub = try self.take(session);
        if (!sub.can_subscribe) return error.Forbidden;
        const idx = self.find(sub.room[0..sub.room_len], publisher, track_name) orelse return error.NotFound;
        const track = &self.tracks[idx];
        var s: u8 = 0;
        while (s < track.sub_count) : (s += 1) {
            if (track.subs[s] != session) continue;
            if (filter == .current_group) self.pushGroup(session, idx);
            return idx;
        }
        if (track.sub_count == max_subs) return error.Full;
        track.subs[track.sub_count] = session;
        track.sub_count += 1;
        switch (filter) {
            .latest => if (latest(track)) |slot| self.push(session, idx, slot),
            .current_group => self.pushGroup(session, idx),
        }
        return idx;
    }

    pub fn unsubscribe(self: *Relay, session: u32, publisher: []const u8, track_name: []const u8) Error!void {
        const sub = try self.take(session);
        if (!sub.can_subscribe) return error.Forbidden;
        const idx = self.find(sub.room[0..sub.room_len], publisher, track_name) orelse return error.NotFound;
        const track = &self.tracks[idx];
        var n: u8 = 0;
        var found = false;
        var s: u8 = 0;
        while (s < track.sub_count) : (s += 1) {
            if (track.subs[s] == session) {
                found = true;
                continue;
            }
            track.subs[n] = track.subs[s];
            n += 1;
        }
        if (!found) return error.NotFound;
        track.sub_count = n;
    }

    pub fn writePayload(self: *Relay, session: u32, track_index: u16, group: u64, object_id: u64, payload: []const u8) Error!void {
        return self.store(session, track_index, .{
            .alias = 0,
            .group = group,
            .object_id = object_id,
            .payload = payload,
            .first_object = object_id == 0,
        });
    }

    /// Keep one object and tell its subscribers. The relay sets its own alias.
    pub fn store(self: *Relay, session: u32, track_index: u16, obj: object.Object) Error!void {
        if (obj.payload.len + obj.properties.len > max_payload) return error.Payload;
        if (track_index >= max_tracks or !self.tracks[track_index].used) return error.NotFound;
        const track = &self.tracks[track_index];
        if (track.owner != session) return error.Forbidden;
        const slot: u8 = track.write_at;
        const mem = self.slotSlice(track_index, slot);
        var own = obj;
        own.alias = track.alias;
        const n = try object.writeStream(mem, own);
        const group = obj.group;
        const object_id = obj.object_id;
        track.slot_len[slot] = @intCast(n);
        track.slot_group[slot] = group;
        track.slot_subgroup[slot] = obj.subgroup;
        track.slot_object[slot] = object_id;
        track.slot_gen[slot] +%= 1;
        if (track.slot_gen[slot] == 0) track.slot_gen[slot] = 1;
        track.write_at = (slot + 1) % ring;
        self.noteOrigin(track, track_index, group, obj.subgroup, object_id, mem[0..n]);
        noteLargest(track, group, object_id);
        self.objects +%= 1;
        var s: u8 = 0;
        while (s < track.sub_count) : (s += 1) {
            if (self.sessions[track.subs[s]].paused) continue;
            self.push(track.subs[s], track_index, slot);
        }
    }

    /// The stream that carried this object ended, and with it the group.
    pub fn endGroup(self: *Relay, track_index: u16, group: u64, object_id: u64) void {
        if (track_index >= max_tracks or !self.tracks[track_index].used) return;
        const track = &self.tracks[track_index];
        for (0..ring) |i| {
            const slot: u8 = @intCast(i);
            if (track.slot_gen[slot] == 0 or track.slot_group[slot] != group or track.slot_object[slot] != object_id) continue;
            object.markEnd(self.slotSlice(track_index, slot)[0..track.slot_len[slot]]);
        }
        if (track.origin_set and track.origin_group == group and track.origin_object == object_id) {
            object.markEnd(self.originSlice(track_index)[0..track.origin_len]);
        }
    }

    pub fn setPaused(self: *Relay, session: u32, paused: bool) Error!void {
        const sub = try self.take(session);
        sub.paused = paused;
    }

    pub fn findTrack(self: *Relay, room_name: []const u8, publisher: []const u8, track_name: []const u8) ?u16 {
        return self.find(room_name, publisher, track_name);
    }

    /// Objects in the ring and origin matching `range` and range filters, sorted by `order`
    /// (groups ascending or descending, objects ascending within a group).
    pub fn storedObjects(
        self: *const Relay,
        track_index: u16,
        range: message.FetchRange,
        order: param.Order,
        subgroups: param.Ranges,
        object_ids: param.Ranges,
        out: *[ring + 1]StoredRef,
    ) u8 {
        if (track_index >= max_tracks or !self.tracks[track_index].used) return 0;
        const track = &self.tracks[track_index];
        var n: u8 = 0;
        var has_origin_in_ring = false;
        var s: u8 = 0;
        while (s < ring) : (s += 1) {
            if (track.slot_gen[s] == 0) continue;
            const g = track.slot_group[s];
            const o = track.slot_object[s];
            const sg = track.slot_subgroup[s];
            if (!inRange(g, o, range, track)) continue;
            if (!subgroups.pass(sg) or !object_ids.pass(o)) continue;
            if (track.origin_set and g == track.origin_group and o == track.origin_object and sg == track.origin_subgroup) {
                has_origin_in_ring = true;
            }
            insertStored(out, &n, .{ .origin = false, .slot = s, .group = g, .object_id = o }, order);
        }
        if (track.origin_set and !has_origin_in_ring) {
            const g = track.origin_group;
            const o = track.origin_object;
            if (inRange(g, o, range, track) and subgroups.pass(track.origin_subgroup) and object_ids.pass(o)) {
                insertStored(out, &n, .{ .origin = true, .slot = 0, .group = g, .object_id = o }, order);
            }
        }
        return n;
    }

    pub fn latestRef(self: *const Relay, track_index: u16, subgroups: param.Ranges, object_ids: param.Ranges) ?StoredRef {
        if (track_index >= max_tracks or !self.tracks[track_index].used) return null;
        const track = &self.tracks[track_index];
        const slot = latest(track) orelse return null;
        if (!subgroups.pass(track.slot_subgroup[slot]) or !object_ids.pass(track.slot_object[slot])) return null;
        return .{ .origin = false, .slot = slot, .group = track.slot_group[slot], .object_id = track.slot_object[slot] };
    }

    pub fn copyRef(self: *Relay, track: u16, ref: StoredRef, dst: []u8) ?[]u8 {
        return if (ref.origin) self.copyOrigin(track, dst) else self.copySlot(track, ref.slot, dst);
    }

    /// Objects still in the ring, oldest first, that fall inside `range`.
    pub fn ringObjects(self: *const Relay, track_index: u16, range: message.FetchRange, out: *[ring]u8) u8 {
        if (track_index >= max_tracks or !self.tracks[track_index].used) return 0;
        const track = &self.tracks[track_index];
        var n: u8 = 0;
        var s: u8 = 0;
        while (s < ring) : (s += 1) {
            if (track.slot_gen[s] == 0) continue;
            if (!inRange(track.slot_group[s], track.slot_object[s], range, track)) continue;
            var at: u8 = 0;
            while (at < n) : (at += 1) {
                const other = out[at];
                if (track.slot_group[s] < track.slot_group[other] or
                    (track.slot_group[s] == track.slot_group[other] and track.slot_object[s] < track.slot_object[other]))
                {
                    var shift = n;
                    while (shift > at) : (shift -= 1) out[shift] = out[shift - 1];
                    break;
                }
            }
            out[at] = s;
            n += 1;
        }
        return n;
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
            if (!track.used) continue;
            if (note.origin) {
                if (!track.origin_set or track.origin_gen != note.gen) continue;
                if (track.origin_len > dst.len) return error.NoSpace;
                const len = track.origin_len;
                @memcpy(dst[0..len], self.originSlice(note.track)[0..len]);
                return .{
                    .track = note.track,
                    .group = track.origin_group,
                    .object_id = track.origin_object,
                    .name = track.name[0..track.name_len],
                    .wire = dst[0..len],
                };
            }
            if (track.slot_gen[note.slot] != note.gen) continue;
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
            if (track.used and track.owner == session and (track.wire_alias orelse track.alias) == alias) return i;
        }
        return null;
    }

    pub fn largest(self: *const Relay, track: u16) ?message.Location {
        if (track >= max_tracks or !self.tracks[track].used or !self.tracks[track].largest_set) return null;
        return .{ .group = self.tracks[track].largest_group, .object = self.tracks[track].largest_object };
    }

    /// The largest object, when it falls inside `range`.
    pub fn largestIn(self: *const Relay, track: u16, range: message.FetchRange) ?message.Location {
        const loc = self.largest(track) orelse return null;
        return if (inRange(loc.group, loc.object, range, &self.tracks[track])) loc else null;
    }

    /// The first object of the current group, when it falls inside `range`.
    pub fn originIn(self: *const Relay, track_index: u16, range: message.FetchRange) ?message.Location {
        if (track_index >= max_tracks or !self.tracks[track_index].used) return null;
        const track = &self.tracks[track_index];
        if (!track.origin_set or !inRange(track.origin_group, track.origin_object, range, track)) return null;
        return .{ .group = track.origin_group, .object = track.origin_object };
    }

    pub fn copyOrigin(self: *Relay, track: u16, dst: []u8) ?[]u8 {
        if (track >= max_tracks or !self.tracks[track].used or !self.tracks[track].origin_set or self.origin.len == 0) return null;
        const len = self.tracks[track].origin_len;
        if (len > dst.len) return null;
        @memcpy(dst[0..len], self.originSlice(track)[0..len]);
        return dst[0..len];
    }

    /// Ring slots of the current group that follow its first object, in object-id order.
    pub fn groupTail(self: *const Relay, track_index: u16, index: u8) ?u8 {
        if (track_index >= max_tracks) return null;
        const track = &self.tracks[track_index];
        if (!track.used or !track.origin_set) return null;
        var slots: [ring]u8 = undefined;
        var n: u8 = 0;
        var s: u8 = 0;
        while (s < ring) : (s += 1) {
            if (track.slot_gen[s] == 0) continue;
            if (track.slot_group[s] != track.origin_group) continue;
            if (track.slot_object[s] <= track.origin_object) continue;
            var at: u8 = 0;
            while (at < n and track.slot_object[slots[at]] <= track.slot_object[s]) : (at += 1) {}
            var shift = n;
            while (shift > at) : (shift -= 1) slots[shift] = slots[shift - 1];
            slots[at] = s;
            n += 1;
        }
        if (index >= n) return null;
        return slots[index];
    }

    pub fn copySlot(self: *Relay, track: u16, slot: u8, dst: []u8) ?[]u8 {
        if (track >= max_tracks or slot >= ring or !self.tracks[track].used or self.tracks[track].slot_gen[slot] == 0) return null;
        const len = self.tracks[track].slot_len[slot];
        if (len > dst.len) return null;
        @memcpy(dst[0..len], self.slotSlice(track, slot)[0..len]);
        return dst[0..len];
    }

    /// The object written last on `track`.
    pub fn holdLatest(self: *const Relay, track: u16) ?Held {
        const slot = latest(&self.tracks[track]) orelse return null;
        return .{ .track = track, .slot = slot, .gen = self.tracks[track].slot_gen[slot], .alias = self.tracks[track].alias };
    }

    /// Null once a later object took the slot, or the track ended.
    pub fn copyHeld(self: *Relay, held: Held, dst: []u8) ?[]u8 {
        const track = &self.tracks[held.track];
        if (!track.used or track.alias != held.alias or track.slot_gen[held.slot] != held.gen) return null;
        return self.copySlot(held.track, held.slot, dst);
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
        if (session < max_sessions and self.sessions[session].paused) return;
        self.pushNote(session, track_index, slot, false, self.tracks[track_index].slot_gen[slot]);
    }

    fn pushGroup(self: *Relay, session: u32, track_index: u16) void {
        const track = &self.tracks[track_index];
        if (!track.origin_set) return;
        self.pushNote(session, track_index, 0, true, track.origin_gen);
        var n: u8 = 0;
        while (self.groupTail(track_index, n)) |slot| : (n += 1) self.push(session, track_index, slot);
    }

    fn pushNote(self: *Relay, session: u32, track_index: u16, slot: u8, origin_note: bool, gen: u32) void {
        const sub = &self.sessions[session];
        if (!sub.used) return;
        const next = (sub.head + 1) % inbox;
        if (next == sub.tail) sub.tail = (sub.tail + 1) % inbox;
        sub.notes[sub.head] = .{
            .track = track_index,
            .slot = slot,
            .gen = gen,
            .origin = origin_note,
        };
        sub.head = next;
    }

    fn noteOrigin(self: *Relay, track: *Track, track_index: u16, group: u64, subgroup: u64, object_id: u64, encoded: []const u8) void {
        const replace = !track.origin_set or group > track.origin_group or (group == track.origin_group and object_id < track.origin_object);
        if (!replace or self.origin.len == 0 or encoded.len > slot_size) return;
        @memcpy(self.originSlice(track_index)[0..encoded.len], encoded);
        track.origin_len = @intCast(encoded.len);
        track.origin_group = group;
        track.origin_subgroup = subgroup;
        track.origin_object = object_id;
        track.origin_gen +%= 1;
        if (track.origin_gen == 0) track.origin_gen = 1;
        track.origin_set = true;
    }

    fn originSlice(self: *Relay, track_index: u16) []u8 {
        const off = @as(usize, track_index) * slot_size;
        return self.origin[off..][0..slot_size];
    }

    fn slotSlice(self: *Relay, track_index: u16, slot: u8) []u8 {
        const off = (@as(usize, track_index) * ring + slot) * slot_size;
        return self.arena[off..][0..slot_size];
    }
};

fn noteLargest(track: *Track, group: u64, object_id: u64) void {
    if (track.largest_set) {
        if (group < track.largest_group) return;
        if (group == track.largest_group and object_id <= track.largest_object) return;
    }
    track.largest_set = true;
    track.largest_group = group;
    track.largest_object = object_id;
}

fn insertStored(out: *[ring + 1]StoredRef, n: *u8, item: StoredRef, order: param.Order) void {
    var at: u8 = 0;
    while (at < n.*) : (at += 1) {
        const other = out[at];
        const before = switch (order) {
            .ascending => item.group < other.group or (item.group == other.group and item.object_id < other.object_id),
            .descending => item.group > other.group or (item.group == other.group and item.object_id < other.object_id),
        };
        if (before) {
            var shift = n.*;
            while (shift > at) : (shift -= 1) out[shift] = out[shift - 1];
            break;
        }
    }
    out[at] = item;
    n.* += 1;
}

fn inRange(group: u64, object_id: u64, range: message.FetchRange, track: *const Track) bool {
    if (group < range.start_group) return false;
    if (group == range.start_group and object_id < range.start_object) return false;
    const end_group = range.end_group orelse if (track.largest_set) track.largest_group else return false;
    if (group > end_group) return false;
    if (group == end_group) {
        const end_object = range.end_object orelse if (track.largest_set) track.largest_object else return false;
        if (object_id > end_object) return false;
    }
    return true;
}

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
        if (!nameChar(c)) return error.Name;
    }
}

/// A track is a name, or a name and one layer: `camera/low`.
pub fn validTrack(name: []const u8) Error!void {
    const slash = std.mem.indexOfScalar(u8, name, '/') orelse return validName(name);
    if (std.mem.indexOfScalar(u8, name[slash + 1 ..], '/') != null) return error.Name;
    try validName(name[0..slash]);
    try validName(name[slash + 1 ..]);
}

fn nameChar(c: u8) bool {
    return (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '_' or c == '-';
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

    const joined = try relay.subscribe(bob, "alice", "camera", .latest);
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
    _ = try relay.subscribe(late, "alice", "camera", .latest);
    const again = (try relay.poll(late, &buf)).?;
    try std.testing.expectEqualStrings("idr", (try object.readSubgroup(again.wire)).payload);

    try std.testing.expectError(error.Forbidden, relay.publishTrack(bob, "mic"));
}

test "current group subscribe starts at the first object" {
    const gpa = std.testing.allocator;
    var relay: Relay = .{};
    try relay.alloc(gpa);
    defer relay.deinit(gpa);

    const alice = try relay.openSession("demo", "alice", true, true);
    const bob = try relay.openSession("demo", "bob", false, true);
    const cara = try relay.openSession("demo", "cara", false, true);
    const camera = try relay.publishTrack(alice, "camera");
    try relay.writePayload(alice, camera, 4, 0, "key");
    try relay.writePayload(alice, camera, 4, 1, "delta");
    try relay.writePayload(alice, camera, 4, 2, "more");
    const loc = relay.largest(camera).?;
    try std.testing.expectEqual(@as(u64, 4), loc.group);
    try std.testing.expectEqual(@as(u64, 2), loc.object);

    _ = try relay.subscribe(bob, "alice", "camera", .current_group);
    var buf: [128]u8 = undefined;
    const key = (try relay.poll(bob, &buf)).?;
    try std.testing.expectEqualStrings("key", (try object.readSubgroup(key.wire)).payload);
    const delta = (try relay.poll(bob, &buf)).?;
    try std.testing.expectEqualStrings("delta", (try object.readSubgroup(delta.wire)).payload);
    const more = (try relay.poll(bob, &buf)).?;
    try std.testing.expectEqualStrings("more", (try object.readSubgroup(more.wire)).payload);

    _ = try relay.subscribe(cara, "alice", "camera", .latest);
    const only = (try relay.poll(cara, &buf)).?;
    try std.testing.expectEqualStrings("more", (try object.readSubgroup(only.wire)).payload);
    try std.testing.expect((try relay.poll(cara, &buf)) == null);

    try relay.writePayload(alice, camera, 4, 3, "live");
    const live = (try relay.poll(bob, &buf)).?;
    try std.testing.expectEqualStrings("live", (try object.readSubgroup(live.wire)).payload);
    const cara_live = (try relay.poll(cara, &buf)).?;
    try std.testing.expectEqualStrings("live", (try object.readSubgroup(cara_live.wire)).payload);
}
