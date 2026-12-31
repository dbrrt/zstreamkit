//! STUN and TURN (RFC 8489, RFC 8656) for clients on UDP, TCP, and TLS. The relayed side is IPv4 UDP.
//! One thread owns a `Server`. Only `Counts` is read from others.
const std = @import("std");
const bolt = @import("bolt");
const udp = @import("../udp.zig");
const credentials = @import("credentials.zig");
const policy_mod = @import("policy.zig");
const stun = @import("stun.zig");
const Stream = @import("stream.zig").Stream;

const posix = std.posix;
const Peer = policy_mod.Peer;

/// Allocations of the whole process.
pub const max_allocations = 256;
pub const max_streams = 128;
/// The longest message or packet either side may send.
pub const packet_max = 2048;
const max_permissions = 32;
const max_channels = 32;

const default_lifetime_s = 600;
const max_lifetime_s = 3600;
const permission_ms = 5 * 60 * 1000;
const channel_ms = 10 * 60 * 1000;
const nonce_s = 600;

pub const Now = struct {
    /// Never steps. Timers use it.
    ms: i64,
    /// Seconds of the day-to-day clock. Credentials and nonces use it.
    unix: i64,

    pub fn read() Now {
        return .{ .ms = @intCast(@divFloor(clock(.MONOTONIC), std.time.ns_per_ms)), .unix = @intCast(@divFloor(clock(.REALTIME), std.time.ns_per_s)) };
    }

    fn clock(id: posix.clockid_t) i128 {
        var ts: posix.timespec = undefined;
        if (posix.errno(posix.system.clock_gettime(id, &ts)) != .SUCCESS) return 0;
        return @as(i128, ts.sec) * std.time.ns_per_s + ts.nsec;
    }
};

pub const Counts = struct {
    allocations: std.atomic.Value(u64) = .init(0),
    relayed_bytes: std.atomic.Value(u64) = .init(0),
    auth_failures: std.atomic.Value(u64) = .init(0),
    refused_peers: std.atomic.Value(u64) = .init(0),
};

pub const Ports = struct {
    first: u16,
    last: u16,

    /// `50000-50100`.
    pub fn parse(text: []const u8) error{BadPorts}!Ports {
        const dash = std.mem.findScalar(u8, text, '-') orelse return error.BadPorts;
        const first = std.fmt.parseInt(u16, text[0..dash], 10) catch return error.BadPorts;
        const last = std.fmt.parseInt(u16, text[dash + 1 ..], 10) catch return error.BadPorts;
        if (first == 0 or last < first) return error.BadPorts;
        return .{ .first = first, .last = last };
    }
};

pub const Config = struct {
    /// Signs the passwords. It has to stay valid as long as the server.
    secret: []const u8,
    /// Where relayed sockets bind.
    bind: [4]u8,
    policy: policy_mod.Policy,
    /// Null lets the system pick.
    ports: ?Ports = null,
    total: u16 = max_allocations,
    /// A browser makes one allocation for each network interface and TURN URL.
    per_identity: u16 = 16,
    /// Both directions of every allocation of one identity.
    bytes_per_second: u32 = 2_500_000,
};

/// The client side of the 5-tuple.
pub const Client = struct {
    addr: udp.Peer,
    /// Slot of the TCP or TLS connection. Null is UDP.
    stream: ?u16 = null,

    fn eql(a: Client, b: Client) bool {
        return a.stream == b.stream and a.addr.addr == b.addr.addr and a.addr.port == b.addr.port;
    }

    fn address(self: Client) stun.Address {
        return .{ .ip4 = .{ .bytes = @bitCast(self.addr.addr), .port = std.mem.bigToNative(u16, self.addr.port) } };
    }
};

const Permission = struct { ip: [4]u8 = @splat(0), until: i64 = 0 };
const Channel = struct { number: u16 = 0, peer: Peer = .{ .bytes = @splat(0), .port = 0 }, until: i64 = 0 };

const Allocation = struct {
    username: [credentials.username_max]u8,
    username_len: u8,
    account: u16,
    /// Of the Allocate request, so its retransmission gets the same reply.
    transaction: [12]u8,
    fd: posix.fd_t,
    port: u16,
    until: i64,
    permissions: [max_permissions]Permission = @splat(.{}),
    channels: [max_channels]Channel = @splat(.{}),

    fn permitted(self: *const Allocation, ip: [4]u8, now: i64) bool {
        for (&self.permissions) |*p| if (now < p.until and std.mem.eql(u8, &p.ip, &ip)) return true;
        return false;
    }

    /// False when the table is full.
    fn permit(self: *Allocation, ip: [4]u8, now: i64) bool {
        var free: ?*Permission = null;
        for (&self.permissions) |*p| {
            if (now >= p.until) {
                if (free == null) free = p;
            } else if (std.mem.eql(u8, &p.ip, &ip)) {
                free = p;
                break;
            }
        }
        const slot = free orelse return false;
        slot.* = .{ .ip = ip, .until = now + permission_ms };
        return true;
    }
};

/// What one identity uses, over all its allocations.
const Account = struct {
    name: [credentials.username_max]u8 = undefined,
    name_len: u8 = 0,
    live: u16 = 0,
    budget: i64 = 0,
    filled: i64 = 0,

    fn spend(self: *Account, bytes: usize, rate: i64, now: i64) bool {
        const earned = @divFloor(@min(now - self.filled, 1000) * rate, 1000);
        if (earned > 0) {
            self.budget = @min(rate, self.budget + earned);
            self.filled = now;
        }
        if (self.budget < bytes) return false;
        self.budget -= @intCast(bytes);
        return true;
    }
};

pub const Server = struct {
    config: Config,
    counts: *Counts,
    nonce_key: [32]u8,
    /// The UDP listen socket. Replies to UDP clients leave from it.
    fd: posix.fd_t = -1,
    streams: [max_streams]?*Stream = @splat(null),
    /// Apart from the allocations, so that a lookup reads little memory.
    clients: [max_allocations]?Client = @splat(null),
    allocations: [max_allocations]Allocation = undefined,
    /// Twice the allocations, because an account outlives its last one by a second. Otherwise a new allocation
    /// would start with a full budget.
    accounts: [2 * max_allocations]Account = @splat(.{}),

    pub fn init(self: *Server, config: Config, counts: *Counts) void {
        self.* = .{ .config = config, .counts = counts, .nonce_key = undefined };
        bolt.quic.randomBytes(&self.nonce_key);
    }

    pub fn deinit(self: *Server) void {
        for (self.clients, 0..) |client, i| if (client != null) self.release(i);
    }

    /// One datagram, or one whole message of a stream.
    pub fn onPacket(self: *Server, client: Client, packet: []const u8, now: Now) void {
        if (packet.len == 0) return;
        switch (packet[0]) {
            0...3 => self.onStun(client, packet, now),
            0x40...0x4f => self.onChannelData(client, packet, now),
            else => {},
        }
    }

    /// One datagram at the relayed address of an allocation.
    pub fn onRelayed(self: *Server, index: usize, payload: []const u8, from: udp.Peer, now: Now) void {
        const client = self.clients[index] orelse return;
        const a = &self.allocations[index];
        const peer = self.config.policy.inward(.{ .bytes = @bitCast(from.addr), .port = std.mem.bigToNative(u16, from.port) });
        if (now.ms >= a.until or !a.permitted(peer.bytes, now.ms) or !self.config.policy.allows(peer)) return;
        if (!self.spend(a, payload.len, now.ms)) return;

        var buf: [packet_max + 64]u8 = undefined;
        for (&a.channels) |*channel| {
            if (now.ms >= channel.until or !channel.peer.eql(peer)) continue;
            // Only a stream needs the padding (RFC 8656 §12.5).
            const len = 4 + if (client.stream == null) payload.len else std.mem.alignForward(usize, payload.len, 4);
            std.mem.writeInt(u16, buf[0..2], channel.number, .big);
            std.mem.writeInt(u16, buf[2..4], @intCast(payload.len), .big);
            @memcpy(buf[4..][0..payload.len], payload);
            @memset(buf[4 + payload.len .. len], 0);
            return self.reply(client, buf[0..len], .media);
        }
        var id: [12]u8 = undefined;
        bolt.quic.randomBytes(&id);
        var out = stun.Writer.init(&buf, .indication, stun.data, id) catch return;
        out.xorAddress(stun.attr_xor_peer, .{ .ip4 = .{ .bytes = peer.bytes, .port = peer.port } }) catch return;
        out.attr(stun.attr_data, payload) catch return;
        self.reply(client, out.bytes(), .media);
    }

    pub fn dropStream(self: *Server, stream: u16) void {
        for (self.clients, 0..) |client, i| {
            if (client != null and client.?.stream == stream) self.release(i);
        }
    }

    pub fn hasAllocation(self: *const Server, stream: u16) bool {
        for (self.clients) |client| if (client != null and client.?.stream == stream) return true;
        return false;
    }

    /// Closes what has expired.
    pub fn sweep(self: *Server, now: i64) void {
        for (self.clients, 0..) |client, i| {
            if (client != null and now >= self.allocations[i].until) self.release(i);
        }
    }

    fn reply(self: *Server, client: Client, bytes: []const u8, kind: Stream.Kind) void {
        const index = client.stream orelse return udp.send(self.fd, bytes, client.addr);
        if (self.streams[index]) |stream| stream.write(bytes, kind);
    }

    fn find(self: *const Server, client: Client) ?usize {
        for (self.clients, 0..) |other, i| if (other != null and other.?.eql(client)) return i;
        return null;
    }

    fn release(self: *Server, index: usize) void {
        const a = &self.allocations[index];
        _ = posix.system.close(a.fd);
        self.accounts[a.account].live -= 1;
        self.clients[index] = null;
        _ = self.counts.allocations.fetchSub(1, .monotonic);
    }

    fn spend(self: *Server, a: *const Allocation, bytes: usize, now: i64) bool {
        if (!self.accounts[a.account].spend(bytes, self.config.bytes_per_second, now)) return false;
        _ = self.counts.relayed_bytes.fetchAdd(bytes, .monotonic);
        return true;
    }

    /// The caller has checked the permission or the channel.
    fn toPeer(self: *Server, a: *const Allocation, peer: Peer, payload: []const u8, now: i64) void {
        if (!self.config.policy.allows(peer) or !self.spend(a, payload.len, now)) return;
        const to = self.config.policy.outward(peer);
        udp.send(a.fd, payload, .{ .port = std.mem.nativeToBig(u16, to.port), .addr = @bitCast(to.bytes) });
    }

    fn onChannelData(self: *Server, client: Client, packet: []const u8, now: Now) void {
        if (packet.len < 4) return;
        const number = std.mem.readInt(u16, packet[0..2], .big);
        const len = std.mem.readInt(u16, packet[2..4], .big);
        if (4 + @as(usize, len) > packet.len) return;
        const a = &self.allocations[self.find(client) orelse return];
        if (now.ms >= a.until) return;
        for (&a.channels) |*channel| {
            if (channel.number == number and now.ms < channel.until) return self.toPeer(a, channel.peer, packet[4..][0..len], now.ms);
        }
    }

    fn onStun(self: *Server, client: Client, packet: []const u8, now: Now) void {
        const msg = stun.read(packet) catch return;
        if (msg.class == .indication and msg.method == stun.send) return self.onSend(client, &msg, now);
        // Replying to a response would let two servers answer each other forever.
        if (msg.class != .request) return;
        var buf: [512]u8 = undefined;
        const bytes = self.answer(client, &msg, now, &buf) catch return orelse return;
        self.reply(client, bytes, .control);
    }

    /// An indication is not signed. The 5-tuple and the permission carry the trust (RFC 8656 §11).
    fn onSend(self: *Server, client: Client, msg: *const stun.Message, now: Now) void {
        const a = &self.allocations[self.find(client) orelse return];
        var unknown: [16]u8 = undefined;
        if (now.ms >= a.until or unknownAttrs(msg, &unknown).len != 0) return;
        const address = (msg.xorAddress(stun.attr_xor_peer) catch return) orelse return;
        const payload = msg.find(stun.attr_data) orelse return;
        if (address != .ip4) return;
        const peer: Peer = .{ .bytes = address.ip4.bytes, .port = address.ip4.port };
        if (a.permitted(peer.bytes, now.ms)) self.toPeer(a, peer, payload.value, now.ms);
    }

    fn answer(self: *Server, client: Client, msg: *const stun.Message, now: Now, buf: []u8) stun.Error!?[]const u8 {
        switch (msg.method) {
            stun.binding => return try bindingReply(msg, client.address(), buf),
            stun.allocate, stun.refresh, stun.create_permission, stun.channel_bind => {},
            else => return null,
        }
        const user = switch (self.authenticate(client, msg, now.unix)) {
            .user => |user| user,
            .refused => |code| {
                var out = try stun.Writer.init(buf, .failure, msg.method, msg.transaction);
                try out.errorCode(code, reason(code));
                if (code != 400) {
                    const nonce = self.makeNonce(client, now.unix);
                    try out.attr(stun.attr_realm, credentials.realm);
                    try out.attr(stun.attr_nonce, &nonce);
                }
                return try seal(&out, msg, null);
            },
        };

        var unknown: [16]u8 = undefined;
        const missing = unknownAttrs(msg, &unknown);
        var out = try stun.Writer.init(buf, .success, msg.method, msg.transaction);
        const refusal: ?u16 = if (missing.len != 0) 420 else switch (msg.method) {
            stun.allocate => try self.allocate(client, msg, user, now, &out),
            stun.refresh => try self.refresh(client, msg, user, now.ms, &out),
            stun.create_permission => try self.createPermission(client, msg, user, now.ms),
            else => try self.channelBind(client, msg, user, now.ms),
        };
        if (refusal) |code| {
            out = try stun.Writer.init(buf, .failure, msg.method, msg.transaction);
            try out.errorCode(code, reason(code));
            if (code == 420) try out.attr(stun.attr_unknown, missing);
        }
        return try seal(&out, msg, &user.key);
    }

    const User = struct { key: [16]u8, username: []const u8, account: []const u8 };
    const Auth = union(enum) { user: User, refused: u16 };

    /// The long-term credential check, in the order of RFC 8489 §9.2.4.
    fn authenticate(self: *Server, client: Client, msg: *const stun.Message, unix: i64) Auth {
        if (msg.find(stun.attr_integrity) == null) return .{ .refused = 401 };
        const username = (msg.find(stun.attr_username) orelse return .{ .refused = 400 }).value;
        _ = msg.find(stun.attr_realm) orelse return .{ .refused = 400 };
        const nonce = (msg.find(stun.attr_nonce) orelse return .{ .refused = 400 }).value;
        if (!self.freshNonce(client, nonce, unix)) return .{ .refused = 438 };
        if (credentials.account(username, unix)) |account| {
            const key = credentials.key(self.config.secret, username);
            if (msg.checkIntegrity(&key)) |_| {
                return .{ .user = .{ .key = key, .username = username, .account = account } };
            } else |_| {}
        }
        _ = self.counts.auth_failures.fetchAdd(1, .monotonic);
        return .{ .refused = 401 };
    }

    const nonce_len = 8 + 32;

    /// The time and a MAC over it and the client address, so the server keeps no nonce.
    fn makeNonce(self: *const Server, client: Client, unix: i64) [nonce_len]u8 {
        var input: [14]u8 = undefined;
        const at: u32 = @truncate(@as(u64, @bitCast(unix)));
        std.mem.writeInt(u32, input[0..4], at, .big);
        input[4..8].* = @bitCast(client.addr.addr);
        input[8..10].* = @bitCast(client.addr.port);
        std.mem.writeInt(u32, input[10..14], if (client.stream) |s| @as(u32, s) + 1 else 0, .big);
        var mac: [32]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, &input, &self.nonce_key);
        return std.fmt.bytesToHex(input[0..4].*, .lower) ++ std.fmt.bytesToHex(mac[0..16].*, .lower);
    }

    fn freshNonce(self: *const Server, client: Client, nonce: []const u8, unix: i64) bool {
        if (nonce.len != nonce_len) return false;
        const at = std.fmt.parseInt(u32, nonce[0..8], 16) catch return false;
        const age = unix - at;
        if (age < 0 or age >= nonce_s) return false;
        return std.crypto.timing_safe.eql([nonce_len]u8, self.makeNonce(client, at), nonce[0..nonce_len].*);
    }

    fn allocate(self: *Server, client: Client, msg: *const stun.Message, user: User, now: Now, out: *stun.Writer) stun.Error!?u16 {
        if (self.find(client)) |i| {
            const a = &self.allocations[i];
            if (now.ms < a.until) {
                if (!std.mem.eql(u8, &a.transaction, &msg.transaction)) return 437;
                try self.describe(a, client, now.ms, out);
                return null;
            }
            self.release(i);
        }
        const transport = msg.find(stun.attr_transport) orelse return 400;
        if (transport.value.len != 4) return 400;
        if (transport.value[0] != 17) return 442;
        if (msg.find(stun.attr_family)) |family| {
            if (family.value.len != 4) return 400;
            if (family.value[0] != 1) return 440;
        }
        const seconds = lifetime(msg) catch return 400;

        const slot = for (self.clients, 0..) |other, i| {
            if (other == null) break i;
        } else return 508;
        if (self.liveCount() >= self.config.total) return 508;
        const account = self.accountFor(user.account, now.ms) orelse return 508;
        if (self.accounts[account].live >= self.config.per_identity) return 486;
        const socket = self.openRelayed() orelse return 508;

        const a = &self.allocations[slot];
        a.* = .{
            .username = undefined,
            .username_len = @intCast(user.username.len),
            .account = account,
            .transaction = msg.transaction,
            .fd = socket.fd,
            .port = socket.port,
            .until = now.ms + @as(i64, @max(seconds, default_lifetime_s)) * 1000,
        };
        @memcpy(a.username[0..user.username.len], user.username);
        self.accounts[account].live += 1;
        self.clients[slot] = client;
        _ = self.counts.allocations.fetchAdd(1, .monotonic);
        try self.describe(a, client, now.ms, out);
        return null;
    }

    fn liveCount(self: *const Server) usize {
        var n: usize = 0;
        for (self.clients) |client| n += @intFromBool(client != null);
        return n;
    }

    fn describe(self: *const Server, a: *const Allocation, client: Client, now: i64, out: *stun.Writer) stun.Error!void {
        try out.xorAddress(stun.attr_xor_relayed, .{ .ip4 = .{ .bytes = self.config.policy.own, .port = a.port } });
        try out.xorAddress(stun.attr_xor_address, client.address());
        try writeLifetime(out, @intCast(@divFloor(a.until - now, 1000)));
    }

    fn accountFor(self: *Server, name: []const u8, now: i64) ?u16 {
        var free: ?u16 = null;
        for (&self.accounts, 0..) |*account, i| {
            if (account.name_len != 0 and std.mem.eql(u8, account.name[0..account.name_len], name)) return @intCast(i);
            if (free == null and account.live == 0 and (account.name_len == 0 or now - account.filled >= 1000)) free = @intCast(i);
        }
        const slot = &self.accounts[free orelse return null];
        slot.* = .{ .name_len = @intCast(name.len), .budget = self.config.bytes_per_second, .filled = now };
        @memcpy(slot.name[0..name.len], name);
        return free;
    }

    fn openRelayed(self: *const Server) ?struct { fd: posix.fd_t, port: u16 } {
        const addr: u32 = @bitCast(self.config.bind);
        const ports = self.config.ports orelse {
            const fd = udp.open(.{ .port = 0, .addr = addr }) catch return null;
            return .{ .fd = fd, .port = udp.boundPort(fd) orelse {
                _ = posix.system.close(fd);
                return null;
            } };
        };
        // A random start, so a peer cannot guess the next port.
        var seed: [4]u8 = undefined;
        bolt.quic.randomBytes(&seed);
        const count = @as(u32, ports.last - ports.first) + 1;
        const start = std.mem.readInt(u32, &seed, .big) % count;
        for (0..count) |i| {
            const port: u16 = @intCast(ports.first + (start + i) % count);
            const fd = udp.open(.{ .port = std.mem.nativeToBig(u16, port), .addr = addr }) catch continue;
            return .{ .fd = fd, .port = port };
        }
        return null;
    }

    const Owned = union(enum) { index: usize, refused: u16 };

    fn owned(self: *const Server, client: Client, user: User, now: i64) Owned {
        const i = self.find(client) orelse return .{ .refused = 437 };
        const a = &self.allocations[i];
        if (now >= a.until) return .{ .refused = 437 };
        if (!std.mem.eql(u8, a.username[0..a.username_len], user.username)) return .{ .refused = 441 };
        return .{ .index = i };
    }

    fn refresh(self: *Server, client: Client, msg: *const stun.Message, user: User, now: i64, out: *stun.Writer) stun.Error!?u16 {
        const i = switch (self.owned(client, user, now)) {
            .index => |i| i,
            .refused => |code| return code,
        };
        if (msg.find(stun.attr_family)) |family| {
            if (family.value.len != 4) return 400;
            if (family.value[0] != 1) return 443;
        }
        const seconds = lifetime(msg) catch return 400;
        if (seconds == 0) self.release(i) else self.allocations[i].until = now + @as(i64, seconds) * 1000;
        try writeLifetime(out, seconds);
        return null;
    }

    fn createPermission(self: *Server, client: Client, msg: *const stun.Message, user: User, now: i64) stun.Error!?u16 {
        const i = switch (self.owned(client, user, now)) {
            .index => |i| i,
            .refused => |code| return code,
        };
        var peers: [max_permissions]Peer = undefined;
        var n: usize = 0;
        var it = msg.attrs();
        while (it.next()) |attr| {
            if (attr.type_id != stun.attr_xor_peer) continue;
            if (n == peers.len) return 508;
            switch (self.readPeer(stun.readXorAddress(attr.value, msg.transaction) catch return 400)) {
                .peer => |peer| peers[n] = peer,
                .refused => |code| return code,
            }
            n += 1;
        }
        if (n == 0) return 400;
        for (peers[0..n]) |peer| if (!self.allocations[i].permit(peer.bytes, now)) return 508;
        return null;
    }

    fn channelBind(self: *Server, client: Client, msg: *const stun.Message, user: User, now: i64) stun.Error!?u16 {
        const i = switch (self.owned(client, user, now)) {
            .index => |i| i,
            .refused => |code| return code,
        };
        const value = (msg.find(stun.attr_channel) orelse return 400).value;
        if (value.len != 4) return 400;
        const number = std.mem.readInt(u16, value[0..2], .big);
        if (number < 0x4000 or number > 0x4fff) return 400;
        const address = msg.xorAddress(stun.attr_xor_peer) catch return 400;
        const peer = switch (self.readPeer(address orelse return 400)) {
            .peer => |peer| peer,
            .refused => |code| return code,
        };
        // A permission covers every port, but a channel names one.
        if (!self.config.policy.allows(peer)) return self.refusePeer();

        const a = &self.allocations[i];
        var free: ?*Channel = null;
        for (&a.channels) |*channel| {
            if (now >= channel.until) {
                if (free == null) free = channel;
                continue;
            }
            const same_number = channel.number == number;
            if (same_number != channel.peer.eql(peer)) return 400;
            if (same_number) {
                free = channel;
                break;
            }
        }
        const slot = free orelse return 508;
        if (!a.permit(peer.bytes, now)) return 508;
        slot.* = .{ .number = number, .peer = peer, .until = now + channel_ms };
        return null;
    }

    const ReadPeer = union(enum) { peer: Peer, refused: u16 };

    fn readPeer(self: *Server, address: stun.Address) ReadPeer {
        switch (address) {
            .ip4 => |ip4| {
                if (self.config.policy.check(ip4.bytes) == .no) return .{ .refused = self.refusePeer() };
                return .{ .peer = .{ .bytes = ip4.bytes, .port = ip4.port } };
            },
            .ip6 => |ip6| return .{ .refused = if (policy_mod.blockedIp6(&self.config.policy, ip6.bytes)) self.refusePeer() else 443 },
        }
    }

    fn refusePeer(self: *Server) u16 {
        _ = self.counts.refused_peers.fetchAdd(1, .monotonic);
        return 403;
    }
};

/// Missing is the default. Zero stays zero.
fn lifetime(msg: *const stun.Message) error{Malformed}!u32 {
    const attr = msg.find(stun.attr_lifetime) orelse return default_lifetime_s;
    if (attr.value.len != 4) return error.Malformed;
    const asked = std.mem.readInt(u32, attr.value[0..4], .big);
    return if (asked == 0) 0 else std.math.clamp(asked, default_lifetime_s, max_lifetime_s);
}

fn writeLifetime(out: *stun.Writer, seconds: u32) stun.Error!void {
    var value: [4]u8 = undefined;
    std.mem.writeInt(u32, &value, seconds, .big);
    try out.attr(stun.attr_lifetime, &value);
}

fn seal(out: *stun.Writer, msg: *const stun.Message, key: ?[]const u8) stun.Error![]const u8 {
    if (key) |k| try out.integrity(k);
    if (msg.find(stun.attr_fingerprint) != null) try out.fingerprint();
    return out.bytes();
}

fn bindingReply(msg: *const stun.Message, from: stun.Address, buf: []u8) stun.Error![]const u8 {
    var unknown: [16]u8 = undefined;
    const missing = unknownAttrs(msg, &unknown);
    var out = try stun.Writer.init(buf, if (missing.len == 0) .success else .failure, stun.binding, msg.transaction);
    if (missing.len == 0) {
        try out.xorAddress(stun.attr_xor_address, from);
    } else {
        try out.errorCode(420, reason(420));
        try out.attr(stun.attr_unknown, missing);
    }
    return seal(&out, msg, null);
}

/// An attribute below 0x8000 has to be understood (RFC 8489 §6.3.1). EVEN-PORT, RESERVATION-TOKEN, and
/// DONT-FRAGMENT are not.
fn unknownAttrs(msg: *const stun.Message, dst: *[16]u8) []const u8 {
    var n: usize = 0;
    var it = msg.attrs();
    while (it.next()) |attr| {
        if (attr.type_id >= 0x8000 or known(attr.type_id) or n == dst.len) continue;
        std.mem.writeInt(u16, dst[n..][0..2], attr.type_id, .big);
        n += 2;
    }
    return dst[0..n];
}

fn known(type_id: u16) bool {
    return switch (type_id) {
        stun.attr_username, stun.attr_integrity, stun.attr_realm, stun.attr_nonce => true,
        stun.attr_channel, stun.attr_lifetime, stun.attr_xor_peer, stun.attr_data => true,
        stun.attr_family, stun.attr_transport => true,
        else => false,
    };
}

fn reason(code: u16) []const u8 {
    return switch (code) {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        420 => "Unknown Attribute",
        437 => "Allocation Mismatch",
        438 => "Stale Nonce",
        440 => "Address Family not Supported",
        441 => "Wrong Credentials",
        442 => "Unsupported Transport Protocol",
        443 => "Peer Address Family Mismatch",
        486 => "Allocation Quota Reached",
        else => "Insufficient Capacity",
    };
}
