//! The TURN server against real loopback sockets, with a clock the test moves.
const std = @import("std");
const bolt = @import("bolt");
const udp = @import("../udp.zig");
const client_mod = @import("client.zig");
const credentials = @import("credentials.zig");
const policy_mod = @import("policy.zig");
const server_mod = @import("server.zig");
const service_mod = @import("service.zig");
const stun = @import("stun.zig");

const testing = std.testing;
const posix = std.posix;
const Now = server_mod.Now;
const secret = "turn-secret";
const loopback = [4]u8{ 127, 0, 0, 1 };

fn testConfig() server_mod.Config {
    var policy: policy_mod.Policy = .{ .own = loopback, .local = loopback, .allow_len = 1 };
    policy.allow[0] = policy_mod.Range.parse("127.0.0.0/8") catch unreachable;
    return .{ .secret = secret, .bind = loopback, .policy = policy };
}

fn at(port: u16) stun.Address {
    return .{ .ip4 = .{ .bytes = loopback, .port = port } };
}

const Rig = struct {
    server: *server_mod.Server,
    counts: *server_mod.Counts,
    now: Now = .{ .ms = 5000, .unix = 1_000_000 },

    fn init(config: server_mod.Config) !Rig {
        const server = try testing.allocator.create(server_mod.Server);
        errdefer testing.allocator.destroy(server);
        const counts = try testing.allocator.create(server_mod.Counts);
        counts.* = .{};
        server.init(config, counts);
        server.fd = try udp.open(udp.loopback(0));
        return .{ .server = server, .counts = counts };
    }

    fn deinit(self: *Rig) void {
        self.server.deinit();
        _ = posix.system.close(self.server.fd);
        testing.allocator.destroy(self.server);
        testing.allocator.destroy(self.counts);
    }

    fn advance(self: *Rig, seconds: i64) void {
        self.now.ms += seconds * 1000;
        self.now.unix += seconds;
        self.server.sweep(self.now.ms);
    }

    /// Hand each allocation what waits on its socket.
    fn pump(self: *Rig) void {
        var buf: [2048]u8 = undefined;
        var from: udp.Peer = undefined;
        for (0..server_mod.max_allocations) |i| {
            while (self.server.clients[i] != null) {
                const n = udp.receive(self.server.allocations[i].fd, &buf, &from) orelse break;
                self.server.onRelayed(i, buf[0..n], from, self.now);
            }
        }
    }
};

const User = struct {
    rig: *Rig,
    socket: udp.TestClient,
    login: client_mod.Client,
    name: [credentials.username_max]u8 = undefined,
    password: [credentials.password_len]u8 = undefined,
    buf: [2048]u8 = undefined,
    got: [2200]u8 = undefined,

    /// It has to stay where it is.
    fn init(self: *User, rig: *Rig, identity: []const u8) !void {
        self.* = .{ .rig = rig, .socket = try .init(), .login = undefined };
        const name = try credentials.username(&self.name, rig.now.unix + 7200, "demo", identity);
        self.password = credentials.password(secret, name);
        self.login = .{ .username = name, .password = &self.password };
    }

    fn deinit(self: *User) void {
        self.socket.deinit();
    }

    fn client(self: *const User) server_mod.Client {
        return .{ .addr = udp.loopback(self.socket.port) };
    }

    fn say(self: *User, bytes: []const u8) void {
        self.rig.server.onPacket(self.client(), bytes, self.rig.now);
    }

    /// Loopback takes a moment. Null when nothing comes for 100 ms.
    fn hear(self: *User) !?[]const u8 {
        for (0..20) |_| {
            self.rig.pump();
            if (try self.socket.reply(&self.got, 5)) |bytes| return bytes;
        }
        return null;
    }

    fn ask(self: *User, request: []const u8) !stun.Message {
        self.say(request);
        return stun.read((try self.hear()) orelse return error.NoReply);
    }

    /// The error code, or null for success.
    fn code(self: *User, request: []const u8) !?u16 {
        const msg = try self.ask(request);
        if (msg.class == .success) {
            try msg.checkIntegrity(&self.login.key());
            return null;
        }
        return client_mod.errorOf(&msg) orelse error.NoCode;
    }

    fn challenge(self: *User) !void {
        self.login.nonce_len = 0;
        const msg = try self.ask(try self.login.allocate(&self.buf));
        try testing.expectEqual(@as(?u16, 401), client_mod.errorOf(&msg));
        try self.login.learn(&msg);
    }

    /// The relayed port.
    fn allocated(self: *User) !u16 {
        try self.challenge();
        const msg = try self.ask(try self.login.allocate(&self.buf));
        if (msg.class != .success) return error.Refused;
        try msg.checkIntegrity(&self.login.key());
        const relayed = (try msg.xorAddress(stun.attr_xor_relayed)).?.ip4;
        try testing.expectEqual(self.rig.server.config.policy.own, relayed.bytes);
        return relayed.port;
    }
};

test "allocate asks for a signature, then gives one relayed address" {
    var rig = try Rig.init(testConfig());
    defer rig.deinit();
    var alice: User = undefined;
    try alice.init(&rig, "alice");
    defer alice.deinit();
    try alice.challenge();
    try testing.expectEqual(@as(u64, 0), rig.counts.auth_failures.load(.monotonic));

    const request = try alice.login.allocate(&alice.buf);
    const first = try alice.ask(request);
    try testing.expectEqual(stun.Class.success, first.class);
    try first.checkIntegrity(&alice.login.key());
    const relayed = (try first.xorAddress(stun.attr_xor_relayed)).?.ip4;
    try testing.expectEqual(alice.socket.port, (try first.xorAddress(stun.attr_xor_address)).?.ip4.port);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 2, 88 }, first.find(stun.attr_lifetime).?.value);
    // The same request again is a retransmission. A new one is not.
    const again = try alice.ask(request);
    try testing.expectEqual(relayed.port, (try again.xorAddress(stun.attr_xor_relayed)).?.ip4.port);
    try testing.expectEqual(@as(u64, 1), rig.counts.allocations.load(.monotonic));
    try testing.expectEqual(@as(?u16, 437), try alice.code(try alice.login.allocate(&alice.buf)));
}

test "a wrong password, an expired username, and an old nonce allocate nothing" {
    var rig = try Rig.init(testConfig());
    defer rig.deinit();
    var alice: User = undefined;
    try alice.init(&rig, "alice");
    defer alice.deinit();
    try alice.challenge();
    alice.login.password = "wrong";
    try testing.expectEqual(@as(?u16, 401), try alice.code(try alice.login.allocate(&alice.buf)));
    try testing.expectEqual(@as(u64, 1), rig.counts.auth_failures.load(.monotonic));
    alice.login.password = &alice.password;

    rig.advance(600);
    const stale = try alice.ask(try alice.login.allocate(&alice.buf));
    try testing.expectEqual(@as(?u16, 438), client_mod.errorOf(&stale));
    try alice.login.learn(&stale);
    // A nonce belongs to the address it was sent to.
    var mallory: User = undefined;
    try mallory.init(&rig, "mallory");
    defer mallory.deinit();
    try mallory.login.learn(&stale);
    try testing.expectEqual(@as(?u16, 438), try mallory.code(try mallory.login.allocate(&mallory.buf)));

    rig.advance(6600);
    const late = try alice.ask(try alice.login.allocate(&alice.buf));
    try alice.login.learn(&late);
    try testing.expectEqual(@as(?u16, 401), try alice.code(try alice.login.allocate(&alice.buf)));
    try testing.expectEqual(@as(u64, 0), rig.counts.allocations.load(.monotonic));
}

test "allocate refuses other transports, families, and EVEN-PORT" {
    var rig = try Rig.init(testConfig());
    defer rig.deinit();
    var alice: User = undefined;
    try alice.init(&rig, "alice");
    defer alice.deinit();
    try alice.challenge();
    const udp_transport = [4]u8{ 17, 0, 0, 0 };
    const cases = [_]struct { u16, [4]u8, [4]u8, u16 }{
        .{ stun.attr_transport, .{ 6, 0, 0, 0 }, udp_transport, 442 },
        .{ stun.attr_family, .{ 2, 0, 0, 0 }, udp_transport, 440 },
        .{ 0x0018, .{ 0x80, 0, 0, 0 }, udp_transport, 420 },
        .{ stun.attr_family, .{ 1, 0, 0, 0 }, @splat(0), 400 },
    };
    for (cases) |case| {
        var out = try client_mod.begin(&alice.buf, .request, stun.allocate);
        try out.attr(case[0], &case[1]);
        if (case[2][0] != 0) try out.attr(stun.attr_transport, &case[2]);
        try alice.login.sign(&out);
        try testing.expectEqual(@as(?u16, case[3]), try alice.code(out.bytes()));
    }
}

test "refresh extends, and a delete or the expiry closes the socket" {
    var rig = try Rig.init(testConfig());
    defer rig.deinit();
    var alice: User = undefined;
    try alice.init(&rig, "alice");
    defer alice.deinit();
    const port = try alice.allocated();
    try testing.expectError(error.AddressInUse, udp.open(udp.loopback(port)));
    rig.advance(590);
    try testing.expectEqual(@as(?u16, null), try alice.code(try alice.login.refresh(&alice.buf, 700)));
    rig.advance(690);
    try testing.expectEqual(@as(u64, 1), rig.counts.allocations.load(.monotonic));
    // The nonce is old by now, and the client is told.
    const stale = try alice.ask(try alice.login.refresh(&alice.buf, 0));
    try testing.expectEqual(@as(?u16, 438), client_mod.errorOf(&stale));
    try alice.login.learn(&stale);

    // Somebody else's credentials on the same address do not end it.
    var bob: User = undefined;
    try bob.init(&rig, "bob");
    defer bob.deinit();
    const mine = alice.login;
    alice.login.username = bob.login.username;
    alice.login.password = bob.login.password;
    try testing.expectEqual(@as(?u16, 441), try alice.code(try alice.login.refresh(&alice.buf, 0)));
    alice.login = mine;

    try testing.expectEqual(@as(?u16, null), try alice.code(try alice.login.refresh(&alice.buf, 0)));
    try expectFree(port);
    try testing.expectEqual(@as(?u16, 437), try alice.code(try alice.login.refresh(&alice.buf, 600)));

    const second = try alice.allocated();
    rig.advance(600);
    try expectFree(second);
    try testing.expectEqual(@as(u64, 0), rig.counts.allocations.load(.monotonic));
}

fn expectFree(port: u16) !void {
    const fd = try udp.open(udp.loopback(port));
    _ = posix.system.close(fd);
}

test "a blocked peer is 403 for a permission and for a channel" {
    var config = testConfig();
    config.policy = .{ .own = .{ 203, 0, 113, 5 }, .local = loopback, .media_port = 7000 };
    var rig = try Rig.init(config);
    defer rig.deinit();
    var alice: User = undefined;
    try alice.init(&rig, "alice");
    defer alice.deinit();
    _ = try alice.allocated();
    const mapped: stun.Address = .{ .ip6 = .{ .bytes = [_]u8{0} ** 10 ++ [_]u8{ 0xff, 0xff } ++ loopback, .port = 80 } };
    const metadata: stun.Address = .{ .ip4 = .{ .bytes = .{ 169, 254, 169, 254 }, .port = 80 } };
    for ([_]stun.Address{ at(80), mapped, metadata }) |peer| {
        try testing.expectEqual(@as(?u16, 403), try alice.code(try alice.login.permit(&alice.buf, peer)));
        try testing.expectEqual(@as(?u16, 403), try alice.code(try alice.login.bind(&alice.buf, 0x4000, peer)));
    }
    try testing.expectEqual(@as(u64, 6), rig.counts.refused_peers.load(.monotonic));
    const global: stun.Address = .{ .ip6 = .{ .bytes = [_]u8{ 0x20, 0x01 } ++ [_]u8{1} ** 14, .port = 80 } };
    try testing.expectEqual(@as(?u16, 443), try alice.code(try alice.login.permit(&alice.buf, global)));
    // The relay's own address is a peer on the media port and nowhere else.
    const media: stun.Address = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 5 }, .port = 7000 } };
    const shell: stun.Address = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 5 }, .port = 22 } };
    try testing.expectEqual(@as(?u16, null), try alice.code(try alice.login.permit(&alice.buf, media)));
    try testing.expectEqual(@as(?u16, null), try alice.code(try alice.login.bind(&alice.buf, 0x4000, media)));
    try testing.expectEqual(@as(?u16, 403), try alice.code(try alice.login.bind(&alice.buf, 0x4001, shell)));
}

test "the media socket is reached at its local address and answers as the public one" {
    var media = try udp.TestClient.init();
    defer media.deinit();
    var other = try udp.TestClient.init();
    defer other.deinit();
    var config = testConfig();
    config.policy = .{ .own = .{ 203, 0, 113, 5 }, .local = loopback, .media_port = media.port };
    var rig = try Rig.init(config);
    defer rig.deinit();
    var alice: User = undefined;
    try alice.init(&rig, "alice");
    defer alice.deinit();
    const port = try alice.allocated();
    const public: stun.Address = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 5 }, .port = media.port } };
    try testing.expectEqual(@as(?u16, null), try alice.code(try alice.login.permit(&alice.buf, public)));
    alice.say(try client_mod.sendTo(&alice.buf, public, "offer"));
    var got: [64]u8 = undefined;
    try testing.expectEqualStrings("offer", (try media.reply(&got, 1000)).?);
    // The permission covers the address, and the media port is still the only one.
    var shell = public;
    shell.ip4.port = other.port;
    alice.say(try client_mod.sendTo(&alice.buf, shell, "attack"));
    try testing.expect(try other.reply(&got, 50) == null);
    other.sendTo(port, "forged");
    media.sendTo(port, "answer");
    const msg = try stun.read((try alice.hear()).?);
    try testing.expectEqualStrings("answer", msg.find(stun.attr_data).?.value);
    try testing.expectEqual(public, (try msg.xorAddress(stun.attr_xor_peer)).?);
}

test "send and data carry bytes for the permitted peer until the permission ends" {
    var config = testConfig();
    config.policy.allow[0] = try .parse("127.0.0.1");
    var rig = try Rig.init(config);
    defer rig.deinit();
    var alice: User = undefined;
    try alice.init(&rig, "alice");
    defer alice.deinit();
    var peer = try udp.TestClient.init();
    defer peer.deinit();
    const port = try alice.allocated();
    var got: [2048]u8 = undefined;
    // Nothing passes either way before the permission.
    alice.say(try client_mod.sendTo(&alice.buf, at(peer.port), "early"));
    try testing.expect(try peer.reply(&got, 50) == null);
    peer.sendTo(port, "early");
    try testing.expect(try alice.hear() == null);

    try testing.expectEqual(@as(?u16, null), try alice.code(try alice.login.permit(&alice.buf, at(1))));
    var payload: [1201]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i *% 31);
    alice.say(try client_mod.sendTo(&alice.buf, at(peer.port), &payload));
    try testing.expectEqualSlices(u8, &payload, (try peer.reply(&got, 1000)).?);
    peer.sendTo(port, &payload);
    const msg = try stun.read((try alice.hear()).?);
    try testing.expectEqual(stun.Class.indication, msg.class);
    try testing.expectEqual(stun.data, msg.method);
    try testing.expectEqualSlices(u8, &payload, msg.find(stun.attr_data).?.value);
    try testing.expectEqual(at(peer.port), (try msg.xorAddress(stun.attr_xor_peer)).?);
    try testing.expectEqual(@as(u64, 2 * payload.len), rig.counts.relayed_bytes.load(.monotonic));

    // The other peer has no permission. macOS has no second loopback address, so the packet is handed over.
    var stranger = udp.loopback(peer.port);
    stranger.addr = @bitCast([4]u8{ 198, 51, 100, 1 });
    rig.server.onRelayed(0, "stranger", stranger, rig.now);
    try testing.expect(try alice.hear() == null);

    rig.advance(300);
    peer.sendTo(port, "late");
    try testing.expect(try alice.hear() == null);
    alice.say(try client_mod.sendTo(&alice.buf, at(peer.port), "late"));
    try testing.expect(try peer.reply(&got, 50) == null);
}

test "a channel carries bytes both ways, refuses a conflict, and ends" {
    var rig = try Rig.init(testConfig());
    defer rig.deinit();
    var alice: User = undefined;
    try alice.init(&rig, "alice");
    defer alice.deinit();
    var peer = try udp.TestClient.init();
    defer peer.deinit();
    const port = try alice.allocated();
    try testing.expectEqual(@as(?u16, null), try alice.code(try alice.login.bind(&alice.buf, 0x4001, at(peer.port))));
    try testing.expectEqual(@as(?u16, 400), try alice.code(try alice.login.bind(&alice.buf, 0x4001, at(9))));
    try testing.expectEqual(@as(?u16, 400), try alice.code(try alice.login.bind(&alice.buf, 0x4002, at(peer.port))));
    try testing.expectEqual(@as(?u16, 400), try alice.code(try alice.login.bind(&alice.buf, 0x5000, at(9))));

    var got: [64]u8 = undefined;
    alice.say("\x40\x01\x00\x05media");
    try testing.expectEqualStrings("media", (try peer.reply(&got, 1000)).?);
    peer.sendTo(port, "reply");
    try testing.expectEqualStrings("\x40\x01\x00\x05reply", (try alice.hear()).?);
    // A length past the packet, and a channel nobody bound.
    alice.say("\x40\x01\x00\x06media");
    alice.say("\x40\x09\x00\x05media");
    try testing.expect(try peer.reply(&got, 50) == null);

    // Binding again extends it. The allocation is refreshed on the way.
    rig.advance(500);
    try testing.expectEqual(@as(?u16, null), try alice.code(try alice.login.refresh(&alice.buf, 3600)));
    try testing.expectEqual(@as(?u16, null), try alice.code(try alice.login.bind(&alice.buf, 0x4001, at(peer.port))));
    rig.advance(599);
    alice.say("\x40\x01\x00\x05still");
    try testing.expectEqualStrings("still", (try peer.reply(&got, 1000)).?);
    rig.advance(1);
    alice.say("\x40\x01\x00\x05ended");
    try testing.expect(try peer.reply(&got, 50) == null);
}

test "relayed ports stay in the range, and a full range is 508" {
    // Two neighbours that are free now.
    const base = while (true) {
        var probe = try udp.TestClient.init();
        const port = probe.port;
        probe.deinit();
        if (port == std.math.maxInt(u16)) continue;
        const fd = udp.open(udp.loopback(port + 1)) catch continue;
        _ = posix.system.close(fd);
        break port;
    };
    var config = testConfig();
    config.ports = .{ .first = base, .last = base + 1 };
    config.policy.own = .{ 203, 0, 113, 5 };
    var rig = try Rig.init(config);
    defer rig.deinit();
    var users: [3]User = undefined;
    for (&users) |*user| try user.init(&rig, "alice");
    defer for (&users) |*user| user.deinit();
    const a = try users[0].allocated();
    const b = try users[1].allocated();
    try testing.expect(a != b and a >= base and a <= base + 1 and b >= base and b <= base + 1);
    try users[2].challenge();
    try testing.expectEqual(@as(?u16, 508), try users[2].code(try users[2].login.allocate(&users[2].buf)));

    try testing.expectEqual(server_mod.Ports{ .first = 50000, .last = 50001 }, try server_mod.Ports.parse("50000-50001"));
    for ([_][]const u8{ "", "50000", "2-1", "0-9", "1-70000" }) |text| {
        try testing.expectError(error.BadPorts, server_mod.Ports.parse(text));
    }
}

test "the allocation, total, and rate caps hold for one identity and leave another alone" {
    var config = testConfig();
    config.per_identity = 2;
    config.total = 3;
    config.bytes_per_second = 1000;
    var rig = try Rig.init(config);
    defer rig.deinit();
    var users: [5]User = undefined;
    for (&users, [_][]const u8{ "alice", "alice", "alice", "bob", "carol" }) |*user, name| try user.init(&rig, name);
    defer for (&users) |*user| user.deinit();
    _ = try users[0].allocated();
    _ = try users[1].allocated();
    try users[2].challenge();
    try testing.expectEqual(@as(?u16, 486), try users[2].code(try users[2].login.allocate(&users[2].buf)));
    _ = try users[3].allocated();
    try users[4].challenge();
    try testing.expectEqual(@as(?u16, 508), try users[4].code(try users[4].login.allocate(&users[4].buf)));

    var peer = try udp.TestClient.init();
    defer peer.deinit();
    for ([_]usize{ 0, 1, 3 }) |i| {
        try testing.expectEqual(@as(?u16, null), try users[i].code(try users[i].login.bind(&users[i].buf, 0x4000, at(peer.port))));
    }
    const block = "\x40\x00\x02\x58" ++ [_]u8{'x'} ** 600;
    var got: [1024]u8 = undefined;
    // Two allocations of alice share one budget.
    users[0].say(block);
    users[1].say(block);
    try testing.expect(try peer.reply(&got, 1000) != null);
    try testing.expect(try peer.reply(&got, 50) == null);
    users[3].say(block);
    try testing.expect(try peer.reply(&got, 1000) != null);
    // A new allocation does not start with a new budget.
    try testing.expectEqual(@as(?u16, null), try users[0].code(try users[0].login.refresh(&users[0].buf, 0)));
    try testing.expectEqual(@as(?u16, null), try users[1].code(try users[1].login.refresh(&users[1].buf, 0)));
    _ = try users[0].allocated();
    try testing.expectEqual(@as(?u16, null), try users[0].code(try users[0].login.bind(&users[0].buf, 0x4000, at(peer.port))));
    users[0].say(block);
    try testing.expect(try peer.reply(&got, 50) == null);
    rig.advance(1);
    users[0].say(block);
    try testing.expect(try peer.reply(&got, 1000) != null);
}

/// A blocking stream client. With `tls` it is bolt's own TLS client.
const Wire = struct {
    fd: posix.fd_t,
    port: u16,
    tls: ?bolt.tls.Session = null,
    in: [4096]u8 = undefined,
    len: usize = 0,

    fn open(port: u16) !Wire {
        const fd: posix.fd_t = @intCast(posix.system.socket(posix.AF.INET, posix.SOCK.STREAM, 0));
        const to = udp.loopback(port);
        if (posix.errno(posix.system.connect(fd, @ptrCast(&to), @sizeOf(udp.Peer))) != .SUCCESS) return error.Connect;
        return .{ .fd = fd, .port = udp.boundPort(fd).? };
    }

    fn close(self: *Wire) void {
        _ = posix.system.close(self.fd);
    }

    fn handshake(self: *Wire) !void {
        self.tls = try .initClient(@splat(3), @splat(4), .http1);
        var hello: [512]u8 = undefined;
        const n = try self.tls.?.clientHello(&hello);
        self.raw(hello[0..n]);
        while (!self.tls.?.ready) if (!try self.read()) return error.Closed;
    }

    fn raw(self: *Wire, bytes: []const u8) void {
        _ = posix.system.send(self.fd, bytes.ptr, bytes.len, 0);
    }

    fn send(self: *Wire, bytes: []const u8) !void {
        if (self.tls) |*tls| {
            var out: [2300]u8 = undefined;
            return self.raw(out[0..try tls.seal(bytes, &out)]);
        }
        self.raw(bytes);
    }

    /// False when the server closed the connection.
    fn read(self: *Wire) !bool {
        var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&fds, 3000) == 0) return error.Timeout;
        var buf: [2048]u8 = undefined;
        const rc = posix.system.recv(self.fd, &buf, buf.len, 0);
        if (rc <= 0) return false;
        const got = buf[0..@intCast(rc)];
        if (self.tls) |*tls| {
            var out: [1024]u8 = undefined;
            const pushed = try tls.push(got, &out, self.in[self.len..]);
            if (pushed.written > 0) self.raw(out[0..pushed.written]);
            self.len += pushed.plain_len;
        } else {
            @memcpy(self.in[self.len..][0..got.len], got);
            self.len += got.len;
        }
        return true;
    }

    fn message(self: *Wire, dst: []u8) ![]const u8 {
        while (true) {
            if (self.len >= 4) {
                const len = std.mem.readInt(u16, self.in[2..4], .big);
                const size = if (self.in[0] < 4) 20 + @as(usize, len) else 4 + std.mem.alignForward(usize, len, 4);
                if (self.len >= size) {
                    @memcpy(dst[0..size], self.in[0..size]);
                    std.mem.copyForwards(u8, self.in[0 .. self.len - size], self.in[size..self.len]);
                    self.len -= size;
                    return dst[0..size];
                }
            }
            if (!try self.read()) return error.Closed;
        }
    }
};

fn relayOverStream(wire: *Wire, counts: *server_mod.Counts) !void {
    var name_buf: [credentials.username_max]u8 = undefined;
    const name = try credentials.username(&name_buf, Now.read().unix + 60, "demo", "alice");
    const password = credentials.password(secret, name);
    var login: client_mod.Client = .{ .username = name, .password = &password };
    var buf: [2048]u8 = undefined;
    var got: [2048]u8 = undefined;
    try wire.send(try login.allocate(&buf));
    var msg = try stun.read(try wire.message(&got));
    try testing.expectEqual(@as(?u16, 401), client_mod.errorOf(&msg));
    try login.learn(&msg);
    // In two parts, so the server has to wait for the second.
    const request = try login.allocate(&buf);
    try wire.send(request[0..33]);
    try wire.send(request[33..]);
    msg = try stun.read(try wire.message(&got));
    try testing.expectEqual(stun.Class.success, msg.class);
    try testing.expectEqual(wire.port, (try msg.xorAddress(stun.attr_xor_address)).?.ip4.port);
    const relayed = (try msg.xorAddress(stun.attr_xor_relayed)).?.ip4.port;

    var peer = try udp.TestClient.init();
    defer peer.deinit();
    // The bind and the first media leave together.
    const bind = try login.bind(&buf, 0x4000, at(peer.port));
    const media = "\x40\x00\x00\x05hello\x00\x00\x00";
    @memcpy(buf[bind.len..][0..media.len], media);
    try wire.send(buf[0 .. bind.len + media.len]);
    msg = try stun.read(try wire.message(&got));
    try testing.expectEqual(stun.Class.success, msg.class);
    var echo: [64]u8 = undefined;
    try testing.expectEqualStrings("hello", (try peer.reply(&echo, 3000)).?);
    peer.sendTo(relayed, "bye");
    try testing.expectEqualStrings("\x40\x00\x00\x03bye\x00", try wire.message(&got));
    try testing.expectEqual(@as(u64, 1), counts.allocations.load(.monotonic));
}

fn expectNoAllocation(counts: *server_mod.Counts) !void {
    // Only a wait: poll skips a negative fd. An empty list has no valid address, and Linux answers EFAULT.
    var none = [_]posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
    for (0..100) |_| {
        if (counts.allocations.load(.monotonic) == 0) return;
        _ = try posix.poll(&none, 20);
    }
    return error.StillOpen;
}

test "a tcp client allocates and passes media, and its close frees the allocation" {
    var counts: server_mod.Counts = .{};
    const service = try service_mod.Service.create(testing.allocator, testConfig(), &counts, .{ .address = loopback, .port = 0 });
    defer service.destroy();
    {
        var wire = try Wire.open(service.port);
        defer wire.close();
        try relayOverStream(&wire, &counts);
    }
    try expectNoAllocation(&counts);
}

test "a tls client allocates and passes media, and a plain client is closed" {
    var counts: server_mod.Counts = .{};
    const service = try service_mod.Service.create(testing.allocator, testConfig(), &counts, .{
        .address = loopback,
        .tls_port = 0,
        .cert_pem = @embedFile("../dev/localhost.cert.pem"),
        .key_pem = @embedFile("../dev/localhost.key.pem"),
    });
    defer service.destroy();
    {
        var wire = try Wire.open(service.tls_port);
        defer wire.close();
        try wire.handshake();
        try relayOverStream(&wire, &counts);
    }
    try expectNoAllocation(&counts);

    var plain = try Wire.open(service.tls_port);
    defer plain.close();
    var buf: [256]u8 = undefined;
    var out = try client_mod.begin(&buf, .request, stun.binding);
    try out.fingerprint();
    try plain.send(out.bytes());
    try testing.expect(!try plain.read());
}

test "a binding request on udp returns the sender address" {
    var counts: server_mod.Counts = .{};
    const service = try service_mod.Service.create(testing.allocator, testConfig(), &counts, .{ .address = loopback, .port = 0 });
    defer service.destroy();
    var client = try udp.TestClient.init();
    defer client.deinit();
    var buf: [128]u8 = undefined;
    var out = try client_mod.begin(&buf, .request, stun.binding);
    try out.fingerprint();
    // The malformed packet goes first. The only reply has to be for the good one.
    client.sendTo(service.port, out.bytes()[0..21]);
    client.sendTo(service.port, out.bytes());
    var got: [256]u8 = undefined;
    const msg = try stun.read((try client.reply(&got, 2000)) orelse return error.NoReply);
    try testing.expectEqual(stun.Class.success, msg.class);
    try testing.expectEqual(buf[8..20].*, msg.transaction);
    try testing.expect(msg.find(stun.attr_fingerprint) != null);
    try testing.expectEqual(at(client.port), (try msg.xorAddress(stun.attr_xor_address)).?);
    try testing.expect(try client.reply(&got, 50) == null);
}

test "an unknown required attribute is 420 and other messages get no reply" {
    var rig = try Rig.init(testConfig());
    defer rig.deinit();
    var alice: User = undefined;
    try alice.init(&rig, "alice");
    defer alice.deinit();
    var out = try client_mod.begin(&alice.buf, .request, stun.binding);
    try out.attr(0x7abc, "x");
    const msg = try alice.ask(out.bytes());
    try testing.expectEqual(@as(?u16, 420), client_mod.errorOf(&msg));
    try testing.expectEqualSlices(u8, &.{ 0x7a, 0xbc }, msg.find(stun.attr_unknown).?.value);
    alice.say((try client_mod.begin(&alice.buf, .success, stun.binding)).bytes());
    alice.say((try client_mod.begin(&alice.buf, .request, 0x00b)).bytes());
    try testing.expect(try alice.hear() == null);
}
