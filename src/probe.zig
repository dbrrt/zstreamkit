//! Live client for the room relay. `h3` fetches /v1/health. `moq` opens two
//! moqt-23 sessions and checks that a subgroup object reaches the subscriber.
//! `goaway` joins one session and waits for the relay to stop.
//! `turn` allocates a relayed address and sends one packet through it and back.
const std = @import("std");
const posix = std.posix;
const bolt = @import("bolt");
const zstreamkit = @import("zstreamkit");

const quic = bolt.quic;
const quic_tls = bolt.quic_tls;
const stun = zstreamkit.stun;
const turn_client = zstreamkit.turn_client;

const usage =
    \\usage: zstreamkit-probe h3 <port>
    \\       zstreamkit-probe moq <port> <publisher token> <subscriber token>
    \\       zstreamkit-probe goaway <port> <token>
    \\       zstreamkit-probe turn <turn port> <username> <password>
    \\
    \\turn echoes from 127.0.0.1, so the relay needs --turn-allow 127.0.0.0/8.
    \\
;

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len == 2 and std.mem.eql(u8, args[1], "--help")) return std.debug.print(usage, .{});
    run(args) catch |err| {
        if (err == error.Usage) std.debug.print(usage, .{});
        return err;
    };
}

fn run(args: []const [:0]const u8) !void {
    if (args.len < 3) return error.Usage;
    const port = std.fmt.parseInt(u16, args[2], 10) catch return error.Usage;
    if (std.mem.eql(u8, args[1], "h3")) {
        var body: [512]u8 = undefined;
        const n = try http3Get(port, "/v1/health", "127.0.0.1", &body);
        std.debug.print("h3 {s}\n", .{body[0..n]});
        if (std.mem.indexOf(u8, body[0..n], "\"ok\":true") == null) return error.Health;
        return;
    }
    if (std.mem.eql(u8, args[1], "moq")) {
        if (args.len < 5) return error.Usage;
        try moqFanout(port, args[3], args[4]);
        std.debug.print("moq ok\n", .{});
        return;
    }
    if (std.mem.eql(u8, args[1], "goaway")) {
        if (args.len < 4) return error.Usage;
        try waitGoaway(port, args[3]);
        std.debug.print("goaway ok\n", .{});
        return;
    }
    if (std.mem.eql(u8, args[1], "turn")) {
        if (args.len < 5) return error.Usage;
        try turnEcho(port, args[3], args[4]);
        std.debug.print("turn ok\n", .{});
        return;
    }
    return error.Usage;
}

/// The peer is a second socket of this process. It sends back what the relay hands it.
fn turnEcho(port: u16, username: []const u8, password: []const u8) !void {
    const fd = try udpSocket();
    defer _ = posix.system.close(fd);
    const peer = try udpSocket();
    defer _ = posix.system.close(peer);
    var at: posix.sockaddr.in = .{ .port = 0, .addr = @bitCast([4]u8{ 127, 0, 0, 1 }) };
    var at_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
    if (posix.errno(posix.system.bind(peer, @ptrCast(&at), at_len)) != .SUCCESS) return error.Socket;
    if (posix.errno(posix.system.getsockname(peer, @ptrCast(&at), &at_len)) != .SUCCESS) return error.Socket;
    const address: stun.Address = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = std.mem.bigToNative(u16, at.port) } };

    var login: turn_client.Client = .{ .username = username, .password = password };
    var out: [1024]u8 = undefined;
    var in: [2048]u8 = undefined;
    const challenge = try turnAsk(fd, port, try login.allocate(&out), &in);
    if (turn_client.errorOf(&challenge) != 401) return error.Turn;
    try login.learn(&challenge);
    const allocated = try turnAsk(fd, port, try login.allocate(&out), &in);
    try turnAccepted(&login, &allocated);
    const relayed = switch ((try allocated.xorAddress(stun.attr_xor_relayed)) orelse return error.Turn) {
        .ip4 => |ip4| ip4,
        .ip6 => return error.Turn,
    };
    const permitted = try turnAsk(fd, port, try login.permit(&out, address), &in);
    try turnAccepted(&login, &permitted);

    var payload: [32]u8 = undefined;
    quic.randomBytes(&payload);
    try sendUdp(fd, port, try turn_client.sendTo(&out, address, &payload));
    if (!std.mem.eql(u8, try recvUdp(peer, &in), &payload)) return error.Turn;
    try sendUdp(peer, relayed.port, &payload);
    const back = try stun.read(try recvUdp(fd, &in));
    const data = back.find(stun.attr_data) orelse return error.Turn;
    if (back.method != stun.data or !std.mem.eql(u8, data.value, &payload)) return error.Turn;

    const closed = try turnAsk(fd, port, try login.refresh(&out, 0), &in);
    try turnAccepted(&login, &closed);
}

fn turnAsk(fd: posix.fd_t, port: u16, request: []const u8, in: []u8) !stun.Message {
    try sendUdp(fd, port, request);
    return stun.read(try recvUdp(fd, in));
}

fn turnAccepted(login: *const turn_client.Client, msg: *const stun.Message) !void {
    if (msg.class != .success) {
        std.debug.print("turn refused with {d}\n", .{turn_client.errorOf(msg) orelse 0});
        return error.Refused;
    }
    try msg.checkIntegrity(&login.key());
}

/// GOAWAY on the control stream, then the close of the connection.
fn waitGoaway(port: u16, token: []const u8) !void {
    var session = try Session.open(port, zstreamkit.alpn);
    defer session.close();
    var path: [400]u8 = undefined;
    var msg: [512]u8 = undefined;
    const setup_n = try zstreamkit.message.writeSetup(&msg, .{
        .authority = "127.0.0.1",
        .path = std.fmt.bufPrint(&path, "/demo?t={s}", .{token}) catch return error.NoSpace,
    });
    var frame: [600]u8 = undefined;
    try expectSetup(try session.roundtrip(frame[0..try quic.writeStream(&frame, 2, 0, msg[0..setup_n], false)]));
    std.debug.print("joined\n", .{});
    var told = false;
    while (true) {
        const payload = try session.recvApp();
        if (quic.closesConnection(payload)) return if (told) {} else error.Goaway;
        var bytes: [64]u8 = undefined;
        const n = appendStreams(payload, &bytes);
        const got = zstreamkit.message.readMessage(bytes[0..n]) catch continue;
        if (got.type_id == zstreamkit.message.goaway_type) told = true;
    }
}

fn moqFanout(port: u16, alice: []const u8, bob: []const u8) !void {
    var alice_conn = try Session.open(port, zstreamkit.alpn);
    defer alice_conn.close();
    var bob_conn = try Session.open(port, zstreamkit.alpn);
    defer bob_conn.close();

    var path: [400]u8 = undefined;
    const alice_path = std.fmt.bufPrint(&path, "/demo?t={s}", .{alice}) catch return error.NoSpace;
    var msg: [512]u8 = undefined;
    const setup_n = try zstreamkit.message.writeSetup(&msg, .{ .authority = "127.0.0.1", .path = alice_path });
    var frame: [600]u8 = undefined;
    const frame_n = try quic.writeStream(&frame, 2, 0, msg[0..setup_n], false);
    const setup_reply = try alice_conn.roundtrip(frame[0..frame_n]);
    try expectSetup(setup_reply);

    var bob_path_buf: [400]u8 = undefined;
    const bob_path = std.fmt.bufPrint(&bob_path_buf, "/demo?t={s}", .{bob}) catch return error.NoSpace;
    const bob_setup_n = try zstreamkit.message.writeSetup(&msg, .{ .authority = "127.0.0.1", .path = bob_path });
    const bob_frame_n = try quic.writeStream(&frame, 2, 0, msg[0..bob_setup_n], false);
    const bob_reply = try bob_conn.roundtrip(frame[0..bob_frame_n]);
    try expectSetup(bob_reply);

    const fields = [_][]const u8{ "demo", "alice" };
    const pub_n = try zstreamkit.message.writePublish(&msg, 1, &fields, "camera", 1);
    const pub_frame = try quic.writeStream(&frame, 0, 0, msg[0..pub_n], false);
    _ = try alice_conn.roundtrip(frame[0..pub_frame]);

    var encoded: [64]u8 = undefined;
    const enc_n = try zstreamkit.object.writeSubgroup(&encoded, 1, 4, 0, "idr");
    const obj_frame = try quic.writeStream(&frame, 6, 0, encoded[0..enc_n], true);
    try alice_conn.send(frame[0..obj_frame]);

    const sub_n = try zstreamkit.message.writeSubscribe(&msg, 1, &fields, "camera", null);
    const sub_frame = try quic.writeStream(&frame, 0, 0, msg[0..sub_n], false);
    try bob_conn.send(frame[0..sub_frame]);
    var first: [256]u8 = undefined;
    const payload = try nextObject(&bob_conn, &first);
    const got = try zstreamkit.object.readSubgroup(payload);
    if (!std.mem.eql(u8, got.payload, "idr")) return error.Object;

    const enc2 = try zstreamkit.object.writeSubgroup(&encoded, 1, 4, 1, "next");
    const obj2 = try quic.writeStream(&frame, 10, 0, encoded[0..enc2], true);
    try alice_conn.send(frame[0..obj2]);
    const forwarded_bytes = try nextObject(&bob_conn, &first);
    const forwarded = try zstreamkit.object.readSubgroup(forwarded_bytes);
    if (!std.mem.eql(u8, forwarded.payload, "next")) return error.Object;

    var big: [2000]u8 = undefined;
    @memset(&big, 'y');
    var big_wire: [2064]u8 = undefined;
    const big_n = try zstreamkit.object.writeSubgroup(&big_wire, 1, 5, 0, &big);
    const half = big_n / 2;
    var big_pkt: [1200]u8 = undefined;
    const n1 = try quic.writeStream(&big_pkt, 14, 0, big_wire[0..half], false);
    try alice_conn.send(big_pkt[0..n1]);
    const n2 = try quic.writeStream(&big_pkt, 14, half, big_wire[half..big_n], true);
    try alice_conn.send(big_pkt[0..n2]);
    var acc: [2200]u8 = undefined;
    var acc_n: usize = 0;
    var pulls: usize = 0;
    while (acc_n < big_n and pulls < 6) : (pulls += 1) {
        if (pulls > 0) {
            // A bare PING is shorter than the header-protection sample, so pad it.
            var ping: [32]u8 = .{0x01} ++ .{0} ** 31;
            try bob_conn.send(&ping);
        }
        const pkt = try bob_conn.recvApp();
        acc_n += appendObjects(pkt, acc[acc_n..]);
    }
    if (acc_n < big_n) return error.Object;
    const wide = try zstreamkit.object.readSubgroup(acc[0..big_n]);
    if (wide.payload.len != 2000 or !std.mem.allEqual(u8, wide.payload, 'y')) return error.Object;
}

fn appendStreams(payload: []const u8, dst: []u8) usize {
    const Box = struct {
        var buf: []u8 = &.{};
        var len: usize = 0;
        fn see(_: *anyopaque, slice: quic.StreamSlice) void {
            if (len + slice.data.len > buf.len) return;
            @memcpy(buf[len..][0..slice.data.len], slice.data);
            len += slice.data.len;
        }
    };
    Box.buf = dst;
    Box.len = 0;
    quic.readStreams(payload, undefined, Box.see);
    return Box.len;
}

fn expectSetup(payload: []const u8) !void {
    const Box = struct {
        var data: []const u8 = "";
        fn see(_: *anyopaque, slice: quic.StreamSlice) void {
            if (slice.data.len > data.len) data = slice.data;
        }
    };
    Box.data = "";
    quic.readStreams(payload, undefined, Box.see);
    if (Box.data.len == 0) return error.Setup;
    const msg = try zstreamkit.message.readMessage(Box.data);
    if (msg.type_id != zstreamkit.message.setup_type) return error.Setup;
}

/// A reply or a notify can arrive in the same packet as an object, or in one before it.
fn nextObject(session: *Session, dst: []u8) ![]const u8 {
    for (0..4) |_| {
        const n = appendObjects(try session.recvApp(), dst);
        if (n != 0) return dst[0..n];
    }
    return error.Object;
}

/// Only the streams the relay opens for objects. Stream 3 is its control stream.
fn appendObjects(payload: []const u8, dst: []u8) usize {
    const Box = struct {
        var buf: []u8 = &.{};
        var len: usize = 0;
        fn see(_: *anyopaque, slice: quic.StreamSlice) void {
            if (slice.id & 3 != 3 or slice.id == 3) return;
            if (len + slice.data.len > buf.len) return;
            @memcpy(buf[len..][0..slice.data.len], slice.data);
            len += slice.data.len;
        }
    };
    Box.buf = dst;
    Box.len = 0;
    quic.readStreams(payload, undefined, Box.see);
    return Box.len;
}

const Session = struct {
    fd: posix.fd_t,
    port: u16,
    client: quic_tls.Handshake,
    server_cid: [8]u8 = [_]u8{0} ** 8,
    local: [8]u8 = [_]u8{0} ** 8,
    original: [8]u8 = [_]u8{0} ** 8,
    have_server: bool = false,
    pn: u64 = 0,
    app_buf: [4096]u8 = undefined,
    app_len: usize = 0,

    fn open(port: u16, alpn: []const u8) !Session {
        const fd = try udpSocket();
        var seed: [32]u8 = undefined;
        var random_bytes: [32]u8 = undefined;
        var local: [8]u8 = undefined;
        var original: [8]u8 = undefined;
        quic.randomBytes(&seed);
        quic.randomBytes(&random_bytes);
        quic.randomBytes(&local);
        quic.randomBytes(&original);
        var client = try quic_tls.Handshake.initClient(seed, random_bytes, local, original);
        client.verify_cert_signature = false;
        try client.setAlpn(&.{alpn});
        try client.writeClientHello();
        var session = Session{
            .fd = fd,
            .port = port,
            .client = client,
            .local = local,
            .original = original,
        };
        try session.handshake();
        return session;
    }

    fn close(self: *Session) void {
        _ = posix.system.close(self.fd);
    }

    fn handshake(self: *Session) !void {
        var frame: [1200]u8 = undefined;
        var packet: [1500]u8 = undefined;
        const crypto_n = try quic.writeCrypto(&frame, self.client.initial_send[0..self.client.initial_send_len]);
        const keys = quic_tls.initialLevel(&self.original);
        const n = try quic.writeLongPacket(&packet, .initial, &self.original, &self.local, frame[0..crypto_n], keys.client, 0, 1200);
        try sendUdp(self.fd, self.port, packet[0..n]);

        var initial_re: CryptoReasm = .{};
        var hs_re: CryptoReasm = .{};
        var sent_fin = false;
        var attempt: usize = 0;
        while (attempt < 16) : (attempt += 1) {
            var buf: [4096]u8 = undefined;
            const got = recvUdp(self.fd, &buf) catch |err| {
                if (err == error.Timeout and !sent_fin) {
                    try sendUdp(self.fd, self.port, packet[0..n]);
                    continue;
                }
                return err;
            };
            if (got[0] & 0x80 == 0) continue;
            try ingestServer(&self.client, &self.server_cid, &self.have_server, &initial_re, &hs_re, got);
            if (self.client.done and self.have_server and !sent_fin) {
                const fin_n = try quic.writeCrypto(&frame, self.client.handshake_send[0..self.client.handshake_send_len]);
                const hs_keys = quic_tls.quicKeys(self.client.client_hs_secret, self.client.suite);
                const pkt_n = try quic.writeLongPacket(&packet, .handshake, &self.server_cid, &self.local, frame[0..fin_n], hs_keys, 0, 0);
                try sendUdp(self.fd, self.port, packet[0..pkt_n]);
                sent_fin = true;
                return;
            }
        }
        return error.Timeout;
    }

    fn send(self: *Session, frames: []const u8) !void {
        var packet: [1500]u8 = undefined;
        const app_c = quic_tls.quicKeys(self.client.client_app_secret, self.client.suite);
        const n = try quic.writeShortPacket(&packet, &self.server_cid, frames, app_c, self.pn);
        self.pn += 1;
        try sendUdp(self.fd, self.port, packet[0..n]);
    }

    fn roundtrip(self: *Session, frames: []const u8) ![]const u8 {
        try self.send(frames);
        return self.recvApp();
    }

    fn recvApp(self: *Session) ![]const u8 {
        var attempt: usize = 0;
        while (attempt < 8) : (attempt += 1) {
            var buf: [4096]u8 = undefined;
            const got = recvUdp(self.fd, &buf) catch |err| {
                if (err == error.Timeout) continue;
                return err;
            };
            if (got[0] & 0x80 != 0) continue;
            var plain: [4096]u8 = undefined;
            const app_s = quic_tls.quicKeys(self.client.server_app_secret, self.client.suite);
            const opened = quic.openShortPayload(got, 8, app_s, &plain) catch continue;
            if (opened.payload_len == 0) continue;
            const keep = @min(opened.payload_len, self.app_buf.len);
            @memcpy(self.app_buf[0..keep], plain[0..keep]);
            self.app_len = keep;
            return self.app_buf[0..self.app_len];
        }
        return error.Timeout;
    }
};

fn http3Get(port: u16, path: []const u8, authority: []const u8, body: []u8) !usize {
    var session = try Session.open(port, "h3");
    defer session.close();
    var req: [512]u8 = undefined;
    const req_n = try bolt.h3.writeGet(&req, path, authority);
    const payload = try session.roundtrip(req[0..req_n]);
    var wrapped: [4096]u8 = undefined;
    if (wrapped.len < payload.len) return error.NoSpace;
    @memcpy(wrapped[0..payload.len], payload);
    const reply = try bolt.h3.readReply(wrapped[0..payload.len], body);
    if (reply.status != 200) return error.Health;
    return reply.body_len;
}

const CryptoReasm = struct {
    buf: [8192]u8 = undefined,
    contig: usize = 0,
    fed: usize = 0,
};

fn ingestServer(
    client: *quic_tls.Handshake,
    server_cid: *[8]u8,
    have_server: *bool,
    initial_re: *CryptoReasm,
    hs_re: *CryptoReasm,
    datagram: []u8,
) !void {
    var plain: [4096]u8 = undefined;
    var offset: usize = 0;
    while (offset < datagram.len and (datagram[offset] & 0x80) != 0) {
        const hdr = try quic.peekLong(datagram[offset..]);
        if (hdr.version != quic.version_1) return error.Packet;
        if (hdr.kind != .initial and hdr.kind != .handshake) return error.Packet;
        const packet_len = hdr.pn_offset + @as(usize, @intCast(hdr.length));
        if (packet_len == 0 or offset + packet_len > datagram.len) return error.Packet;
        if (hdr.scid.len == 8) {
            @memcpy(server_cid, hdr.scid[0..8]);
            client.peer_cid = server_cid.*;
            have_server.* = true;
        }
        const packet = datagram[offset .. offset + packet_len];
        if (hdr.kind == .initial) {
            const keys = quic_tls.initialLevel(&client.original_dcid);
            const opened = try quic.openLongPayload(packet, keys.server, &plain);
            const fresh = try feedCrypto(initial_re, plain[0..opened.payload_len]);
            if (fresh.len != 0) try client.acceptInitial(fresh);
        } else {
            if (!client.hs_keys_ready) return error.Crypto;
            const keys = quic_tls.quicKeys(client.server_hs_secret, client.suite);
            const opened = try quic.openLongPayload(packet, keys, &plain);
            const fresh = try feedCrypto(hs_re, plain[0..opened.payload_len]);
            if (fresh.len != 0) try client.acceptHandshake(fresh);
        }
        offset += packet_len;
    }
}

fn feedCrypto(re: *CryptoReasm, payload: []const u8) ![]const u8 {
    var pos: usize = 0;
    while (pos < payload.len) {
        if (try quic.skipAuxFrame(payload, &pos)) continue;
        if (pos >= payload.len or payload[pos] != 0x06) return error.Packet;
        pos += 1;
        const off = try quic.readVarint(payload, &pos);
        const len = try quic.readVarint(payload, &pos);
        if (pos + len > payload.len) return error.Packet;
        const start: usize = @intCast(off);
        const n: usize = @intCast(len);
        if (start > re.contig or start + n > re.buf.len) return error.Packet;
        @memcpy(re.buf[start..][0..n], payload[pos..][0..n]);
        if (start + n > re.contig) re.contig = start + n;
        pos += n;
    }
    const out = re.buf[re.fed..re.contig];
    re.fed = re.contig;
    return out;
}

fn udpSocket() !posix.fd_t {
    const rc = posix.system.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    if (posix.errno(rc) != .SUCCESS) return error.Socket;
    const fd: posix.fd_t = @intCast(rc);
    _ = posix.system.fcntl(fd, posix.F.SETFD, @as(usize, posix.FD_CLOEXEC));
    const fl = posix.system.fcntl(fd, posix.F.GETFL, @as(usize, 0));
    if (posix.errno(fl) != .SUCCESS) {
        _ = posix.system.close(fd);
        return error.Socket;
    }
    const nonblock_bit: usize = 1 << @bitOffsetOf(posix.O, "NONBLOCK");
    const set = posix.system.fcntl(fd, posix.F.SETFL, @as(usize, @intCast(fl)) | nonblock_bit);
    if (posix.errno(set) != .SUCCESS) {
        _ = posix.system.close(fd);
        return error.Socket;
    }
    return fd;
}

fn sendUdp(fd: posix.fd_t, port: u16, bytes: []const u8) !void {
    const ip4 = std.Io.net.Ip4Address.parse("127.0.0.1", port) catch return error.Socket;
    const addr: posix.sockaddr.in = .{
        .port = std.mem.nativeToBig(u16, ip4.port),
        .addr = @bitCast(ip4.bytes),
    };
    const rc = posix.system.sendto(fd, bytes.ptr, bytes.len, 0, @ptrCast(&addr), @sizeOf(posix.sockaddr.in));
    if (posix.errno(rc) != .SUCCESS) return error.Socket;
}

fn recvUdp(fd: posix.fd_t, buf: []u8) ![]u8 {
    var pfd = [1]posix.pollfd{.{ .fd = fd, .events = posix.POLL.IN, .revents = 0 }};
    const ready = posix.poll(&pfd, 500) catch return error.Socket;
    if (ready == 0) return error.Timeout;
    var src: posix.sockaddr.in = undefined;
    var slen: posix.socklen_t = @sizeOf(posix.sockaddr.in);
    const rc = posix.system.recvfrom(fd, buf.ptr, buf.len, 0, @ptrCast(&src), &slen);
    if (posix.errno(rc) != .SUCCESS) return error.Socket;
    const n: usize = @intCast(rc);
    if (n == 0) return error.Socket;
    return buf[0..n];
}
