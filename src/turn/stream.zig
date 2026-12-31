//! One TCP or TLS client of the TURN port. Messages follow each other without a length prefix
//! (RFC 8489 §6.2.2, RFC 8656 §12.5).
const std = @import("std");
const bolt = @import("bolt");
const udp = @import("../udp.zig");
const stun = @import("stun.zig");
const packet_max = @import("server.zig").packet_max;

const posix = std.posix;
const Identity = bolt.quic_tls.Identity;

/// A TLS record adds this to what it carries.
const record_overhead = 22;
/// Media leaves this much of the queue to replies.
const control_room = 2048;

pub const Stream = struct {
    /// Media is dropped when the client reads too slowly. A lost reply would leave the client waiting,
    /// so without room for one the connection ends.
    pub const Kind = enum { control, media };

    fd: posix.fd_t,
    peer: udp.Peer,
    opened: i64,
    dead: bool = false,
    tls: ?bolt.tls.Session = null,
    in_len: usize = 0,
    out_len: usize = 0,
    in: [packet_max + 5120]u8 = undefined,
    out: [32 * 1024]u8 = undefined,

    pub fn init(self: *Stream, fd: posix.fd_t, peer: udp.Peer, identity: ?*const Identity, now: i64) !void {
        self.* = .{ .fd = fd, .peer = peer, .opened = now };
        const id = identity orelse return;
        var seed: [32]u8 = undefined;
        var random: [32]u8 = undefined;
        bolt.quic.randomBytes(&seed);
        bolt.quic.randomBytes(&random);
        self.tls = try bolt.tls.Session.initServer(id, seed, random);
    }

    /// Queue one message. `flush` sends it.
    pub fn write(self: *Stream, bytes: []const u8, kind: Kind) void {
        if (self.dead) return;
        const free = self.out.len - self.out_len;
        const need = bytes.len + if (self.tls == null) @as(usize, 0) else record_overhead;
        if (kind == .media and need + control_room > free) return;
        if (need > free) {
            self.dead = true;
            return;
        }
        if (self.tls) |*tls| {
            self.out_len += tls.seal(bytes, self.out[self.out_len..]) catch {
                self.dead = true;
                return;
            };
        } else {
            @memcpy(self.out[self.out_len..][0..bytes.len], bytes);
            self.out_len += bytes.len;
        }
    }

    pub fn flush(self: *Stream) void {
        if (self.dead or self.out_len == 0) return;
        const flags = if (@hasDecl(posix.MSG, "NOSIGNAL")) posix.MSG.NOSIGNAL else 0;
        const rc = posix.system.send(self.fd, &self.out, self.out_len, flags);
        switch (posix.errno(rc)) {
            .SUCCESS => {
                const n: usize = @intCast(rc);
                std.mem.copyForwards(u8, self.out[0 .. self.out_len - n], self.out[n..self.out_len]);
                self.out_len -= n;
            },
            .AGAIN, .INTR => {},
            else => self.dead = true,
        }
    }

    /// One read of the socket. False when nothing was waiting.
    pub fn fill(self: *Stream) bool {
        // A TLS session takes no more than what is left of one record.
        var wire: [5120]u8 = undefined;
        const room = if (self.tls) |*tls| tls.rec.len - tls.rec_len else self.in.len - self.in_len;
        const rc = posix.system.recv(self.fd, &wire, @min(room, wire.len), 0);
        switch (posix.errno(rc)) {
            .SUCCESS => {},
            .AGAIN, .INTR => return false,
            else => {
                self.dead = true;
                return false;
            },
        }
        if (rc == 0) {
            self.dead = true;
            return false;
        }
        self.feed(wire[0..@intCast(rc)]);
        return !self.dead;
    }

    fn feed(self: *Stream, wire: []const u8) void {
        if (self.tls) |*tls| {
            // The first record of TLS is a handshake. Without this check a plain client waits for a timeout.
            if (!tls.ready and tls.rec_len == 0 and wire[0] != 22 and wire[0] != 20 and wire[0] != 23) {
                self.dead = true;
                return;
            }
            const pushed = tls.push(wire, self.out[self.out_len..], self.in[self.in_len..]) catch {
                self.dead = true;
                return;
            };
            self.out_len += pushed.written;
            self.in_len += pushed.plain_len;
        } else {
            @memcpy(self.in[self.in_len..][0..wire.len], wire);
            self.in_len += wire.len;
        }
    }

    /// The next whole message. It stays valid until `skip`, which takes its length on the stream.
    pub fn next(self: *Stream, at: usize) ?struct { message: []const u8, size: usize } {
        const waiting = self.in[at..self.in_len];
        if (self.dead or waiting.len < 4) return null;
        const len = std.mem.readInt(u16, waiting[2..4], .big);
        const size = switch (waiting[0]) {
            0...3 => stun.header_len + @as(usize, len),
            0x40...0x4f => 4 + std.mem.alignForward(usize, len, 4),
            else => 0,
        };
        // Nothing marks the start of a message, so there is no way back from a bad one.
        if (size == 0 or size % 4 != 0 or size > packet_max) {
            self.dead = true;
            return null;
        }
        if (waiting.len < size) return null;
        return .{ .message = waiting[0..size], .size = size };
    }

    /// Forget the first `n` bytes.
    pub fn skip(self: *Stream, n: usize) void {
        std.mem.copyForwards(u8, self.in[0 .. self.in_len - n], self.in[n..self.in_len]);
        self.in_len -= n;
    }
};

test "messages survive any split of the stream" {
    var a_buf: [64]u8 = undefined;
    var a = try stun.Writer.init(&a_buf, .request, stun.binding, @splat(1));
    try a.attr(stun.attr_lifetime, "abcd");
    // Five bytes of media and three of padding, then a whole message.
    const wire = "\x40\x01\x00\x05hello\x00\x00\x00".* ++ "\x40\x02\x00\x04four".*;
    var all: [128]u8 = undefined;
    @memcpy(all[0..a.len], a.bytes());
    @memcpy(all[a.len..][0..wire.len], &wire);
    const total = a.len + wire.len;
    const stream = try std.testing.allocator.create(Stream);
    defer std.testing.allocator.destroy(stream);
    for (1..total + 1) |step| {
        try stream.init(-1, udp.loopback(1), null, 0);
        var got: [3][64]u8 = undefined;
        var lens: [3]usize = undefined;
        var n: usize = 0;
        var pos: usize = 0;
        while (pos < total) {
            const end = @min(total, pos + step);
            stream.feed(all[pos..end]);
            pos = end;
            var used: usize = 0;
            while (stream.next(used)) |one| : (used += one.size) {
                @memcpy(got[n][0..one.message.len], one.message);
                lens[n] = one.message.len;
                n += 1;
            }
            stream.skip(used);
        }
        try std.testing.expectEqual(@as(usize, 3), n);
        try std.testing.expectEqualSlices(u8, a.bytes(), got[0][0..lens[0]]);
        try std.testing.expectEqualSlices(u8, wire[0..12], got[1][0..lens[1]]);
        try std.testing.expectEqualSlices(u8, wire[12..], got[2][0..lens[2]]);
        try std.testing.expectEqual(@as(usize, 0), stream.in_len);
    }
}

test "a slow client loses media and keeps its replies" {
    const stream = try std.testing.allocator.create(Stream);
    defer std.testing.allocator.destroy(stream);
    try stream.init(-1, udp.loopback(1), null, 0);
    const media: [1200]u8 = @splat(7);
    for (0..100) |_| stream.write(&media, .media);
    const full = stream.out_len;
    try std.testing.expect(full <= stream.out.len - control_room);
    try std.testing.expectEqual(@as(usize, 0), full % media.len);
    stream.write(media[0..100], .control);
    try std.testing.expectEqual(full + 100, stream.out_len);
    try std.testing.expect(!stream.dead);
    for (0..100) |_| stream.write(&media, .control);
    try std.testing.expect(stream.dead);
}

test "bytes that start no message end the stream" {
    const stream = try std.testing.allocator.create(Stream);
    defer std.testing.allocator.destroy(stream);
    for ([_][]const u8{ "GET / HTTP/1.1", "\x00\x01\xff\xfc", "\x00\x01\x00\x03" }) |bytes| {
        try stream.init(-1, udp.loopback(1), null, 0);
        stream.feed(bytes);
        try std.testing.expect(stream.next(0) == null);
        try std.testing.expect(stream.dead);
    }
}
