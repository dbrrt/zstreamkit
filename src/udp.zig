const std = @import("std");
const posix = std.posix;

pub const Peer = posix.sockaddr.in;

/// How long a stop can wait for the thread to notice.
const poll_ms = 100;

/// One IPv4 UDP socket on its own thread. `Context` has `onPacket(self, fd, packet, from)`.
/// The listener must not move between `start` and `stop`.
pub fn Listener(comptime Context: type) type {
    return struct {
        const Self = @This();

        context: *Context,
        fd: posix.fd_t = -1,
        port: u16 = 0,
        thread: ?std.Thread = null,
        stopping: std.atomic.Value(bool) = .init(false),

        pub fn start(self: *Self, address: []const u8, port: u16) !void {
            const ip4 = std.Io.net.Ip4Address.parse(address, port) catch return error.BadAddress;
            const fd = try open(.{
                .port = std.mem.nativeToBig(u16, ip4.port),
                .addr = @bitCast(ip4.bytes),
            });
            errdefer _ = posix.system.close(fd);
            self.port = boundPort(fd) orelse return error.AddressInUse;
            self.fd = fd;
            self.stopping.store(false, .release);
            self.thread = try std.Thread.spawn(.{}, run, .{self});
        }

        pub fn stop(self: *Self) void {
            const thread = self.thread orelse return;
            self.stopping.store(true, .release);
            thread.join();
            self.thread = null;
            _ = posix.system.close(self.fd);
            self.fd = -1;
        }

        fn run(self: *Self) void {
            var buf: [2048]u8 = undefined;
            while (!self.stopping.load(.acquire)) {
                var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
                const ready = posix.poll(&fds, poll_ms) catch continue;
                if (ready == 0) continue;
                // Bounded, so a flood cannot keep the stop flag from being read.
                for (0..64) |_| {
                    var from: Peer = undefined;
                    const n = receive(self.fd, &buf, &from) orelse break;
                    // A datagram that fills the buffer was cut short.
                    if (n == 0 or n == buf.len) continue;
                    self.context.onPacket(self.fd, buf[0..n], from);
                }
            }
        }
    };
}

/// SO_REUSEPORT stays off, so a port that another socket holds is an error.
pub fn open(address: Peer) error{AddressInUse}!posix.fd_t {
    const rc = posix.system.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    if (posix.errno(rc) != .SUCCESS) return error.AddressInUse;
    const fd: posix.fd_t = @intCast(rc);
    errdefer _ = posix.system.close(fd);
    try nonblocking(fd);
    if (posix.errno(posix.system.bind(fd, @ptrCast(&address), @sizeOf(Peer))) != .SUCCESS) return error.AddressInUse;
    return fd;
}

/// Also closes the socket on exec.
pub fn nonblocking(fd: posix.fd_t) error{AddressInUse}!void {
    _ = posix.system.fcntl(fd, posix.F.SETFD, @as(usize, posix.FD_CLOEXEC));
    const flags = posix.system.fcntl(fd, posix.F.GETFL, @as(usize, 0));
    if (posix.errno(flags) != .SUCCESS) return error.AddressInUse;
    const nonblock: usize = 1 << @bitOffsetOf(posix.O, "NONBLOCK");
    if (posix.errno(posix.system.fcntl(fd, posix.F.SETFL, @as(usize, @intCast(flags)) | nonblock)) != .SUCCESS) return error.AddressInUse;
}

/// Turn a socket option on. The caller works without it.
pub fn option(fd: posix.fd_t, level: i32, name: u32) void {
    const on: c_int = 1;
    _ = posix.system.setsockopt(fd, level, name, @ptrCast(&on), @sizeOf(c_int));
}

/// The local port of a bound socket, of any kind.
pub fn boundPort(fd: posix.fd_t) ?u16 {
    var bound: Peer = undefined;
    var len: posix.socklen_t = @sizeOf(Peer);
    if (posix.errno(posix.system.getsockname(fd, @ptrCast(&bound), &len)) != .SUCCESS) return null;
    return std.mem.bigToNative(u16, bound.port);
}

/// Null when nothing is waiting.
pub fn receive(fd: posix.fd_t, buf: []u8, from: *Peer) ?usize {
    var len: posix.socklen_t = @sizeOf(Peer);
    const rc = posix.system.recvfrom(fd, buf.ptr, buf.len, 0, @ptrCast(from), &len);
    if (posix.errno(rc) != .SUCCESS) return null;
    return @intCast(rc);
}

/// UDP may lose a packet, so a failed send is a lost packet.
pub fn send(fd: posix.fd_t, packet: []const u8, to: Peer) void {
    _ = posix.system.sendto(fd, packet.ptr, packet.len, 0, @ptrCast(&to), @sizeOf(Peer));
}

/// A loopback client for tests.
pub const TestClient = struct {
    fd: posix.fd_t,
    port: u16,

    pub fn init() !TestClient {
        const fd = try open(loopback(0));
        return .{ .fd = fd, .port = boundPort(fd) orelse return error.AddressInUse };
    }

    pub fn deinit(self: *TestClient) void {
        _ = posix.system.close(self.fd);
    }

    pub fn sendTo(self: *TestClient, port: u16, packet: []const u8) void {
        send(self.fd, packet, loopback(port));
    }

    /// Null when no reply arrives within `wait_ms`.
    pub fn reply(self: *TestClient, buf: []u8, wait_ms: i32) !?[]const u8 {
        var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&fds, wait_ms) == 0) return null;
        var from: Peer = undefined;
        const n = receive(self.fd, buf, &from) orelse return null;
        return buf[0..n];
    }
};

pub fn loopback(port: u16) Peer {
    return .{ .port = std.mem.nativeToBig(u16, port), .addr = @bitCast([4]u8{ 127, 0, 0, 1 }) };
}

test "a held port is refused and a stopped listener frees it" {
    const Sink = struct {
        fn onPacket(_: *@This(), _: posix.fd_t, _: []const u8, _: Peer) void {}
    };
    var sink: Sink = .{};
    var first: Listener(Sink) = .{ .context = &sink };
    try first.start("127.0.0.1", 0);
    const port = first.port;
    var second: Listener(Sink) = .{ .context = &sink };
    try std.testing.expectError(error.AddressInUse, second.start("127.0.0.1", port));
    first.stop();
    try second.start("127.0.0.1", port);
    second.stop();
    try std.testing.expectError(error.BadAddress, second.start("nowhere", 0));
}
