//! The sockets of the TURN server, on one thread: the listeners, the client connections, and one relayed
//! socket for each allocation.
const std = @import("std");
const bolt = @import("bolt");
const udp = @import("../udp.zig");
const server_mod = @import("server.zig");
const Stream = @import("stream.zig").Stream;

const posix = std.posix;
const Server = server_mod.Server;
const Now = server_mod.Now;
const max_streams = server_mod.max_streams;
const max_allocations = server_mod.max_allocations;

/// How long a stop can wait for the thread to notice.
const poll_ms = 100;
/// A connection without an allocation is closed after this.
const idle_ms = 15_000;
/// Reads of one socket before the others get a turn.
const burst = 64;

pub const Listen = struct {
    address: [4]u8,
    /// UDP and TCP. Null opens neither.
    port: ?u16 = null,
    tls_port: ?u16 = null,
    cert_pem: []const u8 = "",
    key_pem: []const u8 = "",
};

/// It must not move between `start` and `stop`.
pub const Service = struct {
    server: Server,
    gpa: std.mem.Allocator,
    tcp_fd: posix.fd_t = -1,
    tls_fd: posix.fd_t = -1,
    port: u16 = 0,
    tls_port: u16 = 0,
    identity: bolt.quic_tls.Identity = undefined,
    thread: ?std.Thread = null,
    stopping: std.atomic.Value(bool) = .init(false),

    pub fn create(gpa: std.mem.Allocator, config: server_mod.Config, counts: *server_mod.Counts, listen: Listen) !*Service {
        const self = try gpa.create(Service);
        errdefer gpa.destroy(self);
        self.* = .{ .server = undefined, .gpa = gpa };
        self.server.init(config, counts);
        errdefer self.closeListeners();
        const addr: u32 = @bitCast(listen.address);
        if (listen.port) |port| {
            self.server.fd = try udp.open(.{ .port = std.mem.nativeToBig(u16, port), .addr = addr });
            self.port = udp.boundPort(self.server.fd) orelse return error.AddressInUse;
            self.tcp_fd = try openTcp(.{ .port = std.mem.nativeToBig(u16, self.port), .addr = addr });
        }
        if (listen.tls_port) |port| {
            self.identity = try bolt.quic_tls.loadIdentity(listen.cert_pem, listen.key_pem);
            self.tls_fd = try openTcp(.{ .port = std.mem.nativeToBig(u16, port), .addr = addr });
            self.tls_port = udp.boundPort(self.tls_fd) orelse return error.AddressInUse;
        }
        self.thread = try std.Thread.spawn(.{}, run, .{self});
        return self;
    }

    pub fn destroy(self: *Service) void {
        self.stopping.store(true, .release);
        if (self.thread) |thread| thread.join();
        for (0..max_streams) |i| if (self.server.streams[i] != null) self.drop(i);
        self.server.deinit();
        self.closeListeners();
        self.gpa.destroy(self);
    }

    fn closeListeners(self: *Service) void {
        for ([_]posix.fd_t{ self.server.fd, self.tcp_fd, self.tls_fd }) |fd| {
            if (fd >= 0) _ = posix.system.close(fd);
        }
    }

    const Source = union(enum) { udp, tcp, tls, stream: u16, relayed: u16 };
    const max_sources = 3 + max_streams + max_allocations;

    fn run(self: *Service) void {
        var fds: [max_sources]posix.pollfd = undefined;
        var sources: [max_sources]Source = undefined;
        while (!self.stopping.load(.acquire)) {
            const n = self.gather(&fds, &sources);
            _ = posix.poll(fds[0..n], poll_ms) catch continue;
            const now: Now = .read();
            // Last to first: the listeners come first in the list, and a slot they fill is read in the next round.
            var i = n;
            while (i > 0) {
                i -= 1;
                if (fds[i].revents != 0) self.serve(sources[i], now);
            }
            self.server.sweep(now.ms);
            for (0..max_streams) |s| {
                const stream = self.server.streams[s] orelse continue;
                stream.flush();
                if (now.ms - stream.opened >= idle_ms and !self.server.hasAllocation(@intCast(s))) stream.dead = true;
                if (stream.dead) self.drop(s);
            }
        }
    }

    fn gather(self: *Service, fds: *[max_sources]posix.pollfd, sources: *[max_sources]Source) usize {
        var n: usize = 0;
        const Add = struct {
            fn one(f: *[max_sources]posix.pollfd, s: *[max_sources]Source, at: *usize, fd: posix.fd_t, source: Source, events: i16) void {
                if (fd < 0) return;
                f[at.*] = .{ .fd = fd, .events = events, .revents = 0 };
                s[at.*] = source;
                at.* += 1;
            }
        };
        Add.one(fds, sources, &n, self.server.fd, .udp, posix.POLL.IN);
        Add.one(fds, sources, &n, self.tcp_fd, .tcp, posix.POLL.IN);
        Add.one(fds, sources, &n, self.tls_fd, .tls, posix.POLL.IN);
        for (self.server.streams, 0..) |slot, i| {
            const stream = slot orelse continue;
            const out: i16 = if (stream.out_len > 0) posix.POLL.OUT else 0;
            Add.one(fds, sources, &n, stream.fd, .{ .stream = @intCast(i) }, posix.POLL.IN | out);
        }
        for (self.server.clients, 0..) |client, i| {
            if (client != null) Add.one(fds, sources, &n, self.server.allocations[i].fd, .{ .relayed = @intCast(i) }, posix.POLL.IN);
        }
        return n;
    }

    fn serve(self: *Service, source: Source, now: Now) void {
        // One more than the longest packet, so a longer one is seen and not cut short.
        var buf: [server_mod.packet_max + 1]u8 = undefined;
        var from: udp.Peer = undefined;
        switch (source) {
            .udp => for (0..burst) |_| {
                const n = udp.receive(self.server.fd, &buf, &from) orelse return;
                if (n < buf.len) self.server.onPacket(.{ .addr = from }, buf[0..n], now);
            },
            .relayed => |i| for (0..burst) |_| {
                // The slot may have been freed since the poll.
                if (self.server.clients[i] == null) return;
                const n = udp.receive(self.server.allocations[i].fd, &buf, &from) orelse return;
                if (n < buf.len) self.server.onRelayed(i, buf[0..n], from, now);
            },
            .tcp => self.accept(self.tcp_fd, null, now),
            .tls => self.accept(self.tls_fd, &self.identity, now),
            .stream => |i| for (0..burst) |_| {
                const stream = self.server.streams[i] orelse return;
                if (!stream.fill()) return;
                var used: usize = 0;
                while (stream.next(used)) |one| : (used += one.size) {
                    self.server.onPacket(.{ .addr = stream.peer, .stream = i }, one.message, now);
                }
                stream.skip(used);
            },
        }
    }

    fn accept(self: *Service, listener: posix.fd_t, identity: ?*const bolt.quic_tls.Identity, now: Now) void {
        var peer: udp.Peer = undefined;
        var len: posix.socklen_t = @sizeOf(udp.Peer);
        const rc = posix.system.accept(listener, @ptrCast(&peer), &len);
        if (posix.errno(rc) != .SUCCESS) return;
        const fd: posix.fd_t = @intCast(rc);
        self.seat(fd, peer, identity, now) catch {
            _ = posix.system.close(fd);
        };
    }

    fn seat(self: *Service, fd: posix.fd_t, peer: udp.Peer, identity: ?*const bolt.quic_tls.Identity, now: Now) !void {
        const slot = for (&self.server.streams) |*slot| {
            if (slot.* == null) break slot;
        } else return error.Full;
        try udp.nonblocking(fd);
        udp.option(fd, posix.IPPROTO.TCP, posix.TCP.NODELAY);
        if (@hasDecl(posix.SO, "NOSIGPIPE")) udp.option(fd, posix.SOL.SOCKET, posix.SO.NOSIGPIPE);
        const stream = try self.gpa.create(Stream);
        errdefer self.gpa.destroy(stream);
        try stream.init(fd, peer, identity, now.ms);
        slot.* = stream;
    }

    fn drop(self: *Service, index: usize) void {
        const stream = self.server.streams[index].?;
        self.server.dropStream(@intCast(index));
        self.server.streams[index] = null;
        _ = posix.system.close(stream.fd);
        self.gpa.destroy(stream);
    }
};

fn openTcp(address: udp.Peer) error{AddressInUse}!posix.fd_t {
    const rc = posix.system.socket(posix.AF.INET, posix.SOCK.STREAM, 0);
    if (posix.errno(rc) != .SUCCESS) return error.AddressInUse;
    const fd: posix.fd_t = @intCast(rc);
    errdefer _ = posix.system.close(fd);
    // Without it a restart fails while old connections are in TIME_WAIT.
    udp.option(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR);
    try udp.nonblocking(fd);
    if (posix.errno(posix.system.bind(fd, @ptrCast(&address), @sizeOf(udp.Peer))) != .SUCCESS) return error.AddressInUse;
    if (posix.errno(posix.system.listen(fd, 128)) != .SUCCESS) return error.AddressInUse;
    return fd;
}
