//! The stop path of `start`. A signal wakes a thread, which asks the worker to drain and then stops bolt.
const std = @import("std");
const bolt = @import("bolt");
const bind = @import("moq/bind.zig");
const posix = std.posix;

const step_ms = 50;
/// GOAWAY and queued objects go out in these steps. Sessions may close after them.
const announce_steps = 5;
/// Sessions that still have objects waiting are closed at this step.
const last_step = 40;

/// A byte on this pipe asks for the stop. Writing one is safe in a signal handler.
var wake: [2]posix.fd_t = .{ -1, -1 };
var udp_fd: posix.fd_t = -1;
var step: std.atomic.Value(u32) = .init(0);
var left: std.atomic.Value(usize) = .init(0);

const Installed = struct {
    int: posix.Sigaction,
    term: posix.Sigaction,

    pub fn restore(self: *const Installed) void {
        posix.sigaction(.INT, &self.int, null);
        posix.sigaction(.TERM, &self.term, null);
        const fds = wake;
        wake = .{ -1, -1 };
        for (fds) |fd| _ = posix.system.close(fd);
    }
};

pub fn install() !Installed {
    if (posix.errno(posix.system.pipe(&wake)) != .SUCCESS) return error.SystemResources;
    // The second signal of a kind ends the process at once.
    const act: posix.Sigaction = .{ .handler = .{ .handler = onSignal }, .mask = posix.sigemptyset(), .flags = posix.SA.RESETHAND };
    var old: Installed = undefined;
    posix.sigaction(.INT, &act, &old.int);
    posix.sigaction(.TERM, &act, &old.term);
    return old;
}

fn onSignal(_: posix.SIG) callconv(.c) void {
    stop();
}

/// Make `start` return. Joined MoQ sessions get GOAWAY and the objects already queued for them.
/// SIGINT and SIGTERM do the same.
pub fn stop() void {
    if (wake[1] >= 0) _ = posix.system.write(wake[1], "s", 1);
}

/// Waits for `stop`. Every MoQ session belongs to the worker thread, so the drain runs in its handler.
pub fn run(server: *bolt.Server) void {
    var byte: [1]u8 = undefined;
    while (posix.errno(posix.system.read(wake[0], &byte, 1)) == .INTR) {}
    if (server.udp_fd >= 0) {
        udp_fd = server.udp_fd;
        @atomicStore(bolt.Handler, &server.handler, &drain, .release);
        // Only a wait: poll skips a negative fd. An empty list has no valid address, and Linux answers EFAULT.
        var none = [_]posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
        for (0..last_step + 1) |i| {
            step.store(@intCast(i), .release);
            if (!knock(server.bound_lfd)) break;
            if (left.load(.acquire) == 0 and i >= announce_steps) break;
            _ = posix.poll(&none, step_ms) catch {};
        }
    }
    server.stop();
}

/// Answers every request while the server stops.
fn drain(_: *const bolt.Request, resp: *bolt.Response) void {
    const now = step.load(.acquire);
    left.store(bind.drain(if (now < announce_steps) .announce else if (now < last_step) .finish else .force), .release);
    bind.push(udp_fd);
    resp.status = 503;
    resp.body = "";
}

/// One HTTP request to our own listener. False when nothing answers.
fn knock(listener: posix.fd_t) bool {
    var to: posix.sockaddr.in = undefined;
    var len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
    if (posix.errno(posix.system.getsockname(listener, @ptrCast(&to), &len)) != .SUCCESS) return false;
    if (to.addr == 0) to.addr = @bitCast([4]u8{ 127, 0, 0, 1 });
    const rc = posix.system.socket(posix.AF.INET, posix.SOCK.STREAM, 0);
    if (posix.errno(rc) != .SUCCESS) return false;
    const fd: posix.fd_t = @intCast(rc);
    defer _ = posix.system.close(fd);
    if (posix.errno(posix.system.connect(fd, @ptrCast(&to), len)) != .SUCCESS) return false;
    const ask = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    if (posix.errno(posix.system.write(fd, ask, ask.len)) != .SUCCESS) return false;
    var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.IN, .revents = 0 }};
    return (posix.poll(&fds, 1000) catch 0) == 1;
}
