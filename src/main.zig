const std = @import("std");
const zstreamkit = @import("zstreamkit");

const dev_cert = @embedFile("dev/localhost.cert.pem");
const dev_key = @embedFile("dev/localhost.key.pem");
const default_key = zstreamkit.default_api_key;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    var address: []const u8 = "127.0.0.1";
    var port: u16 = 8080;
    var http3 = false;
    var api_key: []const u8 = default_key;
    var cert: []const u8 = dev_cert;
    var key: []const u8 = dev_key;
    var rtc_port: ?u16 = null;
    var turn_port: ?u16 = null;
    var turns_port: ?u16 = null;
    var turn_secret: []const u8 = "";
    var turn_ports: []const u8 = "";
    var turn_allow: std.ArrayList([]const u8) = .empty;
    var external_ip: []const u8 = "";

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--http3")) {
            http3 = true;
        } else if (std.mem.eql(u8, arg, "--addr")) {
            i += 1;
            if (i >= args.len) return error.MissingAddr;
            address = args[i];
        } else if (std.mem.eql(u8, arg, "--port")) {
            i += 1;
            if (i >= args.len) return error.MissingPort;
            port = std.fmt.parseInt(u16, args[i], 10) catch return error.BadPort;
        } else if (std.mem.eql(u8, arg, "--api-key")) {
            i += 1;
            if (i >= args.len) return error.MissingApiKey;
            api_key = args[i];
        } else if (std.mem.eql(u8, arg, "--cert")) {
            i += 1;
            if (i >= args.len) return error.MissingCert;
            cert = try readPem(arena, init.io, args[i]);
        } else if (std.mem.eql(u8, arg, "--key")) {
            i += 1;
            if (i >= args.len) return error.MissingKey;
            key = try readPem(arena, init.io, args[i]);
        } else if (std.mem.eql(u8, arg, "--rtc-port")) {
            i += 1;
            if (i >= args.len) return error.MissingRtcPort;
            rtc_port = std.fmt.parseInt(u16, args[i], 10) catch return error.BadPort;
        } else if (std.mem.eql(u8, arg, "--turn-port")) {
            i += 1;
            if (i >= args.len) return error.MissingTurnPort;
            turn_port = std.fmt.parseInt(u16, args[i], 10) catch return error.BadPort;
        } else if (std.mem.eql(u8, arg, "--turns-port")) {
            i += 1;
            if (i >= args.len) return error.MissingTurnsPort;
            turns_port = std.fmt.parseInt(u16, args[i], 10) catch return error.BadPort;
        } else if (std.mem.eql(u8, arg, "--turn-secret")) {
            i += 1;
            if (i >= args.len or args[i].len == 0) return error.MissingTurnSecret;
            turn_secret = args[i];
        } else if (std.mem.eql(u8, arg, "--turn-ports")) {
            i += 1;
            if (i >= args.len) return error.MissingTurnPorts;
            turn_ports = args[i];
        } else if (std.mem.eql(u8, arg, "--turn-allow")) {
            i += 1;
            if (i >= args.len) return error.MissingTurnAllow;
            try turn_allow.append(arena, args[i]);
        } else if (std.mem.eql(u8, arg, "--external-ip")) {
            i += 1;
            if (i >= args.len) return error.MissingExternalIp;
            external_ip = args[i];
        } else if (std.mem.eql(u8, arg, "--help")) {
            std.log.info(
                "usage: zstreamkit [--addr 127.0.0.1] [--port 8080] [--http3] [--cert file] [--key file] [--api-key secret] [--rtc-port port] [--turn-port port] [--turns-port port] [--turn-secret secret] [--turn-ports first-last] [--turn-allow range] [--external-ip address]",
                .{},
            );
            return;
        } else {
            std.log.err("unknown argument: {s}", .{arg});
            return error.BadArgument;
        }
    }

    if (http3) {
        std.log.info("zstreamkit on {s}:{d}  HTTP/1.1 HTTP/2 HTTP/3 (alpn h3)", .{ address, port });
    } else {
        std.log.info("zstreamkit on http://{s}:{d}/  HTTP/1.1 HTTP/2", .{ address, port });
    }
    std.log.info("moq draft-23 relay  native alpn {s}  GET /v1", .{zstreamkit.alpn});
    if (std.mem.eql(u8, api_key, default_key)) {
        std.log.info("api key {s}", .{default_key});
    }
    try zstreamkit.start(.{
        .address = address,
        .port = port,
        .http3 = http3,
        .cert_pem = cert,
        .key_pem = key,
        .api_key = api_key,
        .rtc_port = rtc_port,
        .turn_port = turn_port,
        .turns_port = turns_port,
        .turn_secret = turn_secret,
        .turn_ports = turn_ports,
        .turn_allow = turn_allow.items,
        .external_ip = external_ip,
    });
}

fn readPem(arena: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    var file = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    const buf = try arena.alloc(u8, 8192);
    const n = try file.readPositionalAll(io, buf, 0);
    if (n == 0 or n == buf.len) return error.Crypto;
    return buf[0..n];
}
