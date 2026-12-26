export const runCommand = "zig build run";

export const healthCommand = "curl -sS http://127.0.0.1:8080/v1/health";

export const healthBody = `{"ok":true,"moq":"draft-23","alpn":"moqt-23"}`;

export const roomFlow = `curl -sS -X POST http://127.0.0.1:8080/v1/rooms \\
  -H "authorization: Bearer zstreamkit-dev" \\
  -H "content-type: application/json" \\
  -d '{"name":"demo"}'`;

export const roomBody = `{"name":"demo","max":32,"moqt":"moqt://127.0.0.1:8080/demo"}`;

export const fetchCommand = "zig fetch --save git+https://github.com/dbrrt/zstreamkit.git";

export const startSample = `const zstreamkit = @import("zstreamkit");

pub fn main() !void {
    try zstreamkit.start(.{
        .address = "127.0.0.1",
        .port = 8080,
        .api_key = "change-me",
    });
}`;
