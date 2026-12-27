<h1 align="center">zstreamkit</h1>

<p align="center">
<b>A MoQ room relay for live media.</b>
</p>

<p align="center">
  <a href="https://ziglang.org/download/"><img alt="Zig 0.16.0" src="https://img.shields.io/badge/zig-0.16.0-f7a41d.svg" /></a>
</p>

<p align="center">
  <a href="https://dbrrt.github.io/zstreamkit/docs/">Docs</a> ·
  <a href="https://dbrrt.github.io/zstreamkit/demo/">Demo</a> ·
  <a href="#install">Install</a> ·
  <a href="#features">Features</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#build-from-source">Build from source</a> ·
  <a href="#security">Security</a>
</p>

```zig
const zstreamkit = @import("zstreamkit");

pub fn main() !void {
    try zstreamkit.start(.{
        .address = "127.0.0.1",
        .port = 8080,
        .api_key = "change-me",
    });
}
```

## Install

zstreamkit requires Zig 0.16.0. The same steps are in the [install guide](https://dbrrt.github.io/zstreamkit/docs/guide/install/).

```bash
git clone https://github.com/dbrrt/zstreamkit.git
cd zstreamkit
zig build -Doptimize=ReleaseSafe
```

The binary is `zig-out/bin/zstreamkit`.

To embed the relay, fetch the package and import the module.

```bash
zig fetch --save git+https://github.com/dbrrt/zstreamkit.git
```

```zig
const zstreamkit_dep = b.dependency("zstreamkit", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("zstreamkit", zstreamkit_dep.module("zstreamkit"));
```

A checkout can use `.zstreamkit = .{ .path = "../zstreamkit" }` instead of a fetch.

## Features

- Create a room, mint a token, and seat each participant over HTTP.
- A publisher POSTs an object. A subscriber polls the latest subgroup bytes.
- The [demo](https://dbrrt.github.io/zstreamkit/demo/) does that from a web page.
- `--http3` serves the room API and a native `moqt-23` session on the same port.
- Each room publishes a `catalog` track of who is publishing.
- `start` runs the same relay from your own process.

## Docs

[https://dbrrt.github.io/zstreamkit/docs/](https://dbrrt.github.io/zstreamkit/docs/)

## Quick start

Start the relay, then create a room.

Start the relay:

```bash
zig build run
```

Check health:

```bash
curl -sS http://127.0.0.1:8080/v1/health
```

Create a room:

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/rooms \
  -H "authorization: Bearer zstreamkit-dev" \
  -H "content-type: application/json" \
  -d '{"name":"demo"}'
```

The default listen address is `127.0.0.1:8080`. The default API key is `zstreamkit-dev`.

## Build from source

A checkout uses the install commands, then these tasks.

| Task | Description |
| --- | --- |
| `zig build` | Build the relay and the probe |
| `zig build test` | Run the tests |
| `zig build run` | Run the room relay |
| `zig build probe` | Speak HTTP/3 or `moqt-23` to a running relay |

## Security

The default API key is `zstreamkit-dev`. Pass `--api-key` before you listen on a public address.
