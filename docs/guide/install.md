---
title: Install
description: Zig 0.16.0, a clone, and the relay binary.
icon: download
order: 20
---

## Requirements

| Requirement | What you need |
| --- | --- |
| Zig | `0.16.0` |
| Other C libraries | None beyond libc |

## Build the relay

```bash
git clone https://github.com/dbrrt/zstreamkit.git
cd zstreamkit
zig build -Doptimize=ReleaseSafe
```

The binary is `zig-out/bin/zstreamkit`. `zig build run` starts it on `127.0.0.1:8080`.

## Flags

| Flag | What it does |
| --- | --- |
| `--addr` | Listen address. Default `127.0.0.1` |
| `--port` | Listen port. Default `8080` |
| `--api-key` | Room API key. Default `zstreamkit-dev` |
| `--http3` | Serve HTTP/3 and `moqt-23` on that port |
| `--cert` | Certificate PEM for HTTP/3 |
| `--key` | Key PEM for HTTP/3 |

`--http3` without `--cert` and `--key` uses the development certificate in the tree.

## Embed the relay

```bash
zig fetch --save git+https://github.com/dbrrt/zstreamkit.git
```

```zig build.zig
const zstreamkit_dep = b.dependency("zstreamkit", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("zstreamkit", zstreamkit_dep.module("zstreamkit"));
```

A checkout can point at a directory instead of a fetch.

```zig build.zig.zon
.zstreamkit = .{ .path = "../zstreamkit" },
```
