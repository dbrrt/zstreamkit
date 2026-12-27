---
title: Demo
description: Connect a web page to a running relay and pass an object.
icon: monitor
order: 25
---

The [demo](https://dbrrt.github.io/zstreamkit/demo/) talks to a relay over HTTP. Start the relay, then connect the page.

```bash
zig build run
```

The default relay is `http://127.0.0.1:8080`. The default API key is `zstreamkit-dev`.

## Same machine

Open the demo, connect, and start the room. alice posts an object. bob polls the subgroup bytes.

A browser on the docs site asks before it calls a relay on this machine. Allow that request.

## Another machine

Listen on every interface, then open the relay address.

```bash
zig build run -- --addr 0.0.0.0
```

`http://<host>:8080/` serves the same room page. Mint an invite to seat a second browser.

Pass `--api-key` before you listen on a public address.
