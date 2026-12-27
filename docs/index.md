---
title: zstreamkit
sidebarTitle: Overview
description: A MoQ room relay for live media.
icon: radio
order: 0
---

```bash
zig build run
```

```bash
curl -sS http://127.0.0.1:8080/v1/health
```

`GET /v1/health` returns `{"ok":true,"moq":"draft-23","alpn":"moqt-23"}`.

## Start here

<Columns cols={2}>
  <Card title="Install" icon="download" href="/guide/install">
    Zig 0.16.0, a clone, and the relay binary.
  </Card>
  <Card title="Demo" icon="monitor" href="/guide/demo">
    Connect a web page and pass an object through a room.
  </Card>
  <Card title="Rooms" icon="users" href="/guide/rooms">
    Create a room, mint a token, and join.
  </Card>
  <Card title="Publish" icon="upload" href="/guide/publish">
    Announce a track, POST an object, and poll.
  </Card>
  <Card title="MoQ" icon="radio" href="/guide/moq">
    Open a moqt-23 session on the HTTP/3 port.
  </Card>
</Columns>

The [HTTP reference](/reference/http) lists every route.
