---
title: MoQ
description: Open a moqt-23 session on the HTTP/3 port.
icon: radio
order: 50
---

Start the relay with HTTP/3. The same UDP port answers the room API and native MoQ.

```bash
zig build run -- --port 8091 --http3
```

The control plane stays HTTP. Native sessions use ALPN `moqt-23`.

## Open a session

SETUP uses path `/demo?t=<token>`, where `demo` is the room and the token is the one `POST /v1/token` returned. A SETUP token on the path also works when the query is absent.

`PUBLISH` announces a track. `SUBSCRIBE` asks for that track. Objects travel as subgroup streams. `PUBLISH_DONE` ends the track.

`REQUEST_UPDATE` on the subscribe stream changes the filter or pauses delivery. `TRACK_STATUS` returns the largest object. `FETCH` returns objects still in the ring. An unknown request returns `REQUEST_ERROR`. After `GOAWAY`, a new SETUP is refused.

A dropped QUIC peer leaves the room. The catalog updates when that close is seen.

## Probe

`zstreamkit-probe` talks to a running HTTP/3 relay. Local curl on this tree has no HTTP/3 library.

```bash
zig build probe -- h3 8091
zig build probe -- moq 8091 "$ALICE_TOKEN" "$BOB_TOKEN"
```

`h3` GETs `/v1/health`. `moq` opens two sessions and checks that a later object reaches the subscriber.
