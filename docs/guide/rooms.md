---
title: Rooms
description: Create a room, mint a token, and join.
icon: users
order: 30
---

Room routes take `Authorization: Bearer` with the API key. Participant routes take a room token.

## Create a room

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/rooms \
  -H "authorization: Bearer zstreamkit-dev" \
  -H "content-type: application/json" \
  -d '{"name":"demo"}'
```

The reply names the room, the participant cap, and the MoQ URL. `max` in the body sets the cap, from 1 to 32. A second create of the same name returns the existing room.

`GET /v1/rooms` lists the names. `GET /v1/rooms/demo` lists members and their tracks. `DELETE /v1/rooms/demo` closes the room.

## Mint a token

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/token \
  -H "authorization: Bearer zstreamkit-dev" \
  -H "content-type: application/json" \
  -d '{"room":"demo","identity":"alice","publish":true,"subscribe":true}'
```

`publish` and `subscribe` default to true. `ttl` is seconds, default 3600, at most 86400. The identity `room` is reserved.

## Join and leave

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/rooms/demo/join \
  -H "authorization: Bearer $ALICE_TOKEN"
```

Join returns the session id. A second join of the same identity returns that session. A full room is 503.

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/rooms/demo/leave \
  -H "authorization: Bearer $ALICE_TOKEN"
```

Leave drops the participant and their tracks.
