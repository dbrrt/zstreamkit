---
title: Publish
description: Announce a track, POST an object, and poll.
icon: upload
order: 40
---

Join first. A publisher token can announce a track and POST objects. A subscriber token can subscribe and poll.

## Announce a track

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/rooms/demo/tracks \
  -H "authorization: Bearer $ALICE_TOKEN" \
  -H "content-type: application/json" \
  -d '{"track":"camera"}'
```

The reply is the track name and its alias. A track is a name, or a name and one layer such as `camera/low`.

`DELETE /v1/rooms/demo/tracks/camera` unpublishes that track.

## POST an object

```bash
curl -sS -X POST "http://127.0.0.1:8080/v1/rooms/demo/objects?track=camera&group=2&object=0" \
  -H "authorization: Bearer $ALICE_TOKEN" \
  --data-binary idr
```

`group` and `object` default to 0. The body is 1 to 16384 bytes. A subscriber token that POSTs an object gets 403.

## Subscribe and poll

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/rooms/demo/subscribe \
  -H "authorization: Bearer $BOB_TOKEN" \
  -H "content-type: application/json" \
  -d '{"publisher":"alice","track":"camera"}'
```

The default filter is `latest`. `"filter":"group"` asks for the current group.

```bash
curl -sS -D - http://127.0.0.1:8080/v1/rooms/demo/poll \
  -H "authorization: Bearer $BOB_TOKEN"
```

A waiting object is 200, `content-type: application/moqt`, with `x-moq-track`, `x-moq-group`, and `x-moq-object`. An empty poll is 204.

`DELETE /v1/rooms/demo/subscribe` with the same publisher and track body drops the subscription.
