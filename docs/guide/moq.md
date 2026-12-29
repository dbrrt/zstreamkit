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

Objects name the track with the alias in `PUBLISH`. Another live track of the room may not own that alias, or the reply is `REQUEST_ERROR`. `SUBSCRIBE_OK` carries the alias a subscriber reads.

The replies to `FETCH` and `REQUEST_UPDATE` carry the largest object. `FETCH` leaves it out when the range ends before it. A first request the relay cannot read gets `REQUEST_ERROR` and its stream is finished. The session stays up.

`REQUEST_UPDATE` on the subscribe stream changes the filter or pauses delivery. `TRACK_STATUS` returns the largest object. `FETCH` returns the first object of the current group, then the objects still in the ring. An object the relay no longer holds is an Unknown range. An unknown request returns `REQUEST_ERROR`. After `GOAWAY`, a new SETUP is refused.

A session holds at most 16 subscriptions. One more `SUBSCRIBE` is `REQUEST_ERROR` with `EXCESSIVE_LOAD`. When a track ends, its subscribers get `PUBLISH_DONE` and the subscription is free again.

## Namespaces

A track lives in the namespace `demo`, `alice`: the room, then the publisher.

| Send | The relay answers |
| --- | --- |
| `PUBLISH_NAMESPACE` for the room, or for the room and your own identity | `REQUEST_OK`. The same namespace twice in one session is `REQUEST_ERROR` |
| `NAMESPACE_DONE` on that stream, or `STOP_SENDING` | The namespace is withdrawn |
| `SUBSCRIBE_NAMESPACE` with a prefix | `NAMESPACE` for each one offered now and later, `NAMESPACE_DONE` when the last publisher withdraws it |
| `SUBSCRIBE_TRACKS` with a prefix | `PUBLISH` on a new stream for each track that is up now and later, then its objects |

An empty prefix means the whole room. Another room is refused. `STOP_SENDING` on the request stream ends either subscription, and tracks already published to you stay.

A track published to you counts as a subscription. Past the cap the relay sends `PUBLISH_SKIPPED` for the track and does not offer it again.

## Leaving

A dropped QUIC peer leaves the room. The catalog updates when that close is seen.

## Probe

`zstreamkit-probe` talks to a running HTTP/3 relay. Local curl on this tree has no HTTP/3 library.

```bash
zig build probe -- h3 8091
zig build probe -- moq 8091 "$ALICE_TOKEN" "$BOB_TOKEN"
```

`h3` GETs `/v1/health`. `moq` opens two sessions and checks that a later object reaches the subscriber.
