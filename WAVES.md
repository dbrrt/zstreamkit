# zstreamkit waves

This file is the plan for the next 50 waves, `051` through `100`. Waves `001` through `006`, `027`, `029`, `033`, `034`, and `046` landed. Wave `013` writes `GOAWAY` and refuses a later SETUP. Process shutdown still needs a stop hook.

Do not restore `specs/`, `.specify/`, or a Spec Kit tree. Tests stay in Zig sources. A wave lands with `zig build test`. A change to fanout, buffering, or the QUIC bind also runs the live probe it touches. A new flag defaults off. Docs for a wave name what the caller sends and what the relay returns.

Each wave is one shippable slice. Later waves wait on the depends line. A wave that is only docs or a measurement says so.

## Already in `src/`

- HTTP room API on bolt: create, list, join, leave, token, tracks, subscribe, objects, poll, metrics, and health. HTTP/1.1 and HTTP/2 share the TCP port. `--http3` adds HTTP/3 and ALPN `moqt-23` on the same UDP port.
- Bearer API key for room routes. A room token grants publish, subscribe, or both. Identity `room` is reserved.
- Native MoQ sessions: SETUP, PUBLISH, SUBSCRIBE, SUBSCRIBE_OK, REQUEST_OK, REQUEST_ERROR, REQUEST_UPDATE, TRACK_STATUS, FETCH, PUBLISH_DONE, and GOAWAY.
- Unknown request messages return `REQUEST_ERROR`. `REQUEST_UPDATE` changes the current-group filter and can pause delivery. `FETCH` returns objects still in the ring. `STOP_SENDING` drops a fetch. After `GOAWAY`, a new SETUP is refused.
- Objects travel as draft-23 subgroup streams. A datagram stays a datagram. Objects route by track alias. A payload is at most 16 KiB. Outbound STREAM frames leave in 1000-byte chunks.
- Each MoQ link holds 16 outbound objects. A full queue drops the new object and counts it. HTTP poll still sees the stored object.
- Subscribe defaults to the latest object. `"filter":"group"` and LOCATION_FILTER relative start 1 deliver the current group from its first object.
- Each room publishes `room` / `catalog`. The snapshot is rewritten on publish, unpublish, leave, and connection close.
- Caps: 32 rooms, 32 participants, 64 tracks, 128 sessions, 16 subscribers per track, a ring of 16, 32 streams per link, 128 MoQ links.
- `--http3` forces one worker so a publish can queue a packet on a subscriber connection.
- CI runs `zig build test` on Zig 0.16.0 and checks the OpenMint docs.

## Rules for every wave

- Name draft-ietf-moq-transport-23, or the HTTP rule the wave follows.
- Keep the public HTTP API small. A new route is added only when a caller needs it.
- Fail closed. An unsupported control message, filter, or encoding is rejected before the relay stores or forwards it.
- Leave the HTTP/1.1 room path on bolt. MoQ stays in `src/moq/`.
- A warm HTTP poll does not take a new branch when the new MoQ flag is unused.
- Docs for a wave name what the caller passes and what stays available.

---

## Protocol

### 051 — FETCH the current group from its origin

When the ring no longer holds the first object of the current group, FETCH of that group still returns the stored origin, then the objects the ring still holds. A missing middle object is an Unknown gap.

- In: a current group longer than the ring, then FETCH of that group.
- Out: groups older than the current one.
- Depends: none.
- Gate: FETCH returns the origin payload first. A dropped middle object is an Unknown gap, not a silent skip.
- Done when: tests cover the origin, the gap, and a group the relay never stored.

### 052 — FETCH_OK largest object

`FETCH` answers with `REQUEST_OK` that carries `LARGEST_OBJECT` when that object falls inside the requested range.

- In: one FETCH whose range includes the largest object, and one FETCH that ends before it.
- Out: a new FETCH encoding.
- Depends: none.
- Gate: the first OK names the largest group and object. The second OK omits `LARGEST_OBJECT`.
- Done when: tests cover both replies.

### 053 — REQUEST_UPDATE_OK largest object

A successful `REQUEST_UPDATE` answers with `REQUEST_OK` that carries `LARGEST_OBJECT` for that track.

- In: one filter update on a track that already has objects.
- Out: pause, which stays a plain `REQUEST_OK` if the track has no objects.
- Depends: none.
- Gate: the OK names the same largest object `TRACK_STATUS` returns.
- Done when: tests cover the update OK and a track with no objects.

### 054 — Malformed first request closes the stream

A request stream whose first message cannot be read is closed. The session stays up. A later SUBSCRIBE on a new stream still succeeds.

- In: one truncated SUBSCRIBE, then one valid SUBSCRIBE on a new stream.
- Out: a session close for a malformed control message.
- Depends: none.
- Gate: the bad stream gets no object. The later SUBSCRIBE returns `SUBSCRIBE_OK`.
- Done when: tests cover the bad stream and the later subscribe.

### 055 — PUBLISH_NAMESPACE

`PUBLISH_NAMESPACE` (`0x6`) records that a publisher offers a namespace. The relay answers `REQUEST_OK`. The matching done message clears it.

- In: one namespace publish for room `demo`, then done.
- Out: subscriber fanout of the namespace, HTTP listing of namespaces.
- Depends: none.
- Gate: a second PUBLISH_NAMESPACE of the same namespace on the same session is `REQUEST_ERROR`. After done, the namespace is gone.
- Done when: tests cover publish, the duplicate, and done.

### 056 — SUBSCRIBE_NAMESPACE

`SUBSCRIBE_NAMESPACE` (`0x50`) tells a subscriber which namespaces the room currently offers. A later PUBLISH_NAMESPACE sends `NAMESPACE` on that request stream.

- In: one namespace subscribe, then a publisher namespace.
- Out: SUBSCRIBE_TRACKS, HTTP catalog changes.
- Depends: 055.
- Gate: the subscriber receives the namespaces already published, then the new one.
- Done when: tests cover the snapshot, the live update, and unsubscribe by `STOP_SENDING`.

### 057 — SUBSCRIBE_TRACKS

`SUBSCRIBE_TRACKS` (`0x51`) asks the relay to PUBLISH every track in a namespace that the subscriber may receive. A new track in that namespace sends PUBLISH to that subscriber.

- In: one SUBSCRIBE_TRACKS for room `demo`, then a new track publish.
- Out: range filters, fill fetch.
- Depends: 056.
- Gate: the subscriber receives PUBLISH for tracks already up, then PUBLISH for the new track. A subscribe-only token still cannot publish.
- Done when: tests cover the snapshot, the new track, and `STOP_SENDING`.

### 058 — NAMESPACE and NAMESPACE_DONE

The relay sends `NAMESPACE` (`0x8`) and `NAMESPACE_DONE` (`0xE`) on an open SUBSCRIBE_NAMESPACE stream. It does not invent a namespace the room does not have.

- In: the messages from 056, checked on the wire.
- Out: a new HTTP route.
- Depends: 056.
- Gate: NAMESPACE names the room namespace. NAMESPACE_DONE follows the publisher done.
- Done when: tests decode both messages from the subscriber stream.

### 059 — PUBLISH_SKIPPED

When a SUBSCRIBE_TRACKS subscriber cannot take a track, the relay sends `PUBLISH_SKIPPED` (`0xF`) for that track and keeps the subscription.

- In: a subscriber at the per-session track cap, then one more track in the namespace.
- Out: raising the cap.
- Depends: 057.
- Gate: the extra track produces PUBLISH_SKIPPED. Tracks already published keep flowing.
- Done when: tests cover the skip and continued delivery.

### 060 — Process shutdown GOAWAY

SIGINT or the server stop path calls `bind.goaway`, then stops the bolt server. A joined peer reads GOAWAY. A session that never joined gets no GOAWAY.

- In: the stop path, one joined session, one connection that has not sent SETUP.
- Out: a redirect URI, a non-zero timeout.
- Depends: none.
- Gate: the joined peer reads GOAWAY. The unjoined connection does not.
- Done when: tests cover both connections, and `start` installs the stop path.

### 061 — Drain after GOAWAY

After GOAWAY, the relay keeps delivering objects already queued, then closes the QUIC connection. New PUBLISH and SUBSCRIBE on that session are `REQUEST_ERROR` with `GOING_AWAY`.

- In: GOAWAY, one in-flight object, one new SUBSCRIBE.
- Out: a GOAWAY timeout field, multi-worker drain.
- Depends: 060.
- Gate: the queued object still arrives. The new SUBSCRIBE is refused. The connection then closes.
- Done when: tests cover delivery, the refusal, and the close.

### 062 — SETUP max control message size

SETUP `MAX_CONTROL_MESSAGE_SIZE` is honored. A control message larger than the peer's value is not sent. A received control message larger than the local value closes the session.

- In: a peer SETUP with a small max, one oversized inbound control message.
- Out: raising the default above 65535.
- Depends: none.
- Gate: the relay does not emit a control message past the peer max. An oversized inbound message closes the session.
- Done when: tests cover both directions.

### 063 — SETUP authorization token cache

SETUP may carry `MAX_AUTH_TOKEN_CACHE_SIZE` and a registered authorization token. The relay accepts a later request that names the alias. An unknown alias is `REQUEST_ERROR`.

- In: one registered token, one aliased SUBSCRIBE, one unknown alias.
- Out: token revoke, a new token format.
- Depends: none.
- Gate: the aliased SUBSCRIBE joins the same grant as the raw token. The unknown alias is refused.
- Done when: tests cover register, alias, and the unknown alias.

### 064 — Object properties

A subgroup or datagram with the properties bit carries a property block. The relay stores the block with the object and forwards it. A truncated property block is dropped.

- In: one subgroup object with a property block, one datagram with a property block.
- Out: range filters on those properties.
- Depends: none.
- Gate: the subscriber receives the same property bytes. A truncated property block is dropped.
- Done when: tests cover both object types and the truncated block.

### 065 — Several objects on one subgroup stream

A publisher may send more than one object on one subgroup stream. The relay reads each object and fans each one out. Today one STREAM slice is treated as one subgroup object.

- In: two objects on one subgroup stream, same group.
- Out: subgroup FIN, properties.
- Depends: none.
- Gate: a subscriber receives both payloads in order.
- Done when: tests cover two objects, and a truncated second object waits for more bytes.

### 066 — Nonzero subgroup IDs

A subgroup header may name a subgroup other than 0. The relay stores and forwards that subgroup id. Objects of different subgroups in the same group stay distinct.

- In: subgroup 0 and subgroup 1 of the same group.
- Out: SUBGROUP_FILTER.
- Depends: 065.
- Gate: a subscriber receives both objects, each with its subgroup id.
- Done when: tests cover both ids.

### 067 — End of group

The end-of-group bit on the last object of a group is stored and forwarded. A FETCH or current-group subscribe can tell that the group is complete.

- In: two objects, the second with end of group.
- Out: End of Group on a FETCH stream.
- Depends: 065.
- Gate: the subscriber sees the bit on the second object. The first object does not carry it.
- Done when: tests cover the bit on a subgroup and on a datagram.

### 068 — Datagram status

A datagram with the status bit carries an object status and no payload. The relay stores the status and forwards the datagram. Status plus end of group stays invalid.

- In: one status datagram, one illegal status-plus-end datagram.
- Out: FETCH status objects.
- Depends: none.
- Gate: the subscriber receives the status datagram. The illegal datagram is dropped.
- Done when: tests cover both datagrams.

### 069 — Subscriber priority

When a link queue is full, the relay drops the lower-priority object first. Priority comes from SUBSCRIBE or REQUEST_UPDATE.

- In: two subscribers, priorities 1 and 200, a full outbound queue.
- Out: publisher priority, a longer queue.
- Depends: none.
- Gate: the priority 1 subscriber still receives the object. The priority 200 send is the one counted dropped.
- Done when: tests cover the drop choice and equal priorities keeping arrival order.

### 070 — Group order

`GROUP_ORDER` on SUBSCRIBE or FETCH asks for ascending or descending group delivery of objects the relay still holds. Live objects after that stay in arrival order.

- In: two stored groups, one subscribe with descending order.
- Out: FETCH group order on the wire.
- Depends: 051.
- Gate: descending order delivers the newer stored group first. Ascending is the default.
- Done when: tests cover both orders.

### 071 — Absolute location filter

LOCATION_FILTER absolute start delivers stored objects from that group and object, then the live tail. A start past the largest object waits for later objects.

- In: three stored objects, subscribe from the second.
- Out: absolute range, next-object filter.
- Depends: none.
- Gate: the subscriber receives the second and third stored objects, then the next publish.
- Done when: tests cover the start, a start in the future, and the default latest filter.

### 072 — Range filters

SUBGROUP_FILTER and OBJECTID_FILTER on SUBSCRIBE drop objects outside the ranges. REQUEST_UPDATE can replace or clear a filter.

- In: subgroup filter that keeps subgroup 0, then an update that clears it.
- Out: property filters, priority filters.
- Depends: 066.
- Gate: subgroup 1 is not delivered while the filter is set. After the clear, subgroup 1 arrives.
- Done when: tests cover the filter, the clear, and an invalid filter.

### 073 — Fill fetch

FILL_PARAMETERS on SUBSCRIBE opens one fill FETCH stream for the requested range, then the subscription continues on subgroup streams.

- In: a current group with a stored origin, SUBSCRIBE with fill of that group.
- Out: a second fill after REQUEST_UPDATE.
- Depends: 051.
- Gate: the fill stream carries the origin object. The next live object arrives on a subgroup stream.
- Done when: tests cover the fill, the live object, and STOP_SENDING on the fill stream.

### 074 — Delivery timeout

`OBJECT_DELIVERY_TIMEOUT` on SUBSCRIBE drops an object that has waited longer than that timeout. The subscription stays up. The default is no timeout.

- In: one subscribe with a short timeout, one object held behind a full queue.
- Out: subgroup delivery timeout.
- Depends: none.
- Gate: the timed-out object is not delivered. The next object after the queue drains still arrives.
- Done when: tests cover the timeout and a subscribe with no timeout.

### 075 — PUBLISH_STATE_NOTIFY

After a subscription is established, the relay may send `PUBLISH_STATE_NOTIFY` (`0x22`) with the largest object and the pause state. A subscriber that did not ask for it still receives objects.

- In: one subscribe, one publish, one pause.
- Out: a required notify on every subscription.
- Depends: none.
- Gate: the notify names the largest object after the publish, then the paused state after REQUEST_UPDATE.
- Done when: tests cover both notifies and a subscriber that ignores them.

---

## Fanout

### 076 — Backpressure when the queue is full

A full outbound queue stops reading the next object from that publisher stream until a slot frees. The object is not dropped. HTTP poll still sees the stored object.

- In: a full queue, one more publish, then a subscriber packet that frees a slot.
- Out: QUIC flow-control changes in bolt.
- Depends: none.
- Gate: the extra object arrives after the slot frees. `dropped` does not increase.
- Done when: tests cover the wait, the later delivery, and the unchanged drop count.

### 077 — HTTP poll of ring history

`GET /v1/rooms/:name/poll?history=1` returns the next unread object still in the ring, oldest first. The default poll stays the latest unread object.

- In: the query flag, three publishes, three polls.
- Out: FETCH, a cursor token.
- Depends: none.
- Gate: three history polls return the three payloads in order. A default poll still returns the newest unread object.
- Done when: tests cover both modes and an empty history poll of 204.

### 078 — Fair fanout

When several subscribers share one worker, each link flushes one queued object before any link flushes a second. One slow subscriber does not hold the others.

- In: two subscribers, a burst of objects, one subscriber that does not read.
- Out: multi-worker, priority drops.
- Depends: none.
- Gate: the reading subscriber receives the burst. The idle subscriber's queue fills without blocking the reader.
- Done when: tests cover both subscribers and the idle drop count.

### 079 — Streaming ingest above 16 KiB

An object larger than 16 KiB is forwarded as it arrives, in 1000-byte chunks, without storing the whole payload. The 16 KiB cap stays the default until the caller raises it.

- In: one 32 KiB subgroup object, a raised payload cap.
- Out: a codec pipeline, datagram objects above the QUIC datagram size.
- Depends: 065.
- Gate: the subscriber receives all 32 KiB. A default relay still refuses a payload of 16 KiB plus one byte.
- Done when: tests cover the large object, the default refusal, and HTTP POST of the same size.

### 080 — Per-session subscription cap

One MoQ session may hold at most 16 subscriptions. The 17th SUBSCRIBE is `REQUEST_ERROR` with `EXCESSIVE_LOAD`. Existing subscriptions keep flowing.

- In: 16 subscribes, then one more.
- Out: raising the cap.
- Depends: none.
- Gate: the 17th subscribe is refused. The first 16 still receive the next publish.
- Done when: tests cover the refusal and continued delivery.

### 081 — Track alias collision

A PUBLISH whose alias is already owned by another live track in the room is `REQUEST_ERROR`. The first track stays published.

- In: two publishers, the same alias, different tracks.
- Out: relay-assigned aliases only.
- Depends: none.
- Gate: the second PUBLISH is refused. A subscriber of the first track still receives its objects.
- Done when: tests cover the refusal and the first track.

---

## Rooms

### 082 — Token revoke

`POST /v1/token/revoke` with the API key marks a room token unusable. A later join, poll, or SETUP with that token is 401.

- In: one token, revoke, one join.
- Out: a revoke list that survives restart, per-identity revoke.
- Depends: none.
- Gate: the revoked token is 401. A second token for the same identity still joins.
- Done when: tests cover revoke, the 401, and the other token.

### 083 — Kick a participant

`POST /v1/rooms/:name/kick` with the API key drops one identity, closes that MoQ session, and rewrites the catalog.

- In: two joined participants, kick one.
- Out: a ban that blocks the next join.
- Depends: none.
- Gate: the kicked identity leaves the room listing. The other participant stays. The catalog no longer names the kicked publisher's tracks.
- Done when: tests cover the listing, the catalog, and a kick of a missing identity as 404.

### 084 — Room metadata

`POST /v1/rooms` accepts an optional `meta` object of short string fields. `GET /v1/rooms/:name` returns it. Unknown fields are refused.

- In: one create with `meta`, one get.
- Out: metadata updates after create, a size above 512 bytes.
- Depends: none.
- Gate: the get returns the same `meta`. A create without `meta` still succeeds.
- Done when: tests cover both creates and a refused unknown field.

### 085 — CORS allowlist

`--cors-origin` replaces `access-control-allow-origin: *` with one origin. The default stays `*` so a local page keeps working.

- In: the flag, one OPTIONS, one POST.
- Out: a list of origins, credentialed CORS.
- Depends: none.
- Gate: with the flag, the response names that origin. Without the flag, the header stays `*`.
- Done when: tests cover both modes.

### 086 — Rate limit the room API

`--rate` caps room API requests per API key per second. A request over the cap is 429. The default is off.

- In: the flag, a burst over the cap.
- Out: a per-token limit, MoQ request limits.
- Depends: none.
- Gate: with the flag, the request after the cap is 429. With the flag off, the same burst succeeds.
- Done when: tests cover both modes.

### 087 — Join and leave webhooks

`--webhook` POSTs a JSON event on join, leave, publish, and unpublish. A failed webhook does not fail the room request. The default is off.

- In: the flag, one join, one leave.
- Out: retries, a signed payload, catalog events.
- Depends: none.
- Gate: the webhook receiver gets `join` then `leave`. The join still returns 200 when the receiver is down.
- Done when: tests cover both events and the down receiver.

---

## Operations

### 088 — Idle MoQ session timeout

A joined MoQ session that sends no packet for `--idle-ms` is closed, the participant leaves, and the catalog is rewritten. The default stays the current bolt idle.

- In: the flag, one idle session.
- Out: HTTP poll idle, a keep-alive ping from the relay.
- Depends: none.
- Gate: after the idle, the room listing no longer names that identity. A session that keeps sending stays.
- Done when: tests cover the idle leave and the live session.

### 089 — Access log

`--access-log` writes one line per HTTP request: method, path, status, and duration. The default is off. Tokens and API keys are not written.

- In: the flag, one health request, one refused room create.
- Out: MoQ control logs, a log file path.
- Depends: none.
- Gate: the two lines name the status. Neither line contains the API key.
- Done when: tests cover both lines and the default silence.

### 090 — Prometheus metrics

`GET /v1/metrics` with `Accept: text/plain` returns the same counters in Prometheus text. JSON stays the default.

- In: the Accept header.
- Out: histograms, per-room labels.
- Depends: none.
- Gate: the text body names `zstreamkit_objects` and the current count. JSON without that Accept header is unchanged.
- Done when: tests cover both bodies.

### 091 — Request counters

JSON metrics add counts for FETCH, paused subscriptions, and `REQUEST_ERROR`. Existing fields stay.

- In: one FETCH, one pause, one unknown request.
- Out: Prometheus text for the new counters, which waits on 090.
- Depends: none.
- Gate: each counter rises by one after its request. `objects` is unchanged by the unknown request.
- Done when: tests cover the three counters.

### 092 — Config file

`--config` reads listen address, port, API key, HTTP/3, certificate paths, and the flags from later waves. A command-line flag overrides the file.

- In: one config file, one overriding `--port`.
- Out: room defaults, webhook secrets in the file.
- Depends: none.
- Gate: the relay listens on the file port. `--port` wins over the file.
- Done when: tests cover the file, the override, and a missing file as a start error.

### 093 — IPv6 listen

`--addr ::1` listens on IPv6. The default stays `127.0.0.1`. HTTP and, with `--http3`, MoQ both bind that address.

- In: the IPv6 address, one health request.
- Out: dual stack, a hostname bind.
- Depends: none.
- Gate: `GET /v1/health` on `[::1]` returns ok. The default IPv4 listen is unchanged.
- Done when: tests cover the IPv6 health request, or skip when the host has no IPv6 loopback.

### 094 — Dual stack

`--addr ::` listens on IPv6 and accepts IPv4-mapped clients when the host allows it. `--addr 127.0.0.1` stays IPv4 only.

- In: the dual-stack address, one IPv4 health request.
- Out: a separate IPv4 socket.
- Depends: 093.
- Gate: an IPv4 client reaches `/v1/health` on the dual-stack listen. The default IPv4 listen is unchanged.
- Done when: tests cover the IPv4 client, or skip when the host cannot bind `::`.

### 095 — Probe for FETCH and REQUEST_UPDATE

`zstreamkit-probe moq` grows a `fetch` mode and an `update` mode. Each talks to a running `--http3` relay and exits 0 only when that path works.

- In: the two modes, tokens, a published object.
- Out: namespace probe, a public client library.
- Depends: none.
- Gate: `fetch` prints the stored payload. `update` changes the filter and receives the current-group origin.
- Done when: the probe help names both modes.

### 096 — Probe for namespace subscribe

`zstreamkit-probe moq` grows a `namespace` mode. It subscribes to the room namespace and exits 0 only when the published namespace arrives.

- In: the mode, one publisher namespace.
- Out: SUBSCRIBE_TRACKS probe.
- Depends: 056.
- Gate: the probe prints the namespace. A relay with no namespace publish makes the probe exit non-zero.
- Done when: the probe help names the mode.

### 097 — Docs for the protocol waves

The OpenMint guide and reference name REQUEST_UPDATE, TRACK_STATUS, FETCH, namespace subscribe, GOAWAY, and the new HTTP flags. Samples match the current API.

- In: guide pages and reference tables for the waves that have landed.
- Out: a wave that has not landed.
- Depends: 055, 056, 060.
- Gate: `openmint validate docs` passes. Each new page names the caller action and the result.
- Done when: the docs build, and the README still links the docs site.

### 098 — Fanout measurement

Add a local measurement that publishes a burst of objects to two subscribers and prints delivery counts. The run is a sample, not a ranking. No new flag changes the default relay.

- In: one publisher, two subscribers, 16 objects.
- Out: a speed claim, a comparison with another relay.
- Depends: none.
- Gate: the command prints the object count, the delivered count, and the drop count.
- Done when: tests cover that the default relay path is unchanged, and one local sample is stored.

### 099 — Multi-worker

`--http3` may run more than one worker. A publish on one worker still reaches a subscriber on another. Until bolt can hand a packet to the worker that owns the subscriber connection, this wave stays blocked.

- In: two workers, one publisher, one subscriber.
- Out: a rewrite of bolt's one-datagram-per-packet send path.
- Depends: a bolt change that routes a queued MoQ packet to the owning worker.
- Gate: the subscriber receives the object with `workers` greater than 1.
- Done when: tests cover the two-worker fanout, and the default worker count stays 1 for `--http3` until that gate passes.

### 100 — Package 0.1.0

Cut `0.1.0` after the docs wave and the protocol waves those docs name. The version bump is minor because the HTTP API and `start` stay compatible.

- In: `build.zig.zon` version, release notes as Markdown bullets.
- Out: a public MoQ client library, a GitHub release archive.
- Depends: 097.
- Gate: `zig build test` passes. The tag matches `.version`.
- Done when: the version is `0.1.0`, and the README install steps still match the tree.

---

## Deferred

- DVR of groups older than the current group.
- A codec pipeline, transcoding, and layer switching beyond the `camera/low` track name.
- WebRTC interop.
- Rewriting bolt's one-datagram-per-packet send path.
- A public MoQ client library. The probe stays the in-tree client.

## Order

Start with `051` through `054`. They finish FETCH replies and fail closed on a bad first request. `055` can start immediately. `056` through `059` wait on the namespace depends lines. `060` can start immediately. `061` waits on `060`. `062` through `065` and `068` can start immediately. `066` and `067` wait on `065`. `069`, `071`, and `074` can start immediately. `070` and `073` wait on `051`. `072` waits on `066`. `075` can start immediately.

Fanout `076` through `078`, `080`, and `081` can start immediately. `079` waits on `065`.

Room waves `082` through `087` can start immediately. Operations `088` through `093`, `095`, and `098` can start immediately. `094` waits on `093`. `096` waits on `056`. `097` waits on `055`, `056`, and `060`. `099` waits on bolt. `100` waits on `097`.

A wave that misses its gate does not start the waves that depend on it.
