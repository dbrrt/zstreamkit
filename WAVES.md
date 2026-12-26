# zstreamkit waves

This file is the plan for the next 50 waves. The room relay, the HTTP control plane, and native `moqt-23` are in `src/`. Connection close, `STOP_SENDING`, `REQUEST_ERROR`, `GOAWAY` on the control stream, a four-object outbound queue, current-group catch-up, datagram egress, and layer-suffixed track names already landed in that tree.

Do not restore `specs/`, `.specify/`, or a Spec Kit tree. Tests stay in Zig sources. A wave lands with `zig build test`. A change to fanout, buffering, or the QUIC bind also runs the live probe it touches. A new flag defaults off. Docs for a wave name what the caller sends and what the relay returns.

Each wave is one shippable slice. Later waves wait on the depends line. A wave that is only docs or a measurement says so.

## Already in `src/`

- HTTP room API on bolt: create, list, join, leave, token, tracks, subscribe, objects, poll, metrics, and health. HTTP/1.1 and HTTP/2 share the TCP port. `--http3` adds HTTP/3 and ALPN `moqt-23` on the same UDP port.
- Bearer API key for room routes. A room token grants publish, subscribe, or both. Identity `room` is reserved.
- Native MoQ sessions: SETUP with path `/<room>?t=<token>` or an authorization token, PUBLISH, SUBSCRIBE, SUBSCRIBE_OK, REQUEST_OK, REQUEST_ERROR, PUBLISH_DONE, and GOAWAY.
- Objects travel as draft-23 subgroup streams. A datagram stays a datagram. Objects route by track alias. A payload is at most 16 KiB. Outbound STREAM frames leave in 1000-byte chunks.
- Each MoQ link holds four outbound objects. A full queue drops the new object and counts it. HTTP poll still sees the stored object.
- Subscribe defaults to the latest object. `"filter":"group"` and LOCATION_FILTER relative start 1 deliver the current group from its first object.
- Each room publishes `room` / `catalog`. The snapshot is rewritten on publish, unpublish, leave, and connection close.
- Caps: 32 rooms, 32 participants, 64 tracks, 128 sessions, 16 subscribers per track, a ring of 4, 8 streams per link, 32 MoQ links.
- `--http3` forces one worker so a publish can queue a packet on a subscriber connection.

## Rules for every wave

- Name draft-ietf-moq-transport-23, or the HTTP rule the wave follows.
- Keep the public HTTP API small. A new route is added only when a caller needs it.
- Fail closed. An unsupported control message, filter, or encoding is rejected before the relay stores or forwards it.
- Leave the HTTP/1.1 room path on bolt. MoQ stays in `src/moq/`.
- A warm HTTP poll does not take a new branch when the new MoQ flag is unused.
- Docs for a wave name what the caller passes and what stays available.

---

## Protocol

### 001 — Unknown control messages

An unknown control or request message is rejected. The session stays up when the stream can carry `REQUEST_ERROR`. A malformed first message on a request stream closes that stream.

- In: one unknown type on the control stream and one on a request stream.
- Out: a new message type, a session close for every unknown type.
- Depends: none.
- Gate: an unknown request type returns `REQUEST_ERROR`. The next SUBSCRIBE on a new stream still succeeds.
- Done when: tests cover both streams, and a known SUBSCRIBE is unchanged.

### 002 — REQUEST_UPDATE priority and filter

`REQUEST_UPDATE` (`0x2`) changes subscriber priority and LOCATION_FILTER on an established subscription. The relay answers `REQUEST_OK` or `REQUEST_ERROR`.

- In: one update of priority, one update of filter from latest to current group.
- Out: pause, range filters, fill fetch.
- Depends: 001.
- Gate: after the filter update, the subscriber receives the current-group origin it did not get on the first subscribe.
- Done when: tests cover both updates, a rejected update, and an update on an unknown request id.

### 003 — REQUEST_UPDATE pause

`PAUSED` on `REQUEST_UPDATE` stops object delivery for that subscription. `PAUSED` 0 resumes it. Objects published while paused are not replayed unless the subscriber asks for the current group.

- In: pause, one publish, resume.
- Out: a queue of paused objects, FETCH.
- Depends: 002.
- Gate: a paused subscriber's poll stays 204 across a publish. After resume, the next publish arrives.
- Done when: tests cover pause, the skipped object, and resume.

### 004 — TRACK_STATUS

`TRACK_STATUS` (`0xD`) returns the largest object of a published track, or `REQUEST_ERROR` when the track does not exist.

- In: one status request for a live track and one for a missing track.
- Out: a catalog rewrite, a new HTTP route.
- Depends: 001.
- Gate: the OK carries `LARGEST_OBJECT` matching the last publish. A missing track is `DOES_NOT_EXIST`.
- Done when: tests cover both replies.

### 005 — FETCH objects still in the ring

`FETCH` (`0x16`) returns objects the relay still holds in the per-track ring. The reply is `REQUEST_OK` plus one FETCH stream. A range with nothing stored is `REQUEST_ERROR`.

- In: one FETCH of the last stored group and object range that the ring still holds.
- Out: objects older than the ring, DVR, fill fetch.
- Depends: 001.
- Gate: FETCH of the last published object returns that payload. A range the ring no longer holds is an error.
- Done when: tests cover the hit, the miss, and a FETCH before SETUP.

### 006 — FETCH cancel

`STOP_SENDING` on the FETCH request stream cancels the fetch. The relay resets the FETCH data stream and drops the fetch state.

- In: one FETCH, then `STOP_SENDING` before the data stream finishes.
- Out: a timeout, a partial replay after cancel.
- Depends: 005.
- Gate: after cancel, no further FETCH objects arrive, and a later SUBSCRIBE on the same session still works.
- Done when: tests cover cancel and the following subscribe.

### 007 — FETCH the current group from its origin

When the ring has dropped later objects, FETCH of the current group still returns the stored origin object, then the objects the ring still holds. Gaps inside the group are marked Unknown.

- In: a current group longer than the ring, then FETCH of that group.
- Out: groups older than the current one.
- Depends: 005.
- Gate: FETCH returns the origin payload first. A dropped middle object is an Unknown gap, not a silent skip.
- Done when: tests cover the origin, the gap, and a group the relay never stored.

### 008 — PUBLISH_NAMESPACE

`PUBLISH_NAMESPACE` (`0x6`) records that a publisher offers a namespace. The relay answers `REQUEST_OK`. `NAMESPACE_DONE` clears it.

- In: one namespace publish for room `demo`, then done.
- Out: subscriber fanout of the namespace, HTTP listing of namespaces.
- Depends: 001.
- Gate: a second PUBLISH_NAMESPACE of the same namespace on the same session is `REQUEST_ERROR`. After done, the namespace is gone.
- Done when: tests cover publish, the duplicate, and done.

### 009 — SUBSCRIBE_NAMESPACE

`SUBSCRIBE_NAMESPACE` (`0x50`) tells a subscriber which namespaces the room currently offers. A later PUBLISH_NAMESPACE sends `NAMESPACE` on that request stream.

- In: one namespace subscribe, then a publisher namespace.
- Out: track-level SUBSCRIBE_TRACKS, HTTP catalog changes.
- Depends: 008.
- Gate: the subscriber receives the namespaces already published, then the new one.
- Done when: tests cover the snapshot, the live update, and unsubscribe by `STOP_SENDING`.

### 010 — SUBSCRIBE_TRACKS

`SUBSCRIBE_TRACKS` (`0x51`) asks the relay to PUBLISH every track in a namespace that the subscriber may receive. A new track in that namespace sends PUBLISH to that subscriber.

- In: one SUBSCRIBE_TRACKS for room `demo`, then a new track publish.
- Out: range filters, fill fetch.
- Depends: 009.
- Gate: the subscriber receives PUBLISH for tracks already up, then PUBLISH for the new track. A subscribe-only token still cannot publish.
- Done when: tests cover the snapshot, the new track, and `STOP_SENDING`.

### 011 — NAMESPACE and NAMESPACE_DONE

The relay sends `NAMESPACE` (`0x8`) and `NAMESPACE_DONE` (`0xE`) on an open SUBSCRIBE_NAMESPACE stream. It does not invent a namespace the room does not have.

- In: the messages from 009, checked on the wire.
- Out: a new HTTP route.
- Depends: 009.
- Gate: NAMESPACE names the room namespace. NAMESPACE_DONE follows PUBLISH_NAMESPACE done.
- Done when: tests decode both messages from the subscriber stream.

### 012 — PUBLISH_SKIPPED

When a subscriber's SUBSCRIBE_TRACKS cannot take a track, the relay sends `PUBLISH_SKIPPED` (`0xF`) for that track and keeps the subscription.

- In: a subscriber at the per-session track cap, then one more track in the namespace.
- Out: raising the cap.
- Depends: 010.
- Gate: the extra track produces PUBLISH_SKIPPED. Tracks already published keep flowing.
- Done when: tests cover the skip and continued delivery.

### 013 — GOAWAY on shutdown

Process shutdown sends GOAWAY on every joined control stream, then stops accepting SETUP. `bind.goaway` already writes the message. `start` calls it before the server stops.

- In: SIGINT or the server stop path, one joined session.
- Out: a redirect URI, a non-zero timeout.
- Depends: none.
- Gate: the joined peer reads GOAWAY. A new SETUP after GOAWAY is refused.
- Done when: tests cover the GOAWAY bytes on shutdown, and a live session that had not joined gets no GOAWAY.

### 014 — Drain after GOAWAY

After GOAWAY, the relay keeps delivering objects already queued, then closes the QUIC connection. New PUBLISH and SUBSCRIBE on that session are `REQUEST_ERROR`.

- In: GOAWAY, one in-flight object, one new SUBSCRIBE.
- Out: a new GOAWAY timeout field, multi-worker drain.
- Depends: 013.
- Gate: the queued object still arrives. The new SUBSCRIBE is refused. The connection then closes.
- Done when: tests cover delivery, the refusal, and the close.

### 015 — SETUP max control message size

SETUP `MAX_CONTROL_MESSAGE_SIZE` is honored. A control message larger than the peer's value is not sent. A received control message larger than the local value closes the session.

- In: a peer SETUP with a small max, one oversized inbound control message.
- Out: raising the default above 65535.
- Depends: 001.
- Gate: the relay does not emit a control message past the peer max. An oversized inbound message closes the session.
- Done when: tests cover both directions.

### 016 — SETUP authorization token cache

SETUP may carry `MAX_AUTH_TOKEN_CACHE_SIZE` and a registered authorization token. The relay accepts a later request that names the alias. An unknown alias is `REQUEST_ERROR`.

- In: one registered token, one aliased SUBSCRIBE, one unknown alias.
- Out: token revoke, a new token format.
- Depends: 001.
- Gate: the aliased SUBSCRIBE joins the same grant as the raw token. The unknown alias is refused.
- Done when: tests cover register, alias, and the unknown alias.

### 017 — Object properties

A subgroup or datagram with the properties bit carries a property block. The relay stores the block with the object and forwards it. An unknown required property is rejected.

- In: one subgroup object with a property block, one datagram with a property block.
- Out: range filters on those properties.
- Depends: none.
- Gate: the subscriber receives the same property bytes. A truncated property block is dropped.
- Done when: tests cover both object types and the truncated block.

### 018 — Several objects on one subgroup stream

A publisher may send more than one object on one subgroup stream. The relay reads each object and fans each one out. Today one STREAM slice is treated as one subgroup object.

- In: two objects on one subgroup stream, same group.
- Out: subgroup FIN as end of subgroup, properties.
- Depends: none.
- Gate: a subscriber receives both payloads in order.
- Done when: tests cover two objects, and a truncated second object waits for more bytes.

### 019 — Nonzero subgroup IDs

A subgroup header may name a subgroup other than 0. The relay stores and forwards that subgroup id. Objects of different subgroups in the same group stay distinct.

- In: subgroup 0 and subgroup 1 of the same group.
- Out: SUBGROUP_FILTER.
- Depends: 018.
- Gate: a subscriber receives both objects, each with its subgroup id.
- Done when: tests cover both ids and a poll that names the track.

### 020 — End of group

The end-of-group bit on the last object of a group is stored and forwarded. A FETCH or current-group subscribe can tell that the group is complete.

- In: two objects, the second with end of group.
- Out: End of Group on a FETCH stream.
- Depends: 018.
- Gate: the subscriber sees the bit on the second object. The first object does not carry it.
- Done when: tests cover the bit on a subgroup and on a datagram.

### 021 — Datagram status

A datagram with the status bit carries an object status and no payload. The relay stores the status and forwards the datagram. Status plus end of group stays invalid.

- In: one status datagram, one illegal status-plus-end datagram.
- Out: FETCH status objects.
- Depends: none.
- Gate: the subscriber receives the status datagram. The illegal datagram is dropped.
- Done when: tests cover both datagrams.

### 022 — Subscriber priority

SUBSCRIBE and REQUEST_UPDATE may carry `SUBSCRIBER_PRIORITY`. When a link queue is full, the relay drops the lower-priority object first.

- In: two subscribers, priorities 1 and 200, a full outbound queue.
- Out: publisher priority, a longer queue.
- Depends: 002.
- Gate: the priority 1 subscriber still receives the object. The priority 200 send is the one counted dropped.
- Done when: tests cover the drop choice and equal priorities keeping arrival order.

### 023 — Group order

`GROUP_ORDER` on SUBSCRIBE asks for ascending or descending group delivery of objects the relay still holds. Live objects after that stay in arrival order.

- In: two stored groups, one subscribe with descending order.
- Out: FETCH group order.
- Depends: 007.
- Gate: descending order delivers the newer stored group first. Ascending is the default.
- Done when: tests cover both orders.

### 024 — Absolute location filter

LOCATION_FILTER absolute start delivers stored objects from that group and object, then the live tail. A start past the largest object waits for later objects.

- In: three stored objects, subscribe from the second.
- Out: absolute range, next-object filter.
- Depends: 005.
- Gate: the subscriber receives the second and third stored objects, then the next publish.
- Done when: tests cover the start, a start in the future, and the default latest filter.

### 025 — Range filters

SUBGROUP_FILTER and OBJECTID_FILTER on SUBSCRIBE drop objects outside the ranges. REQUEST_UPDATE can replace or clear a filter.

- In: subgroup filter that keeps subgroup 0, then an update that clears it.
- Out: property filters, priority filters.
- Depends: 019 and 002.
- Gate: subgroup 1 is not delivered while the filter is set. After the clear, subgroup 1 arrives.
- Done when: tests cover the filter, the clear, and an invalid filter.

### 026 — Fill fetch

FILL_PARAMETERS on SUBSCRIBE opens one fill FETCH stream for the requested range, then the subscription continues on subgroup streams.

- In: a current group with a stored origin, SUBSCRIBE with fill of that group.
- Out: a second fill after REQUEST_UPDATE.
- Depends: 005 and 007.
- Gate: the fill stream carries the origin object. The next live object arrives on a subgroup stream.
- Done when: tests cover the fill, the live object, and STOP_SENDING on the fill stream.

---

## Fanout

### 027 — Longer outbound queue

Raise the per-link outbound queue from 4 to 16. A burst of catalog updates and objects waits instead of dropping at 4.

- In: the new queue length, one burst of 8 objects.
- Out: backpressure, a drop policy change.
- Depends: none.
- Gate: 8 objects published while the subscriber is idle all arrive in order.
- Done when: tests cover the burst, and metrics still count a drop when 16 are already waiting.

### 028 — Backpressure when the queue is full

A full outbound queue stops reading the next object from that publisher stream until a slot frees. The object is not dropped. HTTP poll still sees the stored object.

- In: a full queue, one more publish, then a subscriber packet that frees a slot.
- Out: QUIC flow-control changes in bolt.
- Depends: 027.
- Gate: the extra object arrives after the slot frees. `dropped` does not increase.
- Done when: tests cover the wait, the later delivery, and the unchanged drop count.

### 029 — Larger object ring

Raise the per-track ring from 4 to 16. FETCH and HTTP history can read more than the last four objects.

- In: the new ring length.
- Out: FETCH of older groups, a disk store.
- Depends: none.
- Gate: 8 objects on one track remain readable by FETCH of that range.
- Done when: tests cover the eight objects, and the ninth overwrites the oldest.

### 030 — HTTP poll of ring history

`GET /v1/rooms/:name/poll?history=1` returns the next unread object still in the ring, oldest first. The default poll stays the latest unread object.

- In: the query flag, three publishes, three polls.
- Out: FETCH, a cursor token.
- Depends: 029.
- Gate: three history polls return the three payloads in order. A default poll still returns the newest unread object.
- Done when: tests cover both modes and an empty history poll of 204.

### 031 — Fair fanout

When several subscribers share one worker, each link flushes one queued object before any link flushes a second. One slow subscriber does not hold the others.

- In: two subscribers, a burst of objects, one subscriber that does not read.
- Out: multi-worker, priority drops.
- Depends: 027.
- Gate: the reading subscriber receives the burst. The idle subscriber's queue fills without blocking the reader.
- Done when: tests cover both subscribers and the idle drop count.

### 032 — Streaming ingest above 16 KiB

An object larger than 16 KiB is forwarded as it arrives, in 1000-byte chunks, without storing the whole payload. The 16 KiB cap stays the default until the caller raises it.

- In: one 32 KiB subgroup object, `--max-payload` or the equivalent config.
- Out: a codec pipeline, datagram objects above the QUIC datagram size.
- Depends: 018.
- Gate: the subscriber receives all 32 KiB. A default relay still refuses a 16 KiB plus one byte payload.
- Done when: tests cover the large object, the default refusal, and HTTP POST of the same size.

### 033 — More streams per MoQ link

Raise `max_streams` from 8 to 32. A session can keep more subgroup streams open while earlier objects are still arriving.

- In: the new stream cap.
- Out: FETCH streams sharing that table.
- Depends: 018.
- Gate: 12 concurrent subgroup streams on one session all complete.
- Done when: tests cover the 12 streams, and the 33rd is refused without dropping the first 32.

### 034 — More concurrent MoQ links

Raise `max_links` from 32 to 128, matching the session cap. The 33rd joined session is no longer refused while sessions remain.

- In: the new link cap.
- Out: multi-worker link tables.
- Depends: none.
- Gate: 33 SETUP sessions join. The 129th is refused.
- Done when: tests cover the 33rd join and the refusal at the new cap.

---

## Rooms

### 035 — Token revoke

`POST /v1/token/revoke` with the API key marks a room token unusable. A later join, poll, or SETUP with that token is 401.

- In: one token, revoke, one join.
- Out: a revoke list that survives restart, per-identity revoke.
- Depends: none.
- Gate: the revoked token is 401. A second token for the same identity still joins.
- Done when: tests cover revoke, the 401, and the other token.

### 036 — Kick a participant

`POST /v1/rooms/:name/kick` with the API key drops one identity, closes that MoQ session, and rewrites the catalog.

- In: two joined participants, kick one.
- Out: a ban that blocks the next join.
- Depends: none.
- Gate: the kicked identity leaves the room listing. The other participant stays. The catalog no longer names the kicked publisher's tracks.
- Done when: tests cover the listing, the catalog, and a kick of a missing identity as 404.

### 037 — Room metadata

`POST /v1/rooms` accepts an optional `meta` object of short string fields. `GET /v1/rooms/:name` returns it. Unknown fields are refused.

- In: one create with `meta`, one get.
- Out: metadata updates after create, a size above 512 bytes.
- Depends: none.
- Gate: the get returns the same `meta`. A create without `meta` still succeeds.
- Done when: tests cover both creates and a refused unknown field.

### 038 — CORS allowlist

`--cors-origin` replaces `access-control-allow-origin: *` with one origin. The default stays `*` so a local page keeps working.

- In: the flag, one OPTIONS, one POST.
- Out: a list of origins, credentialed CORS.
- Depends: none.
- Gate: with the flag, the response names that origin. Without the flag, the header stays `*`.
- Done when: tests cover both modes.

### 039 — Rate limit the room API

`--rate` caps room API requests per API key per second. A request over the cap is 429. The default is off.

- In: the flag, a burst over the cap.
- Out: a per-token limit, MoQ request limits.
- Depends: none.
- Gate: with the flag, the request after the cap is 429. With the flag off, the same burst succeeds.
- Done when: tests cover both modes.

### 040 — Join and leave webhooks

`--webhook` POSTs a JSON event on join, leave, publish, and unpublish. A failed webhook does not fail the room request. The default is off.

- In: the flag, one join, one leave.
- Out: retries, a signed payload, catalog events.
- Depends: none.
- Gate: the webhook receiver gets `join` then `leave`. The join still returns 200 when the receiver is down.
- Done when: tests cover both events and the down receiver.

---

## Operations

### 041 — Idle MoQ session timeout

A joined MoQ session that sends no packet for `--idle-ms` is closed, the participant leaves, and the catalog is rewritten. The default stays the current bolt idle.

- In: the flag, one idle session.
- Out: HTTP poll idle, a keep-alive ping from the relay.
- Depends: none.
- Gate: after the idle, the room listing no longer names that identity. A session that keeps sending stays.
- Done when: tests cover the idle leave and the live session.

### 042 — Access log

`--access-log` writes one line per HTTP request: method, path, status, and duration. The default is off. Tokens and API keys are not written.

- In: the flag, one health request, one refused room create.
- Out: MoQ control logs, a log file path.
- Depends: none.
- Gate: the two lines name the status. Neither line contains the API key.
- Done when: tests cover both lines and the default silence.

### 043 — Prometheus metrics

`GET /v1/metrics` with `Accept: text/plain` returns the same counters in Prometheus text. JSON stays the default.

- In: the Accept header.
- Out: histograms, per-room labels.
- Depends: none.
- Gate: the text body names `zstreamkit_objects` and the current count. JSON without that Accept header is unchanged.
- Done when: tests cover both bodies.

### 044 — Config file

`--config` reads listen address, port, API key, HTTP/3, certificate paths, and the flags from later waves. A command-line flag overrides the file.

- In: one config file, one overriding `--port`.
- Out: room defaults, webhook secrets in the file.
- Depends: none.
- Gate: the relay listens on the file port. `--port` wins over the file.
- Done when: tests cover the file, the override, and a missing file as a start error.

### 045 — IPv6 listen

`--addr ::1` listens on IPv6. The default stays `127.0.0.1`. HTTP and, with `--http3`, MoQ both bind that address.

- In: the IPv6 address, one health request.
- Out: dual stack, a hostname bind.
- Depends: none.
- Gate: `GET /v1/health` on `[::1]` returns ok. The default IPv4 listen is unchanged.
- Done when: tests cover the IPv6 health request, or skip when the host has no IPv6 loopback.

### 046 — CI

Add `.github/workflows/ci.yml`. It runs `zig build test` on Zig 0.16.0 for every push and pull request. Pages stays in its own workflow.

- In: the workflow file.
- Out: the live probe, a coverage job, Linux and macOS matrices beyond the test run.
- Depends: none.
- Gate: the workflow file names `zig build test` and Zig 0.16.0.
- Done when: the workflow exists, and a local `zig build test` still passes.

### 047 — Probe for FETCH and REQUEST_UPDATE

`zstreamkit-probe moq` grows a `fetch` mode and an `update` mode. Each talks to a running `--http3` relay and exits 0 only when the new object path works.

- In: the two modes, tokens, a published object.
- Out: namespace probe, a public client library.
- Depends: 002 and 005.
- Gate: `fetch` prints the stored payload. `update` changes the filter and receives the current-group origin.
- Done when: the probe help names both modes, and a dirty server is still refused the same way as `moq`.

### 048 — Docs for the protocol waves

The OpenMint guide and reference name REQUEST_UPDATE, TRACK_STATUS, FETCH, namespace subscribe, GOAWAY on shutdown, and the new HTTP flags. Samples match the current API.

- In: guide pages and reference tables for the waves that have landed.
- Out: a wave that has not landed.
- Depends: 002, 004, 005, 009, 013.
- Gate: `openmint validate docs` passes. Each new page names the caller action and the result.
- Done when: the docs build, and the README still links the docs site.

### 049 — Multi-worker

`--http3` may run more than one worker. A publish on one worker still reaches a subscriber on another. Until bolt can hand a packet to the worker that owns the subscriber connection, this wave stays blocked.

- In: two workers, one publisher, one subscriber.
- Out: a rewrite of bolt's one-datagram-per-packet send path.
- Depends: a bolt change that routes a queued MoQ packet to the owning worker.
- Gate: the subscriber receives the object with `workers` greater than 1.
- Done when: tests cover the two-worker fanout, and the default worker count stays 1 for `--http3` until that gate passes.

### 050 — Package 0.1.0

Cut `0.1.0` after CI, the docs wave, and the protocol waves those docs name. The version bump is minor because the HTTP API and `start` stay compatible.

- In: `build.zig.zon` version, release notes as Markdown bullets.
- Out: a public MoQ client library, a GitHub release archive.
- Depends: 046 and 048.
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

Start with `001`. `002` through `004` can follow immediately. `005` through `007` are the FETCH slice. `008` through `012` are the namespace slice and wait on `001`. `013` and `014` can start immediately. `015` and `016` wait on `001`. Object waves `017` through `021` can start immediately, except `019` and `020` wait on `018`. `022` waits on `002`. `023` waits on `007`. `024` waits on `005`. `025` waits on `019` and `002`. `026` waits on `005` and `007`.

Fanout `027`, `029`, `033`, and `034` can start immediately. `028` waits on `027`. `030` waits on `029`. `031` waits on `027`. `032` waits on `018`.

Room waves `035` through `040` can start immediately. Operations `041` through `046` can start immediately. `047` waits on `002` and `005`. `048` waits on the protocol waves it documents. `049` waits on bolt. `050` waits on `046` and `048`.

A wave that misses its gate does not start the waves that depend on it.
