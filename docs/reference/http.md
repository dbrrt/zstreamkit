---
title: HTTP
description: Room routes, auth, and poll headers.
icon: route
order: 90
---

`GET /` serves the room page. `GET /v1` lists the routes. `GET /v1/health` needs no token.

The relay answers browser calls with `access-control-allow-origin: *`. A poll exposes `x-moq-track`, `x-moq-group`, and `x-moq-object`.

## API key

These routes take `Authorization: Bearer` with the API key:

| Route | What it does |
| --- | --- |
| `GET /v1/metrics` | Room, participant, track, and object counts |
| `GET /v1/rooms` | Room names |
| `POST /v1/rooms` | Create or return a room |
| `GET /v1/rooms/:name` | Members and their tracks |
| `DELETE /v1/rooms/:name` | Close a room |
| `POST /v1/token` | Mint a room token |

## Room token

These routes take `Authorization: Bearer` with a room token:

| Route | What it does |
| --- | --- |
| `POST /v1/rooms/:name/join` | Seat the token identity |
| `POST /v1/rooms/:name/leave` | Drop that participant |
| `POST /v1/rooms/:name/tracks` | Announce a track |
| `DELETE /v1/rooms/:name/tracks/:track` | Unpublish a track |
| `POST /v1/rooms/:name/subscribe` | Subscribe to a publisher track |
| `DELETE /v1/rooms/:name/subscribe` | Drop that subscription |
| `POST /v1/rooms/:name/objects` | Store one object |
| `GET /v1/rooms/:name/poll` | Read the next waiting object |

A poll with an object sets `content-type: application/moqt` and the `x-moq-track`, `x-moq-group`, and `x-moq-object` headers. The body is the subgroup bytes.

Names are 1 to 48 characters of letters, digits, `_`, or `-`. A track may add one `/` layer.
