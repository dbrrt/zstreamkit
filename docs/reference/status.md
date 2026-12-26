---
title: Status
description: Statuses and error bodies for a rejected room request.
icon: circle-alert
order: 110
---

A rejected request returns JSON `{"error":"..."}`.

| Status | When |
| --- | --- |
| 400 | A name, track, token field, filter, or payload is refused |
| 401 | The bearer token is missing, empty, or wrong |
| 403 | The token is for another room, or the grant cannot publish or subscribe |
| 404 | The room, track, or subscription is missing |
| 409 | The identity has not joined, or the track name is taken |
| 503 | The relay is starting, or a room, session, or track table is full |

`GET /v1/rooms/:name/poll` with nothing waiting is 204 and an empty body.
