---
title: Catalog
description: Subscribe to room/catalog and read who is publishing.
icon: list
order: 60
---

Each room publishes a reserved publisher `room` and track `catalog`. The snapshot is one `publisher/track` line per participant track, or a single newline when the room is empty.

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/rooms/demo/subscribe \
  -H "authorization: Bearer $BOB_TOKEN" \
  -H "content-type: application/json" \
  -d '{"publisher":"room","track":"catalog"}'
```

The next poll returns the latest snapshot. A publish, unpublish, or leave rewrites it. A new subscriber receives that latest snapshot.

Room listings count participant tracks only. The catalog track is not in that count.
