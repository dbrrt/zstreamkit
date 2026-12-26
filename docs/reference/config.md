---
title: Config
description: start takes the address, the port, and the API key.
icon: settings
order: 100
---

`start` listens until the process stops.

```zig
try zstreamkit.start(.{
    .address = "127.0.0.1",
    .port = 8080,
    .api_key = "change-me",
});
```

| Field | What it does |
| --- | --- |
| `address` | Listen address |
| `port` | Listen port |
| `api_key` | Room API key |
| `http3` | Serve HTTP/3 and `moqt-23`. Default false |
| `cert_pem` | Certificate PEM when `http3` is true |
| `key_pem` | Key PEM when `http3` is true |

`http3` without a certificate and a key returns `error.Crypto`. `zstreamkit.alpn` is `moqt-23`. `zstreamkit.draft` is `23`.

## Caps

| Cap | Value |
| --- | --- |
| Rooms | 32 |
| Participants per room | 32 |
| Tracks | 64 |
| Sessions | 128 |
| Subscribers per track | 16 |
| Object payload | 16384 bytes |
