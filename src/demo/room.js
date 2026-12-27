const NAME = /^[A-Za-z0-9_-]{1,48}$/;

function $(root, sel) {
  return root.querySelector(sel);
}

function textBytes(value) {
  return new TextEncoder().encode(value);
}

function readVi(buf, pos) {
  if (pos.i >= buf.length) throw new Error("truncated");
  const first = buf[pos.i];
  let ones = 0;
  let probe = 0x80;
  while (ones < 8 && (first & probe) !== 0) {
    ones += 1;
    probe >>= 1;
  }
  if (ones === 8) {
    if (pos.i + 9 > buf.length) throw new Error("truncated");
    let value = 0n;
    for (let i = 1; i <= 8; i += 1) value = (value << 8n) | BigInt(buf[pos.i + i]);
    pos.i += 9;
    return value;
  }
  const len = ones + 1;
  if (pos.i + len > buf.length) throw new Error("truncated");
  let value = ones === 7 ? 0 : first & (0xff >> (ones + 1));
  for (let i = 1; i < len; i += 1) value = (value << 8) | buf[pos.i + i];
  pos.i += len;
  return BigInt(value);
}

function readSubgroup(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const pos = { i: 0 };
  const flags = Number(readVi(buf, pos));
  if (flags > 127 || (flags & ~0x7f) !== 0 || (flags & 0x10) === 0) throw new Error("header");
  const mode = (flags >> 1) & 0x3;
  if (mode === 0b11) throw new Error("header");
  readVi(buf, pos);
  const group = readVi(buf, pos);
  if (mode === 0b10) readVi(buf, pos);
  if ((flags & 0x20) === 0) {
    if (pos.i >= buf.length) throw new Error("truncated");
    pos.i += 1;
  }
  const delta = readVi(buf, pos);
  if (mode === 0b01) {
    /* subgroup id is the object delta */
  }
  if ((flags & 0x01) !== 0) {
    const plen = Number(readVi(buf, pos));
    if (plen > buf.length - pos.i) throw new Error("truncated");
    pos.i += plen;
  }
  const payloadLen = Number(readVi(buf, pos));
  if (payloadLen === 0) {
    readVi(buf, pos);
    return { group, object: delta, payload: new Uint8Array() };
  }
  if (payloadLen > buf.length - pos.i) throw new Error("truncated");
  const payload = buf.slice(pos.i, pos.i + payloadLen);
  return { group, object: delta, payload };
}

function payloadText(payload) {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(payload);
  } catch {
    return `${payload.length} bytes`;
  }
}

function addressSpace(relay) {
  let host;
  try {
    host = new URL(relay).hostname.replace(/^\[|\]$/g, "");
  } catch {
    return null;
  }
  if (host === "localhost" || host === "127.0.0.1" || host === "::1") return "loopback";
  if (
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) ||
    /^169\.254\./.test(host) ||
    host.endsWith(".local")
  ) {
    return "local";
  }
  return null;
}

function defaultRelay() {
  const hinted = document.documentElement.dataset.relay;
  if (hinted) return hinted;
  if (location.pathname === "/" || location.pathname === "/demo" || location.pathname === "/demo/") {
    return location.origin;
  }
  return "http://127.0.0.1:8080";
}

function parseInvite() {
  const raw = location.hash.startsWith("#") ? location.hash.slice(1) : "";
  if (!raw) return null;
  const params = new URLSearchParams(raw);
  const token = params.get("token");
  const room = params.get("room");
  const identity = params.get("identity");
  const relay = params.get("relay");
  if (!token || !room || !identity) return null;
  return { token, room, identity, relay };
}

async function permissionState(space) {
  if (!space || !navigator.permissions?.query) return "prompt";
  const name = space === "loopback" ? "loopback-network" : "local-network";
  try {
    const status = await navigator.permissions.query({ name });
    return status.state;
  } catch {
    return "prompt";
  }
}

function boot(root) {
  const state = {
    relay: defaultRelay(),
    key: "zstreamkit-dev",
    room: "demo",
    live: false,
    polling: false,
    group: 1,
    object: 0,
    alice: "",
    bob: "",
    guest: parseInvite(),
    subs: new Set(),
  };

  const relayInput = $(root, "[data-relay]");
  const keyInput = $(root, "[data-key]");
  const roomInput = $(root, "[data-room]");
  const connectBtn = $(root, "[data-connect]");
  const startBtn = $(root, "[data-start]");
  const sendBtn = $(root, "[data-send]");
  const leaveBtn = $(root, "[data-leave]");
  const inviteBtn = $(root, "[data-invite]");
  const copyBtn = $(root, "[data-copy-invite]");
  const guestJoin = $(root, "[data-guest-join]");
  const guestSend = $(root, "[data-guest-send]");
  const status = $(root, "[data-status]");
  const dot = $(root, "[data-dot]");
  const note = $(root, "[data-note]");
  const sent = $(root, "[data-sent]");
  const recv = $(root, "[data-recv]");
  const catalog = $(root, "[data-catalog]");
  const log = $(root, "[data-log]");
  const message = $(root, "[data-message]");
  const guestMessage = $(root, "[data-guest-message]");
  const inviteOut = $(root, "[data-invite-url]");
  const guestName = $(root, "[data-guest-name]");

  relayInput.value = state.guest?.relay || state.relay;
  if (state.guest) {
    root.dataset.mode = "guest";
    guestName.textContent = state.guest.identity;
    note.textContent = `This tab joins room ${state.guest.room} as ${state.guest.identity}.`;
  } else {
    note.textContent =
      "Start the relay, then connect. The page talks to that process over HTTP.";
  }

  function setStatus(kind, text) {
    dot.dataset.state = kind;
    status.textContent = text;
  }

  function writeLog(method, path, code, ok) {
    const item = document.createElement("li");
    item.innerHTML = `<span>${method}</span><span class="${ok ? "ok" : "bad"}">${code}</span><span></span>`;
    item.lastElementChild.textContent = path;
    log.prepend(item);
    while (log.children.length > 14) log.lastElementChild.remove();
  }

  function feed(box, line, empty) {
    if (box.dataset.filled !== "1") {
      box.replaceChildren();
      box.dataset.filled = "1";
    }
    const row = document.createElement("p");
    if (empty) row.className = "empty";
    row.textContent = line;
    box.append(row);
    box.scrollTop = box.scrollHeight;
  }

  async function api(path, { method = "GET", token, body, json } = {}) {
    const headers = {};
    if (token) headers.authorization = `Bearer ${token}`;
    if (json) headers["content-type"] = "application/json";
    const init = { method, headers, mode: "cors", body: json ? JSON.stringify(json) : body };
    const space = addressSpace(state.relay);
    if (space && location.protocol === "https:") init.targetAddressSpace = space;
    let response;
    try {
      response = await fetch(`${state.relay}${path}`, init);
    } catch (err) {
      writeLog(method, path, "ERR", false);
      throw err;
    }
    writeLog(method, path, String(response.status), response.ok || response.status === 204);
    return response;
  }

  async function readJson(response) {
    const text = await response.text();
    if (!text) return {};
    try {
      return JSON.parse(text);
    } catch {
      return { raw: text };
    }
  }

  async function connect() {
    state.relay = relayInput.value.replace(/\/+$/, "");
    state.key = keyInput.value.trim();
    state.room = roomInput.value.trim() || "demo";
    if (!NAME.test(state.room)) {
      setStatus("bad", "Room names use letters, digits, _ or -.");
      return;
    }
    const space = addressSpace(state.relay);
    if (location.protocol === "https:" && space) {
      const perm = await permissionState(space);
      if (perm === "denied") {
        setStatus("bad", "Allow loopback or local network access for this site, then connect again.");
        return;
      }
    }
    setStatus("", "Connecting…");
    try {
      const health = await api("/v1/health");
      const body = await readJson(health);
      if (!health.ok || body.ok !== true) throw new Error("health");
      state.live = true;
      startBtn.disabled = false;
      setStatus("live", `Relay is up · MoQ ${body.moq} · ${body.alpn}`);
      note.textContent = `Connected to ${state.relay}. Create a room and send an object.`;
    } catch {
      state.live = false;
      startBtn.disabled = true;
      setStatus("bad", "No relay at that address. Run zig build run, then connect.");
    }
  }

  async function mint(identity, publish, subscribe) {
    const minted = await api("/v1/token", {
      method: "POST",
      token: state.key,
      json: { room: state.room, identity, publish, subscribe },
    });
    const body = await readJson(minted);
    if (!minted.ok || !body.token) throw new Error(body.error || "token");
    return body.token;
  }

  async function startRoom() {
    if (!state.live) return;
    startBtn.disabled = true;
    try {
      const created = await api("/v1/rooms", {
        method: "POST",
        token: state.key,
        json: { name: state.room },
      });
      if (!created.ok) throw new Error("room");
      state.alice = await mint("alice", true, true);
      state.bob = await mint("bob", false, true);
      const aliceJoin = await api(`/v1/rooms/${state.room}/join`, { method: "POST", token: state.alice });
      const bobJoin = await api(`/v1/rooms/${state.room}/join`, { method: "POST", token: state.bob });
      if (!aliceJoin.ok || !bobJoin.ok) throw new Error("join");
      const track = await api(`/v1/rooms/${state.room}/tracks`, {
        method: "POST",
        token: state.alice,
        json: { track: "camera" },
      });
      if (!track.ok) throw new Error("track");
      const sub = await api(`/v1/rooms/${state.room}/subscribe`, {
        method: "POST",
        token: state.bob,
        json: { publisher: "alice", track: "camera" },
      });
      const cat = await api(`/v1/rooms/${state.room}/subscribe`, {
        method: "POST",
        token: state.bob,
        json: { publisher: "room", track: "catalog" },
      });
      if (!sub.ok || !cat.ok) throw new Error("subscribe");
      state.subs.add("alice/camera");
      sendBtn.disabled = false;
      leaveBtn.disabled = false;
      inviteBtn.disabled = false;
      setStatus("live", `Room ${state.room} · alice publishing · bob polling`);
      pollLoop(state.bob, recv, catalog);
    } catch {
      startBtn.disabled = false;
      setStatus("bad", "The room did not start. Check the API key and try again.");
    }
  }

  async function followCatalog(token, text) {
    const lines = text.split("\n").map((line) => line.trim()).filter(Boolean);
    for (const line of lines) {
      const slash = line.indexOf("/");
      if (slash < 1) continue;
      const publisher = line.slice(0, slash);
      const track = line.slice(slash + 1);
      const key = `${publisher}/${track}`;
      if (state.subs.has(key) || publisher === "room") continue;
      const sub = await api(`/v1/rooms/${state.room}/subscribe`, {
        method: "POST",
        token,
        json: { publisher, track },
      });
      if (sub.ok) state.subs.add(key);
    }
  }

  async function pollOnce(token, recvBox, catalogBox) {
    const polled = await api(`/v1/rooms/${state.room}/poll`, { token });
    if (polled.status === 204) return false;
    if (!polled.ok) return false;
    const track = polled.headers.get("x-moq-track") || "";
    const group = polled.headers.get("x-moq-group") || "?";
    const object = polled.headers.get("x-moq-object") || "?";
    const bytes = new Uint8Array(await polled.arrayBuffer());
    let payload = bytes;
    try {
      payload = readSubgroup(bytes).payload;
    } catch {
      /* catalog and media both arrive as subgroup bytes */
    }
    const text = payloadText(payload);
    if (track === "catalog") {
      catalogBox.textContent = text.trim() || "No publisher yet.";
      catalogBox.dataset.filled = "1";
      await followCatalog(token, text);
    } else {
      feed(recvBox, `${track || "object"}  g${group} o${object}  ${text}`);
    }
    return true;
  }

  async function pollLoop(token, recvBox, catalogBox) {
    if (state.polling) return;
    state.polling = true;
    while (state.polling) {
      try {
        let got = true;
        while (got && state.polling) got = await pollOnce(token, recvBox, catalogBox);
      } catch {
        setStatus("bad", "Polling stopped. Connect again.");
        state.polling = false;
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 180));
    }
  }

  async function sendObject(token, box, input) {
    const value = input.value.trim();
    if (!value) return;
    const posted = await api(
      `/v1/rooms/${state.room}/objects?track=camera&group=${state.group}&object=${state.object}`,
      { method: "POST", token, body: textBytes(value) },
    );
    if (!posted.ok) {
      setStatus("bad", "The object was refused.");
      return;
    }
    feed(box, `camera  g${state.group} o${state.object}  ${value}`);
    state.object += 1;
    input.value = "";
  }

  async function invite() {
    const identity = `guest${Math.floor(Math.random() * 90 + 10)}`;
    const token = await mint(identity, true, true);
    const onRelay = location.pathname === "/" || location.pathname === "/demo" || location.pathname === "/demo/";
    const page = onRelay
      ? `${state.relay}/demo`
      : `${location.origin}${location.pathname.startsWith("/zstreamkit") ? "/zstreamkit/demo/" : "/demo/"}`;
    const hash = new URLSearchParams({
      relay: state.relay,
      room: state.room,
      identity,
      token,
    });
    inviteOut.value = `${page}#${hash}`;
    inviteOut.focus();
    inviteOut.select();
  }

  async function guestEnter() {
    const inviteState = state.guest;
    if (!inviteState) return;
    state.relay = (inviteState.relay || relayInput.value).replace(/\/+$/, "");
    state.room = inviteState.room;
    relayInput.value = state.relay;
    roomInput.value = state.room;
    try {
      const health = await api("/v1/health");
      if (!health.ok) throw new Error("health");
      const joined = await api(`/v1/rooms/${state.room}/join`, {
        method: "POST",
        token: inviteState.token,
      });
      if (!joined.ok) throw new Error("join");
      const track = await api(`/v1/rooms/${state.room}/tracks`, {
        method: "POST",
        token: inviteState.token,
        json: { track: "camera" },
      });
      if (!track.ok && track.status !== 409) throw new Error("track");
      const cat = await api(`/v1/rooms/${state.room}/subscribe`, {
        method: "POST",
        token: inviteState.token,
        json: { publisher: "room", track: "catalog" },
      });
      if (!cat.ok) throw new Error("catalog");
      guestSend.disabled = false;
      setStatus("live", `${inviteState.identity} is in ${state.room}`);
      pollLoop(inviteState.token, $(root, "[data-guest-recv]"), catalog);
    } catch {
      setStatus("bad", "This invite could not join. Keep the host room open.");
    }
  }

  async function leave() {
    state.polling = false;
    if (state.alice) await api(`/v1/rooms/${state.room}/leave`, { method: "POST", token: state.alice });
    if (state.bob) await api(`/v1/rooms/${state.room}/leave`, { method: "POST", token: state.bob });
    sendBtn.disabled = true;
    leaveBtn.disabled = true;
    inviteBtn.disabled = true;
    startBtn.disabled = !state.live;
    setStatus(state.live ? "live" : "", state.live ? "Left the room." : "Idle");
  }

  connectBtn.addEventListener("click", connect);
  startBtn.addEventListener("click", startRoom);
  sendBtn.addEventListener("click", () => sendObject(state.alice, sent, message));
  leaveBtn.addEventListener("click", leave);
  inviteBtn.addEventListener("click", () => invite().catch(() => setStatus("bad", "Could not mint an invite.")));
  copyBtn.addEventListener("click", async () => {
    if (!inviteOut.value) return;
    try {
      await navigator.clipboard.writeText(inviteOut.value);
      copyBtn.textContent = "Copied";
      setTimeout(() => {
        copyBtn.textContent = "Copy";
      }, 1200);
    } catch {
      inviteOut.select();
    }
  });
  guestJoin?.addEventListener("click", guestEnter);
  guestSend?.addEventListener("click", () => sendObject(state.guest.token, $(root, "[data-guest-sent]"), guestMessage));
  message.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      sendBtn.click();
    }
  });

  startBtn.disabled = true;
  sendBtn.disabled = true;
  leaveBtn.disabled = true;
  inviteBtn.disabled = true;
  if (guestSend) guestSend.disabled = true;

  const sameOrigin = state.relay === location.origin;
  if (sameOrigin && !state.guest) connect();
}

const root = document.querySelector("[data-room-app]");
if (root) boot(root);
window.addEventListener("hashchange", () => location.reload());
