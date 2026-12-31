//! MoQ room relay. HTTP and `moqt-23` share bolt's UDP socket.
//! `h3` is the room API. `moqt-23` is the draft-23 session.

const wire_mod = @import("moq/wire.zig");
const message_mod = @import("moq/message.zig");
const object_mod = @import("moq/object.zig");
const relay_mod = @import("relay.zig");
const room_mod = @import("room.zig");

pub const draft = 23;
pub const alpn = "moqt-23";

pub const wire = wire_mod;
pub const message = message_mod;
pub const object = object_mod;
pub const relay = relay_mod;
pub const start = room_mod.start;
pub const stop = @import("stop.zig").stop;
pub const Config = room_mod.Config;
pub const default_api_key = room_mod.default_api_key;
pub const stun = @import("turn/stun.zig");
pub const turn_client = @import("turn/client.zig");

test {
    _ = wire_mod;
    _ = message_mod;
    _ = object_mod;
    _ = @import("moq/param.zig");
    _ = @import("moq/token.zig");
    _ = relay_mod;
    _ = room_mod;
    _ = @import("udp.zig");
    _ = @import("rtc/media.zig");
    _ = @import("turn/stun.zig");
    _ = @import("turn/credentials.zig");
    _ = @import("turn/policy.zig");
    _ = @import("turn/server.zig");
    _ = @import("turn/stream.zig");
    _ = @import("turn/service.zig");
    _ = @import("turn/turn_test.zig");
}
