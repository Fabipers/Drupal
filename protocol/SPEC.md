# ScreenLink v1 Binary Wire Protocol Specification (`protocol/SPEC.md`)

**Version:** `1` (`0x01`)  
**Status:** Canonical & Normative (Shared by `protocol/rust` [`screenlink-protocol`], `host-core`, and Android `com.screenlink.tablet.protocol`)  
**Reference Vectors:** `protocol/vectors/manifest.json` + 37 deterministic `.bin` files

---

## 1. Architecture, Transports & Discovery

ScreenLink separates reliable low-bandwidth control/input/clipboard traffic from ultra-low-latency media traffic while sharing a single 24-byte framing envelope:

| Channel | Code | Transport | Default Port | Latency / Queueing Policy |
|---|---:|---|---:|---|
| `Control` | `0x00` | TCP (`TCP_NODELAY`) | `19800` | Reliable ordered handshake, auth, config, RTT, heartbeat, IDR, ABR |
| `Input` | `0x03` | TCP (`TCP_NODELAY`) | `19800` | Immediate touch, trackpad, stylus, keyboard events |
| `Clipboard` | `0x04` | TCP (`TCP_NODELAY`) | `19800` | Focus-safe UTF-8 text sync (`<= 1 MiB`), SHA-256 anti-echo |
| `Video` | `0x01` | UDP (Wi-Fi) / TCP (USB `adb reverse` & fallback) | `19801` | Queue depth = 1; MTU `<= 1360 B` UDP; drop partial & send `IDR_REQUEST` |
| `Audio` | `0x02` | UDP (Wi-Fi) / TCP (USB `adb reverse` & fallback) | `19801` | Opus 48 kHz / PCM16LE; silence gap-fill on underrun |

- **Local Host Dashboard (out-of-band HTTP/WS)**: `127.0.0.1:19880` (default; auto-fallback on bind conflict; NEVER bound to `0.0.0.0` by default).
- **mDNS Service Type**: `_screenlink._tcp.local.` with TXT keys `v=1`, `host=<name>`, `os=macos|windows|linux`, `id=<uuid>`, `port=19800`, `udp=19801`, `codecs=h264,hevc`, `pin=1`.
- **QR Pairing URI**: `screenlink://pair?host=<ip>&port=<ctrl>&pin=<6digit>&fp=<sha256>&name=<urlencoded>&os=<macos|windows|linux>`.

---

## 2. Global Wire Conventions & Hard Safety Bounds

1. **Byte Order**: All multi-byte integers (`u16`, `i16`, `u32`, `u64`) in both the 24-byte header and all message payloads are **Big-Endian (Network Byte Order)**.
2. **String Encoding**: Length-prefixed UTF-8 bytes without a NUL terminator. Decoders MUST reject invalid UTF-8 sequences.
3. **Forward Compatibility & AEAD AAD Preservation**:
   - Encoders MUST write `0` to `FrameHeader.reserved` (`0x0000`) and reserved flag/bitmask bits (`flags & 0xE0`, `caps_flags & ~0x03FF`, `tool_flags & 0xF0`).
   - Decoders MUST ignore non-zero `reserved` and reserved upper `flags` bits semantically, while preserving exact `reserved` and `flags` wire bits in memory so re-encoding the 24-byte header reproduces the exact wire AAD for ChaCha20-Poly1305 verification.
4. **Trailing Bytes Policy**:
   - For all 21 structured/length-prefixed message types, after decoding all fields, `cursor == payload.len()` MUST hold; any unexpected trailing bytes MUST be rejected.
   - Only the 3 raw-tail media payloads (`VIDEO_CONFIG`, `VIDEO_FRAME.nalu_bytes`, `AUDIO_FRAME.data`) consume the remaining slice to `payload.len()`.
   - Over `TransportKind::Udp`, the received datagram length MUST exactly equal `HEADER_LEN + header.payload_len`.
5. **Pre-Allocation Overflow & DoS Guards**:
   - Decoders MUST validate `header.payload_len` against channel, encryption, and transport caps **before** allocating payload buffers, using overflow-checked arithmetic.

### Normative Constants & Safety Caps

| Constant | Value | Scope |
|---|---:|---|
| `MAGIC` | `0x534C` (`"SL"`) | Header bytes `[0..2]` |
| `PROTOCOL_VERSION` | `0x01` | Header byte `[2]` |
| `HEADER_LEN` | `24` B | Fixed 8-byte-aligned packet header |
| `AEAD_TAG_LEN` | `16` B | ChaCha20-Poly1305 Poly1305 authentication tag |
| `MAX_CONTROL_PAYLOAD` | `1_048_576` B (1 MiB) | `Channel::Control` TCP plaintext cap |
| `MAX_VIDEO_FRAME` | `8_388_608` B (8 MiB) | `Channel::Video` TCP plaintext cap & max reassembled frame |
| `MAX_AUDIO_PAYLOAD` | `65_536` B (64 KiB) | `Channel::Audio` TCP plaintext cap |
| `MAX_INPUT_PAYLOAD` | `4_096` B (4 KiB) | `Channel::Input` TCP plaintext cap |
| `MAX_CLIPBOARD` | `1_048_576` B (1 MiB) | `CLIPBOARD_SYNC.text_utf8` maximum UTF-8 length |
| `CLIPBOARD_HEADER_LEN` | `9` B | `mime_type(1) + seq(4) + text_len(4)` |
| `MAX_CLIPBOARD_PAYLOAD` | `1_048_585` B | `MAX_CLIPBOARD + CLIPBOARD_HEADER_LEN` (`Channel::Clipboard` cap) |
| `MAX_UDP_PAYLOAD` | `1_360` B | **Maximum total UDP datagram byte size** (`HEADER_LEN + payload_len <= 1360`) |
| `MAX_UDP_WIRE_PAYLOAD_LEN` | `1_336` B | Maximum wire `header.payload_len` on UDP (`1360 - 24`) |
| `VIDEO_FRAME_SUBHEADER_LEN` | `20` B | `frame_id(4) + frag_idx(2) + frag_count(2) + pts(8) + encode_us(4)` |
| `MAX_UDP_VIDEO_NALU_PLAIN` | `1_316` B | Max NALU slice per plaintext UDP fragment (`1360 - 24 - 20`) |
| `MAX_UDP_VIDEO_NALU_ENCRYPTED` | `1_300` B | Max NALU slice per AEAD-encrypted UDP fragment (`1360 - 24 - 20 - 16`) |
| `MAX_SHORT_STRING_LEN` | `256` B | `device_name`, `host_name`, `encoder_name` |
| `MAX_ERROR_MSG_LEN` | `1_024` B | `ERROR.msg` |
| `MAX_TOUCH_POINTERS` | `32` | `INPUT_TOUCH.pointer_count` (`1..=32`) |

**Encryption Cap Rule**:
- Over **TCP**: When `FLAG_ENCRYPTED` (`0x04`) is set, wire `payload_len` MUST satisfy `16 <= payload_len <= channel_max_plaintext + 16`.
- Over **UDP**: Wire `payload_len` MUST ALWAYS satisfy `payload_len <= 1336` (`total datagram <= 1360 B`), and if `FLAG_ENCRYPTED` is set, `16 <= payload_len <= 1336`.

---

## 3. Fixed 24-Byte Big-Endian Header (`FrameHeader`)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         magic (0x534C)        |  version (1)  |   msg_type    |  [0..4]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     flags     |    channel    |        reserved (0x0000)      |  [4..8]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            seq (u32)                          |  [8..12]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   timestamp_us (u64, high 32)                 |  [12..16]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   timestamp_us (u64, low 32)                  |  [16..20]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        payload_len (u32)                      |  [20..24]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Header Flags (`flags: u8`)

| Bit | Mask | Constant | Semantics |
|---:|---|---|---|
| 0 | `0x01` | `FLAG_KEYFRAME` | Video frame is an IDR / IRAP keyframe (set on EVERY fragment of the frame) |
| 1 | `0x02` | `FLAG_CODEC_CONFIG` | Codec parameter sets (`VIDEO_CONFIG`, `AUDIO_CONFIG`, or in-band config) |
| 2 | `0x04` | `FLAG_ENCRYPTED` | Payload is ChaCha20-Poly1305 ciphertext + 16 B tag; 24 B wire header is AAD |
| 3 | `0x08` | `FLAG_FRAGMENTED` | Video frame split across `frag_count > 1` fragments (MUST be 0 if `frag_count == 1`) |
| 4 | `0x10` | `FLAG_END_OF_FRAME` | Final fragment (`frag_idx + 1 == frag_count`) or complete single-packet frame |
| 5..7 | `0xE0` | Reserved | Encoded as `0`; preserved verbatim on decode for AAD |

### Channels (`channel: u8`)

| Value | Name | Allowed `msg_type` Values |
|---:|---|---|
| `0x00` | `Control` | `0x01..=0x0A`, `0x0F`, `0x20`, `0x21` (13 types) |
| `0x01` | `Video` | `0x10`, `0x11` (2 types) |
| `0x02` | `Audio` | `0x30`, `0x31` (2 types) |
| `0x03` | `Input` | `0x40..=0x45` (6 types) |
| `0x04` | `Clipboard` | `0x50` (1 type) |

Decoders MUST reject any packet where `msg_type.channel() != header.channel`.

---

## 4. Canonical Message Schemas (All 24 Message Types)

### Capability Bitmask (`caps_flags: u32` in `HELLO` & `HELLO_ACK`)

| Bit | Mask | Constant |
|---:|---|---|
| 0 | `0x0000_0001` | `CAP_H264` |
| 1 | `0x0000_0002` | `CAP_HEVC` |
| 2 | `0x0000_0004` | `CAP_OPUS` |
| 3 | `0x0000_0008` | `CAP_PCM16` |
| 4 | `0x0000_0010` | `CAP_STYLUS` |
| 5 | `0x0000_0020` | `CAP_MULTITOUCH` |
| 6 | `0x0000_0040` | `CAP_UDP_MEDIA` |
| 7 | `0x0000_0080` | `CAP_AEAD_CHACHA20` |
| 8 | `0x0000_0100` | `CAP_CLIPBOARD` |
| 9 | `0x0000_0200` | `CAP_ADAPTIVE_PLAYBACK` |
| 10..31 | `0xFFFF_FC00` | Reserved (`0` on encode, ignored on decode) |

### Control Messages (`Channel::Control = 0x00`)

#### 1. `0x01` `HELLO` (Client -> Host) — `16..=272 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 2 | `client_proto_ver` | `u16` | `>= 1` (v1 sends `1`) |
| `2` | 4 | `caps_flags` | `u32` | Capability bitmask |
| `6` | 2 | `max_w` | `u16` | `> 0` |
| `8` | 2 | `max_h` | `u16` | `> 0` |
| `10` | 2 | `max_fps` | `u16` | `1..=240` |
| `12` | 2 | `dpi` | `u16` | `> 0` |
| `14` | 2 | `device_name_len` | `u16` | `0..=256` |
| `16` | `len` | `device_name` | `[u8]` | Valid UTF-8; exact EOF |

#### 2. `0x02` `HELLO_ACK` (Host -> Client) — `44..=300 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 2 | `host_proto_ver` | `u16` | `>= 1` (v1 sends `1`) |
| `2` | 4 | `caps_flags` | `u32` | Capability bitmask |
| `6` | 1 | `os_type` | `u8` | `1=MacOs`, `2=Windows`, `3=Linux` |
| `7` | 1 | `auth_required` | `u8` | `0=false`, `1=true` |
| `8` | 2 | `udp_media_port` | `u16` | `0` if UDP disabled, else port (`19801`) |
| `10` | 32 | `session_nonce` | `[u8; 32]` | Non-zero CSPRNG challenge nonce |
| `42` | 2 | `host_name_len` | `u16` | `0..=256` |
| `44` | `len` | `host_name` | `[u8]` | Valid UTF-8; exact EOF |

#### 3. `0x03` `AUTH_REQUEST` (Client -> Host) — Fixed `65 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 1 | `auth_method` | `u8` | `0=PinHmac`, `1=TokenHmac` |
| `1` | 32 | `client_nonce` | `[u8; 32]` | Non-zero CSPRNG client nonce |
| `33` | 32 | `hmac_sha256` | `[u8; 32]` | `HMAC-SHA256(key, session_nonce \|\| client_nonce)` |

#### 4. `0x04` `AUTH_RESULT` (Host -> Client) — Fixed `33 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 1 | `status` | `u8` | `0=Ok`, `1=InvalidPin`, `2=RateLimited`, `3=InvalidToken`, `4=TokenRevoked` |
| `1` | 32 | `session_token` | `[u8; 32]` | Non-zero CSPRNG reconnect token on `Ok`; `[0u8; 32]` on failure |

#### 5. `0x05` `DISPLAY_CONFIG_REQ` (Client -> Host) — Fixed `19 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 2 | `width` | `u16` | Wire: `> 0`; preset bounds: even, `640..=3840` |
| `2` | 2 | `height` | `u16` | Wire: `> 0`; preset bounds: even, `480..=2400` |
| `4` | 2 | `fps` | `u16` | `1..=240` |
| `6` | 2 | `dpi` | `u16` | `> 0` |
| `8` | 1 | `codec` | `u8` | `1=H264`, `2=Hevc` |
| `9` | 4 | `bitrate_kbps` | `u32` | `> 0` |
| `13` | 1 | `display_mode` | `u8` | `0=Extend`, `1=Mirror` |
| `14` | 1 | `rotation` | `u8` | `0=Deg0`, `1=Deg90`, `2=Deg180`, `3=Deg270` |
| `15` | 1 | `audio_codec` | `u8` | `0=Off`, `1=Opus`, `2=Pcm16Le` |
| `16` | 1 | `transport_mode` | `u8` | `0=TcpMedia`, `1=UdpMedia` |
| `17` | 2 | `client_udp_port` | `u16` | Client UDP port when `UdpMedia`; `0` when `TcpMedia` |

#### 6. `0x06` `DISPLAY_CONFIG_ACK` (Host -> Client) — `15..=271 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 1 | `status` | `u8` | `0=Ok`, `1=FallbackMirror`, `2=Error` |
| `1` | 2 | `actual_w` | `u16` | `0` permitted only when `status == Error` |
| `3` | 2 | `actual_h` | `u16` | `0` permitted only when `status == Error` |
| `5` | 2 | `actual_fps` | `u16` | Actual FPS |
| `7` | 1 | `actual_codec` | `u8` | `1=H264`, `2=Hevc` |
| `8` | 4 | `actual_bitrate_kbps` | `u32` | Negotiated bitrate in kbps |
| `12` | 1 | `actual_display_mode` | `u8` | `0=Extend`, `1=Mirror` |
| `13` | 2 | `encoder_name_len` | `u16` | `0..=256` |
| `15` | `len` | `encoder_name` | `[u8]` | Valid UTF-8; exact EOF |

#### 7. `0x07` `PING` (Bidirectional) — Fixed `12 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 4 | `ping_id` | `u32` | Monotonic probe ID |
| `4` | 8 | `t1_sender_us` | `u64` | Sender monotonic timestamp (us) |

#### 8. `0x08` `PONG` (Bidirectional) — Fixed `28 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 4 | `ping_id` | `u32` | Echoed from `PING` |
| `4` | 8 | `t1_sender_us` | `u64` | Echoed from `PING` |
| `12` | 8 | `t2_recv_us` | `u64` | Responder timestamp at `PING` receive (us) |
| `20` | 8 | `t3_send_us` | `u64` | Responder timestamp at `PONG` send (us) |

#### 9. `0x09` `HEARTBEAT` (Bidirectional) — Fixed `8 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 8 | `uptime_ms` | `u64` | Session uptime in milliseconds |

#### 10. `0x0A` `DISCONNECT` (Bidirectional) — Fixed `1 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 1 | `reason_code` | `u8` | `0=User`, `1=Sleep`, `2=Error`, `3=AuthFail`, `4=HostShutdown`, `5=TokenRevoked`, `6=Replaced` |

#### 11. `0x0F` `ERROR` (Bidirectional) — `4..=1028 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 2 | `error_code` | `u16` | Canonical `ErrorCode` (`0x0001..=0x000E`; unknown codes preserved) |
| `2` | 2 | `msg_len` | `u16` | `0..=1024` |
| `4` | `len` | `msg` | `[u8]` | Valid UTF-8 diagnostic; exact EOF |

Canonical `ErrorCode` table:

| Code | Name | Meaning |
|---:|---|---|
| `0x0001` | `PROTOCOL_ERROR` | Malformed packet, framing violation, or invalid state transition |
| `0x0002` | `UNSUPPORTED_VERSION` | Protocol version mismatch |
| `0x0003` | `UNAUTHENTICATED` | Protected message received before `AUTH_RESULT(Ok)` |
| `0x0004` | `AUTH_FAILED` | Invalid PIN HMAC or invalid session token |
| `0x0005` | `RATE_LIMITED` | IP locked out after 5 consecutive failed PIN attempts |
| `0x0006` | `TOKEN_REVOKED` | Client's saved session token was revoked by host |
| `0x0007` | `PERMISSION_DENIED` | Host OS permission missing (TCC Screen Recording/Accessibility, uinput) |
| `0x0008` | `DISPLAY_UNAVAILABLE` | Virtual display creation failed and mirror fallback failed |
| `0x0009` | `ENCODER_ERROR` | Video encoder initialization or runtime failure |
| `0x000A` | `DECODER_ERROR` | Client MediaCodec error requiring reconfigure |
| `0x000B` | `AUDIO_UNAVAILABLE` | Audio capture or playback device unavailable |
| `0x000C` | `PAYLOAD_TOO_LARGE` | Payload exceeded wire cap |
| `0x000D` | `SESSION_BUSY` | Host already serving an active tablet session |
| `0x000E` | `INTERNAL_ERROR` | Unexpected internal error |

#### 12. `0x20` `IDR_REQUEST` (Client -> Host) — Fixed `5 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 4 | `last_good_frame_id` | `u32` | Last completely decoded `frame_id` |
| `4` | 1 | `reason` | `u8` | `0=Start`, `1=PacketLoss`, `2=DecoderReset`, `3=Resize`, `4=Unfreeze` |

#### 13. `0x21` `BITRATE_ADAPT` (Client -> Host) — Fixed `14 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 4 | `target_bitrate_kbps` | `u32` | Recommended target bitrate in kbps |
| `4` | 2 | `packet_loss_permille` | `u16` | `0..=1000` (`5` = 0.5%) |
| `6` | 4 | `decode_avg_us` | `u32` | Average client decode time (us) |
| `10` | 4 | `rtt_us` | `u32` | Latest RTT estimate (us) |

### Video Messages (`Channel::Video = 0x01`)

#### 14. `0x10` `VIDEO_CONFIG` (Host -> Client) — `1..=MAX_VIDEO_FRAME` (TCP) / `1..=1336 B` (UDP)
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | `N` | `config_annex_b` | `[u8]` | Non-empty raw Annex-B (`00 00 00 01`) SPS/PPS (H.264) or VPS/SPS/PPS (HEVC) |

#### 15. `0x11` `VIDEO_FRAME` (Host -> Client) — `>= 21 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 4 | `frame_id` | `u32` | Monotonic wrapping frame identifier |
| `4` | 2 | `frag_idx` | `u16` | `0`-based index; MUST satisfy `frag_idx < frag_count` |
| `6` | 2 | `frag_count` | `u16` | Total fragments; MUST satisfy `frag_count >= 1` |
| `8` | 8 | `capture_pts_us` | `u64` | Host capture timestamp (us) |
| `16` | 4 | `encode_us` | `u32` | Host encode duration (us) |
| `20` | `N-20` | `nalu_bytes` | `[u8]` | Non-empty Annex-B access unit or fragment slice |

### Audio Messages (`Channel::Audio = 0x02`)

#### 16. `0x30` `AUDIO_CONFIG` (Host -> Client) — Fixed `8 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 1 | `codec` | `u8` | `1=Opus`, `2=Pcm16Le` (`0=Off` rejected) |
| `1` | 4 | `sample_rate` | `u32` | `8_000..=192_000` (standard `48_000`) |
| `5` | 1 | `channels` | `u8` | `1` (mono) or `2` (stereo) |
| `6` | 2 | `frame_samples` | `u16` | `> 0` per-channel samples (e.g. `480` @ 10 ms) |

#### 17. `0x31` `AUDIO_FRAME` (Host -> Client) — `>= 11 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 8 | `audio_pts_us` | `u64` | Host audio capture timestamp (us) |
| `8` | 2 | `sample_count` | `u16` | `> 0` samples per channel |
| `10` | `N-10` | `data` | `[u8]` | Non-empty Opus packet or interleaved S16LE PCM |

### Input Messages (`Channel::Input = 0x03`)

#### 18. `0x40` `INPUT_MOUSE_MOVE` (Client -> Host) — Fixed `5 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 1 | `mode` | `u8` | `0=Absolute`, `1=Relative` |
| `1` | 2 | `x_norm` / `dx` | `u16` (ABS) / `i16` (REL) | ABS `0..=65535`; REL signed pixels |
| `3` | 2 | `y_norm` / `dy` | `u16` (ABS) / `i16` (REL) | ABS `0..=65535`; REL signed pixels |

#### 19. `0x41` `INPUT_MOUSE_BTN` (Client -> Host) — Fixed `6 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 1 | `button` | `u8` | `1=Left`, `2=Right`, `3=Middle`, `4=Back`, `5=Forward` |
| `1` | 1 | `state` | `u8` | `0=Up`, `1=Down` |
| `2` | 2 | `x_norm` | `u16` | `0..=65535` |
| `4` | 2 | `y_norm` | `u16` | `0..=65535` |

#### 20. `0x42` `INPUT_MOUSE_SCROLL` (Client -> Host) — Fixed `8 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 2 | `dx_px` | `i16` | Horizontal scroll pixels (signed) |
| `2` | 2 | `dy_px` | `i16` | Vertical scroll pixels (signed) |
| `4` | 2 | `x_norm` | `u16` | `0..=65535` |
| `6` | 2 | `y_norm` | `u16` | `0..=65535` |

#### 21. `0x43` `INPUT_KEY` (Client -> Host) — `5..=260 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 2 | `usb_hid_usage` | `u16` | USB HID Usage Page `0x07` (`0x0000` allowed for pure IME UTF-8) |
| `2` | 1 | `state` | `u8` | `0=Up`, `1=Down` |
| `3` | 1 | `modifiers` | `u8` | USB HID Boot Keyboard bitmask (below) |
| `4` | 1 | `utf8_len` | `u8` | `0..=255` |
| `5` | `len` | `utf8` | `[u8]` | Valid UTF-8 (`ñ`, `á`, `¿`, IME commits); exact EOF |

USB HID Boot Keyboard modifier bitmask:
`0x01=LeftCtrl`, `0x02=LeftShift`, `0x04=LeftAlt`, `0x08=LeftMeta`, `0x10=RightCtrl`, `0x20=RightShift`, `0x40=RightAlt`, `0x80=RightMeta`.

#### 22. `0x44` `INPUT_TOUCH` (Client -> Host) — `10..=289 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 1 | `pointer_count` | `u8` | `1..=32`; exact length `1 + pointer_count * 9` |
| `1 + i*9` | 2 | `pointer_id` | `u16` | Stable contact ID |
| `3 + i*9` | 1 | `action` | `u8` | `0=Down`, `1=Move`, `2=Up`, `3=Cancel` |
| `4 + i*9` | 2 | `x_norm` | `u16` | `0..=65535` |
| `6 + i*9` | 2 | `y_norm` | `u16` | `0..=65535` |
| `8 + i*9` | 2 | `pressure` | `u16` | `0..=65535` |

#### 23. `0x45` `INPUT_STYLUS` (Client -> Host) — Fixed `12 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 1 | `action` | `u8` | `0=Hover`, `1=Down`, `2=Move`, `3=Up`, `4=Exit`, `5=Cancel` (Android 13+ palm rejection) |
| `1` | 1 | `tool_flags` | `u8` | `0x01=Eraser`, `0x02=Barrel1`, `0x04=Barrel2`, `0x08=Inverted`, `0xF0` reserved |
| `2` | 2 | `x_norm` | `u16` | `0..=65535` |
| `4` | 2 | `y_norm` | `u16` | `0..=65535` |
| `6` | 2 | `pressure` | `u16` | `0..=65535` |
| `8` | 1 | `tilt_x_deg` | `i8` | `-90..=90` |
| `9` | 1 | `tilt_y_deg` | `i8` | `-90..=90` |
| `10` | 2 | `orientation` | `u16` | `0..=65535` azimuth `[0, 2π)` |

### Clipboard Message (`Channel::Clipboard = 0x04`)

#### 24. `0x50` `CLIPBOARD_SYNC` (Bidirectional) — `9..=1_048_585 B`
| Offset | Size | Field | Type | Constraints |
|---:|---:|---|---|---|
| `0` | 1 | `mime_type` | `u8` | `1=TextPlainUtf8` |
| `1` | 4 | `seq` | `u32` | Monotonic clipboard sequence |
| `5` | 4 | `text_len` | `u32` | `0..=1_048_576` (`MAX_CLIPBOARD`) |
| `9` | `len` | `text_utf8` | `[u8]` | Valid UTF-8; exact EOF; deduplicated via SHA-256 hex hash |

---

## 5. Protocol State Machine

```text
[Disconnected] ── TCP connect :19800 ──► [Connecting]
  ── HELLO / HELLO_ACK ──► (auth_required == 1 ? [Authenticating] : [Negotiating])
  [Authenticating] ── AUTH_REQUEST / AUTH_RESULT(Ok) ──► [Negotiating] (AEAD active if negotiated)
  [Negotiating] ── DISPLAY_CONFIG_REQ / DISPLAY_CONFIG_ACK + VIDEO_CONFIG + IDR ──► [Streaming]
  [Streaming] ── UDP gap/timeout ──► [RecoveringIdr] (suppress P-frames, IDR_REQUEST 1/150ms) ──► [Streaming]
  [Streaming] ── DISPLAY_CONFIG_REQ (resize/rotate/mode) ──► [Reconfiguring] ──► [Streaming]
  [Streaming] ── DISCONNECT / EOF / 4s heartbeat timeout ──► Host: release_all_held() + 10s GraceHold
```

**Strict Enforcement**:
- Any message other than `HELLO` prior to handshake completion MUST return `ERROR(PROTOCOL_ERROR)` and close.
- Any `DISPLAY_CONFIG_REQ`, `INPUT_*`, `CLIPBOARD_SYNC`, or media frame before `AUTH_RESULT(Ok)` MUST return `ERROR(UNAUTHENTICATED)` and close.
- On disconnect or heartbeat timeout (4 s), host MUST immediately call `release_all_held()` so zero keys or pointer buttons remain stuck.

---

## 6. Security & Cryptography (`PROTO-04`)

### 6.1 PIN Validation & Generation
- A ScreenLink PIN is **exactly 6 ASCII decimal digits** (`'0'..='9'`). Lengths != 6, whitespace, signs, letters, and non-ASCII Unicode digits MUST be rejected.
- Random PIN generation MUST use OS CSPRNG with rejection sampling over `u32` (`val < (u32::MAX / 1_000_000) * 1_000_000`) to eliminate modulo bias and preserve leading zeros.
- All-zero 32-byte `session_nonce`, `client_nonce`, and `session_token` values are forbidden and MUST be rejected.

### 6.2 HMAC-SHA256 Challenge-Response & Rate Limiting
- Challenge message = exact 64-byte concatenation `session_nonce[32] || client_nonce[32]`.
- `AuthMethod::PinHmac (0)`: `pin_key = SHA256(pin.as_bytes())`, `mac = HMAC-SHA256(key = pin_key, msg = session_nonce || client_nonce)`.
- `AuthMethod::TokenHmac (1)`: `mac = HMAC-SHA256(key = session_token, msg = session_nonce || client_nonce)`.
- All MAC and token comparisons MUST run in constant time (`subtle::ConstantTimeEq` in Rust, `MessageDigest.isEqual` in Kotlin). Multi-token lookup MUST evaluate every stored candidate without early return.
- **Rate Limiting**: 5 consecutive failed PIN attempts from an IP -> respond with `AUTH_RESULT(status=2 RateLimited)` for `60 s`, doubling exponentially per lockout cycle up to `900 s` (`60s -> 120s -> 240s -> 480s -> 900s`). Successful auth resets the IP counter.

### 6.3 HKDF-SHA256 Session Key Derivation (RFC 5869)
- `salt = session_nonce[32] || client_nonce[32]` (64 bytes)
- `ikm = SHA256(pin)` (for `PinHmac`) OR `session_token` (for `TokenHmac`) (32 bytes)
- `info = b"screenlink-v1-aead-key"` (22 bytes ASCII)
- `L = 32` bytes -> 256-bit `SessionKey` (zeroized on drop, redacted `Debug`, constant-time `PartialEq`).
- **Kotlin / Android Zero-Dep Interop**: Since `L == 32 == HashLen(SHA-256)`, HKDF-SHA256 equals:
  1. `prk = HmacSHA256(key = salt64, msg = ikm32)` (note: `salt` is the HMAC key)
  2. `okm = HmacSHA256(key = prk, msg = "screenlink-v1-aead-key".toByteArray(UTF_8) + byteArrayOf(0x01))`

### 6.4 ChaCha20-Poly1305 AEAD (RFC 8439)
- **Deterministic 12-Byte Nonce**:
  `[channel: u8, 0x00, 0x00, 0x00, seq_be[4], direction_be[4]]`
  where `direction = 0u32` (`HostToClient`) or `1u32` (`ClientToHost`).
- **Nonce Exhaustion Guard**: Both sender and receiver MUST reject `seq == u32::MAX` (`NonceExhausted`) and rekey/reconnect before reaching `u32::MAX`. Sequence numbers MUST NEVER wrap under the same `SessionKey`.
- **AAD**: Exact 24-byte big-endian wire header of the encrypted packet (`flags |= FLAG_ENCRYPTED`, `payload_len = plaintext.len() + 16`, preserving `reserved` and upper `flags` bits verbatim).
- **Android API 26–35 Note**: OpenJDK 11–21 and Android API 28+ support `Cipher.getInstance("ChaCha20-Poly1305")` with `SecretKeySpec(key, "ChaCha20")`, `IvParameterSpec(nonce12)`, and `cipher.updateAAD(header24)`. Android API 26–27 MUST catch `NoSuchAlgorithmException` and use a pure-Kotlin RFC 8439 fallback.

### 6.5 Clipboard Anti-Echo Hash
- Endpoints compute lowercase 64-char hex `SHA-256(text_utf8)` to deduplicate clipboard updates without retaining or comparing 1 MiB strings.

---

## 7. UDP Media Fragmentation & Reassembly (`PROTO-02`)

```text
Plaintext UDP VIDEO_FRAME Datagram (<= 1360 B total; IPv4+UDP = 1388 B, IPv6+UDP = 1408 B):
+--------------------+------------------------+-----------------------------+
| FrameHeader (24 B) | Sub-Header (20 B)      | NALU Slice (1..=1316 B)     |
+--------------------+------------------------+-----------------------------+
  wire payload_len = 20 + nalu_len <= 1336 B

Encrypted UDP VIDEO_FRAME Datagram (<= 1360 B total):
+--------------------+------------------------+-------------------+---------+
| FrameHeader (24 B) | Enc(Sub-Header: 20 B)  | Enc(1..=1300 B)   | Tag 16B |
+--------------------+------------------------+-------------------+---------+
  wire payload_len = 20 + nalu_len + 16 <= 1336 B
```

- **Flags per Fragment**: `FLAG_KEYFRAME` on every fragment of an IDR frame; `FLAG_FRAGMENTED` iff `frag_count > 1`; `FLAG_END_OF_FRAME` on the final fragment (`frag_idx + 1 == frag_count`).
- **RFC 1982 Serial Wraparound**: Compare wrapping `u32` `frame_id` values via `(candidate.wrapping_sub(reference) as i32).cmp(&0)`.
- **Zero-Queueing Single-Slot Reassembler**:
  - Buffers at most ONE active incomplete frame using a sparse map (`BTreeMap<u16, Vec<u8>>`) so bogus `frag_count = 65535` cannot trigger memory exhaustion.
  - Rejects `frag_count == 0`, `frag_idx >= frag_count`, empty fragments, inconsistent metadata for the same `frame_id`, and cumulative size `> MAX_VIDEO_FRAME`.
  - Silently drops stale fragments (`<= last_completed_frame_id`, `< active.frame_id` when an active frame is buffered, or `<= highest_seen_frame_id` when no active frame is buffered) without triggering IDR storms.
  - On partial-frame supersession, whole-frame gap (`frame_id != last_completed.wrapping_add(1)` for non-keyframe), or incomplete frame timeout (`50 ms = 50_000 us`), immediately drops the partial frame, enters `needs_idr = true`, suppresses all non-keyframes until a complete keyframe arrives, and emits `IDR_REQUEST` rate-limited to at most 1 per `150 ms` (`150_000 us`).

---

## 8. Annex-B & AVCC/HVCC Bitstream Normalization (`PROTO-03`)

- All wire `VIDEO_CONFIG` and `VIDEO_FRAME` streams MUST be ITU-T **Annex-B** byte streams.
- **Annex-B.2 Parser**: Matches earliest `00 00 01` (4-byte start code if preceded by `0x00`, else 3-byte), terminates NALU payload at next `00 00 00` or `00 00 01` or EOF, preserving `00 00 03` emulation-prevention bytes intact and never panicking on arbitrary bytes.
- **NALU Classification**:
  - **H.264** (`(b0 & 0x80) == 0`, `type = b0 & 0x1F`): `7=SPS`, `8=PPS`, `5=IDR`, `1=NonIDR`, `6=SEI`, `9=AUD`.
  - **HEVC** (`len >= 2`, `(b0 & 0x80) == 0`, `type = (b0 >> 1) & 0x3F`): `32=VPS`, `33=SPS`, `34=PPS`, `19|20=IDR`, `21=CRA (IRAP keyframe)`, `0|1=NonIDR`, `39|40=SEI`, `35=AUD`.
- **Canonical `VIDEO_CONFIG` Order**: 4-byte `00 00 00 01` start codes with `SPS... + PPS...` (H.264) or `VPS... + SPS... + PPS...` (HEVC).
- **VideoToolbox AVCC/HVCC -> Annex-B**: Supports big-endian `length_size` in `{1, 2, 4}` (default `4`), validates zero-length and truncated NALUs without integer overflow, enforces `MAX_VIDEO_FRAME`, and prepends raw parameter sets with 4-byte start codes.

---

## 9. Telemetry, NTP 4-Timestamp RTT & AIMD ABR (`PROTO-05`)

### 9.1 NTP 4-Timestamp RTT & Clock Offset (`i128` Exact)
Given `t1_us` (local `PING` send), `t2_us` (remote `PING` recv), `t3_us` (remote `PONG` send), `t4_us` (local `PONG` recv):
- Require `t4_us >= t1_us` and `t3_us >= t2_us`.
- `local_elapsed = t4 - t1`, `remote_proc = t3 - t2`
- `rtt_us = max(0, local_elapsed - remote_proc)`
- `clock_offset_us = ((t2 - t1) + (t3 - t4)) / 2` (truncating integer division in `i128`, positive when remote is ahead of local)
- Rolling integer stats (after seeding on sample 1):
  - `ewma_rtt_us = (7 * ewma_rtt_us + rtt_us + 4) / 8`
  - `jitter_us = (15 * jitter_us + abs_diff(rtt_us, last_rtt_us) + 8) / 16`
  - `ewma_clock_offset_us = (7 * ewma_clock_offset_us + clock_offset_us) / 8`

### 9.2 Integer-Exact AIMD Bitrate Controller
Default Wi-Fi profile: `min_kbps = 4_000`, `max_kbps = 50_000`, `initial_kbps = 18_000` (1080p60) or `28_000` (1440p60), `loss_threshold_permille = 5` (0.5%), `rtt_high_us = 15_000`, `rtt_clean_us = 8_000`, `decrease_num = 3`, `decrease_den = 4`, `increase_step_kbps = 2_000`, `clean_intervals_required = 4`.

Evaluated strictly top-to-bottom per telemetry interval using exact integer math:
1. **Multiplicative Decrease** if `loss > loss_threshold_permille` OR `rtt_us > rtt_high_us` OR (`decode_avg_us * 5 > frame_interval_us * 4`):
   - `current_kbps = max(min_kbps, (current_kbps as u64 * decrease_num as u64 / decrease_den as u64) as u32)`
   - `clean_streak = 0`
2. **Additive Increase** else if `loss == 0 && rtt_us < rtt_clean_us`:
   - `clean_streak += 1`
   - If `clean_streak >= clean_intervals_required`: `current_kbps = min(max_kbps, current_kbps + increase_step_kbps)`, `clean_streak = 0`.
3. **Hysteresis Hold** otherwise (`loss in 1..=5` or `rtt_us in 8_000..=15_000`):
   - Keep `current_kbps` unchanged, reset `clean_streak = 0`.

---

## 10. Cross-Language Golden Binary Vectors (`protocol/vectors/`)

Generated deterministically by `cargo run --manifest-path protocol/rust/Cargo.toml --bin generate_vectors`:
- **26 wire-framed plain message `.bin` files** covering all 24 canonical `MessageType` values (`01_hello.bin` .. `50_clipboard_sync.bin`, including both `PinHmac` & `TokenHmac` `AUTH_REQUEST` and both `Absolute` & `Relative` `INPUT_MOUSE_MOVE`).
- **3 AEAD-encrypted `.bin` files** (`enc_clipboard_sync_pin_h2c.bin`, `enc_input_key_pin_c2h.bin`, `enc_heartbeat_token_c2h.bin`) with published `hkdf_prk_hex`, `derived_key_hex`, `nonce_hex`, and `aad_hex`.
- **4 UDP fragmentation `.bin` files** (`video_frag_0.bin` [1360 B total / 1316 B NALU], `video_frag_1.bin` [1360 B total / 1316 B NALU], `video_frag_2.bin` [412 B total / 368 B NALU], `video_reassembled.bin` [3000 B]).
- **4 AVCC -> Annex-B `.bin` files** (H.264 & HEVC inputs and expected outputs).
- **`manifest.json`** recording SHA-256 digests, header fields, `auth_cases`, `invalid_pins`, `clipboard_hashes`, `ntp_cases`, and `abr_cases` verified identically by both Rust (`tests/golden_vectors.rs`) and Android/Kotlin (`M5`).
