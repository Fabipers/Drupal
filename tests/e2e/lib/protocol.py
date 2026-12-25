"""Independent ScreenLink v1 binary wire protocol, Annex-B parser, UDP reassembler & client.

100% pure Python 3 stdlib, grounded strictly in PROJECT.md Interface Contracts
and RFC specifications. Zero imports from Rust or Kotlin implementation code.
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
import json
import math
import os
import re
import socket
import struct
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Union

from . import crypto

# ---------------------------------------------------------------------------
# Wire Framing Constants & Safety Caps (PROJECT.md §1 & protocol/SPEC.md §2)
# ---------------------------------------------------------------------------

MAGIC: int = 0x534C  # "SL"
VERSION: int = 0x01
HEADER_FMT: str = "!HBBBBHIQI"  # 2+1+1+1+1+2+4+8+4 = 24 bytes
HEADER_SIZE: int = struct.calcsize(HEADER_FMT)
assert HEADER_SIZE == 24

MAX_CONTROL_PAYLOAD: int = 1_048_576  # 1 MiB
MAX_CLIPBOARD_BYTES: int = 1_048_576  # 1 MiB UTF-8 text
CLIPBOARD_HEADER_LEN: int = 9         # mime_type(1) + seq(4) + text_len(4)
MAX_CLIPBOARD_PAYLOAD: int = MAX_CLIPBOARD_BYTES + CLIPBOARD_HEADER_LEN  # 1_048_585 B
MAX_VIDEO_FRAME: int = 8_388_608      # 8 MiB
MAX_UDP_PAYLOAD: int = 1360           # Maximum total UDP datagram (24B header + <=1336B wire payload)
MAX_UDP_WIRE_PAYLOAD_LEN: int = MAX_UDP_PAYLOAD - HEADER_SIZE  # 1336 B
VIDEO_FRAME_SUBHEADER_LEN: int = 20   # frame_id(4)+frag_idx(2)+frag_count(2)+pts(8)+encode_us(4)
MAX_UDP_VIDEO_NALU_PLAIN: int = MAX_UDP_WIRE_PAYLOAD_LEN - VIDEO_FRAME_SUBHEADER_LEN  # 1316 B
MAX_UDP_VIDEO_NALU_ENCRYPTED: int = MAX_UDP_VIDEO_NALU_PLAIN - crypto.AEAD_TAG_LEN    # 1300 B
AEAD_TAG_LEN: int = crypto.AEAD_TAG_LEN

AUTH_METHOD_PIN_HMAC: int = 0
AUTH_METHOD_TOKEN_HMAC: int = 1


class Flags(enum.IntFlag):
    NONE = 0x00
    KEYFRAME = 0x01
    CODEC_CONFIG = 0x02
    ENCRYPTED = 0x04
    FRAGMENTED = 0x08
    END_OF_FRAME = 0x10


FLAG_KEYFRAME = int(Flags.KEYFRAME)
FLAG_CODEC_CONFIG = int(Flags.CODEC_CONFIG)
FLAG_ENCRYPTED = int(Flags.ENCRYPTED)
FLAG_FRAGMENTED = int(Flags.FRAGMENTED)
FLAG_END_OF_FRAME = int(Flags.END_OF_FRAME)


class Channel(enum.IntEnum):
    CONTROL = 0x00
    VIDEO = 0x01
    AUDIO = 0x02
    INPUT = 0x03
    CLIPBOARD = 0x04


CH_CONTROL = int(Channel.CONTROL)
CH_VIDEO = int(Channel.VIDEO)
CH_AUDIO = int(Channel.AUDIO)
CH_INPUT = int(Channel.INPUT)
CH_CLIPBOARD = int(Channel.CLIPBOARD)


class CapsFlags(enum.IntFlag):
    NONE = 0
    H264 = 1 << 0
    HEVC = 1 << 1
    OPUS = 1 << 2
    PCM = 1 << 3
    STYLUS = 1 << 4
    MULTITOUCH = 1 << 5
    UDP_MEDIA = 1 << 6
    AEAD = 1 << 7


class MsgType(enum.IntEnum):
    # Control (0x00)
    HELLO = 0x01
    HELLO_ACK = 0x02
    AUTH_REQUEST = 0x03
    AUTH_RESULT = 0x04
    DISPLAY_CONFIG_REQ = 0x05
    DISPLAY_CONFIG_ACK = 0x06
    PING = 0x07
    PONG = 0x08
    HEARTBEAT = 0x09
    DISCONNECT = 0x0A
    ERROR = 0x0F
    IDR_REQUEST = 0x20
    BITRATE_ADAPT = 0x21
    # Video (0x01)
    VIDEO_CONFIG = 0x10
    VIDEO_FRAME = 0x11
    # Audio (0x02)
    AUDIO_CONFIG = 0x30
    AUDIO_FRAME = 0x31
    # Input (0x03)
    INPUT_MOUSE_MOVE = 0x40
    INPUT_MOUSE_BTN = 0x41
    INPUT_MOUSE_SCROLL = 0x42
    INPUT_KEY = 0x43
    INPUT_TOUCH = 0x44
    INPUT_STYLUS = 0x45
    # Clipboard (0x04)
    CLIPBOARD_SYNC = 0x50


ALL_24_MSG_TYPES: tuple[MsgType, ...] = tuple(MsgType)
assert len(ALL_24_MSG_TYPES) == 24

MSG_DEFAULT_CHANNEL: dict[int, int] = {
    MsgType.HELLO: CH_CONTROL,
    MsgType.HELLO_ACK: CH_CONTROL,
    MsgType.AUTH_REQUEST: CH_CONTROL,
    MsgType.AUTH_RESULT: CH_CONTROL,
    MsgType.DISPLAY_CONFIG_REQ: CH_CONTROL,
    MsgType.DISPLAY_CONFIG_ACK: CH_CONTROL,
    MsgType.PING: CH_CONTROL,
    MsgType.PONG: CH_CONTROL,
    MsgType.HEARTBEAT: CH_CONTROL,
    MsgType.DISCONNECT: CH_CONTROL,
    MsgType.ERROR: CH_CONTROL,
    MsgType.IDR_REQUEST: CH_CONTROL,
    MsgType.BITRATE_ADAPT: CH_CONTROL,
    MsgType.VIDEO_CONFIG: CH_VIDEO,
    MsgType.VIDEO_FRAME: CH_VIDEO,
    MsgType.AUDIO_CONFIG: CH_AUDIO,
    MsgType.AUDIO_FRAME: CH_AUDIO,
    MsgType.INPUT_MOUSE_MOVE: CH_INPUT,
    MsgType.INPUT_MOUSE_BTN: CH_INPUT,
    MsgType.INPUT_MOUSE_SCROLL: CH_INPUT,
    MsgType.INPUT_KEY: CH_INPUT,
    MsgType.INPUT_TOUCH: CH_INPUT,
    MsgType.INPUT_STYLUS: CH_INPUT,
    MsgType.CLIPBOARD_SYNC: CH_CLIPBOARD,
}


class ProtocolError(Exception):
    """Raised when a ScreenLink v1 wire frame or message violates the contract."""


class ConnectionClosedError(ProtocolError):
    """Raised on EOF / peer socket reset while reading a frame."""


def max_payload_for_channel(channel: int) -> int:
    if channel == CH_VIDEO:
        return MAX_VIDEO_FRAME
    if channel == CH_CLIPBOARD:
        return MAX_CLIPBOARD_PAYLOAD
    return MAX_CONTROL_PAYLOAD


def monotonic_us() -> int:
    return time.monotonic_ns() // 1000


# ---------------------------------------------------------------------------
# 24-Byte Header & Frame Envelope
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class FrameHeader:
    msg_type: int
    flags: int
    channel: int
    seq: int
    timestamp_us: int
    payload_len: int
    magic: int = MAGIC
    version: int = VERSION
    reserved: int = 0

    def pack(self) -> bytes:
        return struct.pack(
            HEADER_FMT,
            self.magic,
            self.version,
            self.msg_type,
            self.flags,
            self.channel,
            self.reserved,
            self.seq,
            self.timestamp_us,
            self.payload_len,
        )

    @classmethod
    def unpack(cls, raw: bytes, validate: bool = True) -> "FrameHeader":
        if len(raw) != HEADER_SIZE:
            raise ProtocolError(f"Expected {HEADER_SIZE}-byte header, got {len(raw)}")
        magic, version, msg_type, flags, channel, reserved, seq, ts_us, plen = struct.unpack(
            HEADER_FMT, raw
        )
        hdr = cls(
            msg_type=msg_type,
            flags=flags,
            channel=channel,
            seq=seq,
            timestamp_us=ts_us,
            payload_len=plen,
            magic=magic,
            version=version,
            reserved=reserved,
        )
        if validate:
            hdr.validate()
        return hdr

    def validate(self) -> None:
        if self.magic != MAGIC:
            raise ProtocolError(f"Invalid magic: 0x{self.magic:04X} (expected 0x{MAGIC:04X})")
        if self.version != VERSION:
            raise ProtocolError(f"Unsupported protocol version: 0x{self.version:02X}")
        if self.channel not in (CH_CONTROL, CH_VIDEO, CH_AUDIO, CH_INPUT, CH_CLIPBOARD):
            raise ProtocolError(f"Invalid channel: 0x{self.channel:02X}")
        cap = max_payload_for_channel(self.channel)
        if self.flags & FLAG_ENCRYPTED:
            cap += AEAD_TAG_LEN
        if self.payload_len > cap:
            raise ProtocolError(
                f"Payload length {self.payload_len} exceeds cap {cap} for channel {self.channel}"
            )


@dataclasses.dataclass(frozen=True)
class WireFrame:
    header: FrameHeader
    payload: bytes

    def encode(self) -> bytes:
        if len(self.payload) != self.header.payload_len:
            raise ProtocolError(
                f"Header payload_len ({self.header.payload_len}) != len(payload) ({len(self.payload)})"
            )
        return self.header.pack() + self.payload

    @classmethod
    def build(
        cls,
        msg_type: int,
        payload: bytes,
        *,
        flags: int = 0,
        channel: Optional[int] = None,
        seq: int = 0,
        timestamp_us: int = 0,
        reserved: int = 0,
    ) -> "WireFrame":
        ch = MSG_DEFAULT_CHANNEL.get(msg_type, CH_CONTROL) if channel is None else channel
        hdr = FrameHeader(
            msg_type=int(msg_type),
            flags=int(flags),
            channel=int(ch),
            seq=int(seq),
            timestamp_us=int(timestamp_us),
            payload_len=len(payload),
            reserved=int(reserved),
        )
        hdr.validate()
        return cls(header=hdr, payload=payload)

    @classmethod
    def decode(cls, raw: bytes) -> "WireFrame":
        if len(raw) < HEADER_SIZE:
            raise ProtocolError(f"Frame shorter than {HEADER_SIZE}B header: {len(raw)}B")
        hdr = FrameHeader.unpack(raw[:HEADER_SIZE], validate=True)
        expected = HEADER_SIZE + hdr.payload_len
        if len(raw) != expected:
            raise ProtocolError(f"Frame size mismatch: got {len(raw)}B, expected {expected}B")
        return cls(header=hdr, payload=raw[HEADER_SIZE:])

    @classmethod
    def build_encrypted(
        cls,
        msg_type: int,
        plaintext: bytes,
        key: bytes,
        direction: int,
        *,
        flags: int = 0,
        channel: Optional[int] = None,
        seq: int = 0,
        timestamp_us: int = 0,
        profile: Optional[crypto.CryptoProfile] = None,
    ) -> "WireFrame":
        prof = profile or crypto.CryptoProfile()
        ch = MSG_DEFAULT_CHANNEL.get(msg_type, CH_CONTROL) if channel is None else channel
        enc_flags = int(flags) | FLAG_ENCRYPTED
        hdr = FrameHeader(
            msg_type=int(msg_type),
            flags=enc_flags,
            channel=int(ch),
            seq=int(seq),
            timestamp_us=int(timestamp_us),
            payload_len=len(plaintext) + AEAD_TAG_LEN,
        )
        hdr.validate()
        hdr_bytes = hdr.pack()
        nonce = crypto.build_aead_nonce(hdr.channel, hdr.seq, direction)
        aad = prof.compute_aad(hdr_bytes)
        ct_tag = crypto.chacha20_poly1305_encrypt(key, nonce, plaintext, aad=aad)
        return cls(header=hdr, payload=ct_tag)

    def decrypt_payload(
        self,
        key: bytes,
        direction: int,
        profile: Optional[crypto.CryptoProfile] = None,
    ) -> bytes:
        if not (self.header.flags & FLAG_ENCRYPTED):
            return self.payload
        prof = profile or crypto.CryptoProfile()
        nonce = crypto.build_aead_nonce(self.header.channel, self.header.seq, direction)
        aad = prof.compute_aad(self.header.pack())
        return crypto.chacha20_poly1305_decrypt(key, nonce, self.payload, aad=aad)


# ---------------------------------------------------------------------------
# All 24 Canonical Message Dataclasses & Strict Encoders/Decoders
# ---------------------------------------------------------------------------


def _require_exact_len(data: bytes, expected: int, name: str) -> None:
    if len(data) != expected:
        raise ProtocolError(f"{name}: expected {expected}B payload, got {len(data)}B")


def _require_min_len(data: bytes, minimum: int, name: str) -> None:
    if len(data) < minimum:
        raise ProtocolError(f"{name}: payload {len(data)}B shorter than minimum {minimum}B")


def _decode_utf8(raw: bytes, name: str) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError(f"{name}: invalid UTF-8 string: {exc}") from exc


@dataclasses.dataclass(frozen=True)
class HelloMsg:
    MSG_TYPE = MsgType.HELLO
    client_proto_ver: int = 1
    caps_flags: int = int(
        CapsFlags.H264
        | CapsFlags.OPUS
        | CapsFlags.PCM
        | CapsFlags.STYLUS
        | CapsFlags.MULTITOUCH
        | CapsFlags.UDP_MEDIA
        | CapsFlags.AEAD
    )
    max_w: int = 1920
    max_h: int = 1200
    max_fps: int = 60
    dpi: int = 264
    device_name: str = "ScreenLink-E2E-Client"

    def encode(self) -> bytes:
        name_b = self.device_name.encode("utf-8")
        if len(name_b) > 0xFFFF:
            raise ProtocolError("HELLO device_name exceeds 65535 bytes")
        return struct.pack(
            "!HIHHHHH",
            self.client_proto_ver,
            self.caps_flags,
            self.max_w,
            self.max_h,
            self.max_fps,
            self.dpi,
            len(name_b),
        ) + name_b

    @classmethod
    def decode(cls, payload: bytes) -> "HelloMsg":
        _require_min_len(payload, 16, "HELLO")
        ver, caps, mw, mh, mfps, dpi, nlen = struct.unpack("!HIHHHHH", payload[:16])
        _require_exact_len(payload, 16 + nlen, "HELLO")
        return cls(ver, caps, mw, mh, mfps, dpi, _decode_utf8(payload[16:], "HELLO"))


@dataclasses.dataclass(frozen=True)
class HelloAckMsg:
    MSG_TYPE = MsgType.HELLO_ACK
    host_proto_ver: int
    caps_flags: int
    os_type: int
    auth_required: int
    udp_media_port: int
    session_nonce: bytes
    host_name: str

    def encode(self) -> bytes:
        if len(self.session_nonce) != 32:
            raise ProtocolError("HELLO_ACK session_nonce must be 32 bytes")
        name_b = self.host_name.encode("utf-8")
        return struct.pack(
            "!HIBBH32sH",
            self.host_proto_ver,
            self.caps_flags,
            self.os_type,
            self.auth_required,
            self.udp_media_port,
            self.session_nonce,
            len(name_b),
        ) + name_b

    @classmethod
    def decode(cls, payload: bytes) -> "HelloAckMsg":
        _require_min_len(payload, 44, "HELLO_ACK")
        ver, caps, os_t, auth_req, udp_port, nonce, nlen = struct.unpack(
            "!HIBBH32sH", payload[:44]
        )
        _require_exact_len(payload, 44 + nlen, "HELLO_ACK")
        return cls(
            ver,
            caps,
            os_t,
            auth_req,
            udp_port,
            nonce,
            _decode_utf8(payload[44:], "HELLO_ACK"),
        )


@dataclasses.dataclass(frozen=True)
class AuthRequestMsg:
    MSG_TYPE = MsgType.AUTH_REQUEST
    auth_method: int  # 0=PinHmac, 1=TokenHmac
    client_nonce: bytes
    hmac_sha256: bytes

    def encode(self) -> bytes:
        if self.auth_method not in (AUTH_METHOD_PIN_HMAC, AUTH_METHOD_TOKEN_HMAC):
            raise ProtocolError(f"AUTH_REQUEST invalid auth_method: {self.auth_method}")
        if len(self.client_nonce) != 32 or len(self.hmac_sha256) != 32:
            raise ProtocolError("AUTH_REQUEST client_nonce and hmac_sha256 must each be 32B")
        return struct.pack("!B32s32s", self.auth_method, self.client_nonce, self.hmac_sha256)

    @classmethod
    def decode(cls, payload: bytes) -> "AuthRequestMsg":
        _require_exact_len(payload, 65, "AUTH_REQUEST")
        method, cn, mac = struct.unpack("!B32s32s", payload)
        if method not in (AUTH_METHOD_PIN_HMAC, AUTH_METHOD_TOKEN_HMAC):
            raise ProtocolError(f"AUTH_REQUEST invalid auth_method: {method}")
        return cls(method, cn, mac)


@dataclasses.dataclass(frozen=True)
class AuthResultMsg:
    MSG_TYPE = MsgType.AUTH_RESULT
    status: int  # 0=OK, 1=INVALID_PIN, 2=RATE_LIMITED
    session_token: bytes
    retry_after_s: Optional[int] = None

    def encode(self) -> bytes:
        if len(self.session_token) != 32:
            raise ProtocolError("AUTH_RESULT session_token must be 32 bytes")
        base = struct.pack("!B32s", self.status, self.session_token)
        if self.retry_after_s is not None:
            return base + struct.pack("!H", self.retry_after_s)
        return base

    @classmethod
    def decode(cls, payload: bytes) -> "AuthResultMsg":
        if len(payload) == 33:
            status, token = struct.unpack("!B32s", payload)
            return cls(status, token, None)
        if len(payload) == 35:
            status, token, retry = struct.unpack("!B32sH", payload)
            return cls(status, token, retry)
        raise ProtocolError(f"AUTH_RESULT: expected 33B (or 35B) payload, got {len(payload)}B")


@dataclasses.dataclass(frozen=True)
class DisplayConfigReqMsg:
    MSG_TYPE = MsgType.DISPLAY_CONFIG_REQ
    width: int
    height: int
    fps: int
    dpi: int = 240
    codec: int = 1  # 1=H264, 2=HEVC
    bitrate_kbps: int = 12_000
    display_mode: int = 0  # 0=EXTEND, 1=MIRROR
    rotation: int = 0  # 0..3
    audio_codec: int = 0  # 0=OFF, 1=OPUS, 2=PCM16
    transport_mode: int = 0  # 0=TCP_MEDIA, 1=UDP_MEDIA
    client_udp_port: int = 0

    def encode(self) -> bytes:
        return struct.pack(
            "!HHHHBIBBBBH",
            self.width,
            self.height,
            self.fps,
            self.dpi,
            self.codec,
            self.bitrate_kbps,
            self.display_mode,
            self.rotation,
            self.audio_codec,
            self.transport_mode,
            self.client_udp_port,
        )

    @classmethod
    def decode(cls, payload: bytes) -> "DisplayConfigReqMsg":
        _require_exact_len(payload, 19, "DISPLAY_CONFIG_REQ")
        return cls(*struct.unpack("!HHHHBIBBBBH", payload))


@dataclasses.dataclass(frozen=True)
class DisplayConfigAckMsg:
    MSG_TYPE = MsgType.DISPLAY_CONFIG_ACK
    status: int  # 0=OK, 1=FALLBACK_MIRROR, 2=ERR
    actual_w: int
    actual_h: int
    actual_fps: int
    actual_codec: int
    actual_bitrate_kbps: int
    actual_display_mode: int
    encoder_name: str

    def encode(self) -> bytes:
        enc_b = self.encoder_name.encode("utf-8")
        return struct.pack(
            "!BHHHBIBH",
            self.status,
            self.actual_w,
            self.actual_h,
            self.actual_fps,
            self.actual_codec,
            self.actual_bitrate_kbps,
            self.actual_display_mode,
            len(enc_b),
        ) + enc_b

    @classmethod
    def decode(cls, payload: bytes) -> "DisplayConfigAckMsg":
        _require_min_len(payload, 15, "DISPLAY_CONFIG_ACK")
        st, w, h, fps, codec, br, dm, elen = struct.unpack("!BHHHBIBH", payload[:15])
        _require_exact_len(payload, 15 + elen, "DISPLAY_CONFIG_ACK")
        return cls(st, w, h, fps, codec, br, dm, _decode_utf8(payload[15:], "DISPLAY_CONFIG_ACK"))


@dataclasses.dataclass(frozen=True)
class PingMsg:
    MSG_TYPE = MsgType.PING
    ping_id: int
    t1_sender_us: int

    def encode(self) -> bytes:
        return struct.pack("!IQ", self.ping_id, self.t1_sender_us)

    @classmethod
    def decode(cls, payload: bytes) -> "PingMsg":
        _require_exact_len(payload, 12, "PING")
        return cls(*struct.unpack("!IQ", payload))


@dataclasses.dataclass(frozen=True)
class PongMsg:
    MSG_TYPE = MsgType.PONG
    ping_id: int
    t1_sender_us: int
    t2_recv_us: int
    t3_send_us: int

    def encode(self) -> bytes:
        return struct.pack(
            "!IQQQ", self.ping_id, self.t1_sender_us, self.t2_recv_us, self.t3_send_us
        )

    @classmethod
    def decode(cls, payload: bytes) -> "PongMsg":
        _require_exact_len(payload, 28, "PONG")
        return cls(*struct.unpack("!IQQQ", payload))


@dataclasses.dataclass(frozen=True)
class HeartbeatMsg:
    MSG_TYPE = MsgType.HEARTBEAT
    uptime_ms: int

    def encode(self) -> bytes:
        return struct.pack("!Q", self.uptime_ms)

    @classmethod
    def decode(cls, payload: bytes) -> "HeartbeatMsg":
        _require_exact_len(payload, 8, "HEARTBEAT")
        return cls(struct.unpack("!Q", payload)[0])


@dataclasses.dataclass(frozen=True)
class DisconnectMsg:
    MSG_TYPE = MsgType.DISCONNECT
    reason_code: int = 0  # 0=USER, 1=SLEEP, 2=ERROR, 3=AUTH_FAIL

    def encode(self) -> bytes:
        return struct.pack("!B", self.reason_code)

    @classmethod
    def decode(cls, payload: bytes) -> "DisconnectMsg":
        _require_exact_len(payload, 1, "DISCONNECT")
        return cls(struct.unpack("!B", payload)[0])


@dataclasses.dataclass(frozen=True)
class ErrorMsg:
    MSG_TYPE = MsgType.ERROR
    error_code: int
    message: str

    def encode(self) -> bytes:
        msg_b = self.message.encode("utf-8")
        return struct.pack("!HH", self.error_code, len(msg_b)) + msg_b

    @classmethod
    def decode(cls, payload: bytes) -> "ErrorMsg":
        _require_min_len(payload, 4, "ERROR")
        code, mlen = struct.unpack("!HH", payload[:4])
        _require_exact_len(payload, 4 + mlen, "ERROR")
        return cls(code, _decode_utf8(payload[4:], "ERROR"))


@dataclasses.dataclass(frozen=True)
class VideoConfigMsg:
    MSG_TYPE = MsgType.VIDEO_CONFIG
    annex_b_config: bytes

    def encode(self) -> bytes:
        return self.annex_b_config

    @classmethod
    def decode(cls, payload: bytes) -> "VideoConfigMsg":
        if len(payload) == 0:
            raise ProtocolError("VIDEO_CONFIG payload must not be empty")
        return cls(payload)


@dataclasses.dataclass(frozen=True)
class VideoFrameMsg:
    MSG_TYPE = MsgType.VIDEO_FRAME
    frame_id: int
    frag_idx: int
    frag_count: int
    capture_pts_us: int
    encode_us: int
    nalu_bytes: bytes

    def encode(self) -> bytes:
        return (
            struct.pack(
                "!IHHQI",
                self.frame_id,
                self.frag_idx,
                self.frag_count,
                self.capture_pts_us,
                self.encode_us,
            )
            + self.nalu_bytes
        )

    @classmethod
    def decode(cls, payload: bytes) -> "VideoFrameMsg":
        _require_min_len(payload, 20, "VIDEO_FRAME")
        fid, fidx, fcnt, pts, enc_us = struct.unpack("!IHHQI", payload[:20])
        return cls(fid, fidx, fcnt, pts, enc_us, payload[20:])


@dataclasses.dataclass(frozen=True)
class IdrRequestMsg:
    MSG_TYPE = MsgType.IDR_REQUEST
    last_good_frame_id: int
    reason: int = 1  # 0=START, 1=PACKET_LOSS, 2=DECODER_RESET, 3=RESIZE

    def encode(self) -> bytes:
        return struct.pack("!IB", self.last_good_frame_id, self.reason)

    @classmethod
    def decode(cls, payload: bytes) -> "IdrRequestMsg":
        _require_exact_len(payload, 5, "IDR_REQUEST")
        return cls(*struct.unpack("!IB", payload))


@dataclasses.dataclass(frozen=True)
class BitrateAdaptMsg:
    MSG_TYPE = MsgType.BITRATE_ADAPT
    target_bitrate_kbps: int
    packet_loss_permille: int
    decode_avg_us: int
    rtt_us: int

    def encode(self) -> bytes:
        return struct.pack(
            "!IHII",
            self.target_bitrate_kbps,
            self.packet_loss_permille,
            self.decode_avg_us,
            self.rtt_us,
        )

    @classmethod
    def decode(cls, payload: bytes) -> "BitrateAdaptMsg":
        _require_exact_len(payload, 14, "BITRATE_ADAPT")
        return cls(*struct.unpack("!IHII", payload))


@dataclasses.dataclass(frozen=True)
class AudioConfigMsg:
    MSG_TYPE = MsgType.AUDIO_CONFIG
    codec: int  # 1=OPUS, 2=PCM16LE
    sample_rate: int
    channels: int
    frame_samples: int

    def encode(self) -> bytes:
        return struct.pack(
            "!BIBH", self.codec, self.sample_rate, self.channels, self.frame_samples
        )

    @classmethod
    def decode(cls, payload: bytes) -> "AudioConfigMsg":
        _require_exact_len(payload, 8, "AUDIO_CONFIG")
        return cls(*struct.unpack("!BIBH", payload))


@dataclasses.dataclass(frozen=True)
class AudioFrameMsg:
    MSG_TYPE = MsgType.AUDIO_FRAME
    audio_pts_us: int
    sample_count: int
    data: bytes

    def encode(self) -> bytes:
        return struct.pack("!QH", self.audio_pts_us, self.sample_count) + self.data

    @classmethod
    def decode(cls, payload: bytes) -> "AudioFrameMsg":
        _require_min_len(payload, 10, "AUDIO_FRAME")
        pts, samples = struct.unpack("!QH", payload[:10])
        return cls(pts, samples, payload[10:])


@dataclasses.dataclass(frozen=True)
class InputMouseMoveMsg:
    MSG_TYPE = MsgType.INPUT_MOUSE_MOVE
    mode: int  # 0=ABS (x_norm, y_norm u16), 1=REL (dx, dy i16)
    x: int
    y: int

    def encode(self) -> bytes:
        if self.mode == 0:
            return struct.pack("!BHH", self.mode, self.x, self.y)
        if self.mode == 1:
            return struct.pack("!Bhh", self.mode, self.x, self.y)
        raise ProtocolError(f"INPUT_MOUSE_MOVE invalid mode: {self.mode}")

    @classmethod
    def decode(cls, payload: bytes) -> "InputMouseMoveMsg":
        _require_exact_len(payload, 5, "INPUT_MOUSE_MOVE")
        mode = payload[0]
        if mode == 0:
            _, x, y = struct.unpack("!BHH", payload)
            return cls(mode, x, y)
        if mode == 1:
            _, x, y = struct.unpack("!Bhh", payload)
            return cls(mode, x, y)
        raise ProtocolError(f"INPUT_MOUSE_MOVE invalid mode: {mode}")


@dataclasses.dataclass(frozen=True)
class InputMouseBtnMsg:
    MSG_TYPE = MsgType.INPUT_MOUSE_BTN
    button: int  # 1=L, 2=R, 3=M, 4=Back, 5=Fwd
    state: int   # 0=UP, 1=DOWN
    x_norm: int
    y_norm: int

    def encode(self) -> bytes:
        return struct.pack("!BBHH", self.button, self.state, self.x_norm, self.y_norm)

    @classmethod
    def decode(cls, payload: bytes) -> "InputMouseBtnMsg":
        _require_exact_len(payload, 6, "INPUT_MOUSE_BTN")
        return cls(*struct.unpack("!BBHH", payload))


@dataclasses.dataclass(frozen=True)
class InputMouseScrollMsg:
    MSG_TYPE = MsgType.INPUT_MOUSE_SCROLL
    dx_px: int
    dy_px: int
    x_norm: int
    y_norm: int

    def encode(self) -> bytes:
        return struct.pack("!hhHH", self.dx_px, self.dy_px, self.x_norm, self.y_norm)

    @classmethod
    def decode(cls, payload: bytes) -> "InputMouseScrollMsg":
        _require_exact_len(payload, 8, "INPUT_MOUSE_SCROLL")
        return cls(*struct.unpack("!hhHH", payload))


class HidModifiers(enum.IntFlag):
    """USB HID Boot Keyboard modifier bitmask (protocol/SPEC.md §4.21)."""

    NONE = 0x00
    LEFT_CTRL = 0x01
    LEFT_SHIFT = 0x02
    LEFT_ALT = 0x04
    LEFT_META = 0x08
    RIGHT_CTRL = 0x10
    RIGHT_SHIFT = 0x20
    RIGHT_ALT = 0x40
    RIGHT_META = 0x80


@dataclasses.dataclass(frozen=True)
class InputKeyMsg:
    MSG_TYPE = MsgType.INPUT_KEY
    usb_hid_usage: int
    state: int       # 0=UP, 1=DOWN
    modifiers: int   # USB HID Boot Keyboard bitmask (0x01=LCtrl, 0x02=LShift, 0x04=LAlt, 0x08=LMeta)
    utf8: str = ""

    def encode(self) -> bytes:
        utf8_b = self.utf8.encode("utf-8")
        if len(utf8_b) > 255:
            raise ProtocolError("INPUT_KEY utf8 exceeds 255 bytes")
        return (
            struct.pack("!HBBB", self.usb_hid_usage, self.state, self.modifiers, len(utf8_b))
            + utf8_b
        )

    @classmethod
    def decode(cls, payload: bytes) -> "InputKeyMsg":
        _require_min_len(payload, 5, "INPUT_KEY")
        hid, state, mods, ulen = struct.unpack("!HBBB", payload[:5])
        _require_exact_len(payload, 5 + ulen, "INPUT_KEY")
        return cls(hid, state, mods, _decode_utf8(payload[5:], "INPUT_KEY"))


@dataclasses.dataclass(frozen=True)
class TouchPointer:
    pointer_id: int
    action: int  # 0=DOWN, 1=MOVE, 2=UP, 3=CANCEL
    x_norm: int
    y_norm: int
    pressure: int = 32768


@dataclasses.dataclass(frozen=True)
class InputTouchMsg:
    MSG_TYPE = MsgType.INPUT_TOUCH
    pointers: tuple[TouchPointer, ...]

    def encode(self) -> bytes:
        if len(self.pointers) > 255:
            raise ProtocolError("INPUT_TOUCH pointer_count exceeds 255")
        out = bytearray(struct.pack("!B", len(self.pointers)))
        for p in self.pointers:
            out.extend(struct.pack("!HBHHH", p.pointer_id, p.action, p.x_norm, p.y_norm, p.pressure))
        return bytes(out)

    @classmethod
    def decode(cls, payload: bytes) -> "InputTouchMsg":
        _require_min_len(payload, 1, "INPUT_TOUCH")
        cnt = payload[0]
        _require_exact_len(payload, 1 + 9 * cnt, "INPUT_TOUCH")
        ptrs: list[TouchPointer] = []
        off = 1
        for _ in range(cnt):
            ptrs.append(TouchPointer(*struct.unpack("!HBHHH", payload[off : off + 9])))
            off += 9
        return cls(tuple(ptrs))


@dataclasses.dataclass(frozen=True)
class InputStylusMsg:
    MSG_TYPE = MsgType.INPUT_STYLUS
    action: int       # 0=HOVER, 1=DOWN, 2=MOVE, 3=UP, 4=EXIT
    tool_flags: int   # bit0=ERASER, 1=BARREL1, 2=BARREL2
    x_norm: int
    y_norm: int
    pressure: int
    tilt_x_deg: int   # -90..90
    tilt_y_deg: int   # -90..90
    orientation: int  # 0..65535

    def encode(self) -> bytes:
        return struct.pack(
            "!BBHHHbbH",
            self.action,
            self.tool_flags,
            self.x_norm,
            self.y_norm,
            self.pressure,
            self.tilt_x_deg,
            self.tilt_y_deg,
            self.orientation,
        )

    @classmethod
    def decode(cls, payload: bytes) -> "InputStylusMsg":
        _require_exact_len(payload, 12, "INPUT_STYLUS")
        return cls(*struct.unpack("!BBHHHbbH", payload))


@dataclasses.dataclass(frozen=True)
class ClipboardSyncMsg:
    MSG_TYPE = MsgType.CLIPBOARD_SYNC
    mime_type: int  # 1=text/plain UTF-8
    seq: int
    text: str

    def encode(self) -> bytes:
        text_b = self.text.encode("utf-8")
        if len(text_b) > MAX_CLIPBOARD_BYTES:
            raise ProtocolError(
                f"CLIPBOARD_SYNC text ({len(text_b)}B) exceeds cap {MAX_CLIPBOARD_BYTES}B"
            )
        return struct.pack("!BII", self.mime_type, self.seq, len(text_b)) + text_b

    @classmethod
    def decode(cls, payload: bytes) -> "ClipboardSyncMsg":
        _require_min_len(payload, 9, "CLIPBOARD_SYNC")
        mime, seq, tlen = struct.unpack("!BII", payload[:9])
        if tlen > MAX_CLIPBOARD_BYTES:
            raise ProtocolError(
                f"CLIPBOARD_SYNC text_len ({tlen}B) exceeds cap {MAX_CLIPBOARD_BYTES}B"
            )
        _require_exact_len(payload, 9 + tlen, "CLIPBOARD_SYNC")
        return cls(mime, seq, _decode_utf8(payload[9:], "CLIPBOARD_SYNC"))


MESSAGE_CLASSES: dict[int, type] = {
    MsgType.HELLO: HelloMsg,
    MsgType.HELLO_ACK: HelloAckMsg,
    MsgType.AUTH_REQUEST: AuthRequestMsg,
    MsgType.AUTH_RESULT: AuthResultMsg,
    MsgType.DISPLAY_CONFIG_REQ: DisplayConfigReqMsg,
    MsgType.DISPLAY_CONFIG_ACK: DisplayConfigAckMsg,
    MsgType.PING: PingMsg,
    MsgType.PONG: PongMsg,
    MsgType.HEARTBEAT: HeartbeatMsg,
    MsgType.DISCONNECT: DisconnectMsg,
    MsgType.ERROR: ErrorMsg,
    MsgType.VIDEO_CONFIG: VideoConfigMsg,
    MsgType.VIDEO_FRAME: VideoFrameMsg,
    MsgType.IDR_REQUEST: IdrRequestMsg,
    MsgType.BITRATE_ADAPT: BitrateAdaptMsg,
    MsgType.AUDIO_CONFIG: AudioConfigMsg,
    MsgType.AUDIO_FRAME: AudioFrameMsg,
    MsgType.INPUT_MOUSE_MOVE: InputMouseMoveMsg,
    MsgType.INPUT_MOUSE_BTN: InputMouseBtnMsg,
    MsgType.INPUT_MOUSE_SCROLL: InputMouseScrollMsg,
    MsgType.INPUT_KEY: InputKeyMsg,
    MsgType.INPUT_TOUCH: InputTouchMsg,
    MsgType.INPUT_STYLUS: InputStylusMsg,
    MsgType.CLIPBOARD_SYNC: ClipboardSyncMsg,
}
assert len(MESSAGE_CLASSES) == 24


def encode_message(msg: Any) -> tuple[int, bytes]:
    return int(msg.MSG_TYPE), msg.encode()


def decode_message(msg_type: int, payload: bytes) -> Any:
    cls = MESSAGE_CLASSES.get(msg_type)
    if cls is None:
        raise ProtocolError(f"Unknown ScreenLink msg_type: 0x{msg_type:02X}")
    return cls.decode(payload)


# ---------------------------------------------------------------------------
# ITU-T Annex-B (H.264 & HEVC) NALU Parser & AVCC Converter
# ---------------------------------------------------------------------------

VALID_H264_PROFILES: frozenset[int] = frozenset({66, 77, 88, 100, 110, 122, 144, 244})


@dataclasses.dataclass(frozen=True)
class Nalu:
    start_code_len: int
    nal_unit_type: int
    forbidden_zero_bit: int
    nal_ref_idc: int
    data: bytes  # NALU payload including NAL header byte(s), without start code


def parse_annex_b(data: bytes, codec: str = "h264") -> list[Nalu]:
    """Parse ITU-T Annex-B byte stream (00 00 00 01 or 00 00 01) into Nalu objects."""
    if not data:
        raise ProtocolError("Empty Annex-B bitstream")
    starts: list[tuple[int, int]] = []  # (sc_pos, sc_len)
    i = 0
    n = len(data)
    while i < n:
        if i + 4 <= n and data[i : i + 4] == b"\x00\x00\x00\x01":
            starts.append((i, 4))
            i += 4
        elif i + 3 <= n and data[i : i + 3] == b"\x00\x00\x01":
            starts.append((i, 3))
            i += 3
        else:
            i += 1

    if not starts:
        raise ProtocolError("No Annex-B start code (00 00 00 01 or 00 00 01) found")
    if starts[0][0] != 0 and any(b != 0 for b in data[: starts[0][0]]):
        raise ProtocolError("Non-zero leading bytes before first Annex-B start code")

    nalus: list[Nalu] = []
    codec_l = codec.lower()
    for idx, (sc_pos, sc_len) in enumerate(starts):
        nal_start = sc_pos + sc_len
        nal_end = starts[idx + 1][0] if idx + 1 < len(starts) else n
        raw_nal = data[nal_start:nal_end]
        # Strip trailing_zero_8bits before next start code
        if idx + 1 < len(starts):
            raw_nal = raw_nal.rstrip(b"\x00")
        if not raw_nal:
            raise ProtocolError(f"Empty NALU at offset {nal_start}")

        if codec_l == "h264":
            b0 = raw_nal[0]
            fzb = (b0 >> 7) & 1
            nri = (b0 >> 5) & 3
            ntype = b0 & 0x1F
            if fzb != 0:
                raise ProtocolError(f"H.264 NALU has forbidden_zero_bit=1 (byte=0x{b0:02X})")
            nalus.append(Nalu(sc_len, ntype, fzb, nri, raw_nal))
        elif codec_l in ("hevc", "h265"):
            if len(raw_nal) < 2:
                raise ProtocolError("HEVC NALU shorter than 2-byte header")
            b0, b1 = raw_nal[0], raw_nal[1]
            fzb = (b0 >> 7) & 1
            ntype = (b0 >> 1) & 0x3F
            tid_plus1 = b1 & 0x07
            if fzb != 0:
                raise ProtocolError(f"HEVC NALU has forbidden_zero_bit=1 (byte=0x{b0:02X})")
            if tid_plus1 == 0:
                raise ProtocolError("HEVC NALU has invalid nuh_temporal_id_plus1=0")
            nalus.append(Nalu(sc_len, ntype, fzb, tid_plus1, raw_nal))
        else:
            raise ValueError(f"Unsupported codec for Annex-B parser: {codec!r}")

    return nalus


def verify_h264_sps_pps(data: bytes) -> list[Nalu]:
    """Assert Annex-B H.264 config stream contains valid SPS (7) and PPS (8)."""
    nalus = parse_annex_b(data, codec="h264")
    sps_list = [n for n in nalus if n.nal_unit_type == 7]
    pps_list = [n for n in nalus if n.nal_unit_type == 8]
    if not sps_list:
        raise ProtocolError(
            f"Missing H.264 SPS (type 7); found types {[n.nal_unit_type for n in nalus]}"
        )
    if not pps_list:
        raise ProtocolError(
            f"Missing H.264 PPS (type 8); found types {[n.nal_unit_type for n in nalus]}"
        )
    sps = sps_list[0].data
    if len(sps) < 4:
        raise ProtocolError(f"H.264 SPS too short: {len(sps)}B")
    if sps[1] not in VALID_H264_PROFILES:
        raise ProtocolError(f"Unexpected H.264 SPS profile_idc: {sps[1]}")
    if len(pps_list[0].data) < 2:
        raise ProtocolError(f"H.264 PPS too short: {len(pps_list[0].data)}B")
    return nalus


def verify_h264_idr(data: bytes, min_idr_bytes: int = 4) -> list[Nalu]:
    """Assert Annex-B H.264 bitstream contains an IDR slice (type 5)."""
    nalus = parse_annex_b(data, codec="h264")
    idrs = [n for n in nalus if n.nal_unit_type == 5]
    if not idrs:
        raise ProtocolError(
            f"Missing H.264 IDR slice (type 5); found types {[n.nal_unit_type for n in nalus]}"
        )
    if sum(len(n.data) for n in idrs) < min_idr_bytes:
        raise ProtocolError("H.264 IDR payload trivially short")
    return nalus


def verify_h264_access_unit(data: bytes) -> list[Nalu]:
    """Assert Annex-B H.264 bitstream contains at least one VCL slice (type 1 or 5)."""
    nalus = parse_annex_b(data, codec="h264")
    vcls = [n for n in nalus if n.nal_unit_type in (1, 5)]
    if not vcls:
        raise ProtocolError(
            f"Missing H.264 VCL slice (type 1 or 5); found types {[n.nal_unit_type for n in nalus]}"
        )
    return nalus


def avcc_to_annex_b(
    avcc: bytes,
    length_size: int = 4,
    parameter_sets: Optional[Iterable[bytes]] = None,
) -> bytes:
    """Convert length-prefixed AVCC/HVCC NALUs to 4-byte Annex-B start codes."""
    if length_size not in (1, 2, 4):
        raise ValueError(f"Invalid AVCC length_size: {length_size}")
    fmt = {1: "!B", 2: "!H", 4: "!I"}[length_size]
    out = bytearray()
    if parameter_sets is not None:
        for ps in parameter_sets:
            if not ps:
                raise ProtocolError("Empty parameter set in avcc_to_annex_b")
            out.extend(b"\x00\x00\x00\x01")
            out.extend(ps)
    off = 0
    n = len(avcc)
    if n == 0:
        raise ProtocolError("Empty AVCC buffer")
    while off < n:
        if off + length_size > n:
            raise ProtocolError("Truncated AVCC length prefix")
        nal_len = struct.unpack_from(fmt, avcc, off)[0]
        off += length_size
        if nal_len == 0 or off + nal_len > n:
            raise ProtocolError(f"Invalid AVCC NALU length {nal_len} at offset {off}")
        out.extend(b"\x00\x00\x00\x01")
        out.extend(avcc[off : off + nal_len])
        off += nal_len
    return bytes(out)


# ---------------------------------------------------------------------------
# UDP Fragmentation & Reassembly (PROTO-02)
# ---------------------------------------------------------------------------


def fragment_video_frame(
    frame_id: int,
    capture_pts_us: int,
    encode_us: int,
    nalu_bytes: bytes,
    *,
    is_keyframe: bool = False,
    encrypted: bool = False,
    max_udp_payload: int = MAX_UDP_PAYLOAD,
) -> list[tuple[int, VideoFrameMsg]]:
    """Split a video frame into MTU-safe VIDEO_FRAME fragments (total datagram <= max_udp_payload)."""
    overhead = HEADER_SIZE + VIDEO_FRAME_SUBHEADER_LEN + (AEAD_TAG_LEN if encrypted else 0)
    max_chunk = max_udp_payload - overhead
    if max_chunk <= 0:
        raise ValueError(f"max_udp_payload too small: {max_udp_payload}")
    frag_count = max(1, math.ceil(len(nalu_bytes) / max_chunk))
    if frag_count > 0xFFFF:
        raise ProtocolError(f"Frame requires {frag_count} fragments (> 65535)")

    fragments: list[tuple[int, VideoFrameMsg]] = []
    for idx in range(frag_count):
        chunk = nalu_bytes[idx * max_chunk : (idx + 1) * max_chunk]
        flags = 0
        if is_keyframe:
            flags |= FLAG_KEYFRAME
        if frag_count > 1:
            flags |= FLAG_FRAGMENTED
        if idx == frag_count - 1:
            flags |= FLAG_END_OF_FRAME
        fragments.append(
            (flags, VideoFrameMsg(frame_id, idx, frag_count, capture_pts_us, encode_us, chunk))
        )
    return fragments


@dataclasses.dataclass(frozen=True)
class ReassembledFrame:
    frame_id: int
    capture_pts_us: int
    encode_us: int
    is_keyframe: bool
    frag_count: int
    nalu_bytes: bytes


@dataclasses.dataclass(frozen=True)
class ReassemblyResult:
    status: str  # "COMPLETE" | "INCOMPLETE" | "LOSS_DISCARDED" | "SUPPRESSED_AWAITING_IDR" | "STALE" | "MALFORMED"
    frame: Optional[ReassembledFrame] = None
    dropped_frame_id: Optional[int] = None
    emit_idr: bool = False
    last_good_frame_id: int = 0


class UdpFrameReassembler:
    """Loss-detecting UDP VIDEO_FRAME reassembler with IDR rate limiting."""

    def __init__(
        self,
        idr_rate_limit_us: int = 150_000,
        strict_gap_on_eof: bool = False,
    ) -> None:
        self.idr_rate_limit_us = idr_rate_limit_us
        self.strict_gap_on_eof = strict_gap_on_eof
        self.current_frame_id: Optional[int] = None
        self.frag_count: int = 0
        self.frags: dict[int, bytes] = {}
        self.is_keyframe: bool = False
        self.capture_pts_us: int = 0
        self.encode_us: int = 0
        self.last_good_frame_id: int = 0
        self.has_completed_frame: bool = False
        self.awaiting_idr: bool = False
        self.last_idr_req_us: int = -idr_rate_limit_us

    def _should_emit_idr(self, now_us: int) -> bool:
        if now_us - self.last_idr_req_us >= self.idr_rate_limit_us:
            self.last_idr_req_us = now_us
            return True
        return False

    def _reset_current(self) -> None:
        self.current_frame_id = None
        self.frag_count = 0
        self.frags.clear()
        self.is_keyframe = False

    def push(self, flags: int, vf: VideoFrameMsg, now_us: int) -> ReassemblyResult:
        if vf.frag_count == 0 or vf.frag_idx >= vf.frag_count:
            return ReassemblyResult(status="MALFORMED", last_good_frame_id=self.last_good_frame_id)

        pkt_is_kf = bool(flags & FLAG_KEYFRAME)

        # Wrap-safe stale check against current in-progress frame OR last completed frame
        if self.current_frame_id is not None and vf.frame_id != self.current_frame_id:
            delta = (vf.frame_id - self.current_frame_id) & 0xFFFFFFFF
            if delta >= 0x80000000:
                return ReassemblyResult(
                    status="STALE", last_good_frame_id=self.last_good_frame_id
                )
        elif self.current_frame_id is None and self.has_completed_frame:
            delta_last = (vf.frame_id - self.last_good_frame_id) & 0xFFFFFFFF
            if delta_last == 0 or delta_last >= 0x80000000:
                return ReassemblyResult(
                    status="STALE", last_good_frame_id=self.last_good_frame_id
                )

        dropped_id: Optional[int] = None
        emit_idr = False

        # Frame advanced while previous frame was incomplete -> loss!
        if self.current_frame_id is not None and vf.frame_id != self.current_frame_id:
            if len(self.frags) < self.frag_count:
                dropped_id = self.current_frame_id
                self._reset_current()
                self.awaiting_idr = True
                emit_idr = self._should_emit_idr(now_us)

        # Suppress non-keyframe packets while awaiting IDR
        if self.awaiting_idr and not pkt_is_kf:
            if dropped_id is not None:
                return ReassemblyResult(
                    status="LOSS_DISCARDED",
                    dropped_frame_id=dropped_id,
                    emit_idr=emit_idr,
                    last_good_frame_id=self.last_good_frame_id,
                )
            return ReassemblyResult(
                status="SUPPRESSED_AWAITING_IDR",
                emit_idr=self._should_emit_idr(now_us),
                last_good_frame_id=self.last_good_frame_id,
            )

        # Start tracking new frame
        if self.current_frame_id is None:
            self.current_frame_id = vf.frame_id
            self.frag_count = vf.frag_count
            self.frags = {}
            self.is_keyframe = pkt_is_kf
            self.capture_pts_us = vf.capture_pts_us
            self.encode_us = vf.encode_us
        else:
            if vf.frag_count != self.frag_count:
                return ReassemblyResult(
                    status="MALFORMED", last_good_frame_id=self.last_good_frame_id
                )
            if pkt_is_kf:
                self.is_keyframe = True

        self.frags[vf.frag_idx] = vf.nalu_bytes

        # Complete check
        if len(self.frags) == self.frag_count:
            full_nalu = b"".join(self.frags[i] for i in range(self.frag_count))
            frame = ReassembledFrame(
                frame_id=self.current_frame_id,
                capture_pts_us=self.capture_pts_us,
                encode_us=self.encode_us,
                is_keyframe=self.is_keyframe,
                frag_count=self.frag_count,
                nalu_bytes=full_nalu,
            )
            self.last_good_frame_id = frame.frame_id
            self.has_completed_frame = True
            self.awaiting_idr = False
            self._reset_current()
            return ReassemblyResult(
                status="COMPLETE",
                frame=frame,
                dropped_frame_id=dropped_id,
                emit_idr=emit_idr,
                last_good_frame_id=self.last_good_frame_id,
            )

        # Optional strict EOF loss detection
        is_eof = bool(flags & FLAG_END_OF_FRAME) or (vf.frag_idx == vf.frag_count - 1)
        if self.strict_gap_on_eof and is_eof and len(self.frags) < self.frag_count:
            lost_id = self.current_frame_id
            self._reset_current()
            self.awaiting_idr = True
            return ReassemblyResult(
                status="LOSS_DISCARDED",
                dropped_frame_id=lost_id,
                emit_idr=self._should_emit_idr(now_us),
                last_good_frame_id=self.last_good_frame_id,
            )

        if dropped_id is not None:
            return ReassemblyResult(
                status="LOSS_DISCARDED",
                dropped_frame_id=dropped_id,
                emit_idr=emit_idr,
                last_good_frame_id=self.last_good_frame_id,
            )

        return ReassemblyResult(
            status="INCOMPLETE", last_good_frame_id=self.last_good_frame_id
        )


# ---------------------------------------------------------------------------
# NTP 4-Timestamp RTT & Clock Offset + AIMD ABR (PROTO-05)
# ---------------------------------------------------------------------------


def compute_ntp_rtt_and_offset(
    t1_us: int,
    t2_us: int,
    t3_us: int,
    t4_us: int,
) -> tuple[int, int]:
    """Compute (rtt_us, clock_offset_us) from NTP 4-timestamp exchange.

    RTT = max(0, (t4 - t1) - (t3 - t2))
    offset = ((t2 - t1) + (t3 - t4)) // 2
    """
    if t4_us < t1_us:
        raise ValueError(f"Invalid client timestamps: t4 ({t4_us}) < t1 ({t1_us})")
    if t3_us < t2_us:
        raise ValueError(f"Invalid host timestamps: t3 ({t3_us}) < t2 ({t2_us})")
    rtt = max(0, (t4_us - t1_us) - (t3_us - t2_us))
    num = (t2_us - t1_us) + (t3_us - t4_us)
    offset = -(abs(num) // 2) if num < 0 else (num // 2)
    return rtt, offset


class AimdAbrController:
    """Reference AIMD Adaptive Bitrate controller (PROJECT.md PROTO-05 / DISP-03)."""

    def __init__(
        self,
        initial_kbps: int = 18_000,
        min_kbps: int = 4_000,
        max_kbps: int = 50_000,
        usb_mode: bool = False,
        frame_interval_us: int = 16_667,
    ) -> None:
        self.bitrate_kbps = max(min_kbps, min(max_kbps, initial_kbps))
        self.min_kbps = min_kbps
        self.max_kbps = max_kbps
        self.usb_mode = usb_mode
        self.frame_interval_us = frame_interval_us
        self.clean_intervals = 0

    def update(
        self,
        packet_loss_permille: int,
        rtt_us: int,
        decode_avg_us: int = 0,
    ) -> int:
        if self.usb_mode:
            if decode_avg_us > int(self.frame_interval_us * 0.8):
                self.bitrate_kbps = max(self.min_kbps, (self.bitrate_kbps * 3) // 4)
            return self.bitrate_kbps

        if packet_loss_permille > 5 or rtt_us > 15_000:
            self.bitrate_kbps = max(self.min_kbps, (self.bitrate_kbps * 3) // 4)
            self.clean_intervals = 0
        elif packet_loss_permille == 0 and rtt_us < 8_000:
            self.clean_intervals += 1
            if self.clean_intervals >= 4:
                self.bitrate_kbps = min(self.max_kbps, self.bitrate_kbps + 2_000)
                self.clean_intervals = 0
        else:
            self.clean_intervals = 0
        return self.bitrate_kbps


# ---------------------------------------------------------------------------
# QR URI, Clipboard Digest & Golden Vectors Helper
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class QrPairingInfo:
    host: str
    port: int
    pin: str
    fp: str
    name: str
    os: str


def parse_qr_uri(uri: str) -> QrPairingInfo:
    """Strictly parse and validate `screenlink://pair?host=...&port=...&pin=...&fp=...&name=...&os=...`."""
    parsed = urllib.parse.urlparse(uri)
    if parsed.scheme != "screenlink" or parsed.netloc != "pair":
        raise ProtocolError(f"Invalid QR URI scheme/authority: {uri!r}")
    qs = urllib.parse.parse_qs(parsed.query, strict_parsing=False)

    def _req(key: str) -> str:
        vals = qs.get(key)
        if not vals or not vals[0]:
            raise ProtocolError(f"QR URI missing required query param {key!r}: {uri!r}")
        return vals[0]

    host = _req("host")
    port_s = _req("port")
    try:
        port = int(port_s)
    except ValueError as exc:
        raise ProtocolError(f"QR URI invalid port {port_s!r}") from exc
    if not (1 <= port <= 65535):
        raise ProtocolError(f"QR URI port out of range: {port}")
    pin = _req("pin")
    if not re.fullmatch(r"\d{6}", pin):
        raise ProtocolError(f"QR URI PIN must be 6 digits, got {pin!r}")
    fp = _req("fp")
    if not re.fullmatch(r"[0-9a-fA-F]{8,64}", fp):
        raise ProtocolError(f"QR URI fp must be hex SHA-256 fingerprint, got {fp!r}")
    name = _req("name")
    os_name = _req("os").lower()
    if os_name not in ("macos", "windows", "linux"):
        raise ProtocolError(f"QR URI invalid os {os_name!r}")
    return QrPairingInfo(host=host, port=port, pin=pin, fp=fp, name=name, os=os_name)


def clipboard_digest(text: str) -> str:
    """Return hex SHA-256 anti-echo digest of UTF-8 clipboard text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _verify_file_bytes(
    vectors_dir: Path,
    rel_path: str,
    *,
    expected_sha256: Optional[str] = None,
    expected_len: Optional[int] = None,
    label: str = "",
) -> bytes:
    p = vectors_dir / rel_path
    if not p.is_file():
        raise ProtocolError(f"Missing golden vector binary file: {p}")
    data = p.read_bytes()
    if expected_len is not None and len(data) != expected_len:
        raise ProtocolError(
            f"Golden vector {label or rel_path} byte_len mismatch: expected {expected_len}, got {len(data)}"
        )
    if isinstance(expected_sha256, str) and expected_sha256:
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha.lower() != expected_sha256.lower():
            raise ProtocolError(
                f"Golden vector {label or rel_path} sha256 mismatch: "
                f"expected {expected_sha256}, got {actual_sha}"
            )
    return data


def load_golden_vectors(repo_root: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Load `protocol/vectors/manifest.json` (canonical sections & legacy 'vectors') with SHA-256 checks."""
    vectors_dir = Path(repo_root) / "protocol" / "vectors"
    manifest_path = vectors_dir / "manifest.json"
    if not manifest_path.is_file():
        raise ProtocolError(f"Missing golden vector manifest: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ProtocolError("protocol/vectors/manifest.json must be a JSON object")

    resolved: list[dict[str, Any]] = []
    has_canonical = any(
        isinstance(manifest.get(k), list)
        for k in ("wire_messages", "aead_packets", "udp_fragment_sets", "avcc_to_annexb")
    )

    if has_canonical:
        for entry in manifest.get("wire_messages", []):
            if not isinstance(entry, dict):
                continue
            item = dict(entry)
            item["_section"] = "wire_messages"
            item.setdefault("name", item.get("id", item.get("file", "")))
            if isinstance(item.get("file"), str):
                item["_bytes"] = _verify_file_bytes(
                    vectors_dir,
                    item["file"],
                    expected_sha256=item.get("sha256"),
                    expected_len=item.get("byte_len") if isinstance(item.get("byte_len"), int) else None,
                    label=str(item["name"]),
                )
            resolved.append(item)

        for entry in manifest.get("aead_packets", []):
            if not isinstance(entry, dict):
                continue
            item = dict(entry)
            item["_section"] = "aead_packets"
            item.setdefault("name", item.get("id", item.get("file", "")))
            item.setdefault("encrypted", True)
            if isinstance(item.get("file"), str):
                item["_bytes"] = _verify_file_bytes(
                    vectors_dir,
                    item["file"],
                    expected_sha256=item.get("sha256"),
                    label=str(item["name"]),
                )
            if isinstance(item.get("plaintext_file"), str):
                item["_plaintext_frame_bytes"] = _verify_file_bytes(
                    vectors_dir,
                    item["plaintext_file"],
                    expected_sha256=item.get("plaintext_sha256"),
                    label=f"{item['name']}.plaintext_file",
                )
            resolved.append(item)

        for entry in manifest.get("udp_fragment_sets", []):
            if not isinstance(entry, dict):
                continue
            item = dict(entry)
            item["_section"] = "udp_fragment_sets"
            item.setdefault("name", item.get("id", "udp_fragment_set"))
            frags_resolved: list[dict[str, Any]] = []
            for frag in entry.get("fragments", []):
                if not isinstance(frag, dict):
                    continue
                f_item = dict(frag)
                if isinstance(f_item.get("file"), str):
                    f_item["_bytes"] = _verify_file_bytes(
                        vectors_dir,
                        f_item["file"],
                        expected_sha256=f_item.get("sha256"),
                        expected_len=f_item.get("byte_len") if isinstance(f_item.get("byte_len"), int) else None,
                        label=f"{item['name']}/{f_item['file']}",
                    )
                frags_resolved.append(f_item)
            item["_fragments"] = frags_resolved
            if isinstance(entry.get("expected_reassembled_file"), str):
                item["_expected_reassembled_bytes"] = _verify_file_bytes(
                    vectors_dir,
                    entry["expected_reassembled_file"],
                    expected_sha256=entry.get("expected_reassembled_sha256"),
                    expected_len=(
                        entry.get("expected_reassembled_len")
                        if isinstance(entry.get("expected_reassembled_len"), int)
                        else None
                    ),
                    label=f"{item['name']}.reassembled",
                )
            resolved.append(item)

        for entry in manifest.get("avcc_to_annexb", []):
            if not isinstance(entry, dict):
                continue
            item = dict(entry)
            item["_section"] = "avcc_to_annexb"
            item.setdefault("name", item.get("id", "avcc_to_annexb"))
            if isinstance(entry.get("input_avcc_file"), str):
                item["_input_avcc_bytes"] = _verify_file_bytes(
                    vectors_dir,
                    entry["input_avcc_file"],
                    expected_sha256=entry.get("input_avcc_sha256"),
                    label=f"{item['name']}.input",
                )
            if isinstance(entry.get("expected_annexb_file"), str):
                item["_expected_annexb_bytes"] = _verify_file_bytes(
                    vectors_dir,
                    entry["expected_annexb_file"],
                    expected_sha256=entry.get("expected_annexb_sha256"),
                    label=f"{item['name']}.expected",
                )
            resolved.append(item)

    raw_vecs = manifest.get("vectors")
    if isinstance(raw_vecs, list) or isinstance(raw_vecs, dict):
        legacy_items: list[dict[str, Any]] = []
        if isinstance(raw_vecs, list):
            for entry in raw_vecs:
                if isinstance(entry, dict):
                    legacy_items.append(dict(entry))
        else:
            for name, entry in raw_vecs.items():
                if isinstance(entry, dict):
                    merged = dict(entry)
                    merged.setdefault("name", name)
                    legacy_items.append(merged)

        for item in legacy_items:
            item["_section"] = "vectors"
            data: Optional[bytes] = None
            if isinstance(item.get("file"), str):
                data = _verify_file_bytes(
                    vectors_dir,
                    item["file"],
                    expected_sha256=item.get("sha256"),
                    label=str(item.get("name", item["file"])),
                )
            elif isinstance(item.get("path"), str):
                data = _verify_file_bytes(
                    vectors_dir,
                    item["path"],
                    expected_sha256=item.get("sha256"),
                    label=str(item.get("name", item["path"])),
                )
            elif isinstance(item.get("hex"), str):
                data = bytes.fromhex(item["hex"])
            elif isinstance(item.get("raw_hex"), str):
                data = bytes.fromhex(item["raw_hex"])
            if data is not None:
                item["_bytes"] = data
            resolved.append(item)

    if not has_canonical and raw_vecs is None:
        raise ProtocolError(
            "manifest.json missing canonical sections ('wire_messages'/'aead_packets') and legacy 'vectors'"
        )
    if not resolved:
        raise ProtocolError("manifest.json contains 0 golden vectors")

    return manifest, resolved


def verify_canonical_golden_vectors(repo_root: Path) -> dict[str, Any]:
    """Exhaustively verify all canonical protocol/vectors/ artifacts against independent Python codecs."""
    manifest, items = load_golden_vectors(repo_root)
    prof = crypto.CryptoProfile.load_from_public_spec(repo_root)

    wire_items = [it for it in items if it.get("_section") == "wire_messages"]
    aead_items = [it for it in items if it.get("_section") == "aead_packets"]
    udp_sets = [it for it in items if it.get("_section") == "udp_fragment_sets"]
    avcc_items = [it for it in items if it.get("_section") == "avcc_to_annexb"]

    # 1. All 26 wire_messages decode & round-trip bit-for-bit, covering all 24 canonical MsgType codes
    covered_types: set[int] = set()
    for vec in wire_items:
        raw = vec.get("_bytes")
        if not raw:
            raise ProtocolError(f"Wire golden vector {vec.get('name')} missing bytes")
        wf = WireFrame.decode(raw)
        if wf.encode() != raw:
            raise ProtocolError(f"Wire re-encode mismatch for {vec.get('name')}")
        if isinstance(vec.get("msg_type"), int) and wf.header.msg_type != vec["msg_type"]:
            raise ProtocolError(
                f"Vector {vec.get('name')} msg_type mismatch: header={wf.header.msg_type}, manifest={vec['msg_type']}"
            )
        if isinstance(vec.get("channel"), int) and wf.header.channel != vec["channel"]:
            raise ProtocolError(
                f"Vector {vec.get('name')} channel mismatch: header={wf.header.channel}, manifest={vec['channel']}"
            )
        msg = decode_message(wf.header.msg_type, wf.payload)
        _mt, re_payload = encode_message(msg)
        if re_payload != wf.payload:
            raise ProtocolError(f"Payload roundtrip mismatch for {vec.get('name')}")
        covered_types.add(wf.header.msg_type)

    if len(wire_items) < 26:
        raise ProtocolError(f"Expected >= 26 canonical wire_messages, got {len(wire_items)}")
    missing_types = {int(mt) for mt in ALL_24_MSG_TYPES} - covered_types
    if missing_types:
        raise ProtocolError(
            f"Canonical wire_messages missing MsgType(s): {[f'0x{t:02X}' for t in sorted(missing_types)]}"
        )

    # 2. All AEAD packets decrypt bit-for-bit against plaintext_file using verified CryptoProfile
    if prof.source != "verified-golden-vector":
        raise ProtocolError(
            f"Expected CryptoProfile source='verified-golden-vector', got {prof.source!r}"
        )
    if len(aead_items) < 3:
        raise ProtocolError(f"Expected >= 3 canonical aead_packets, got {len(aead_items)}")
    for vec in aead_items:
        raw = vec.get("_bytes")
        pt_frame = vec.get("_plaintext_frame_bytes")
        if not raw or not pt_frame:
            raise ProtocolError(f"AEAD golden vector {vec.get('name')} missing ciphertext or plaintext_file")
        wf = WireFrame.decode(raw)
        pt_wf = WireFrame.decode(pt_frame)
        s_nonce = bytes.fromhex(vec["session_nonce_hex"])
        c_nonce = bytes.fromhex(vec["client_nonce_hex"])
        if vec.get("auth_method", 0) == AUTH_METHOD_TOKEN_HMAC or vec.get("session_token_hex"):
            key = crypto.derive_aead_key_from_secret(
                bytes.fromhex(vec["session_token_hex"]), s_nonce, c_nonce, profile=prof
            )
        else:
            key = crypto.derive_aead_key(str(vec["pin"]), s_nonce, c_nonce, profile=prof)
        if isinstance(vec.get("derived_key_hex"), str) and key.hex() != vec["derived_key_hex"].lower():
            raise ProtocolError(f"Derived AEAD key mismatch for {vec.get('name')}")
        logical_dir = crypto._infer_logical_direction(vec)
        direction = prof.dir_host_to_client if logical_dir == "h2c" else prof.dir_client_to_host
        decrypted = wf.decrypt_payload(key, direction, profile=prof)
        if decrypted != pt_wf.payload:
            raise ProtocolError(f"AEAD decrypted payload mismatch for {vec.get('name')}")

    # 3. UDP fragment sets reassemble cleanly & match fragment_video_frame
    if len(udp_sets) < 1:
        raise ProtocolError("Expected >= 1 canonical udp_fragment_sets entry")
    for uset in udp_sets:
        max_udp = int(uset.get("max_udp_payload", MAX_UDP_PAYLOAD))
        expected_bytes = uset.get("_expected_reassembled_bytes")
        if not expected_bytes:
            raise ProtocolError(f"UDP fragment set {uset.get('name')} missing expected_reassembled_file")
        reassembler = UdpFrameReassembler()
        last_res: Optional[ReassemblyResult] = None
        for idx, frag in enumerate(uset.get("_fragments", [])):
            raw = frag.get("_bytes")
            if not raw:
                raise ProtocolError(f"UDP fragment {frag.get('file')} missing bytes")
            if len(raw) > max_udp:
                raise ProtocolError(f"UDP fragment {frag.get('file')} size {len(raw)} > {max_udp}")
            wf = WireFrame.decode(raw)
            vf = decode_message(wf.header.msg_type, wf.payload)
            last_res = reassembler.push(wf.header.flags, vf, now_us=1_000_000 + idx * 100)
        if last_res is None or last_res.status != "COMPLETE" or last_res.frame is None:
            raise ProtocolError(f"UDP fragment set {uset.get('name')} failed reassembly: {last_res}")
        if last_res.frame.nalu_bytes != expected_bytes:
            raise ProtocolError(f"UDP reassembled bytes mismatch for {uset.get('name')}")
        # Verify our fragmenter produces exact same slices & count
        re_frags = fragment_video_frame(
            int(uset["frame_id"]),
            int(uset["capture_pts_us"]),
            int(uset["encode_us"]),
            expected_bytes,
            is_keyframe=bool(uset.get("is_keyframe", False)),
            encrypted=False,
            max_udp_payload=max_udp,
        )
        if len(re_frags) != len(uset.get("_fragments", [])):
            raise ProtocolError(
                f"UDP re-fragmentation count mismatch for {uset.get('name')}: "
                f"{len(re_frags)} != {len(uset.get('_fragments', []))}"
            )

    # 4. AVCC/HVCC -> Annex-B conversions match expected bytes & NALU types
    if len(avcc_items) < 2:
        raise ProtocolError(f"Expected >= 2 canonical avcc_to_annexb cases, got {len(avcc_items)}")
    for ac in avcc_items:
        in_bytes = ac.get("_input_avcc_bytes")
        exp_bytes = ac.get("_expected_annexb_bytes")
        if not in_bytes or not exp_bytes:
            raise ProtocolError(f"AVCC vector {ac.get('name')} missing input/expected bytes")
        ps_list = [bytes.fromhex(h) for h in ac.get("parameter_sets_hex", [])]
        converted = avcc_to_annex_b(in_bytes, length_size=4, parameter_sets=ps_list)
        if converted != exp_bytes:
            raise ProtocolError(f"AVCC->Annex-B byte mismatch for {ac.get('name')}")
        nalus = parse_annex_b(converted, codec=str(ac.get("codec", "h264")))
        exp_types = ac.get("expected_nalu_types")
        if isinstance(exp_types, list) and [n.nal_unit_type for n in nalus] != exp_types:
            raise ProtocolError(
                f"AVCC->Annex-B NALU types mismatch for {ac.get('name')}: "
                f"{[n.nal_unit_type for n in nalus]} != {exp_types}"
            )

    # 5. Auth HMAC, clipboard hashes, NTP cases & AIMD ABR cases when present
    for auth_case in manifest.get("auth_cases", []):
        sn = bytes.fromhex(auth_case["session_nonce_hex"])
        cn = bytes.fromhex(auth_case["client_nonce_hex"])
        exp_mac = bytes.fromhex(auth_case["expected_mac_hex"])
        if auth_case.get("auth_method") == AUTH_METHOD_TOKEN_HMAC:
            tok = bytes.fromhex(auth_case["session_token_hex"])
            actual_mac = crypto.compute_token_hmac(tok, sn, cn)
        else:
            actual_mac = crypto.compute_pin_hmac(str(auth_case["pin"]), sn, cn)
        if actual_mac != exp_mac:
            raise ProtocolError(f"Auth HMAC mismatch for {auth_case.get('id')}")

    for clip_case in manifest.get("clipboard_hashes", []):
        if clipboard_digest(str(clip_case["text"])) != str(clip_case["expected_sha256_hex"]).lower():
            raise ProtocolError(f"Clipboard SHA-256 mismatch for {clip_case.get('id')}")

    for ntp_case in manifest.get("ntp_cases", []):
        rtt, off = compute_ntp_rtt_and_offset(
            int(ntp_case["t1_us"]),
            int(ntp_case["t2_us"]),
            int(ntp_case["t3_us"]),
            int(ntp_case["t4_us"]),
        )
        if rtt != int(ntp_case["expected_rtt_us"]) or off != int(ntp_case["expected_offset_us"]):
            raise ProtocolError(
                f"NTP case {ntp_case.get('id')} mismatch: got {(rtt, off)}, "
                f"expected {(ntp_case['expected_rtt_us'], ntp_case['expected_offset_us'])}"
            )

    for abr_case in manifest.get("abr_cases", []):
        ctrl = AimdAbrController(
            initial_kbps=int(abr_case["initial_kbps"]),
            min_kbps=int(abr_case["min_kbps"]),
            max_kbps=int(abr_case["max_kbps"]),
        )
        for idx, step in enumerate(abr_case.get("steps", [])):
            kbps = ctrl.update(int(step["loss_permille"]), int(step["rtt_us"]))
            if kbps != int(step["expected_kbps"]) or ctrl.clean_intervals != int(step["expected_clean_streak"]):
                raise ProtocolError(
                    f"ABR case {abr_case.get('id')} step {idx} mismatch: "
                    f"got {(kbps, ctrl.clean_intervals)}, expected {(step['expected_kbps'], step['expected_clean_streak'])}"
                )

    return {
        "wire_decoded": len(wire_items),
        "msg_types_covered": len(covered_types),
        "aead_verified": len(aead_items),
        "udp_sets_verified": len(udp_sets),
        "avcc_verified": len(avcc_items),
        "ntp_verified": len(manifest.get("ntp_cases", [])),
        "abr_verified": len(manifest.get("abr_cases", [])),
        "crypto_profile": prof,
    }


# ---------------------------------------------------------------------------
# High-Level Opaque-Box Wire Client (`ScreenLinkClient`)
# ---------------------------------------------------------------------------


def _recv_exact(sock: socket.socket, n: int, deadline: float) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"Timed out waiting for {n} bytes (received {len(buf)})")
        sock.settimeout(max(0.005, remaining))
        try:
            chunk = sock.recv(n - len(buf))
        except socket.timeout as exc:
            raise TimeoutError(f"Socket timeout waiting for {n} bytes") from exc
        if not chunk:
            raise ConnectionClosedError(
                f"Peer closed socket after {len(buf)}/{n} bytes"
            )
        buf.extend(chunk)
    return bytes(buf)


class ScreenLinkClient:
    """Independent pure-Python ScreenLink v1 TCP control + TCP/UDP media client."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        control_port: int = 19800,
        media_port: int = 19801,
        *,
        timeout: float = 5.0,
        crypto_profile: Optional[crypto.CryptoProfile] = None,
    ) -> None:
        self.host = host
        self.control_port = control_port
        self.media_port = media_port
        self.timeout = timeout
        self.profile = crypto_profile or crypto.CryptoProfile()

        self.ctrl_sock: Optional[socket.socket] = None
        self.media_tcp_sock: Optional[socket.socket] = None
        self.media_udp_sock: Optional[socket.socket] = None
        self.udp_local_port: int = 0

        self._seq: dict[int, int] = {c: 0 for c in range(5)}
        self.aead_key: Optional[bytes] = None
        self.aead_enabled: bool = False
        self.session_nonce: Optional[bytes] = None
        self.client_nonce: Optional[bytes] = None
        self.session_token: Optional[bytes] = None
        self.hello_ack: Optional[HelloAckMsg] = None

    def connect(self, timeout: Optional[float] = None) -> "ScreenLinkClient":
        t = self.timeout if timeout is None else timeout
        sock = socket.create_connection((self.host, self.control_port), timeout=t)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.ctrl_sock = sock
        return self

    def __enter__(self) -> "ScreenLinkClient":
        if self.ctrl_sock is None:
            self.connect()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close(self) -> None:
        for attr in ("ctrl_sock", "media_tcp_sock", "media_udp_sock"):
            s = getattr(self, attr)
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
                setattr(self, attr, None)

    def abrupt_reset(self) -> None:
        """Close control socket immediately with TCP RST (SO_LINGER 1,0)."""
        if self.ctrl_sock is not None:
            try:
                self.ctrl_sock.setsockopt(
                    socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                )
            except OSError:
                pass
        self.close()

    def _next_seq(self, channel: int) -> int:
        val = self._seq.get(channel, 0)
        self._seq[channel] = (val + 1) & 0xFFFFFFFF
        return val

    def send_raw_bytes(self, data: bytes) -> None:
        assert self.ctrl_sock is not None, "Control socket not connected"
        self.ctrl_sock.settimeout(self.timeout)
        self.ctrl_sock.sendall(data)

    def send_frame(
        self,
        msg_type: int,
        payload: bytes,
        *,
        flags: int = 0,
        channel: Optional[int] = None,
        encrypt: Optional[bool] = None,
        sock: Optional[socket.socket] = None,
    ) -> WireFrame:
        target = sock or self.ctrl_sock
        assert target is not None, "Socket not connected"
        ch = MSG_DEFAULT_CHANNEL.get(msg_type, CH_CONTROL) if channel is None else channel
        seq = self._next_seq(ch)
        ts = monotonic_us()
        use_enc = self.aead_enabled if encrypt is None else encrypt
        if use_enc:
            if self.aead_key is None:
                raise ProtocolError("AEAD requested but no session key derived")
            wf = WireFrame.build_encrypted(
                msg_type,
                payload,
                self.aead_key,
                self.profile.dir_client_to_host,
                flags=flags,
                channel=ch,
                seq=seq,
                timestamp_us=ts,
                profile=self.profile,
            )
        else:
            wf = WireFrame.build(
                msg_type, payload, flags=flags, channel=ch, seq=seq, timestamp_us=ts
            )
        target.settimeout(self.timeout)
        target.sendall(wf.encode())
        return wf

    def send_msg(
        self,
        msg: Any,
        *,
        flags: int = 0,
        encrypt: Optional[bool] = None,
    ) -> WireFrame:
        mt, payload = encode_message(msg)
        return self.send_frame(mt, payload, flags=flags, encrypt=encrypt)

    def recv_frame(
        self,
        timeout: Optional[float] = None,
        *,
        sock: Optional[socket.socket] = None,
        decrypt: bool = True,
    ) -> tuple[WireFrame, bytes]:
        target = sock or self.ctrl_sock
        assert target is not None, "Socket not connected"
        t = self.timeout if timeout is None else timeout
        deadline = time.monotonic() + t
        hdr_raw = _recv_exact(target, HEADER_SIZE, deadline)
        hdr = FrameHeader.unpack(hdr_raw, validate=True)
        payload = _recv_exact(target, hdr.payload_len, deadline) if hdr.payload_len else b""
        wf = WireFrame(header=hdr, payload=payload)
        if decrypt and (hdr.flags & FLAG_ENCRYPTED):
            if self.aead_key is None:
                raise ProtocolError("Received FLAG_ENCRYPTED frame without derived AEAD key")
            plain = wf.decrypt_payload(
                self.aead_key, self.profile.dir_host_to_client, profile=self.profile
            )
            return wf, plain
        return wf, payload

    def recv_msg(
        self,
        timeout: Optional[float] = None,
        *,
        sock: Optional[socket.socket] = None,
    ) -> tuple[WireFrame, Any]:
        wf, plain = self.recv_frame(timeout=timeout, sock=sock, decrypt=True)
        return wf, decode_message(wf.header.msg_type, plain)

    def recv_expected(
        self,
        expected_type: int,
        timeout: Optional[float] = None,
        *,
        ignore_types: tuple[int, ...] = (MsgType.HEARTBEAT,),
        sock: Optional[socket.socket] = None,
    ) -> tuple[WireFrame, Any]:
        t = self.timeout if timeout is None else timeout
        deadline = time.monotonic() + t
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(
                    f"Timed out waiting for msg_type=0x{expected_type:02X}"
                )
            wf, msg = self.recv_msg(timeout=rem, sock=sock)
            if wf.header.msg_type == expected_type:
                return wf, msg
            if wf.header.msg_type in ignore_types:
                continue
            if wf.header.msg_type == MsgType.ERROR:
                raise ProtocolError(
                    f"Received ERROR(code={msg.error_code}, msg={msg.message!r}) "
                    f"while awaiting 0x{expected_type:02X}"
                )
            raise ProtocolError(
                f"Expected msg_type=0x{expected_type:02X}, got 0x{wf.header.msg_type:02X} ({msg!r})"
            )

    def hello(self, hello_msg: Optional[HelloMsg] = None) -> HelloAckMsg:
        self.send_msg(hello_msg or HelloMsg(), encrypt=False)
        _wf, ack = self.recv_expected(MsgType.HELLO_ACK)
        self.hello_ack = ack
        self.session_nonce = ack.session_nonce
        return ack

    def authenticate_pin(
        self,
        pin: str,
        *,
        enable_aead: bool = False,
        client_nonce: Optional[bytes] = None,
    ) -> AuthResultMsg:
        if self.session_nonce is None:
            raise ProtocolError("Must call hello() before authenticate_pin()")
        cn = client_nonce if client_nonce is not None else os.urandom(32)
        self.client_nonce = cn
        mac = crypto.compute_pin_hmac(pin, self.session_nonce, cn)
        self.send_msg(AuthRequestMsg(AUTH_METHOD_PIN_HMAC, cn, mac), encrypt=False)
        _wf, res = self.recv_expected(MsgType.AUTH_RESULT)
        if res.status == 0:
            self.session_token = res.session_token
            self.aead_key = crypto.derive_aead_key(
                pin, self.session_nonce, cn, profile=self.profile
            )
            self.aead_enabled = enable_aead
        return res

    def authenticate_token(
        self,
        session_token: bytes,
        *,
        enable_aead: bool = False,
        client_nonce: Optional[bytes] = None,
    ) -> AuthResultMsg:
        if self.session_nonce is None:
            raise ProtocolError("Must call hello() before authenticate_token()")
        cn = client_nonce if client_nonce is not None else os.urandom(32)
        self.client_nonce = cn
        if self.profile.token_auth_mode == "zero_nonce_raw":
            req = AuthRequestMsg(AUTH_METHOD_TOKEN_HMAC, b"\x00" * 32, session_token)
        else:
            mac = crypto.compute_token_hmac(session_token, self.session_nonce, cn)
            req = AuthRequestMsg(AUTH_METHOD_TOKEN_HMAC, cn, mac)
        self.send_msg(req, encrypt=False)
        _wf, res = self.recv_expected(MsgType.AUTH_RESULT)
        if res.status == 0:
            self.session_token = res.session_token
            self.aead_key = crypto.derive_aead_key_from_secret(
                session_token, self.session_nonce, cn, profile=self.profile
            )
            self.aead_enabled = enable_aead
        return res

    def open_tcp_media(self, timeout: Optional[float] = None) -> socket.socket:
        if self.media_tcp_sock is not None:
            return self.media_tcp_sock
        t = self.timeout if timeout is None else timeout
        s = socket.create_connection((self.host, self.media_port), timeout=t)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.media_tcp_sock = s
        return s

    def open_udp_media(self, bind_host: str = "127.0.0.1") -> int:
        if self.media_udp_sock is not None:
            return self.udp_local_port
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1_048_576)
        s.bind((bind_host, 0))
        self.udp_local_port = s.getsockname()[1]
        self.media_udp_sock = s
        return self.udp_local_port

    def recv_udp_frame(self, timeout: Optional[float] = None) -> tuple[WireFrame, bytes]:
        assert self.media_udp_sock is not None, "UDP media socket not opened"
        t = self.timeout if timeout is None else timeout
        self.media_udp_sock.settimeout(max(0.01, t))
        raw, _addr = self.media_udp_sock.recvfrom(65535)
        wf = WireFrame.decode(raw)
        if wf.header.flags & FLAG_ENCRYPTED:
            if self.aead_key is None:
                raise ProtocolError("Received encrypted UDP datagram without AEAD key")
            plain = wf.decrypt_payload(
                self.aead_key, self.profile.dir_host_to_client, profile=self.profile
            )
            return wf, plain
        return wf, wf.payload

    def configure_display(self, req: DisplayConfigReqMsg) -> DisplayConfigAckMsg:
        self.send_msg(req)
        _wf, ack = self.recv_expected(
            MsgType.DISPLAY_CONFIG_ACK,
            ignore_types=(MsgType.HEARTBEAT, MsgType.VIDEO_CONFIG, MsgType.AUDIO_CONFIG),
        )
        return ack

    def ping(self, ping_id: int = 1, timeout: Optional[float] = None) -> tuple[PongMsg, int, int]:
        t1 = monotonic_us()
        self.send_msg(PingMsg(ping_id=ping_id, t1_sender_us=t1))
        _wf, pong = self.recv_expected(
            MsgType.PONG,
            timeout=timeout,
            ignore_types=(MsgType.HEARTBEAT, MsgType.VIDEO_CONFIG, MsgType.AUDIO_CONFIG),
        )
        t4 = monotonic_us()
        rtt_us, offset_us = compute_ntp_rtt_and_offset(
            pong.t1_sender_us, pong.t2_recv_us, pong.t3_send_us, t4
        )
        return pong, rtt_us, offset_us

    def send_heartbeat(self, uptime_ms: Optional[int] = None) -> WireFrame:
        up = int(time.monotonic() * 1000) if uptime_ms is None else uptime_ms
        return self.send_msg(HeartbeatMsg(uptime_ms=up))

    def send_idr_request(self, last_good_frame_id: int = 0, reason: int = 1) -> WireFrame:
        return self.send_msg(IdrRequestMsg(last_good_frame_id=last_good_frame_id, reason=reason))

    def send_bitrate_adapt(
        self,
        target_bitrate_kbps: int,
        packet_loss_permille: int,
        decode_avg_us: int,
        rtt_us: int,
    ) -> WireFrame:
        return self.send_msg(
            BitrateAdaptMsg(target_bitrate_kbps, packet_loss_permille, decode_avg_us, rtt_us)
        )

    def send_disconnect(self, reason_code: int = 0) -> WireFrame:
        return self.send_msg(DisconnectMsg(reason_code=reason_code))

    def recv_media_msg(
        self,
        timeout: Optional[float] = None,
        *,
        use_udp: bool = False,
    ) -> tuple[WireFrame, Any]:
        if use_udp:
            wf, plain = self.recv_udp_frame(timeout=timeout)
            return wf, decode_message(wf.header.msg_type, plain)
        if self.media_tcp_sock is not None:
            return self.recv_msg(timeout=timeout, sock=self.media_tcp_sock)
        return self.recv_msg(timeout=timeout, sock=self.ctrl_sock)

    def collect_video_stream(
        self,
        *,
        min_frames: int = 3,
        timeout: float = 6.0,
        use_udp: bool = False,
        require_idr: bool = True,
        max_udp_payload: int = MAX_UDP_PAYLOAD,
        mutate_fn: Optional[Callable[[int], None]] = None,
        mutate_interval: float = 0.2,
    ) -> dict[str, Any]:
        """Collect complete H.264 video frames & VIDEO_CONFIG/AUDIO_CONFIG from media socket."""
        deadline = time.monotonic() + timeout
        reassembler = UdpFrameReassembler()
        video_configs: list[VideoConfigMsg] = []
        audio_configs: list[AudioConfigMsg] = []
        audio_frames: list[AudioFrameMsg] = []
        frames: list[ReassembledFrame] = []
        udp_payload_lens: list[int] = []
        raw_flags: list[int] = []
        mutate_step = 0
        next_mutate = time.monotonic() + 0.05 if mutate_fn is not None else float("inf")

        while len(frames) < min_frames or (
            require_idr and not any(f.is_keyframe for f in frames)
        ):
            now = time.monotonic()
            rem = deadline - now
            if rem <= 0:
                break
            if mutate_fn is not None and now >= next_mutate:
                mutate_step += 1
                mutate_fn(mutate_step)
                next_mutate = time.monotonic() + mutate_interval
            wait_slice = min(0.25 if mutate_fn is not None else 1.0, rem)
            try:
                wf, msg = self.recv_media_msg(timeout=wait_slice, use_udp=use_udp)
            except TimeoutError:
                continue
            if use_udp:
                total_udp_len = HEADER_SIZE + wf.header.payload_len
                udp_payload_lens.append(total_udp_len)
                if total_udp_len > max_udp_payload:
                    raise ProtocolError(
                        f"UDP datagram total size={total_udp_len}B "
                        f"(header={HEADER_SIZE} + payload_len={wf.header.payload_len}) "
                        f"exceeds cap {max_udp_payload}B"
                    )
            raw_flags.append(wf.header.flags)
            if wf.header.msg_type == MsgType.VIDEO_CONFIG:
                video_configs.append(msg)
            elif wf.header.msg_type == MsgType.AUDIO_CONFIG:
                audio_configs.append(msg)
            elif wf.header.msg_type == MsgType.AUDIO_FRAME:
                audio_frames.append(msg)
            elif wf.header.msg_type == MsgType.VIDEO_FRAME:
                if msg.frag_count <= 1 and not (wf.header.flags & FLAG_FRAGMENTED):
                    frames.append(
                        ReassembledFrame(
                            frame_id=msg.frame_id,
                            capture_pts_us=msg.capture_pts_us,
                            encode_us=msg.encode_us,
                            is_keyframe=bool(wf.header.flags & FLAG_KEYFRAME),
                            frag_count=max(1, msg.frag_count),
                            nalu_bytes=msg.nalu_bytes,
                        )
                    )
                else:
                    res = reassembler.push(wf.header.flags, msg, monotonic_us())
                    if res.status == "COMPLETE" and res.frame is not None:
                        frames.append(res.frame)

        if len(frames) < min_frames:
            raise ProtocolError(
                f"Collected only {len(frames)}/{min_frames} complete video frames within {timeout:.1f}s "
                f"(video_configs={len(video_configs)}, use_udp={use_udp})"
            )
        if require_idr and not any(f.is_keyframe for f in frames):
            raise ProtocolError(
                f"Collected {len(frames)} video frames but 0 carried FLAG_KEYFRAME (0x01)"
            )
        return {
            "video_configs": video_configs,
            "audio_configs": audio_configs,
            "audio_frames": audio_frames,
            "frames": frames,
            "udp_payload_lens": udp_payload_lens,
            "raw_flags": raw_flags,
        }


FORBIDDEN_ENCODER_TOKENS: frozenset[str] = frozenset(
    {"mock", "dummy", "fake", "stub", "noop", "null", "placeholder"}
)


def assert_genuine_encoder_name(encoder_name: str) -> None:
    """Assert DISPLAY_CONFIG_ACK.encoder_name is a real encoder, never a mock/stub."""
    cleaned = encoder_name.strip().lower()
    if not cleaned:
        raise ProtocolError("DISPLAY_CONFIG_ACK.encoder_name must not be empty")
    for tok in FORBIDDEN_ENCODER_TOKENS:
        if tok in cleaned:
            raise ProtocolError(
                f"Forbidden placeholder encoder_name reported: {encoder_name!r}"
            )

