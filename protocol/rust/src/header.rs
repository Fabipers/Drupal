use crate::error::{ProtocolError, Result};
use serde::{Deserialize, Serialize};

/// Wire header magic bytes (`"SL"` in big-endian).
pub const MAGIC: u16 = 0x534C;
/// ScreenLink wire protocol version 1.
pub const PROTOCOL_VERSION: u8 = 0x01;
/// Fixed big-endian header length in bytes (8-byte aligned).
pub const HEADER_LEN: usize = 24;
/// ChaCha20-Poly1305 authentication tag length in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// Maximum plaintext payload length on `Channel::Control` (1 MiB).
pub const MAX_CONTROL_PAYLOAD: usize = 1_048_576;
/// Maximum plaintext payload length on `Channel::Video` over TCP (8 MiB).
pub const MAX_VIDEO_FRAME: usize = 8_388_608;
/// Maximum plaintext payload length on `Channel::Audio` over TCP (64 KiB).
pub const MAX_AUDIO_PAYLOAD: usize = 65_536;
/// Maximum plaintext payload length on `Channel::Input` (4 KiB).
pub const MAX_INPUT_PAYLOAD: usize = 4_096;
/// Maximum UTF-8 byte length of clipboard text (1 MiB).
pub const MAX_CLIPBOARD: usize = 1_048_576;
/// Fixed header size inside `CLIPBOARD_SYNC` (`mime_type(1) + seq(4) + text_len(4)`).
pub const CLIPBOARD_HEADER_LEN: usize = 9;
/// Maximum plaintext payload length on `Channel::Clipboard` (`1 MiB + 9 B`).
pub const MAX_CLIPBOARD_PAYLOAD: usize = MAX_CLIPBOARD + CLIPBOARD_HEADER_LEN;

/// Maximum total UDP datagram payload bytes (`HEADER_LEN + wire_payload_len <= 1360`).
/// Keeps IPv4+UDP (`20+8+1360 = 1388 B`) and IPv6+UDP (`40+8+1360 = 1408 B`) safely below 1500 B MTU.
pub const MAX_UDP_PAYLOAD: usize = 1_360;
/// Maximum wire `header.payload_len` inside a UDP datagram (`1360 - 24 = 1336`).
pub const MAX_UDP_WIRE_PAYLOAD_LEN: usize = MAX_UDP_PAYLOAD - HEADER_LEN;
/// Fixed sub-header length inside `VIDEO_FRAME` (`frame_id(4)+frag_idx(2)+frag_count(2)+pts(8)+encode_us(4)`).
pub const VIDEO_FRAME_SUBHEADER_LEN: usize = 20;
/// Maximum NALU slice per unencrypted UDP `VIDEO_FRAME` fragment (`1360 - 24 - 20 = 1316`).
pub const MAX_UDP_VIDEO_NALU_PLAIN: usize =
    MAX_UDP_PAYLOAD - HEADER_LEN - VIDEO_FRAME_SUBHEADER_LEN;
/// Maximum NALU slice per AEAD-encrypted UDP `VIDEO_FRAME` fragment (`1360 - 24 - 20 - 16 = 1300`).
pub const MAX_UDP_VIDEO_NALU_ENCRYPTED: usize =
    MAX_UDP_PAYLOAD - HEADER_LEN - VIDEO_FRAME_SUBHEADER_LEN - AEAD_TAG_LEN;

/// Maximum length of short UTF-8 identifiers (`device_name`, `host_name`, `encoder_name`).
pub const MAX_SHORT_STRING_LEN: usize = 256;
/// Maximum UTF-8 byte length of `ERROR.msg`.
pub const MAX_ERROR_MSG_LEN: usize = 1_024;
/// Maximum simultaneous touch pointers in `INPUT_TOUCH`.
pub const MAX_TOUCH_POINTERS: usize = 32;

/// Default TCP control/input/clipboard port.
pub const DEFAULT_CONTROL_PORT: u16 = 19800;
/// Default media UDP (Wi-Fi) and TCP (USB/fallback) port.
pub const DEFAULT_MEDIA_PORT: u16 = 19801;
/// Default localhost-only Host Web Dashboard port.
pub const DEFAULT_UI_PORT: u16 = 19880;

/// Flag bitmask constants (`FrameHeader.flags`).
pub const FLAG_KEYFRAME: u8 = 0x01;
pub const FLAG_CODEC_CONFIG: u8 = 0x02;
pub const FLAG_ENCRYPTED: u8 = 0x04;
pub const FLAG_FRAGMENTED: u8 = 0x08;
pub const FLAG_END_OF_FRAME: u8 = 0x10;
/// Reserved upper bits (`5..=7`); encoded as 0, preserved verbatim on decode for AEAD AAD.
pub const FLAG_RESERVED_MASK: u8 = 0xE0;

/// Transport medium determining packet framing boundaries and maximum payload caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportKind {
    /// Stream-oriented TCP (`:19800` control/input/clipboard, `:19801` media USB/fallback).
    Tcp,
    /// Datagram-oriented UDP (`:19801` Wi-Fi low-latency media, capped at `MAX_UDP_PAYLOAD = 1360` B total).
    Udp,
}

/// Bitflag wrapper for the 1-byte header `flags` field.
///
/// Preserves raw wire bits (including reserved bits `0xE0`) so re-encoding a decoded header
/// reproduces exact AAD bytes for ChaCha20-Poly1305 AEAD verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FrameFlags(u8);

impl FrameFlags {
    pub const NONE: Self = Self(0x00);
    pub const KEYFRAME: Self = Self(FLAG_KEYFRAME);
    pub const CODEC_CONFIG: Self = Self(FLAG_CODEC_CONFIG);
    pub const ENCRYPTED: Self = Self(FLAG_ENCRYPTED);
    pub const FRAGMENTED: Self = Self(FLAG_FRAGMENTED);
    pub const END_OF_FRAME: Self = Self(FLAG_END_OF_FRAME);

    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[inline]
    pub const fn contains(self, mask: u8) -> bool {
        (self.0 & mask) == mask
    }

    #[inline]
    pub const fn with(self, mask: u8) -> Self {
        Self(self.0 | mask)
    }

    #[inline]
    pub const fn without(self, mask: u8) -> Self {
        Self(self.0 & !mask)
    }

    #[inline]
    pub const fn is_keyframe(self) -> bool {
        (self.0 & FLAG_KEYFRAME) != 0
    }

    #[inline]
    pub const fn is_codec_config(self) -> bool {
        (self.0 & FLAG_CODEC_CONFIG) != 0
    }

    #[inline]
    pub const fn is_encrypted(self) -> bool {
        (self.0 & FLAG_ENCRYPTED) != 0
    }

    #[inline]
    pub const fn is_fragmented(self) -> bool {
        (self.0 & FLAG_FRAGMENTED) != 0
    }

    #[inline]
    pub const fn is_end_of_frame(self) -> bool {
        (self.0 & FLAG_END_OF_FRAME) != 0
    }
}

impl From<u8> for FrameFlags {
    #[inline]
    fn from(bits: u8) -> Self {
        Self(bits)
    }
}

impl From<FrameFlags> for u8 {
    #[inline]
    fn from(flags: FrameFlags) -> Self {
        flags.0
    }
}

/// Logical ScreenLink v1 channel identifier (`FrameHeader.channel`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Channel {
    Control = 0x00,
    Video = 0x01,
    Audio = 0x02,
    Input = 0x03,
    Clipboard = 0x04,
}

impl Channel {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x00 => Ok(Self::Control),
            0x01 => Ok(Self::Video),
            0x02 => Ok(Self::Audio),
            0x03 => Ok(Self::Input),
            0x04 => Ok(Self::Clipboard),
            other => Err(ProtocolError::UnknownChannel(other)),
        }
    }

    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Maximum plaintext payload bytes allowed over TCP for this channel.
    #[inline]
    pub const fn max_tcp_plaintext(self) -> usize {
        match self {
            Self::Control => MAX_CONTROL_PAYLOAD,
            Self::Video => MAX_VIDEO_FRAME,
            Self::Audio => MAX_AUDIO_PAYLOAD,
            Self::Input => MAX_INPUT_PAYLOAD,
            Self::Clipboard => MAX_CLIPBOARD_PAYLOAD,
        }
    }
}

/// Canonical 24 ScreenLink v1 message types (`FrameHeader.msg_type`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MessageType {
    Hello = 0x01,
    HelloAck = 0x02,
    AuthRequest = 0x03,
    AuthResult = 0x04,
    DisplayConfigReq = 0x05,
    DisplayConfigAck = 0x06,
    Ping = 0x07,
    Pong = 0x08,
    Heartbeat = 0x09,
    Disconnect = 0x0A,
    Error = 0x0F,
    VideoConfig = 0x10,
    VideoFrame = 0x11,
    IdrRequest = 0x20,
    BitrateAdapt = 0x21,
    AudioConfig = 0x30,
    AudioFrame = 0x31,
    InputMouseMove = 0x40,
    InputMouseBtn = 0x41,
    InputMouseScroll = 0x42,
    InputKey = 0x43,
    InputTouch = 0x44,
    InputStylus = 0x45,
    ClipboardSync = 0x50,
}

impl MessageType {
    /// All 24 canonical v1 message types in ascending wire code order.
    pub const ALL: [MessageType; 24] = [
        Self::Hello,
        Self::HelloAck,
        Self::AuthRequest,
        Self::AuthResult,
        Self::DisplayConfigReq,
        Self::DisplayConfigAck,
        Self::Ping,
        Self::Pong,
        Self::Heartbeat,
        Self::Disconnect,
        Self::Error,
        Self::VideoConfig,
        Self::VideoFrame,
        Self::IdrRequest,
        Self::BitrateAdapt,
        Self::AudioConfig,
        Self::AudioFrame,
        Self::InputMouseMove,
        Self::InputMouseBtn,
        Self::InputMouseScroll,
        Self::InputKey,
        Self::InputTouch,
        Self::InputStylus,
        Self::ClipboardSync,
    ];

    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(Self::Hello),
            0x02 => Ok(Self::HelloAck),
            0x03 => Ok(Self::AuthRequest),
            0x04 => Ok(Self::AuthResult),
            0x05 => Ok(Self::DisplayConfigReq),
            0x06 => Ok(Self::DisplayConfigAck),
            0x07 => Ok(Self::Ping),
            0x08 => Ok(Self::Pong),
            0x09 => Ok(Self::Heartbeat),
            0x0A => Ok(Self::Disconnect),
            0x0F => Ok(Self::Error),
            0x10 => Ok(Self::VideoConfig),
            0x11 => Ok(Self::VideoFrame),
            0x20 => Ok(Self::IdrRequest),
            0x21 => Ok(Self::BitrateAdapt),
            0x30 => Ok(Self::AudioConfig),
            0x31 => Ok(Self::AudioFrame),
            0x40 => Ok(Self::InputMouseMove),
            0x41 => Ok(Self::InputMouseBtn),
            0x42 => Ok(Self::InputMouseScroll),
            0x43 => Ok(Self::InputKey),
            0x44 => Ok(Self::InputTouch),
            0x45 => Ok(Self::InputStylus),
            0x50 => Ok(Self::ClipboardSync),
            other => Err(ProtocolError::UnknownMessageType(other)),
        }
    }

    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Canonical channel mandated for this message type.
    #[inline]
    pub const fn channel(self) -> Channel {
        match self {
            Self::Hello
            | Self::HelloAck
            | Self::AuthRequest
            | Self::AuthResult
            | Self::DisplayConfigReq
            | Self::DisplayConfigAck
            | Self::Ping
            | Self::Pong
            | Self::Heartbeat
            | Self::Disconnect
            | Self::Error
            | Self::IdrRequest
            | Self::BitrateAdapt => Channel::Control,
            Self::VideoConfig | Self::VideoFrame => Channel::Video,
            Self::AudioConfig | Self::AudioFrame => Channel::Audio,
            Self::InputMouseMove
            | Self::InputMouseBtn
            | Self::InputMouseScroll
            | Self::InputKey
            | Self::InputTouch
            | Self::InputStylus => Channel::Input,
            Self::ClipboardSync => Channel::Clipboard,
        }
    }

    /// Canonical uppercase specification name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hello => "HELLO",
            Self::HelloAck => "HELLO_ACK",
            Self::AuthRequest => "AUTH_REQUEST",
            Self::AuthResult => "AUTH_RESULT",
            Self::DisplayConfigReq => "DISPLAY_CONFIG_REQ",
            Self::DisplayConfigAck => "DISPLAY_CONFIG_ACK",
            Self::Ping => "PING",
            Self::Pong => "PONG",
            Self::Heartbeat => "HEARTBEAT",
            Self::Disconnect => "DISCONNECT",
            Self::Error => "ERROR",
            Self::VideoConfig => "VIDEO_CONFIG",
            Self::VideoFrame => "VIDEO_FRAME",
            Self::IdrRequest => "IDR_REQUEST",
            Self::BitrateAdapt => "BITRATE_ADAPT",
            Self::AudioConfig => "AUDIO_CONFIG",
            Self::AudioFrame => "AUDIO_FRAME",
            Self::InputMouseMove => "INPUT_MOUSE_MOVE",
            Self::InputMouseBtn => "INPUT_MOUSE_BTN",
            Self::InputMouseScroll => "INPUT_MOUSE_SCROLL",
            Self::InputKey => "INPUT_KEY",
            Self::InputTouch => "INPUT_TOUCH",
            Self::InputStylus => "INPUT_STYLUS",
            Self::ClipboardSync => "CLIPBOARD_SYNC",
        }
    }
}

/// Fixed 24-byte big-endian ScreenLink v1 packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameHeader {
    pub magic: u16,
    pub version: u8,
    pub msg_type: MessageType,
    pub flags: FrameFlags,
    pub channel: Channel,
    /// Reserved 2 bytes; written as `0x0000` by `FrameHeader::new`, preserved verbatim on decode
    /// so `encode()` reproduces exact wire bytes for AEAD AAD verification.
    pub reserved: u16,
    pub seq: u32,
    pub timestamp_us: u64,
    pub payload_len: u32,
}

impl FrameHeader {
    /// Constructs a canonical v1 header with `magic = MAGIC`, `version = PROTOCOL_VERSION`,
    /// `channel = msg_type.channel()`, and `reserved = 0x0000`.
    pub const fn new(
        msg_type: MessageType,
        flags: FrameFlags,
        seq: u32,
        timestamp_us: u64,
        payload_len: u32,
    ) -> Self {
        Self {
            magic: MAGIC,
            version: PROTOCOL_VERSION,
            msg_type,
            flags,
            channel: msg_type.channel(),
            reserved: 0x0000,
            seq,
            timestamp_us,
            payload_len,
        }
    }

    /// Serializes the header into an exact 24-byte big-endian array.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..2].copy_from_slice(&self.magic.to_be_bytes());
        buf[2] = self.version;
        buf[3] = self.msg_type.as_u8();
        buf[4] = self.flags.bits();
        buf[5] = self.channel.as_u8();
        buf[6..8].copy_from_slice(&self.reserved.to_be_bytes());
        buf[8..12].copy_from_slice(&self.seq.to_be_bytes());
        buf[12..20].copy_from_slice(&self.timestamp_us.to_be_bytes());
        buf[20..24].copy_from_slice(&self.payload_len.to_be_bytes());
        buf
    }

    /// Appends the 24-byte big-endian header to `dst`.
    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        dst.extend_from_slice(&self.encode());
    }

    /// Decodes a 24-byte big-endian header from the start of `bytes`.
    ///
    /// Validates `magic`, `version`, `msg_type`, `channel`, and `msg_type.channel() == channel`.
    /// Preserves `reserved` and upper reserved bits of `flags` verbatim for forward compatibility
    /// and exact AEAD AAD reproduction.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_LEN {
            return Err(ProtocolError::Truncated {
                needed: HEADER_LEN,
                actual: bytes.len(),
            });
        }

        let magic = u16::from_be_bytes([bytes[0], bytes[1]]);
        if magic != MAGIC {
            return Err(ProtocolError::InvalidMagic(magic));
        }

        let version = bytes[2];
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }

        let msg_type = MessageType::from_u8(bytes[3])?;
        let flags = FrameFlags::from_bits(bytes[4]);
        let channel = Channel::from_u8(bytes[5])?;

        let expected_channel = msg_type.channel();
        if channel != expected_channel {
            return Err(ProtocolError::ChannelMismatch {
                msg_type,
                expected: expected_channel,
                actual: channel,
            });
        }

        let reserved = u16::from_be_bytes([bytes[6], bytes[7]]);
        let seq = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let timestamp_us = u64::from_be_bytes([
            bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18], bytes[19],
        ]);
        let payload_len = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);

        Ok(Self {
            magic,
            version,
            msg_type,
            flags,
            channel,
            reserved,
            seq,
            timestamp_us,
            payload_len,
        })
    }

    /// Validates `self.payload_len` against channel, encryption, and transport hard caps
    /// BEFORE any payload allocation occurs.
    pub fn validate_payload_len(&self, transport: TransportKind) -> Result<()> {
        let actual = usize::try_from(self.payload_len).map_err(|_| ProtocolError::LengthOverflow)?;
        let encrypted = self.flags.is_encrypted();

        if encrypted && actual < AEAD_TAG_LEN {
            return Err(ProtocolError::InvalidCiphertextLength { actual });
        }

        match transport {
            TransportKind::Tcp => {
                let max_plain = self.channel.max_tcp_plaintext();
                let max_wire = if encrypted {
                    max_plain + AEAD_TAG_LEN
                } else {
                    max_plain
                };
                if actual > max_wire {
                    return Err(ProtocolError::PayloadTooLarge {
                        channel: self.channel,
                        transport,
                        actual,
                        max: max_wire,
                    });
                }
            }
            TransportKind::Udp => {
                if actual > MAX_UDP_WIRE_PAYLOAD_LEN {
                    return Err(ProtocolError::PayloadTooLarge {
                        channel: self.channel,
                        transport,
                        actual,
                        max: MAX_UDP_WIRE_PAYLOAD_LEN,
                    });
                }
            }
        }

        Ok(())
    }
}
