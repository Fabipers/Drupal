use crate::error::{ProtocolError, Result};
use crate::header::{
    FrameFlags, FrameHeader, MessageType, TransportKind, CLIPBOARD_HEADER_LEN, HEADER_LEN,
    MAX_CLIPBOARD, MAX_ERROR_MSG_LEN, MAX_SHORT_STRING_LEN, MAX_TOUCH_POINTERS,
    VIDEO_FRAME_SUBHEADER_LEN,
};
use serde::{Deserialize, Serialize};

/// Capability bitmask constants (`HELLO` and `HELLO_ACK`).
pub const CAP_H264: u32 = 0x0000_0001;
pub const CAP_HEVC: u32 = 0x0000_0002;
pub const CAP_OPUS: u32 = 0x0000_0004;
pub const CAP_PCM16: u32 = 0x0000_0008;
pub const CAP_STYLUS: u32 = 0x0000_0010;
pub const CAP_MULTITOUCH: u32 = 0x0000_0020;
pub const CAP_UDP_MEDIA: u32 = 0x0000_0040;
pub const CAP_AEAD_CHACHA20: u32 = 0x0000_0080;
pub const CAP_CLIPBOARD: u32 = 0x0000_0100;
pub const CAP_ADAPTIVE_PLAYBACK: u32 = 0x0000_0200;

/// USB HID Usage Page 0x07 Boot Keyboard modifier bitmask constants (`INPUT_KEY.modifiers`).
pub const MOD_LEFT_CTRL: u8 = 0x01;
pub const MOD_LEFT_SHIFT: u8 = 0x02;
pub const MOD_LEFT_ALT: u8 = 0x04;
pub const MOD_LEFT_META: u8 = 0x08;
pub const MOD_RIGHT_CTRL: u8 = 0x10;
pub const MOD_RIGHT_SHIFT: u8 = 0x20;
pub const MOD_RIGHT_ALT: u8 = 0x40;
pub const MOD_RIGHT_META: u8 = 0x80;

/// Stylus tool flag bitmask constants (`INPUT_STYLUS.tool_flags`).
pub const STYLUS_TOOL_ERASER: u8 = 0x01;
pub const STYLUS_TOOL_BARREL1: u8 = 0x02;
pub const STYLUS_TOOL_BARREL2: u8 = 0x04;
pub const STYLUS_TOOL_INVERTED: u8 = 0x08;

/// Host operating system identifier (`HELLO_ACK.os_type`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OsType {
    MacOs = 1,
    Windows = 2,
    Linux = 3,
}

impl OsType {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::MacOs),
            2 => Ok(Self::Windows),
            3 => Ok(Self::Linux),
            _ => Err(ProtocolError::InvalidField {
                field: "os_type",
                reason: "expected 1 (MacOs), 2 (Windows), or 3 (Linux)",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Authentication method (`AUTH_REQUEST.auth_method`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthMethod {
    PinHmac = 0,
    TokenHmac = 1,
}

impl AuthMethod {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::PinHmac),
            1 => Ok(Self::TokenHmac),
            _ => Err(ProtocolError::InvalidField {
                field: "auth_method",
                reason: "expected 0 (PinHmac) or 1 (TokenHmac)",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Authentication result status (`AUTH_RESULT.status`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthStatus {
    Ok = 0,
    InvalidPin = 1,
    RateLimited = 2,
    InvalidToken = 3,
    TokenRevoked = 4,
}

impl AuthStatus {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Ok),
            1 => Ok(Self::InvalidPin),
            2 => Ok(Self::RateLimited),
            3 => Ok(Self::InvalidToken),
            4 => Ok(Self::TokenRevoked),
            _ => Err(ProtocolError::InvalidField {
                field: "auth_status",
                reason: "expected 0..=4",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Video codec identifier (`DISPLAY_CONFIG_REQ`, `DISPLAY_CONFIG_ACK`, `annexb`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VideoCodec {
    H264 = 1,
    Hevc = 2,
}

impl VideoCodec {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::H264),
            2 => Ok(Self::Hevc),
            _ => Err(ProtocolError::InvalidField {
                field: "video_codec",
                reason: "expected 1 (H264) or 2 (Hevc)",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Virtual display topology mode.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DisplayMode {
    Extend = 0,
    Mirror = 1,
}

impl DisplayMode {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Extend),
            1 => Ok(Self::Mirror),
            _ => Err(ProtocolError::InvalidField {
                field: "display_mode",
                reason: "expected 0 (Extend) or 1 (Mirror)",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Display rotation in 90-degree clockwise steps.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Rotation {
    Deg0 = 0,
    Deg90 = 1,
    Deg180 = 2,
    Deg270 = 3,
}

impl Rotation {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Deg0),
            1 => Ok(Self::Deg90),
            2 => Ok(Self::Deg180),
            3 => Ok(Self::Deg270),
            _ => Err(ProtocolError::InvalidField {
                field: "rotation",
                reason: "expected 0..=3",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Audio codec identifier (`DISPLAY_CONFIG_REQ` allows `Off`; `AUDIO_CONFIG` requires `Opus` or `Pcm16Le`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AudioCodec {
    Off = 0,
    Opus = 1,
    Pcm16Le = 2,
}

impl AudioCodec {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Off),
            1 => Ok(Self::Opus),
            2 => Ok(Self::Pcm16Le),
            _ => Err(ProtocolError::InvalidField {
                field: "audio_codec",
                reason: "expected 0 (Off), 1 (Opus), or 2 (Pcm16Le)",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Media transport selection (`DISPLAY_CONFIG_REQ.transport_mode`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportMode {
    TcpMedia = 0,
    UdpMedia = 1,
}

impl TransportMode {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::TcpMedia),
            1 => Ok(Self::UdpMedia),
            _ => Err(ProtocolError::InvalidField {
                field: "transport_mode",
                reason: "expected 0 (TcpMedia) or 1 (UdpMedia)",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Display configuration negotiation status (`DISPLAY_CONFIG_ACK.status`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DisplayConfigStatus {
    Ok = 0,
    FallbackMirror = 1,
    Error = 2,
}

impl DisplayConfigStatus {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Ok),
            1 => Ok(Self::FallbackMirror),
            2 => Ok(Self::Error),
            _ => Err(ProtocolError::InvalidField {
                field: "display_config_status",
                reason: "expected 0 (Ok), 1 (FallbackMirror), or 2 (Error)",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Disconnect reason code (`DISCONNECT.reason_code`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DisconnectReason {
    User = 0,
    Sleep = 1,
    Error = 2,
    AuthFail = 3,
    HostShutdown = 4,
    TokenRevoked = 5,
    Replaced = 6,
}

impl DisconnectReason {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::User),
            1 => Ok(Self::Sleep),
            2 => Ok(Self::Error),
            3 => Ok(Self::AuthFail),
            4 => Ok(Self::HostShutdown),
            5 => Ok(Self::TokenRevoked),
            6 => Ok(Self::Replaced),
            _ => Err(ProtocolError::InvalidField {
                field: "disconnect_reason",
                reason: "expected 0..=6",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Canonical `ERROR (0x0F)` error codes (`0x0001..=0x000E`), plus `Unknown(u16)` for forward compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorCode {
    ProtocolError,
    UnsupportedVersion,
    Unauthenticated,
    AuthFailed,
    RateLimited,
    TokenRevoked,
    PermissionDenied,
    DisplayUnavailable,
    EncoderError,
    DecoderError,
    AudioUnavailable,
    PayloadTooLarge,
    SessionBusy,
    InternalError,
    Unknown(u16),
}

impl ErrorCode {
    pub const fn from_u16(code: u16) -> Self {
        match code {
            0x0001 => Self::ProtocolError,
            0x0002 => Self::UnsupportedVersion,
            0x0003 => Self::Unauthenticated,
            0x0004 => Self::AuthFailed,
            0x0005 => Self::RateLimited,
            0x0006 => Self::TokenRevoked,
            0x0007 => Self::PermissionDenied,
            0x0008 => Self::DisplayUnavailable,
            0x0009 => Self::EncoderError,
            0x000A => Self::DecoderError,
            0x000B => Self::AudioUnavailable,
            0x000C => Self::PayloadTooLarge,
            0x000D => Self::SessionBusy,
            0x000E => Self::InternalError,
            other => Self::Unknown(other),
        }
    }

    pub const fn as_u16(self) -> u16 {
        match self {
            Self::ProtocolError => 0x0001,
            Self::UnsupportedVersion => 0x0002,
            Self::Unauthenticated => 0x0003,
            Self::AuthFailed => 0x0004,
            Self::RateLimited => 0x0005,
            Self::TokenRevoked => 0x0006,
            Self::PermissionDenied => 0x0007,
            Self::DisplayUnavailable => 0x0008,
            Self::EncoderError => 0x0009,
            Self::DecoderError => 0x000A,
            Self::AudioUnavailable => 0x000B,
            Self::PayloadTooLarge => 0x000C,
            Self::SessionBusy => 0x000D,
            Self::InternalError => 0x000E,
            Self::Unknown(code) => code,
        }
    }
}

/// Keyframe request reason (`IDR_REQUEST.reason`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IdrReason {
    Start = 0,
    PacketLoss = 1,
    DecoderReset = 2,
    Resize = 3,
    Unfreeze = 4,
}

impl IdrReason {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Start),
            1 => Ok(Self::PacketLoss),
            2 => Ok(Self::DecoderReset),
            3 => Ok(Self::Resize),
            4 => Ok(Self::Unfreeze),
            _ => Err(ProtocolError::InvalidField {
                field: "idr_reason",
                reason: "expected 0..=4",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Mouse button code (`INPUT_MOUSE_BTN.button`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MouseButton {
    Left = 1,
    Right = 2,
    Middle = 3,
    Back = 4,
    Forward = 5,
}

impl MouseButton {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Left),
            2 => Ok(Self::Right),
            3 => Ok(Self::Middle),
            4 => Ok(Self::Back),
            5 => Ok(Self::Forward),
            _ => Err(ProtocolError::InvalidField {
                field: "mouse_button",
                reason: "expected 1..=5",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Up/down button or key transition state (`INPUT_MOUSE_BTN`, `INPUT_KEY`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ButtonState {
    Up = 0,
    Down = 1,
}

impl ButtonState {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Up),
            1 => Ok(Self::Down),
            _ => Err(ProtocolError::InvalidField {
                field: "state",
                reason: "expected 0 (Up) or 1 (Down)",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Touch contact action (`INPUT_TOUCH` per-pointer `action`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TouchAction {
    Down = 0,
    Move = 1,
    Up = 2,
    Cancel = 3,
}

impl TouchAction {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Down),
            1 => Ok(Self::Move),
            2 => Ok(Self::Up),
            3 => Ok(Self::Cancel),
            _ => Err(ProtocolError::InvalidField {
                field: "touch_action",
                reason: "expected 0..=3",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Stylus event action (`INPUT_STYLUS.action`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StylusAction {
    Hover = 0,
    Down = 1,
    Move = 2,
    Up = 3,
    Exit = 4,
    Cancel = 5,
}

impl StylusAction {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Hover),
            1 => Ok(Self::Down),
            2 => Ok(Self::Move),
            3 => Ok(Self::Up),
            4 => Ok(Self::Exit),
            5 => Ok(Self::Cancel),
            _ => Err(ProtocolError::InvalidField {
                field: "stylus_action",
                reason: "expected 0..=5",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Clipboard MIME type code (`CLIPBOARD_SYNC.mime_type`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ClipboardMimeType {
    TextPlainUtf8 = 1,
}

impl ClipboardMimeType {
    pub const fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::TextPlainUtf8),
            _ => Err(ProtocolError::InvalidField {
                field: "mime_type",
                reason: "expected 1 (TextPlainUtf8)",
            }),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

// ---------------------------------------------------------------------------
// Message Payload Structs (All 24 ScreenLink v1 Message Types)
// ---------------------------------------------------------------------------

/// `0x01` `HELLO` (Client -> Host)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloPayload {
    pub client_proto_ver: u16,
    pub caps_flags: u32,
    pub max_w: u16,
    pub max_h: u16,
    pub max_fps: u16,
    pub dpi: u16,
    pub device_name: String,
}

/// `0x02` `HELLO_ACK` (Host -> Client)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloAckPayload {
    pub host_proto_ver: u16,
    pub caps_flags: u32,
    pub os_type: OsType,
    pub auth_required: bool,
    pub udp_media_port: u16,
    pub session_nonce: [u8; 32],
    pub host_name: String,
}

/// `0x03` `AUTH_REQUEST` (Client -> Host) — fixed 65 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthRequestPayload {
    pub auth_method: AuthMethod,
    pub client_nonce: [u8; 32],
    pub hmac_sha256: [u8; 32],
}

/// `0x04` `AUTH_RESULT` (Host -> Client) — fixed 33 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthResultPayload {
    pub status: AuthStatus,
    pub session_token: [u8; 32],
}

/// `0x05` `DISPLAY_CONFIG_REQ` (Client -> Host) — fixed 19 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayConfigReqPayload {
    pub width: u16,
    pub height: u16,
    pub fps: u16,
    pub dpi: u16,
    pub codec: VideoCodec,
    pub bitrate_kbps: u32,
    pub display_mode: DisplayMode,
    pub rotation: Rotation,
    pub audio_codec: AudioCodec,
    pub transport_mode: TransportMode,
    pub client_udp_port: u16,
}

impl DisplayConfigReqPayload {
    /// Validates application-level display preset bounds per `DISP-02`:
    /// even width in `640..=3840`, even height in `480..=2400`, `fps in 1..=240`,
    /// `dpi > 0`, and `bitrate_kbps > 0`.
    pub fn validate_preset_bounds(&self) -> Result<()> {
        if !(640..=3840).contains(&self.width) || self.width % 2 != 0 {
            return Err(ProtocolError::InvalidField {
                field: "width",
                reason: "must be even and in 640..=3840",
            });
        }
        if !(480..=2400).contains(&self.height) || self.height % 2 != 0 {
            return Err(ProtocolError::InvalidField {
                field: "height",
                reason: "must be even and in 480..=2400",
            });
        }
        if !(1..=240).contains(&self.fps) {
            return Err(ProtocolError::InvalidField {
                field: "fps",
                reason: "must be in 1..=240",
            });
        }
        if self.dpi == 0 {
            return Err(ProtocolError::InvalidField {
                field: "dpi",
                reason: "must be > 0",
            });
        }
        if self.bitrate_kbps == 0 {
            return Err(ProtocolError::InvalidField {
                field: "bitrate_kbps",
                reason: "must be > 0",
            });
        }
        Ok(())
    }
}

/// `0x06` `DISPLAY_CONFIG_ACK` (Host -> Client)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayConfigAckPayload {
    pub status: DisplayConfigStatus,
    pub actual_w: u16,
    pub actual_h: u16,
    pub actual_fps: u16,
    pub actual_codec: VideoCodec,
    pub actual_bitrate_kbps: u32,
    pub actual_display_mode: DisplayMode,
    pub encoder_name: String,
}

/// `0x07` `PING` (Bidirectional) — fixed 12 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingPayload {
    pub ping_id: u32,
    pub t1_sender_us: u64,
}

/// `0x08` `PONG` (Bidirectional) — fixed 28 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PongPayload {
    pub ping_id: u32,
    pub t1_sender_us: u64,
    pub t2_recv_us: u64,
    pub t3_send_us: u64,
}

/// `0x09` `HEARTBEAT` (Bidirectional) — fixed 8 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatPayload {
    pub uptime_ms: u64,
}

/// `0x0A` `DISCONNECT` (Bidirectional) — fixed 1 byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisconnectPayload {
    pub reason: DisconnectReason,
}

/// `0x0F` `ERROR` (Bidirectional)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorPayload {
    pub error_code: ErrorCode,
    pub msg: String,
}

/// `0x10` `VIDEO_CONFIG` (Host -> Client) — non-empty Annex-B SPS/PPS(/VPS).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoConfigPayload {
    pub config_annex_b: Vec<u8>,
}

/// `0x11` `VIDEO_FRAME` (Host -> Client) — 20B sub-header + non-empty NALU slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoFramePayload {
    pub frame_id: u32,
    pub frag_idx: u16,
    pub frag_count: u16,
    pub capture_pts_us: u64,
    pub encode_us: u32,
    pub nalu_bytes: Vec<u8>,
}

/// `0x20` `IDR_REQUEST` (Client -> Host) — fixed 5 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdrRequestPayload {
    pub last_good_frame_id: u32,
    pub reason: IdrReason,
}

/// `0x21` `BITRATE_ADAPT` (Client -> Host) — fixed 14 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitrateAdaptPayload {
    pub target_bitrate_kbps: u32,
    pub packet_loss_permille: u16,
    pub decode_avg_us: u32,
    pub rtt_us: u32,
}

/// `0x30` `AUDIO_CONFIG` (Host -> Client) — fixed 8 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioConfigPayload {
    pub codec: AudioCodec,
    pub sample_rate: u32,
    pub channels: u8,
    pub frame_samples: u16,
}

/// `0x31` `AUDIO_FRAME` (Host -> Client) — 10B prefix + non-empty audio data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioFramePayload {
    pub audio_pts_us: u64,
    pub sample_count: u16,
    pub data: Vec<u8>,
}

/// `0x40` `INPUT_MOUSE_MOVE` (Client -> Host) — fixed 5 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InputMouseMovePayload {
    Absolute { x_norm: u16, y_norm: u16 },
    Relative { dx: i16, dy: i16 },
}

/// `0x41` `INPUT_MOUSE_BTN` (Client -> Host) — fixed 6 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputMouseBtnPayload {
    pub button: MouseButton,
    pub state: ButtonState,
    pub x_norm: u16,
    pub y_norm: u16,
}

/// `0x42` `INPUT_MOUSE_SCROLL` (Client -> Host) — fixed 8 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputMouseScrollPayload {
    pub dx_px: i16,
    pub dy_px: i16,
    pub x_norm: u16,
    pub y_norm: u16,
}

/// `0x43` `INPUT_KEY` (Client -> Host) — 5B prefix + optional UTF-8 (0..=255 B).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputKeyPayload {
    pub usb_hid_usage: u16,
    pub state: ButtonState,
    pub modifiers: u8,
    pub utf8: String,
}

/// Single pointer contact inside `INPUT_TOUCH` (9 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TouchPointer {
    pub pointer_id: u16,
    pub action: TouchAction,
    pub x_norm: u16,
    pub y_norm: u16,
    pub pressure: u16,
}

/// `0x44` `INPUT_TOUCH` (Client -> Host) — `1 + pointer_count * 9` bytes (`pointer_count in 1..=32`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputTouchPayload {
    pub pointers: Vec<TouchPointer>,
}

/// `0x45` `INPUT_STYLUS` (Client -> Host) — fixed 12 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputStylusPayload {
    pub action: StylusAction,
    pub tool_flags: u8,
    pub x_norm: u16,
    pub y_norm: u16,
    pub pressure: u16,
    pub tilt_x_deg: i8,
    pub tilt_y_deg: i8,
    pub orientation: u16,
}

/// `0x50` `CLIPBOARD_SYNC` (Bidirectional) — `9 + text.len()` bytes (max `1 MiB` UTF-8 text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardSyncPayload {
    pub mime_type: ClipboardMimeType,
    pub seq: u32,
    pub text: String,
}

/// Tagged union of all 24 typed ScreenLink v1 payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Payload {
    Hello(HelloPayload),
    HelloAck(HelloAckPayload),
    AuthRequest(AuthRequestPayload),
    AuthResult(AuthResultPayload),
    DisplayConfigReq(DisplayConfigReqPayload),
    DisplayConfigAck(DisplayConfigAckPayload),
    Ping(PingPayload),
    Pong(PongPayload),
    Heartbeat(HeartbeatPayload),
    Disconnect(DisconnectPayload),
    Error(ErrorPayload),
    VideoConfig(VideoConfigPayload),
    VideoFrame(VideoFramePayload),
    IdrRequest(IdrRequestPayload),
    BitrateAdapt(BitrateAdaptPayload),
    AudioConfig(AudioConfigPayload),
    AudioFrame(AudioFramePayload),
    InputMouseMove(InputMouseMovePayload),
    InputMouseBtn(InputMouseBtnPayload),
    InputMouseScroll(InputMouseScrollPayload),
    InputKey(InputKeyPayload),
    InputTouch(InputTouchPayload),
    InputStylus(InputStylusPayload),
    ClipboardSync(ClipboardSyncPayload),
}

// ---------------------------------------------------------------------------
// Internal Safe Cursor Reader Helpers
// ---------------------------------------------------------------------------

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(ProtocolError::LengthOverflow)?;
        if end > self.buf.len() {
            return Err(ProtocolError::Truncated {
                needed: end,
                actual: self.buf.len(),
            });
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_i8(&mut self) -> Result<i8> {
        Ok(self.read_u8()? as i8)
    }

    fn read_u16(&mut self) -> Result<u16> {
        let b = self.read_exact(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_i16(&mut self) -> Result<i16> {
        let b = self.read_exact(2)?;
        Ok(i16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let b = self.read_exact(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let b = self.read_exact(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_array_32(&mut self) -> Result<[u8; 32]> {
        let b = self.read_exact(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn read_utf8(&mut self, len: usize, field: &'static str) -> Result<String> {
        let b = self.read_exact(len)?;
        let s = std::str::from_utf8(b).map_err(|_| ProtocolError::InvalidUtf8 { field })?;
        Ok(s.to_owned())
    }

    fn read_rest(&mut self) -> &'a [u8] {
        let slice = &self.buf[self.pos..];
        self.pos = self.buf.len();
        slice
    }

    fn ensure_eof(&self) -> Result<()> {
        if self.pos != self.buf.len() {
            return Err(ProtocolError::TrailingBytes {
                expected: self.pos,
                actual: self.buf.len(),
            });
        }
        Ok(())
    }
}

impl Payload {
    /// Returns the canonical `MessageType` corresponding to this payload variant.
    pub const fn msg_type(&self) -> MessageType {
        match self {
            Self::Hello(_) => MessageType::Hello,
            Self::HelloAck(_) => MessageType::HelloAck,
            Self::AuthRequest(_) => MessageType::AuthRequest,
            Self::AuthResult(_) => MessageType::AuthResult,
            Self::DisplayConfigReq(_) => MessageType::DisplayConfigReq,
            Self::DisplayConfigAck(_) => MessageType::DisplayConfigAck,
            Self::Ping(_) => MessageType::Ping,
            Self::Pong(_) => MessageType::Pong,
            Self::Heartbeat(_) => MessageType::Heartbeat,
            Self::Disconnect(_) => MessageType::Disconnect,
            Self::Error(_) => MessageType::Error,
            Self::VideoConfig(_) => MessageType::VideoConfig,
            Self::VideoFrame(_) => MessageType::VideoFrame,
            Self::IdrRequest(_) => MessageType::IdrRequest,
            Self::BitrateAdapt(_) => MessageType::BitrateAdapt,
            Self::AudioConfig(_) => MessageType::AudioConfig,
            Self::AudioFrame(_) => MessageType::AudioFrame,
            Self::InputMouseMove(_) => MessageType::InputMouseMove,
            Self::InputMouseBtn(_) => MessageType::InputMouseBtn,
            Self::InputMouseScroll(_) => MessageType::InputMouseScroll,
            Self::InputKey(_) => MessageType::InputKey,
            Self::InputTouch(_) => MessageType::InputTouch,
            Self::InputStylus(_) => MessageType::InputStylus,
            Self::ClipboardSync(_) => MessageType::ClipboardSync,
        }
    }

    /// Returns the exact encoded wire byte length of this payload.
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Hello(p) => 16 + p.device_name.len(),
            Self::HelloAck(p) => 44 + p.host_name.len(),
            Self::AuthRequest(_) => 65,
            Self::AuthResult(_) => 33,
            Self::DisplayConfigReq(_) => 19,
            Self::DisplayConfigAck(p) => 15 + p.encoder_name.len(),
            Self::Ping(_) => 12,
            Self::Pong(_) => 28,
            Self::Heartbeat(_) => 8,
            Self::Disconnect(_) => 1,
            Self::Error(p) => 4 + p.msg.len(),
            Self::VideoConfig(p) => p.config_annex_b.len(),
            Self::VideoFrame(p) => VIDEO_FRAME_SUBHEADER_LEN + p.nalu_bytes.len(),
            Self::IdrRequest(_) => 5,
            Self::BitrateAdapt(_) => 14,
            Self::AudioConfig(_) => 8,
            Self::AudioFrame(p) => 10 + p.data.len(),
            Self::InputMouseMove(_) => 5,
            Self::InputMouseBtn(_) => 6,
            Self::InputMouseScroll(_) => 8,
            Self::InputKey(p) => 5 + p.utf8.len(),
            Self::InputTouch(p) => 1 + p.pointers.len() * 9,
            Self::InputStylus(_) => 12,
            Self::ClipboardSync(p) => CLIPBOARD_HEADER_LEN + p.text.len(),
        }
    }

    /// Validates all field invariants and appends the big-endian wire payload to `dst`.
    pub fn encode_into(&self, dst: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Hello(p) => {
                if p.client_proto_ver == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "client_proto_ver",
                        reason: "must be >= 1",
                    });
                }
                if p.max_w == 0 || p.max_h == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "max_w/max_h",
                        reason: "must be > 0",
                    });
                }
                if !(1..=240).contains(&p.max_fps) {
                    return Err(ProtocolError::InvalidField {
                        field: "max_fps",
                        reason: "must be in 1..=240",
                    });
                }
                if p.dpi == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "dpi",
                        reason: "must be > 0",
                    });
                }
                if p.device_name.len() > MAX_SHORT_STRING_LEN {
                    return Err(ProtocolError::InvalidField {
                        field: "device_name",
                        reason: "exceeds 256 bytes",
                    });
                }
                dst.extend_from_slice(&p.client_proto_ver.to_be_bytes());
                dst.extend_from_slice(&p.caps_flags.to_be_bytes());
                dst.extend_from_slice(&p.max_w.to_be_bytes());
                dst.extend_from_slice(&p.max_h.to_be_bytes());
                dst.extend_from_slice(&p.max_fps.to_be_bytes());
                dst.extend_from_slice(&p.dpi.to_be_bytes());
                dst.extend_from_slice(&(p.device_name.len() as u16).to_be_bytes());
                dst.extend_from_slice(p.device_name.as_bytes());
            }
            Self::HelloAck(p) => {
                if p.host_proto_ver == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "host_proto_ver",
                        reason: "must be >= 1",
                    });
                }
                if p.host_name.len() > MAX_SHORT_STRING_LEN {
                    return Err(ProtocolError::InvalidField {
                        field: "host_name",
                        reason: "exceeds 256 bytes",
                    });
                }
                dst.extend_from_slice(&p.host_proto_ver.to_be_bytes());
                dst.extend_from_slice(&p.caps_flags.to_be_bytes());
                dst.push(p.os_type.as_u8());
                dst.push(u8::from(p.auth_required));
                dst.extend_from_slice(&p.udp_media_port.to_be_bytes());
                dst.extend_from_slice(&p.session_nonce);
                dst.extend_from_slice(&(p.host_name.len() as u16).to_be_bytes());
                dst.extend_from_slice(p.host_name.as_bytes());
            }
            Self::AuthRequest(p) => {
                dst.push(p.auth_method.as_u8());
                dst.extend_from_slice(&p.client_nonce);
                dst.extend_from_slice(&p.hmac_sha256);
            }
            Self::AuthResult(p) => {
                dst.push(p.status.as_u8());
                dst.extend_from_slice(&p.session_token);
            }
            Self::DisplayConfigReq(p) => {
                if p.width == 0 || p.height == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "width/height",
                        reason: "must be > 0",
                    });
                }
                if !(1..=240).contains(&p.fps) {
                    return Err(ProtocolError::InvalidField {
                        field: "fps",
                        reason: "must be in 1..=240",
                    });
                }
                if p.dpi == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "dpi",
                        reason: "must be > 0",
                    });
                }
                if p.bitrate_kbps == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "bitrate_kbps",
                        reason: "must be > 0",
                    });
                }
                dst.extend_from_slice(&p.width.to_be_bytes());
                dst.extend_from_slice(&p.height.to_be_bytes());
                dst.extend_from_slice(&p.fps.to_be_bytes());
                dst.extend_from_slice(&p.dpi.to_be_bytes());
                dst.push(p.codec.as_u8());
                dst.extend_from_slice(&p.bitrate_kbps.to_be_bytes());
                dst.push(p.display_mode.as_u8());
                dst.push(p.rotation.as_u8());
                dst.push(p.audio_codec.as_u8());
                dst.push(p.transport_mode.as_u8());
                dst.extend_from_slice(&p.client_udp_port.to_be_bytes());
            }
            Self::DisplayConfigAck(p) => {
                if p.status != DisplayConfigStatus::Error && (p.actual_w == 0 || p.actual_h == 0) {
                    return Err(ProtocolError::InvalidField {
                        field: "actual_w/actual_h",
                        reason: "must be > 0 when status != Error",
                    });
                }
                if p.encoder_name.len() > MAX_SHORT_STRING_LEN {
                    return Err(ProtocolError::InvalidField {
                        field: "encoder_name",
                        reason: "exceeds 256 bytes",
                    });
                }
                dst.push(p.status.as_u8());
                dst.extend_from_slice(&p.actual_w.to_be_bytes());
                dst.extend_from_slice(&p.actual_h.to_be_bytes());
                dst.extend_from_slice(&p.actual_fps.to_be_bytes());
                dst.push(p.actual_codec.as_u8());
                dst.extend_from_slice(&p.actual_bitrate_kbps.to_be_bytes());
                dst.push(p.actual_display_mode.as_u8());
                dst.extend_from_slice(&(p.encoder_name.len() as u16).to_be_bytes());
                dst.extend_from_slice(p.encoder_name.as_bytes());
            }
            Self::Ping(p) => {
                dst.extend_from_slice(&p.ping_id.to_be_bytes());
                dst.extend_from_slice(&p.t1_sender_us.to_be_bytes());
            }
            Self::Pong(p) => {
                dst.extend_from_slice(&p.ping_id.to_be_bytes());
                dst.extend_from_slice(&p.t1_sender_us.to_be_bytes());
                dst.extend_from_slice(&p.t2_recv_us.to_be_bytes());
                dst.extend_from_slice(&p.t3_send_us.to_be_bytes());
            }
            Self::Heartbeat(p) => {
                dst.extend_from_slice(&p.uptime_ms.to_be_bytes());
            }
            Self::Disconnect(p) => {
                dst.push(p.reason.as_u8());
            }
            Self::Error(p) => {
                if p.msg.len() > MAX_ERROR_MSG_LEN {
                    return Err(ProtocolError::InvalidField {
                        field: "msg",
                        reason: "exceeds 1024 bytes",
                    });
                }
                dst.extend_from_slice(&p.error_code.as_u16().to_be_bytes());
                dst.extend_from_slice(&(p.msg.len() as u16).to_be_bytes());
                dst.extend_from_slice(p.msg.as_bytes());
            }
            Self::VideoConfig(p) => {
                if p.config_annex_b.is_empty() {
                    return Err(ProtocolError::InvalidField {
                        field: "config_annex_b",
                        reason: "must be non-empty",
                    });
                }
                dst.extend_from_slice(&p.config_annex_b);
            }
            Self::VideoFrame(p) => {
                if p.frag_count == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "frag_count",
                        reason: "must be >= 1",
                    });
                }
                if p.frag_idx >= p.frag_count {
                    return Err(ProtocolError::InvalidField {
                        field: "frag_idx",
                        reason: "must be < frag_count",
                    });
                }
                if p.nalu_bytes.is_empty() {
                    return Err(ProtocolError::InvalidField {
                        field: "nalu_bytes",
                        reason: "must be non-empty",
                    });
                }
                dst.extend_from_slice(&p.frame_id.to_be_bytes());
                dst.extend_from_slice(&p.frag_idx.to_be_bytes());
                dst.extend_from_slice(&p.frag_count.to_be_bytes());
                dst.extend_from_slice(&p.capture_pts_us.to_be_bytes());
                dst.extend_from_slice(&p.encode_us.to_be_bytes());
                dst.extend_from_slice(&p.nalu_bytes);
            }
            Self::IdrRequest(p) => {
                dst.extend_from_slice(&p.last_good_frame_id.to_be_bytes());
                dst.push(p.reason.as_u8());
            }
            Self::BitrateAdapt(p) => {
                if p.packet_loss_permille > 1000 {
                    return Err(ProtocolError::InvalidField {
                        field: "packet_loss_permille",
                        reason: "must be in 0..=1000",
                    });
                }
                dst.extend_from_slice(&p.target_bitrate_kbps.to_be_bytes());
                dst.extend_from_slice(&p.packet_loss_permille.to_be_bytes());
                dst.extend_from_slice(&p.decode_avg_us.to_be_bytes());
                dst.extend_from_slice(&p.rtt_us.to_be_bytes());
            }
            Self::AudioConfig(p) => {
                if p.codec == AudioCodec::Off {
                    return Err(ProtocolError::InvalidField {
                        field: "audio_codec",
                        reason: "AUDIO_CONFIG requires Opus (1) or Pcm16Le (2)",
                    });
                }
                if !(8_000..=192_000).contains(&p.sample_rate) {
                    return Err(ProtocolError::InvalidField {
                        field: "sample_rate",
                        reason: "must be in 8000..=192000",
                    });
                }
                if p.channels != 1 && p.channels != 2 {
                    return Err(ProtocolError::InvalidField {
                        field: "channels",
                        reason: "must be 1 (mono) or 2 (stereo)",
                    });
                }
                if p.frame_samples == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "frame_samples",
                        reason: "must be > 0",
                    });
                }
                dst.push(p.codec.as_u8());
                dst.extend_from_slice(&p.sample_rate.to_be_bytes());
                dst.push(p.channels);
                dst.extend_from_slice(&p.frame_samples.to_be_bytes());
            }
            Self::AudioFrame(p) => {
                if p.sample_count == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "sample_count",
                        reason: "must be > 0",
                    });
                }
                if p.data.is_empty() {
                    return Err(ProtocolError::InvalidField {
                        field: "data",
                        reason: "must be non-empty",
                    });
                }
                dst.extend_from_slice(&p.audio_pts_us.to_be_bytes());
                dst.extend_from_slice(&p.sample_count.to_be_bytes());
                dst.extend_from_slice(&p.data);
            }
            Self::InputMouseMove(p) => match *p {
                InputMouseMovePayload::Absolute { x_norm, y_norm } => {
                    dst.push(0);
                    dst.extend_from_slice(&x_norm.to_be_bytes());
                    dst.extend_from_slice(&y_norm.to_be_bytes());
                }
                InputMouseMovePayload::Relative { dx, dy } => {
                    dst.push(1);
                    dst.extend_from_slice(&dx.to_be_bytes());
                    dst.extend_from_slice(&dy.to_be_bytes());
                }
            },
            Self::InputMouseBtn(p) => {
                dst.push(p.button.as_u8());
                dst.push(p.state.as_u8());
                dst.extend_from_slice(&p.x_norm.to_be_bytes());
                dst.extend_from_slice(&p.y_norm.to_be_bytes());
            }
            Self::InputMouseScroll(p) => {
                dst.extend_from_slice(&p.dx_px.to_be_bytes());
                dst.extend_from_slice(&p.dy_px.to_be_bytes());
                dst.extend_from_slice(&p.x_norm.to_be_bytes());
                dst.extend_from_slice(&p.y_norm.to_be_bytes());
            }
            Self::InputKey(p) => {
                if p.utf8.len() > 255 {
                    return Err(ProtocolError::InvalidField {
                        field: "utf8",
                        reason: "exceeds 255 bytes",
                    });
                }
                dst.extend_from_slice(&p.usb_hid_usage.to_be_bytes());
                dst.push(p.state.as_u8());
                dst.push(p.modifiers);
                dst.push(p.utf8.len() as u8);
                dst.extend_from_slice(p.utf8.as_bytes());
            }
            Self::InputTouch(p) => {
                if p.pointers.is_empty() || p.pointers.len() > MAX_TOUCH_POINTERS {
                    return Err(ProtocolError::InvalidField {
                        field: "pointer_count",
                        reason: "must be in 1..=32",
                    });
                }
                dst.push(p.pointers.len() as u8);
                for ptr in &p.pointers {
                    dst.extend_from_slice(&ptr.pointer_id.to_be_bytes());
                    dst.push(ptr.action.as_u8());
                    dst.extend_from_slice(&ptr.x_norm.to_be_bytes());
                    dst.extend_from_slice(&ptr.y_norm.to_be_bytes());
                    dst.extend_from_slice(&ptr.pressure.to_be_bytes());
                }
            }
            Self::InputStylus(p) => {
                if !(-90..=90).contains(&p.tilt_x_deg) {
                    return Err(ProtocolError::InvalidField {
                        field: "tilt_x_deg",
                        reason: "must be in -90..=90",
                    });
                }
                if !(-90..=90).contains(&p.tilt_y_deg) {
                    return Err(ProtocolError::InvalidField {
                        field: "tilt_y_deg",
                        reason: "must be in -90..=90",
                    });
                }
                dst.push(p.action.as_u8());
                dst.push(p.tool_flags);
                dst.extend_from_slice(&p.x_norm.to_be_bytes());
                dst.extend_from_slice(&p.y_norm.to_be_bytes());
                dst.extend_from_slice(&p.pressure.to_be_bytes());
                dst.push(p.tilt_x_deg as u8);
                dst.push(p.tilt_y_deg as u8);
                dst.extend_from_slice(&p.orientation.to_be_bytes());
            }
            Self::ClipboardSync(p) => {
                if p.text.len() > MAX_CLIPBOARD {
                    return Err(ProtocolError::InvalidField {
                        field: "text_utf8",
                        reason: "exceeds 1 MiB (1_048_576 bytes)",
                    });
                }
                dst.push(p.mime_type.as_u8());
                dst.extend_from_slice(&p.seq.to_be_bytes());
                dst.extend_from_slice(&(p.text.len() as u32).to_be_bytes());
                dst.extend_from_slice(p.text.as_bytes());
            }
        }
        Ok(())
    }

    /// Encodes the payload into a newly allocated byte vector.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Decodes a typed payload from raw big-endian wire bytes according to `msg_type`.
    ///
    /// Strictly validates all field ranges, UTF-8 strings, and zero trailing bytes on all
    /// structured message types.
    pub fn decode(msg_type: MessageType, bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let payload = match msg_type {
            MessageType::Hello => {
                let client_proto_ver = r.read_u16()?;
                if client_proto_ver == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "client_proto_ver",
                        reason: "must be >= 1",
                    });
                }
                let caps_flags = r.read_u32()?;
                let max_w = r.read_u16()?;
                let max_h = r.read_u16()?;
                if max_w == 0 || max_h == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "max_w/max_h",
                        reason: "must be > 0",
                    });
                }
                let max_fps = r.read_u16()?;
                if !(1..=240).contains(&max_fps) {
                    return Err(ProtocolError::InvalidField {
                        field: "max_fps",
                        reason: "must be in 1..=240",
                    });
                }
                let dpi = r.read_u16()?;
                if dpi == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "dpi",
                        reason: "must be > 0",
                    });
                }
                let name_len = usize::from(r.read_u16()?);
                if name_len > MAX_SHORT_STRING_LEN {
                    return Err(ProtocolError::InvalidField {
                        field: "device_name_len",
                        reason: "exceeds 256 bytes",
                    });
                }
                let device_name = r.read_utf8(name_len, "device_name")?;
                r.ensure_eof()?;
                Self::Hello(HelloPayload {
                    client_proto_ver,
                    caps_flags,
                    max_w,
                    max_h,
                    max_fps,
                    dpi,
                    device_name,
                })
            }
            MessageType::HelloAck => {
                let host_proto_ver = r.read_u16()?;
                if host_proto_ver == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "host_proto_ver",
                        reason: "must be >= 1",
                    });
                }
                let caps_flags = r.read_u32()?;
                let os_type = OsType::from_u8(r.read_u8()?)?;
                let auth_required = match r.read_u8()? {
                    0 => false,
                    1 => true,
                    _ => {
                        return Err(ProtocolError::InvalidField {
                            field: "auth_required",
                            reason: "expected 0 or 1",
                        })
                    }
                };
                let udp_media_port = r.read_u16()?;
                let session_nonce = r.read_array_32()?;
                let name_len = usize::from(r.read_u16()?);
                if name_len > MAX_SHORT_STRING_LEN {
                    return Err(ProtocolError::InvalidField {
                        field: "host_name_len",
                        reason: "exceeds 256 bytes",
                    });
                }
                let host_name = r.read_utf8(name_len, "host_name")?;
                r.ensure_eof()?;
                Self::HelloAck(HelloAckPayload {
                    host_proto_ver,
                    caps_flags,
                    os_type,
                    auth_required,
                    udp_media_port,
                    session_nonce,
                    host_name,
                })
            }
            MessageType::AuthRequest => {
                let auth_method = AuthMethod::from_u8(r.read_u8()?)?;
                let client_nonce = r.read_array_32()?;
                let hmac_sha256 = r.read_array_32()?;
                r.ensure_eof()?;
                Self::AuthRequest(AuthRequestPayload {
                    auth_method,
                    client_nonce,
                    hmac_sha256,
                })
            }
            MessageType::AuthResult => {
                let status = AuthStatus::from_u8(r.read_u8()?)?;
                let session_token = r.read_array_32()?;
                r.ensure_eof()?;
                Self::AuthResult(AuthResultPayload {
                    status,
                    session_token,
                })
            }
            MessageType::DisplayConfigReq => {
                let width = r.read_u16()?;
                let height = r.read_u16()?;
                if width == 0 || height == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "width/height",
                        reason: "must be > 0",
                    });
                }
                let fps = r.read_u16()?;
                if !(1..=240).contains(&fps) {
                    return Err(ProtocolError::InvalidField {
                        field: "fps",
                        reason: "must be in 1..=240",
                    });
                }
                let dpi = r.read_u16()?;
                if dpi == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "dpi",
                        reason: "must be > 0",
                    });
                }
                let codec = VideoCodec::from_u8(r.read_u8()?)?;
                let bitrate_kbps = r.read_u32()?;
                if bitrate_kbps == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "bitrate_kbps",
                        reason: "must be > 0",
                    });
                }
                let display_mode = DisplayMode::from_u8(r.read_u8()?)?;
                let rotation = Rotation::from_u8(r.read_u8()?)?;
                let audio_codec = AudioCodec::from_u8(r.read_u8()?)?;
                let transport_mode = TransportMode::from_u8(r.read_u8()?)?;
                let client_udp_port = r.read_u16()?;
                r.ensure_eof()?;
                Self::DisplayConfigReq(DisplayConfigReqPayload {
                    width,
                    height,
                    fps,
                    dpi,
                    codec,
                    bitrate_kbps,
                    display_mode,
                    rotation,
                    audio_codec,
                    transport_mode,
                    client_udp_port,
                })
            }
            MessageType::DisplayConfigAck => {
                let status = DisplayConfigStatus::from_u8(r.read_u8()?)?;
                let actual_w = r.read_u16()?;
                let actual_h = r.read_u16()?;
                if status != DisplayConfigStatus::Error && (actual_w == 0 || actual_h == 0) {
                    return Err(ProtocolError::InvalidField {
                        field: "actual_w/actual_h",
                        reason: "must be > 0 when status != Error",
                    });
                }
                let actual_fps = r.read_u16()?;
                let actual_codec = VideoCodec::from_u8(r.read_u8()?)?;
                let actual_bitrate_kbps = r.read_u32()?;
                let actual_display_mode = DisplayMode::from_u8(r.read_u8()?)?;
                let name_len = usize::from(r.read_u16()?);
                if name_len > MAX_SHORT_STRING_LEN {
                    return Err(ProtocolError::InvalidField {
                        field: "encoder_name_len",
                        reason: "exceeds 256 bytes",
                    });
                }
                let encoder_name = r.read_utf8(name_len, "encoder_name")?;
                r.ensure_eof()?;
                Self::DisplayConfigAck(DisplayConfigAckPayload {
                    status,
                    actual_w,
                    actual_h,
                    actual_fps,
                    actual_codec,
                    actual_bitrate_kbps,
                    actual_display_mode,
                    encoder_name,
                })
            }
            MessageType::Ping => {
                let ping_id = r.read_u32()?;
                let t1_sender_us = r.read_u64()?;
                r.ensure_eof()?;
                Self::Ping(PingPayload {
                    ping_id,
                    t1_sender_us,
                })
            }
            MessageType::Pong => {
                let ping_id = r.read_u32()?;
                let t1_sender_us = r.read_u64()?;
                let t2_recv_us = r.read_u64()?;
                let t3_send_us = r.read_u64()?;
                r.ensure_eof()?;
                Self::Pong(PongPayload {
                    ping_id,
                    t1_sender_us,
                    t2_recv_us,
                    t3_send_us,
                })
            }
            MessageType::Heartbeat => {
                let uptime_ms = r.read_u64()?;
                r.ensure_eof()?;
                Self::Heartbeat(HeartbeatPayload { uptime_ms })
            }
            MessageType::Disconnect => {
                let reason = DisconnectReason::from_u8(r.read_u8()?)?;
                r.ensure_eof()?;
                Self::Disconnect(DisconnectPayload { reason })
            }
            MessageType::Error => {
                let error_code = ErrorCode::from_u16(r.read_u16()?);
                let msg_len = usize::from(r.read_u16()?);
                if msg_len > MAX_ERROR_MSG_LEN {
                    return Err(ProtocolError::InvalidField {
                        field: "msg_len",
                        reason: "exceeds 1024 bytes",
                    });
                }
                let msg = r.read_utf8(msg_len, "msg")?;
                r.ensure_eof()?;
                Self::Error(ErrorPayload { error_code, msg })
            }
            MessageType::VideoConfig => {
                let rest = r.read_rest();
                if rest.is_empty() {
                    return Err(ProtocolError::InvalidField {
                        field: "config_annex_b",
                        reason: "must be non-empty",
                    });
                }
                Self::VideoConfig(VideoConfigPayload {
                    config_annex_b: rest.to_vec(),
                })
            }
            MessageType::VideoFrame => {
                let frame_id = r.read_u32()?;
                let frag_idx = r.read_u16()?;
                let frag_count = r.read_u16()?;
                if frag_count == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "frag_count",
                        reason: "must be >= 1",
                    });
                }
                if frag_idx >= frag_count {
                    return Err(ProtocolError::InvalidField {
                        field: "frag_idx",
                        reason: "must be < frag_count",
                    });
                }
                let capture_pts_us = r.read_u64()?;
                let encode_us = r.read_u32()?;
                let nalu_bytes = r.read_rest();
                if nalu_bytes.is_empty() {
                    return Err(ProtocolError::InvalidField {
                        field: "nalu_bytes",
                        reason: "must be non-empty",
                    });
                }
                Self::VideoFrame(VideoFramePayload {
                    frame_id,
                    frag_idx,
                    frag_count,
                    capture_pts_us,
                    encode_us,
                    nalu_bytes: nalu_bytes.to_vec(),
                })
            }
            MessageType::IdrRequest => {
                let last_good_frame_id = r.read_u32()?;
                let reason = IdrReason::from_u8(r.read_u8()?)?;
                r.ensure_eof()?;
                Self::IdrRequest(IdrRequestPayload {
                    last_good_frame_id,
                    reason,
                })
            }
            MessageType::BitrateAdapt => {
                let target_bitrate_kbps = r.read_u32()?;
                let packet_loss_permille = r.read_u16()?;
                if packet_loss_permille > 1000 {
                    return Err(ProtocolError::InvalidField {
                        field: "packet_loss_permille",
                        reason: "must be in 0..=1000",
                    });
                }
                let decode_avg_us = r.read_u32()?;
                let rtt_us = r.read_u32()?;
                r.ensure_eof()?;
                Self::BitrateAdapt(BitrateAdaptPayload {
                    target_bitrate_kbps,
                    packet_loss_permille,
                    decode_avg_us,
                    rtt_us,
                })
            }
            MessageType::AudioConfig => {
                let codec = AudioCodec::from_u8(r.read_u8()?)?;
                if codec == AudioCodec::Off {
                    return Err(ProtocolError::InvalidField {
                        field: "audio_codec",
                        reason: "AUDIO_CONFIG requires Opus (1) or Pcm16Le (2)",
                    });
                }
                let sample_rate = r.read_u32()?;
                if !(8_000..=192_000).contains(&sample_rate) {
                    return Err(ProtocolError::InvalidField {
                        field: "sample_rate",
                        reason: "must be in 8000..=192000",
                    });
                }
                let channels = r.read_u8()?;
                if channels != 1 && channels != 2 {
                    return Err(ProtocolError::InvalidField {
                        field: "channels",
                        reason: "must be 1 (mono) or 2 (stereo)",
                    });
                }
                let frame_samples = r.read_u16()?;
                if frame_samples == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "frame_samples",
                        reason: "must be > 0",
                    });
                }
                r.ensure_eof()?;
                Self::AudioConfig(AudioConfigPayload {
                    codec,
                    sample_rate,
                    channels,
                    frame_samples,
                })
            }
            MessageType::AudioFrame => {
                let audio_pts_us = r.read_u64()?;
                let sample_count = r.read_u16()?;
                if sample_count == 0 {
                    return Err(ProtocolError::InvalidField {
                        field: "sample_count",
                        reason: "must be > 0",
                    });
                }
                let data = r.read_rest();
                if data.is_empty() {
                    return Err(ProtocolError::InvalidField {
                        field: "data",
                        reason: "must be non-empty",
                    });
                }
                Self::AudioFrame(AudioFramePayload {
                    audio_pts_us,
                    sample_count,
                    data: data.to_vec(),
                })
            }
            MessageType::InputMouseMove => {
                let mode = r.read_u8()?;
                let mv = match mode {
                    0 => InputMouseMovePayload::Absolute {
                        x_norm: r.read_u16()?,
                        y_norm: r.read_u16()?,
                    },
                    1 => InputMouseMovePayload::Relative {
                        dx: r.read_i16()?,
                        dy: r.read_i16()?,
                    },
                    _ => {
                        return Err(ProtocolError::InvalidField {
                            field: "mode",
                            reason: "expected 0 (Absolute) or 1 (Relative)",
                        })
                    }
                };
                r.ensure_eof()?;
                Self::InputMouseMove(mv)
            }
            MessageType::InputMouseBtn => {
                let button = MouseButton::from_u8(r.read_u8()?)?;
                let state = ButtonState::from_u8(r.read_u8()?)?;
                let x_norm = r.read_u16()?;
                let y_norm = r.read_u16()?;
                r.ensure_eof()?;
                Self::InputMouseBtn(InputMouseBtnPayload {
                    button,
                    state,
                    x_norm,
                    y_norm,
                })
            }
            MessageType::InputMouseScroll => {
                let dx_px = r.read_i16()?;
                let dy_px = r.read_i16()?;
                let x_norm = r.read_u16()?;
                let y_norm = r.read_u16()?;
                r.ensure_eof()?;
                Self::InputMouseScroll(InputMouseScrollPayload {
                    dx_px,
                    dy_px,
                    x_norm,
                    y_norm,
                })
            }
            MessageType::InputKey => {
                let usb_hid_usage = r.read_u16()?;
                let state = ButtonState::from_u8(r.read_u8()?)?;
                let modifiers = r.read_u8()?;
                let utf8_len = usize::from(r.read_u8()?);
                let utf8 = r.read_utf8(utf8_len, "utf8")?;
                r.ensure_eof()?;
                Self::InputKey(InputKeyPayload {
                    usb_hid_usage,
                    state,
                    modifiers,
                    utf8,
                })
            }
            MessageType::InputTouch => {
                let count = usize::from(r.read_u8()?);
                if count == 0 || count > MAX_TOUCH_POINTERS {
                    return Err(ProtocolError::InvalidField {
                        field: "pointer_count",
                        reason: "must be in 1..=32",
                    });
                }
                let expected_bytes = count.checked_mul(9).ok_or(ProtocolError::LengthOverflow)?;
                if r.remaining() < expected_bytes {
                    return Err(ProtocolError::Truncated {
                        needed: 1 + expected_bytes,
                        actual: bytes.len(),
                    });
                }
                let mut pointers = Vec::with_capacity(count);
                for _ in 0..count {
                    let pointer_id = r.read_u16()?;
                    let action = TouchAction::from_u8(r.read_u8()?)?;
                    let x_norm = r.read_u16()?;
                    let y_norm = r.read_u16()?;
                    let pressure = r.read_u16()?;
                    pointers.push(TouchPointer {
                        pointer_id,
                        action,
                        x_norm,
                        y_norm,
                        pressure,
                    });
                }
                r.ensure_eof()?;
                Self::InputTouch(InputTouchPayload { pointers })
            }
            MessageType::InputStylus => {
                let action = StylusAction::from_u8(r.read_u8()?)?;
                let tool_flags = r.read_u8()?;
                let x_norm = r.read_u16()?;
                let y_norm = r.read_u16()?;
                let pressure = r.read_u16()?;
                let tilt_x_deg = r.read_i8()?;
                let tilt_y_deg = r.read_i8()?;
                if !(-90..=90).contains(&tilt_x_deg) {
                    return Err(ProtocolError::InvalidField {
                        field: "tilt_x_deg",
                        reason: "must be in -90..=90",
                    });
                }
                if !(-90..=90).contains(&tilt_y_deg) {
                    return Err(ProtocolError::InvalidField {
                        field: "tilt_y_deg",
                        reason: "must be in -90..=90",
                    });
                }
                let orientation = r.read_u16()?;
                r.ensure_eof()?;
                Self::InputStylus(InputStylusPayload {
                    action,
                    tool_flags,
                    x_norm,
                    y_norm,
                    pressure,
                    tilt_x_deg,
                    tilt_y_deg,
                    orientation,
                })
            }
            MessageType::ClipboardSync => {
                let mime_type = ClipboardMimeType::from_u8(r.read_u8()?)?;
                let seq = r.read_u32()?;
                let text_len =
                    usize::try_from(r.read_u32()?).map_err(|_| ProtocolError::LengthOverflow)?;
                if text_len > MAX_CLIPBOARD {
                    return Err(ProtocolError::InvalidField {
                        field: "text_len",
                        reason: "exceeds 1 MiB (1_048_576 bytes)",
                    });
                }
                let text = r.read_utf8(text_len, "text_utf8")?;
                r.ensure_eof()?;
                Self::ClipboardSync(ClipboardSyncPayload {
                    mime_type,
                    seq,
                    text,
                })
            }
        };
        Ok(payload)
    }
}

// ---------------------------------------------------------------------------
// Wire Frame Containers (`RawFrame` for Plaintext/Encrypted Wire & `Frame` for Typed)
// ---------------------------------------------------------------------------

/// Wire-level frame pairing a 24-byte `FrameHeader` with raw payload bytes
/// (either plaintext serialized payload or AEAD ciphertext + 16-byte Poly1305 tag).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    pub header: FrameHeader,
    pub payload: Vec<u8>,
}

impl RawFrame {
    /// Creates a new `RawFrame` with header `payload_len` set to `payload.len()`.
    pub fn new(
        msg_type: MessageType,
        flags: FrameFlags,
        seq: u32,
        timestamp_us: u64,
        payload: Vec<u8>,
    ) -> Result<Self> {
        let payload_len =
            u32::try_from(payload.len()).map_err(|_| ProtocolError::LengthOverflow)?;
        Ok(Self {
            header: FrameHeader::new(msg_type, flags, seq, timestamp_us, payload_len),
            payload,
        })
    }

    /// Validates header/channel/length caps and encodes `header[24] || payload` to wire bytes.
    pub fn encode_packet(&self, transport: TransportKind) -> Result<Vec<u8>> {
        let expected_channel = self.header.msg_type.channel();
        if self.header.channel != expected_channel {
            return Err(ProtocolError::ChannelMismatch {
                msg_type: self.header.msg_type,
                expected: expected_channel,
                actual: self.header.channel,
            });
        }
        let declared =
            usize::try_from(self.header.payload_len).map_err(|_| ProtocolError::LengthOverflow)?;
        if declared != self.payload.len() {
            return Err(ProtocolError::PayloadLengthMismatch {
                declared,
                actual: self.payload.len(),
            });
        }
        self.header.validate_payload_len(transport)?;

        let total = HEADER_LEN
            .checked_add(self.payload.len())
            .ok_or(ProtocolError::LengthOverflow)?;
        let mut out = Vec::with_capacity(total);
        self.header.encode_into(&mut out);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decodes a `RawFrame` from wire bytes, returning `(frame, bytes_consumed)`.
    ///
    /// For `TransportKind::Tcp`, additional trailing bytes belonging to subsequent stream frames
    /// are left unconsumed (`bytes_consumed <= bytes.len()`).
    /// For `TransportKind::Udp`, the datagram MUST match `HEADER_LEN + payload_len` exactly.
    pub fn decode_packet(bytes: &[u8], transport: TransportKind) -> Result<(Self, usize)> {
        let header = FrameHeader::decode(bytes)?;
        header.validate_payload_len(transport)?;

        let payload_len =
            usize::try_from(header.payload_len).map_err(|_| ProtocolError::LengthOverflow)?;
        let total = HEADER_LEN
            .checked_add(payload_len)
            .ok_or(ProtocolError::LengthOverflow)?;

        if bytes.len() < total {
            return Err(ProtocolError::Truncated {
                needed: total,
                actual: bytes.len(),
            });
        }
        if transport == TransportKind::Udp && bytes.len() != total {
            return Err(ProtocolError::TrailingBytes {
                expected: total,
                actual: bytes.len(),
            });
        }

        let payload = bytes[HEADER_LEN..total].to_vec();
        Ok((Self { header, payload }, total))
    }

    /// Decodes this unencrypted `RawFrame` into a strongly typed `Frame`.
    pub fn into_frame(self) -> Result<Frame> {
        if self.header.flags.is_encrypted() {
            return Err(ProtocolError::EncryptedFrameRequiresDecryption);
        }
        let payload = Payload::decode(self.header.msg_type, &self.payload)?;
        Ok(Frame {
            header: self.header,
            payload,
        })
    }
}

/// Strongly typed ScreenLink v1 plaintext frame (`FrameHeader` + typed `Payload`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    pub header: FrameHeader,
    pub payload: Payload,
}

impl Frame {
    /// Creates a new plaintext typed `Frame` with matching `msg_type`, `channel`, and `payload_len`.
    pub fn new(flags: FrameFlags, seq: u32, timestamp_us: u64, payload: Payload) -> Self {
        let msg_type = payload.msg_type();
        let payload_len = payload.encoded_len() as u32;
        Self {
            header: FrameHeader::new(msg_type, flags, seq, timestamp_us, payload_len),
            payload,
        }
    }

    /// Converts this typed `Frame` into a plaintext `RawFrame`.
    pub fn to_raw(&self) -> Result<RawFrame> {
        if self.header.flags.is_encrypted() {
            return Err(ProtocolError::UnexpectedEncryptedFlag);
        }
        let payload_msg_type = self.payload.msg_type();
        if self.header.msg_type != payload_msg_type {
            return Err(ProtocolError::MessageTypeMismatch {
                header: self.header.msg_type,
                payload: payload_msg_type,
            });
        }
        let expected_channel = self.header.msg_type.channel();
        if self.header.channel != expected_channel {
            return Err(ProtocolError::ChannelMismatch {
                msg_type: self.header.msg_type,
                expected: expected_channel,
                actual: self.header.channel,
            });
        }

        let payload_bytes = self.payload.encode()?;
        let payload_len =
            u32::try_from(payload_bytes.len()).map_err(|_| ProtocolError::LengthOverflow)?;
        let mut header = self.header;
        header.payload_len = payload_len;
        Ok(RawFrame {
            header,
            payload: payload_bytes,
        })
    }

    /// Validates caps and serializes this typed plaintext `Frame` to wire bytes.
    pub fn encode_packet(&self, transport: TransportKind) -> Result<Vec<u8>> {
        self.to_raw()?.encode_packet(transport)
    }

    /// Decodes a plaintext typed `Frame` from wire bytes, returning `(frame, bytes_consumed)`.
    pub fn decode_packet(bytes: &[u8], transport: TransportKind) -> Result<(Self, usize)> {
        let (raw, consumed) = RawFrame::decode_packet(bytes, transport)?;
        let frame = raw.into_frame()?;
        Ok((frame, consumed))
    }
}
