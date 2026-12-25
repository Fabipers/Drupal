use crate::crypto::CryptoError;
use crate::header::{Channel, MessageType, TransportKind};
use crate::telemetry::TelemetryError;
use crate::udp_media::MediaError;
use thiserror::Error;

/// Unified result alias for ScreenLink v1 wire protocol operations.
pub type Result<T> = std::result::Result<T, ProtocolError>;

/// Errors produced while encoding, decoding, or validating ScreenLink v1 packets.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    #[error("invalid header magic: expected 0x534C, got 0x{0:04X}")]
    InvalidMagic(u16),

    #[error("unsupported protocol version: expected 1, got {0}")]
    UnsupportedVersion(u8),

    #[error("unknown message type: 0x{0:02X}")]
    UnknownMessageType(u8),

    #[error("unknown channel: 0x{0:02X}")]
    UnknownChannel(u8),

    #[error("channel mismatch: message type {msg_type:?} requires channel {expected:?}, got {actual:?}")]
    ChannelMismatch {
        msg_type: MessageType,
        expected: Channel,
        actual: Channel,
    },

    #[error("payload message type mismatch: header declares {header:?}, payload is {payload:?}")]
    MessageTypeMismatch {
        header: MessageType,
        payload: MessageType,
    },

    #[error("payload length {actual} exceeds {transport:?} cap {max} for channel {channel:?}")]
    PayloadTooLarge {
        channel: Channel,
        transport: TransportKind,
        actual: usize,
        max: usize,
    },

    #[error("encrypted payload length {actual} is smaller than 16-byte Poly1305 tag")]
    InvalidCiphertextLength { actual: usize },

    #[error("header payload_len ({declared}) does not match raw payload byte length ({actual})")]
    PayloadLengthMismatch { declared: usize, actual: usize },

    #[error("truncated input: needed {needed} bytes, got {actual}")]
    Truncated { needed: usize, actual: usize },

    #[error("unexpected trailing bytes: expected {expected} bytes, got {actual}")]
    TrailingBytes { expected: usize, actual: usize },

    #[error("integer overflow while computing packet length")]
    LengthOverflow,

    #[error("invalid UTF-8 in field `{field}`")]
    InvalidUtf8 { field: &'static str },

    #[error("invalid field `{field}`: {reason}")]
    InvalidField {
        field: &'static str,
        reason: &'static str,
    },

    #[error("frame is encrypted (FLAG_ENCRYPTED set); decrypt before decoding typed payload")]
    EncryptedFrameRequiresDecryption,

    #[error("cannot encode plaintext typed payload with FLAG_ENCRYPTED set")]
    UnexpectedEncryptedFlag,

    #[error(transparent)]
    Media(#[from] MediaError),

    #[error(transparent)]
    Crypto(#[from] CryptoError),

    #[error(transparent)]
    Telemetry(#[from] TelemetryError),
}
