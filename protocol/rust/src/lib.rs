//! ScreenLink v1 ultra-low-latency binary wire protocol crate (`screenlink-protocol`).
//!
//! Pure-Rust, runtime-agnostic implementation of:
//! - `PROTO-01`: 24-byte big-endian binary framing and all 24 canonical message codecs
//! - `PROTO-02`: MTU-safe (≤1360 B total) UDP video fragmentation & single-slot reassembly
//! - `PROTO-03`: ITU-T Annex-B NALU parser & VideoToolbox AVCC/HVCC → Annex-B normalization
//! - `PROTO-04`: 6-digit PIN / session-token HMAC-SHA256 auth, HKDF-SHA256 & ChaCha20-Poly1305 AEAD
//! - `PROTO-05`: NTP 4-timestamp RTT/clock-offset estimator & integer-exact AIMD bitrate controller

pub mod annexb;
pub mod crypto;
pub mod error;
pub mod header;
pub mod messages;
pub mod telemetry;
pub mod udp_media;
pub mod vectors;

pub use annexb::{
    avcc4_to_annexb, avcc_to_annexb, classify_nalu, contains_codec_config, contains_keyframe,
    encode_param_sets_annexb, extract_codec_config, nalu_type_code, normalize_annexb_start_codes,
    parse_annexb, prepend_codec_config_if_missing, AnnexBNalu, NaluKind, ANNEXB_START_CODE_3,
    ANNEXB_START_CODE_4,
};
pub use crypto::{
    build_aead_nonce, clipboard_sha256, clipboard_sha256_hex, compute_pin_challenge_mac,
    compute_token_challenge_mac, derive_aead_key_from_ikm, derive_aead_key_from_pin,
    derive_aead_key_from_token, derive_aead_key_with_prk, derive_pin_key, generate_nonce,
    generate_pin, generate_session_token, match_token_challenge, sha256_bytes, sha256_hex,
    validate_pin, verify_pin_challenge_mac, verify_token_challenge_mac, AeadCipher, CryptoError,
    Direction, SessionKey, AEAD_KEY_LEN, AEAD_NONCE_LEN, HKDF_INFO_AEAD_KEY, HMAC_LEN, NONCE_LEN,
    PIN_LENGTH, SESSION_TOKEN_LEN,
};
pub use error::{ProtocolError, Result};
pub use header::{
    Channel, FrameFlags, FrameHeader, MessageType, TransportKind, AEAD_TAG_LEN,
    CLIPBOARD_HEADER_LEN, DEFAULT_CONTROL_PORT, DEFAULT_MEDIA_PORT, DEFAULT_UI_PORT,
    FLAG_CODEC_CONFIG, FLAG_ENCRYPTED, FLAG_END_OF_FRAME, FLAG_FRAGMENTED, FLAG_KEYFRAME,
    FLAG_RESERVED_MASK, HEADER_LEN, MAGIC, MAX_AUDIO_PAYLOAD, MAX_CLIPBOARD, MAX_CLIPBOARD_PAYLOAD,
    MAX_CONTROL_PAYLOAD, MAX_ERROR_MSG_LEN, MAX_INPUT_PAYLOAD, MAX_SHORT_STRING_LEN,
    MAX_TOUCH_POINTERS, MAX_UDP_PAYLOAD, MAX_UDP_VIDEO_NALU_ENCRYPTED, MAX_UDP_VIDEO_NALU_PLAIN,
    MAX_UDP_WIRE_PAYLOAD_LEN, MAX_VIDEO_FRAME, PROTOCOL_VERSION, VIDEO_FRAME_SUBHEADER_LEN,
};
pub use messages::{
    AudioCodec, AudioConfigPayload, AudioFramePayload, AuthMethod, AuthRequestPayload,
    AuthResultPayload, AuthStatus, BitrateAdaptPayload, ButtonState, ClipboardMimeType,
    ClipboardSyncPayload, DisconnectPayload, DisconnectReason, DisplayConfigAckPayload,
    DisplayConfigReqPayload, DisplayConfigStatus, DisplayMode, ErrorCode, ErrorPayload, Frame,
    HeartbeatPayload, HelloAckPayload, HelloPayload, IdrReason, IdrRequestPayload, InputKeyPayload,
    InputMouseBtnPayload, InputMouseMovePayload, InputMouseScrollPayload, InputStylusPayload,
    InputTouchPayload, MouseButton, OsType, Payload, PingPayload, PongPayload, RawFrame, Rotation,
    StylusAction, TouchAction, TouchPointer, TransportMode, VideoCodec, VideoConfigPayload,
    VideoFramePayload, CAP_ADAPTIVE_PLAYBACK, CAP_AEAD_CHACHA20, CAP_CLIPBOARD, CAP_H264, CAP_HEVC,
    CAP_MULTITOUCH, CAP_OPUS, CAP_PCM16, CAP_STYLUS, CAP_UDP_MEDIA, MOD_LEFT_ALT, MOD_LEFT_CTRL,
    MOD_LEFT_META, MOD_LEFT_SHIFT, MOD_RIGHT_ALT, MOD_RIGHT_CTRL, MOD_RIGHT_META, MOD_RIGHT_SHIFT,
    STYLUS_TOOL_BARREL1, STYLUS_TOOL_BARREL2, STYLUS_TOOL_ERASER, STYLUS_TOOL_INVERTED,
};
pub use telemetry::{
    compute_ntp_sample, AbrAction, AbrDecision, AbrSample, AimdBitrateController, AimdConfig,
    DecreaseReason, NtpRttEstimator, NtpSample, RttStats, TelemetryError,
};
pub use udp_media::{
    frame_id_cmp, DropReason, IdrRateLimiter, MediaError, ReassembleEvent, ReassembledFrame,
    ReassemblerStats, UdpVideoFragmenter, UdpVideoReassembler, VideoFragment, VideoFrameMeta,
    DEFAULT_FRAME_TIMEOUT_US, DEFAULT_IDR_MIN_INTERVAL_US,
};
