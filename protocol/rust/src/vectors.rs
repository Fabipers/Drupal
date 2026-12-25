use crate::annexb::{avcc4_to_annexb, nalu_type_code, parse_annexb};
use crate::crypto::{
    build_aead_nonce, clipboard_sha256_hex, compute_pin_challenge_mac, compute_token_challenge_mac,
    derive_aead_key_with_prk, derive_pin_key, sha256_hex, AeadCipher, Direction,
    HKDF_INFO_AEAD_KEY,
};
use crate::header::{
    FrameFlags, TransportKind, DEFAULT_MEDIA_PORT, FLAG_CODEC_CONFIG, FLAG_END_OF_FRAME,
    FLAG_KEYFRAME, HEADER_LEN, MAGIC, MAX_UDP_PAYLOAD, PROTOCOL_VERSION,
};
use crate::messages::{
    AudioCodec, AudioConfigPayload, AudioFramePayload, AuthMethod, AuthRequestPayload,
    AuthResultPayload, AuthStatus, BitrateAdaptPayload, ButtonState, ClipboardMimeType,
    ClipboardSyncPayload, DisconnectPayload, DisconnectReason, DisplayConfigAckPayload,
    DisplayConfigReqPayload, DisplayConfigStatus, DisplayMode, ErrorCode, ErrorPayload, Frame,
    HeartbeatPayload, HelloAckPayload, HelloPayload, IdrReason, IdrRequestPayload, InputKeyPayload,
    InputMouseBtnPayload, InputMouseMovePayload, InputMouseScrollPayload, InputStylusPayload,
    InputTouchPayload, MouseButton, OsType, Payload, PingPayload, PongPayload, RawFrame, Rotation,
    StylusAction, TouchAction, TouchPointer, TransportMode, VideoCodec, VideoConfigPayload,
    VideoFramePayload, CAP_ADAPTIVE_PLAYBACK, CAP_AEAD_CHACHA20, CAP_CLIPBOARD, CAP_H264, CAP_HEVC,
    CAP_MULTITOUCH, CAP_OPUS, CAP_PCM16, CAP_STYLUS, CAP_UDP_MEDIA, STYLUS_TOOL_BARREL1,
};
use crate::telemetry::{compute_ntp_sample, AbrSample, AimdBitrateController, AimdConfig};
use crate::udp_media::{UdpVideoFragmenter, VideoFrameMeta};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Deterministic manifest schema stored at `protocol/vectors/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorManifest {
    pub schema_version: u32,
    pub protocol_version: u8,
    pub magic_hex: String,
    pub header_size: usize,
    pub wire_messages: Vec<WireMessageVector>,
    pub auth_cases: Vec<AuthCaseVector>,
    pub invalid_pins: Vec<String>,
    pub clipboard_hashes: Vec<ClipboardHashVector>,
    pub aead_packets: Vec<AeadPacketVector>,
    pub udp_fragment_sets: Vec<UdpFragmentSetVector>,
    pub avcc_to_annexb: Vec<AvccToAnnexbVector>,
    pub ntp_cases: Vec<NtpCaseVector>,
    pub abr_cases: Vec<AbrCaseVector>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireMessageVector {
    pub id: String,
    pub file: String,
    pub sha256: String,
    pub byte_len: usize,
    pub msg_type: u8,
    pub msg_name: String,
    pub channel: u8,
    pub flags: u8,
    pub reserved: u16,
    pub seq: u32,
    pub timestamp_us: u64,
    pub payload_len: u32,
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthCaseVector {
    pub id: String,
    pub auth_method: u8,
    pub pin: Option<String>,
    pub pin_key_hex: Option<String>,
    pub session_token_hex: Option<String>,
    pub session_nonce_hex: String,
    pub client_nonce_hex: String,
    pub expected_mac_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardHashVector {
    pub id: String,
    pub text: String,
    pub expected_sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AeadPacketVector {
    pub id: String,
    pub file: String,
    pub sha256: String,
    pub plaintext_file: String,
    pub plaintext_sha256: String,
    pub auth_method: u8,
    pub pin: Option<String>,
    pub session_token_hex: Option<String>,
    pub session_nonce_hex: String,
    pub client_nonce_hex: String,
    pub hkdf_info: String,
    pub hkdf_prk_hex: String,
    pub derived_key_hex: String,
    pub direction: u32,
    pub channel: u8,
    pub seq: u32,
    pub nonce_hex: String,
    pub aad_hex: String,
    pub ciphertext_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpFragmentEntry {
    pub file: String,
    pub sha256: String,
    pub byte_len: usize,
    pub frag_idx: u16,
    pub frag_count: u16,
    pub payload_len: u32,
    pub nalu_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpFragmentSetVector {
    pub id: String,
    pub frame_id: u32,
    pub capture_pts_us: u64,
    pub encode_us: u32,
    pub is_keyframe: bool,
    pub max_udp_payload: usize,
    pub fragments: Vec<UdpFragmentEntry>,
    pub expected_reassembled_file: String,
    pub expected_reassembled_sha256: String,
    pub expected_reassembled_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvccToAnnexbVector {
    pub id: String,
    pub codec: String,
    pub parameter_sets_hex: Vec<String>,
    pub input_avcc_file: String,
    pub input_avcc_sha256: String,
    pub expected_annexb_file: String,
    pub expected_annexb_sha256: String,
    pub expected_nalu_types: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtpCaseVector {
    pub id: String,
    pub t1_us: u64,
    pub t2_us: u64,
    pub t3_us: u64,
    pub t4_us: u64,
    pub expected_rtt_us: u64,
    pub expected_offset_us: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbrStepVector {
    pub loss_permille: u16,
    pub rtt_us: u32,
    pub expected_kbps: u32,
    pub expected_clean_streak: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbrCaseVector {
    pub id: String,
    pub min_kbps: u32,
    pub max_kbps: u32,
    pub initial_kbps: u32,
    pub steps: Vec<AbrStepVector>,
}

fn seq_array_32(start: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = start.wrapping_add(i as u8);
    }
    out
}

fn push_avcc_nalu(dst: &mut Vec<u8>, nalu: &[u8]) {
    dst.extend_from_slice(&(nalu.len() as u32).to_be_bytes());
    dst.extend_from_slice(nalu);
}

/// Deterministically generates all 37 golden binary vector files and their complete `VectorManifest`.
pub fn generate_all_vectors() -> (VectorManifest, BTreeMap<String, Vec<u8>>) {
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    let pin = "482913";
    let session_nonce = seq_array_32(0x10);
    let client_nonce_pin = seq_array_32(0xA0);
    let client_nonce_token = seq_array_32(0xC0);
    let session_token = seq_array_32(0x50);

    let pin_key = derive_pin_key(pin).expect("valid golden pin");
    let pin_mac =
        compute_pin_challenge_mac(pin, &session_nonce, &client_nonce_pin).expect("pin mac");
    let token_mac = compute_token_challenge_mac(&session_token, &session_nonce, &client_nonce_token)
        .expect("token mac");

    let all_caps = CAP_H264
        | CAP_HEVC
        | CAP_OPUS
        | CAP_PCM16
        | CAP_STYLUS
        | CAP_MULTITOUCH
        | CAP_UDP_MEDIA
        | CAP_AEAD_CHACHA20
        | CAP_CLIPBOARD
        | CAP_ADAPTIVE_PLAYBACK;

    // Canonical H.264 SPS + PPS (High Profile Level 4.0)
    let h264_sps: &[u8] = &[
        0x67, 0x64, 0x00, 0x28, 0xAC, 0xD9, 0x40, 0x78, 0x02, 0x27, 0xE5, 0xC0, 0x44, 0x00, 0x00,
        0x03, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0xF0, 0x3C, 0x60, 0xC6, 0x58,
    ];
    let h264_pps: &[u8] = &[0x68, 0xEB, 0xE3, 0xCB, 0x22, 0xC0];
    let h264_sei: &[u8] = &[0x06, 0x05, 0x04, 0x53, 0x4C, 0x76, 0x31, 0x80];
    let h264_idr: &[u8] = &[
        0x65, 0x88, 0x84, 0x00, 0x10, 0xFF, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09,
    ];

    let mut video_config_annexb = Vec::new();
    video_config_annexb.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    video_config_annexb.extend_from_slice(h264_sps);
    video_config_annexb.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    video_config_annexb.extend_from_slice(h264_pps);

    let mut video_idr_annexb = Vec::new();
    video_idr_annexb.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    video_idr_annexb.extend_from_slice(h264_idr);

    let opus_packet: Vec<u8> = (0u8..32).map(|i| i.wrapping_mul(11).wrapping_add(3)).collect();

    let clipboard_spanish =
        "¡Hola desde ScreenLink! España: ñ, á, é, í, ó, ú, ¿qué tal?".to_owned();

    // -----------------------------------------------------------------------
    // A. 26 Wire-Framed Plain Message Vectors (Covering All 24 Message Types)
    // -----------------------------------------------------------------------
    let wire_specs: Vec<(&str, Frame, &str)> = vec![
        (
            "01_hello",
            Frame::new(
                FrameFlags::NONE,
                1,
                1_000_000,
                Payload::Hello(HelloPayload {
                    client_proto_ver: 1,
                    caps_flags: all_caps,
                    max_w: 2560,
                    max_h: 1600,
                    max_fps: 120,
                    dpi: 264,
                    device_name: "Galaxy Tab S9 Ultra".to_owned(),
                }),
            ),
            "Client capabilities HELLO",
        ),
        (
            "02_hello_ack",
            Frame::new(
                FrameFlags::NONE,
                1,
                1_000_500,
                Payload::HelloAck(HelloAckPayload {
                    host_proto_ver: 1,
                    caps_flags: all_caps,
                    os_type: OsType::MacOs,
                    auth_required: true,
                    udp_media_port: DEFAULT_MEDIA_PORT,
                    session_nonce,
                    host_name: "MacBook-Pro-M3".to_owned(),
                }),
            ),
            "Host HELLO_ACK with 32-byte session_nonce",
        ),
        (
            "03_auth_request_pin",
            Frame::new(
                FrameFlags::NONE,
                2,
                1_001_000,
                Payload::AuthRequest(AuthRequestPayload {
                    auth_method: AuthMethod::PinHmac,
                    client_nonce: client_nonce_pin,
                    hmac_sha256: pin_mac,
                }),
            ),
            "PIN HMAC-SHA256 challenge-response (PIN 482913)",
        ),
        (
            "03_auth_request_token",
            Frame::new(
                FrameFlags::NONE,
                3,
                1_001_200,
                Payload::AuthRequest(AuthRequestPayload {
                    auth_method: AuthMethod::TokenHmac,
                    client_nonce: client_nonce_token,
                    hmac_sha256: token_mac,
                }),
            ),
            "Session-token HMAC-SHA256 reconnect proof-of-possession",
        ),
        (
            "04_auth_result",
            Frame::new(
                FrameFlags::NONE,
                2,
                1_001_500,
                Payload::AuthResult(AuthResultPayload {
                    status: AuthStatus::Ok,
                    session_token,
                }),
            ),
            "AUTH_RESULT OK issuing 32-byte reconnect session_token",
        ),
        (
            "05_display_config_req",
            Frame::new(
                FrameFlags::NONE,
                4,
                1_002_000,
                Payload::DisplayConfigReq(DisplayConfigReqPayload {
                    width: 2560,
                    height: 1600,
                    fps: 60,
                    dpi: 264,
                    codec: VideoCodec::H264,
                    bitrate_kbps: 28_000,
                    display_mode: DisplayMode::Extend,
                    rotation: Rotation::Deg0,
                    audio_codec: AudioCodec::Opus,
                    transport_mode: TransportMode::UdpMedia,
                    client_udp_port: 49_152,
                }),
            ),
            "Extended 2560x1600@60Hz H.264 + Opus + UDP media request",
        ),
        (
            "06_display_config_ack",
            Frame::new(
                FrameFlags::NONE,
                3,
                1_003_000,
                Payload::DisplayConfigAck(DisplayConfigAckPayload {
                    status: DisplayConfigStatus::Ok,
                    actual_w: 2560,
                    actual_h: 1600,
                    actual_fps: 60,
                    actual_codec: VideoCodec::H264,
                    actual_bitrate_kbps: 28_000,
                    actual_display_mode: DisplayMode::Extend,
                    encoder_name: "VideoToolbox-H264".to_owned(),
                }),
            ),
            "DISPLAY_CONFIG_ACK confirming VideoToolbox-H264",
        ),
        (
            "07_ping",
            Frame::new(
                FrameFlags::NONE,
                5,
                1_700_000_000_000,
                Payload::Ping(PingPayload {
                    ping_id: 42,
                    t1_sender_us: 1_700_000_000_000,
                }),
            ),
            "NTP-style RTT probe PING",
        ),
        (
            "08_pong",
            Frame::new(
                FrameFlags::NONE,
                4,
                1_700_000_055_500,
                Payload::Pong(PongPayload {
                    ping_id: 42,
                    t1_sender_us: 1_700_000_000_000,
                    t2_recv_us: 1_700_000_055_000,
                    t3_send_us: 1_700_000_055_500,
                }),
            ),
            "NTP-style RTT response PONG",
        ),
        (
            "09_heartbeat",
            Frame::new(
                FrameFlags::NONE,
                9,
                2_000_000,
                Payload::Heartbeat(HeartbeatPayload { uptime_ms: 123_456 }),
            ),
            "Keepalive HEARTBEAT",
        ),
        (
            "0a_disconnect",
            Frame::new(
                FrameFlags::NONE,
                10,
                9_000_000,
                Payload::Disconnect(DisconnectPayload {
                    reason: DisconnectReason::User,
                }),
            ),
            "Clean user-initiated DISCONNECT",
        ),
        (
            "0f_error",
            Frame::new(
                FrameFlags::NONE,
                5,
                1_001_600,
                Payload::Error(ErrorPayload {
                    error_code: ErrorCode::AuthFailed,
                    msg: "Authentication failed: invalid PIN".to_owned(),
                }),
            ),
            "Canonical ERROR (ErrorCode::AuthFailed = 0x0004)",
        ),
        (
            "10_video_config",
            Frame::new(
                FrameFlags::from_bits(FLAG_CODEC_CONFIG),
                1,
                1_010_000,
                Payload::VideoConfig(VideoConfigPayload {
                    config_annex_b: video_config_annexb,
                }),
            ),
            "Annex-B H.264 SPS + PPS codec config",
        ),
        (
            "11_video_frame",
            Frame::new(
                FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_END_OF_FRAME),
                2,
                1_016_666,
                Payload::VideoFrame(VideoFramePayload {
                    frame_id: 1,
                    frag_idx: 0,
                    frag_count: 1,
                    capture_pts_us: 1_016_666,
                    encode_us: 1_450,
                    nalu_bytes: video_idr_annexb,
                }),
            ),
            "Single-fragment Annex-B IDR VIDEO_FRAME",
        ),
        (
            "20_idr_request",
            Frame::new(
                FrameFlags::NONE,
                6,
                1_500_000,
                Payload::IdrRequest(IdrRequestPayload {
                    last_good_frame_id: 1_023,
                    reason: IdrReason::PacketLoss,
                }),
            ),
            "IDR_REQUEST triggered by UDP packet loss",
        ),
        (
            "21_bitrate_adapt",
            Frame::new(
                FrameFlags::NONE,
                7,
                1_500_500,
                Payload::BitrateAdapt(BitrateAdaptPayload {
                    target_bitrate_kbps: 21_000,
                    packet_loss_permille: 12,
                    decode_avg_us: 3_200,
                    rtt_us: 18_500,
                }),
            ),
            "AIMD BITRATE_ADAPT feedback report",
        ),
        (
            "30_audio_config",
            Frame::new(
                FrameFlags::from_bits(FLAG_CODEC_CONFIG),
                1,
                1_010_100,
                Payload::AudioConfig(AudioConfigPayload {
                    codec: AudioCodec::Opus,
                    sample_rate: 48_000,
                    channels: 2,
                    frame_samples: 480,
                }),
            ),
            "48 kHz stereo 10 ms Opus AUDIO_CONFIG",
        ),
        (
            "31_audio_frame",
            Frame::new(
                FrameFlags::from_bits(FLAG_END_OF_FRAME),
                2,
                1_020_000,
                Payload::AudioFrame(AudioFramePayload {
                    audio_pts_us: 1_020_000,
                    sample_count: 480,
                    data: opus_packet,
                }),
            ),
            "10 ms deterministic Opus AUDIO_FRAME",
        ),
        (
            "40_input_mouse_move_abs",
            Frame::new(
                FrameFlags::NONE,
                1,
                1_100_000,
                Payload::InputMouseMove(InputMouseMovePayload::Absolute {
                    x_norm: 32_768,
                    y_norm: 16_384,
                }),
            ),
            "Absolute normalized mouse move",
        ),
        (
            "40_input_mouse_move_rel",
            Frame::new(
                FrameFlags::NONE,
                2,
                1_100_500,
                Payload::InputMouseMove(InputMouseMovePayload::Relative { dx: -12, dy: 34 }),
            ),
            "Relative signed delta trackpad move",
        ),
        (
            "41_input_mouse_btn",
            Frame::new(
                FrameFlags::NONE,
                3,
                1_101_000,
                Payload::InputMouseBtn(InputMouseBtnPayload {
                    button: MouseButton::Left,
                    state: ButtonState::Down,
                    x_norm: 32_768,
                    y_norm: 16_384,
                }),
            ),
            "Left mouse button down",
        ),
        (
            "42_input_mouse_scroll",
            Frame::new(
                FrameFlags::NONE,
                4,
                1_102_000,
                Payload::InputMouseScroll(InputMouseScrollPayload {
                    dx_px: -15,
                    dy_px: 120,
                    x_norm: 32_768,
                    y_norm: 16_384,
                }),
            ),
            "2-axis signed pixel scroll",
        ),
        (
            "43_input_key",
            Frame::new(
                FrameFlags::NONE,
                12,
                1_103_000,
                Payload::InputKey(InputKeyPayload {
                    usb_hid_usage: 0x0033,
                    state: ButtonState::Down,
                    modifiers: 0x00,
                    utf8: "ñá¿".to_owned(),
                }),
            ),
            "USB HID key + Spanish UTF-8 commit",
        ),
        (
            "44_input_touch",
            Frame::new(
                FrameFlags::NONE,
                13,
                1_104_000,
                Payload::InputTouch(InputTouchPayload {
                    pointers: vec![
                        TouchPointer {
                            pointer_id: 0,
                            action: TouchAction::Move,
                            x_norm: 12_000,
                            y_norm: 24_000,
                            pressure: 40_000,
                        },
                        TouchPointer {
                            pointer_id: 1,
                            action: TouchAction::Down,
                            x_norm: 48_000,
                            y_norm: 36_000,
                            pressure: 52_000,
                        },
                    ],
                }),
            ),
            "2-finger multi-touch contact frame",
        ),
        (
            "45_input_stylus",
            Frame::new(
                FrameFlags::NONE,
                14,
                1_105_000,
                Payload::InputStylus(InputStylusPayload {
                    action: StylusAction::Move,
                    tool_flags: STYLUS_TOOL_BARREL1,
                    x_norm: 20_000,
                    y_norm: 45_000,
                    pressure: 58_982,
                    tilt_x_deg: -25,
                    tilt_y_deg: 40,
                    orientation: 18_000,
                }),
            ),
            "Active stylus move with barrel button, pressure, and signed tilt",
        ),
        (
            "50_clipboard_sync",
            Frame::new(
                FrameFlags::NONE,
                7,
                1_200_000,
                Payload::ClipboardSync(ClipboardSyncPayload {
                    mime_type: ClipboardMimeType::TextPlainUtf8,
                    seq: 7,
                    text: clipboard_spanish.clone(),
                }),
            ),
            "UTF-8 Spanish clipboard sync",
        ),
    ];

    let mut wire_messages = Vec::with_capacity(wire_specs.len());
    let mut raw_by_id: BTreeMap<String, (RawFrame, Vec<u8>)> = BTreeMap::new();

    for (id, frame, notes) in wire_specs {
        let raw = frame.to_raw().expect("valid golden frame");
        let bytes = raw
            .encode_packet(TransportKind::Tcp)
            .expect("valid golden packet");
        let file = format!("{id}.bin");
        let sha256 = sha256_hex(&bytes);
        wire_messages.push(WireMessageVector {
            id: id.to_owned(),
            file: file.clone(),
            sha256,
            byte_len: bytes.len(),
            msg_type: raw.header.msg_type.as_u8(),
            msg_name: raw.header.msg_type.name().to_owned(),
            channel: raw.header.channel.as_u8(),
            flags: raw.header.flags.bits(),
            reserved: raw.header.reserved,
            seq: raw.header.seq,
            timestamp_us: raw.header.timestamp_us,
            payload_len: raw.header.payload_len,
            notes: notes.to_owned(),
        });
        raw_by_id.insert(id.to_owned(), (raw, bytes.clone()));
        files.insert(file, bytes);
    }

    // -----------------------------------------------------------------------
    // Auth, Invalid PIN & Clipboard Anti-Echo Hash Cases
    // -----------------------------------------------------------------------
    let auth_cases = vec![
        AuthCaseVector {
            id: "pin_482913_challenge".to_owned(),
            auth_method: AuthMethod::PinHmac.as_u8(),
            pin: Some(pin.to_owned()),
            pin_key_hex: Some(hex::encode(pin_key)),
            session_token_hex: None,
            session_nonce_hex: hex::encode(session_nonce),
            client_nonce_hex: hex::encode(client_nonce_pin),
            expected_mac_hex: hex::encode(pin_mac),
        },
        AuthCaseVector {
            id: "token_reconnect_challenge".to_owned(),
            auth_method: AuthMethod::TokenHmac.as_u8(),
            pin: None,
            pin_key_hex: None,
            session_token_hex: Some(hex::encode(session_token)),
            session_nonce_hex: hex::encode(session_nonce),
            client_nonce_hex: hex::encode(client_nonce_token),
            expected_mac_hex: hex::encode(token_mac),
        },
    ];

    let invalid_pins = vec![
        "".to_owned(),
        "12345".to_owned(),
        "1234567".to_owned(),
        "12345a".to_owned(),
        " 12345".to_owned(),
        "١٢٣٤٥٦".to_owned(),
    ];

    let clipboard_hashes = vec![
        ClipboardHashVector {
            id: "empty".to_owned(),
            text: String::new(),
            expected_sha256_hex: clipboard_sha256_hex(""),
        },
        ClipboardHashVector {
            id: "spanish_utf8".to_owned(),
            text: clipboard_spanish.clone(),
            expected_sha256_hex: clipboard_sha256_hex(&clipboard_spanish),
        },
    ];

    // -----------------------------------------------------------------------
    // B. 3 Encrypted AEAD Packet Vectors
    // -----------------------------------------------------------------------
    let (prk_pin, key_pin) =
        derive_aead_key_with_prk(&pin_key, &session_nonce, &client_nonce_pin).expect("pin key");
    let (prk_token, key_token) =
        derive_aead_key_with_prk(&session_token, &session_nonce, &client_nonce_token)
            .expect("token key");

    let aead_specs = [
        (
            "enc_clipboard_sync_pin_h2c",
            "50_clipboard_sync",
            AuthMethod::PinHmac,
            Some(pin.to_owned()),
            None,
            client_nonce_pin,
            prk_pin,
            key_pin.clone(),
            Direction::HostToClient,
        ),
        (
            "enc_input_key_pin_c2h",
            "43_input_key",
            AuthMethod::PinHmac,
            Some(pin.to_owned()),
            None,
            client_nonce_pin,
            prk_pin,
            key_pin,
            Direction::ClientToHost,
        ),
        (
            "enc_heartbeat_token_c2h",
            "09_heartbeat",
            AuthMethod::TokenHmac,
            None,
            Some(hex::encode(session_token)),
            client_nonce_token,
            prk_token,
            key_token,
            Direction::ClientToHost,
        ),
    ];

    let mut aead_packets = Vec::with_capacity(aead_specs.len());
    for (
        id,
        plain_id,
        auth_method,
        pin_opt,
        token_hex_opt,
        c_nonce,
        prk,
        session_key,
        direction,
    ) in aead_specs
    {
        let (plain_raw, plain_bytes) = &raw_by_id[plain_id];
        let cipher = AeadCipher::new(session_key.clone());
        let enc_raw = cipher
            .encrypt_frame(plain_raw, direction)
            .expect("encrypt golden frame");
        let enc_bytes = enc_raw
            .encode_packet(TransportKind::Tcp)
            .expect("encode encrypted golden frame");
        let nonce = build_aead_nonce(enc_raw.header.channel.as_u8(), enc_raw.header.seq, direction)
            .expect("nonce");
        let aad = enc_raw.header.encode();
        let file = format!("{id}.bin");

        aead_packets.push(AeadPacketVector {
            id: id.to_owned(),
            file: file.clone(),
            sha256: sha256_hex(&enc_bytes),
            plaintext_file: format!("{plain_id}.bin"),
            plaintext_sha256: sha256_hex(plain_bytes),
            auth_method: auth_method.as_u8(),
            pin: pin_opt,
            session_token_hex: token_hex_opt,
            session_nonce_hex: hex::encode(session_nonce),
            client_nonce_hex: hex::encode(c_nonce),
            hkdf_info: std::str::from_utf8(HKDF_INFO_AEAD_KEY)
                .expect("ascii")
                .to_owned(),
            hkdf_prk_hex: hex::encode(prk),
            derived_key_hex: hex::encode(session_key.as_bytes()),
            direction: direction.as_u32(),
            channel: enc_raw.header.channel.as_u8(),
            seq: enc_raw.header.seq,
            nonce_hex: hex::encode(nonce),
            aad_hex: hex::encode(aad),
            ciphertext_len: enc_raw.payload.len(),
        });
        files.insert(file, enc_bytes);
    }

    // -----------------------------------------------------------------------
    // C. 4 Multi-Fragment UDP Video Frame Vectors (3,000 B IDR @ MTU 1360 B)
    // -----------------------------------------------------------------------
    let mut idr_3000 = vec![0u8; 3_000];
    idr_3000[..7].copy_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84]);
    for (i, byte) in idr_3000.iter_mut().enumerate().skip(7) {
        *byte = ((i * 37 + 13) & 0xFF) as u8;
    }

    let fragmenter = UdpVideoFragmenter::new(false);
    let mut udp_seq = 100u32;
    let frag_packets = fragmenter
        .fragment_packets(
            VideoFrameMeta {
                frame_id: 42,
                capture_pts_us: 2_000_000,
                encode_us: 1_250,
                is_keyframe: true,
                has_codec_config: false,
            },
            &idr_3000,
            &mut udp_seq,
        )
        .expect("fragment 3000B IDR");

    let mut frag_entries = Vec::with_capacity(frag_packets.len());
    for (header, payload) in frag_packets {
        let nalu_len = payload.nalu_bytes.len();
        let frag_idx = payload.frag_idx;
        let frag_count = payload.frag_count;
        let frame = Frame {
            header,
            payload: Payload::VideoFrame(payload),
        };
        let bytes = frame
            .encode_packet(TransportKind::Udp)
            .expect("encode UDP fragment");
        assert!(bytes.len() <= MAX_UDP_PAYLOAD);

        let file = format!("video_frag_{frag_idx}.bin");
        frag_entries.push(UdpFragmentEntry {
            file: file.clone(),
            sha256: sha256_hex(&bytes),
            byte_len: bytes.len(),
            frag_idx,
            frag_count,
            payload_len: header.payload_len,
            nalu_len,
        });
        files.insert(file, bytes);
    }

    let reassembled_file = "video_reassembled.bin".to_owned();
    let reassembled_sha256 = sha256_hex(&idr_3000);
    files.insert(reassembled_file.clone(), idr_3000.clone());

    let udp_fragment_sets = vec![UdpFragmentSetVector {
        id: "idr_3000b_mtu1360".to_owned(),
        frame_id: 42,
        capture_pts_us: 2_000_000,
        encode_us: 1_250,
        is_keyframe: true,
        max_udp_payload: MAX_UDP_PAYLOAD,
        fragments: frag_entries,
        expected_reassembled_file: reassembled_file,
        expected_reassembled_sha256: reassembled_sha256,
        expected_reassembled_len: idr_3000.len(),
    }];

    // -----------------------------------------------------------------------
    // D. 4 AVCC -> Annex-B Vectors (H.264 & HEVC)
    // -----------------------------------------------------------------------
    let mut avcc_h264_input = Vec::new();
    push_avcc_nalu(&mut avcc_h264_input, h264_sei);
    push_avcc_nalu(&mut avcc_h264_input, h264_idr);
    let annexb_h264_expected =
        avcc4_to_annexb(&avcc_h264_input, &[h264_sps, h264_pps]).expect("h264 avcc->annexb");
    let h264_nalu_types: Vec<u8> = parse_annexb(&annexb_h264_expected)
        .into_iter()
        .map(|n| nalu_type_code(VideoCodec::H264, n.payload).expect("valid h264 nalu"))
        .collect();

    let hevc_vps: &[u8] = &[
        0x40, 0x01, 0x0C, 0x01, 0xFF, 0xFF, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00,
        0x03, 0x00, 0x00, 0x03, 0x00, 0x78, 0x95, 0x98, 0x09,
    ];
    let hevc_sps: &[u8] = &[
        0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00, 0x03, 0x00, 0x00,
        0x03, 0x00, 0x78, 0xA0, 0x03, 0xC0, 0x80, 0x10, 0xE5, 0x96, 0x56, 0x69, 0x24, 0xCA,
    ];
    let hevc_pps: &[u8] = &[0x44, 0x01, 0xC1, 0x73, 0xD1, 0x89];
    let hevc_idr: &[u8] = &[
        0x26, 0x01, 0xAF, 0x08, 0x40, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
        0xBB,
    ];

    let mut avcc_hevc_input = Vec::new();
    push_avcc_nalu(&mut avcc_hevc_input, hevc_idr);
    let annexb_hevc_expected = avcc4_to_annexb(&avcc_hevc_input, &[hevc_vps, hevc_sps, hevc_pps])
        .expect("hevc avcc->annexb");
    let hevc_nalu_types: Vec<u8> = parse_annexb(&annexb_hevc_expected)
        .into_iter()
        .map(|n| nalu_type_code(VideoCodec::Hevc, n.payload).expect("valid hevc nalu"))
        .collect();

    let avcc_to_annexb = vec![
        AvccToAnnexbVector {
            id: "h264_sps_pps_sei_idr".to_owned(),
            codec: "h264".to_owned(),
            parameter_sets_hex: vec![hex::encode(h264_sps), hex::encode(h264_pps)],
            input_avcc_file: "avcc_h264_input.bin".to_owned(),
            input_avcc_sha256: sha256_hex(&avcc_h264_input),
            expected_annexb_file: "annexb_h264_expected.bin".to_owned(),
            expected_annexb_sha256: sha256_hex(&annexb_h264_expected),
            expected_nalu_types: h264_nalu_types,
        },
        AvccToAnnexbVector {
            id: "hevc_vps_sps_pps_idr".to_owned(),
            codec: "hevc".to_owned(),
            parameter_sets_hex: vec![
                hex::encode(hevc_vps),
                hex::encode(hevc_sps),
                hex::encode(hevc_pps),
            ],
            input_avcc_file: "avcc_hevc_input.bin".to_owned(),
            input_avcc_sha256: sha256_hex(&avcc_hevc_input),
            expected_annexb_file: "annexb_hevc_expected.bin".to_owned(),
            expected_annexb_sha256: sha256_hex(&annexb_hevc_expected),
            expected_nalu_types: hevc_nalu_types,
        },
    ];

    files.insert("avcc_h264_input.bin".to_owned(), avcc_h264_input);
    files.insert("annexb_h264_expected.bin".to_owned(), annexb_h264_expected);
    files.insert("avcc_hevc_input.bin".to_owned(), avcc_hevc_input);
    files.insert("annexb_hevc_expected.bin".to_owned(), annexb_hevc_expected);

    // -----------------------------------------------------------------------
    // E. NTP 4-Timestamp RTT & Clock Offset Cases
    // -----------------------------------------------------------------------
    let ntp_inputs = [
        ("lan_positive_offset", 1_000_000u64, 1_050_000, 1_050_500, 1_004_500),
        ("lan_negative_offset", 2_000_000, 1_900_000, 1_900_200, 2_001_200),
        ("usb_sub_ms", 500_000, 500_300, 500_400, 500_800),
        ("clock_skew_clamped", 1_000_000, 1_000_500, 1_005_000, 1_002_000),
    ];
    let ntp_cases = ntp_inputs
        .into_iter()
        .map(|(id, t1, t2, t3, t4)| {
            let sample = compute_ntp_sample(t1, t2, t3, t4).expect("valid ntp case");
            NtpCaseVector {
                id: id.to_owned(),
                t1_us: t1,
                t2_us: t2,
                t3_us: t3,
                t4_us: t4,
                expected_rtt_us: sample.rtt_us,
                expected_offset_us: sample.clock_offset_us,
            }
        })
        .collect();

    // -----------------------------------------------------------------------
    // F. AIMD ABR Parity Cases
    // -----------------------------------------------------------------------
    let abr_case_1_inputs: &[(u16, u32)] = &[
        (6, 5_000),
        (0, 16_000),
        (10, 20_000),
        (10, 20_000),
        (10, 20_000),
        (10, 20_000),
        (0, 5_000),
        (0, 10_000),
        (0, 5_000),
        (0, 6_000),
        (0, 7_000),
        (0, 7_999),
    ];
    let mut ctrl1 = AimdBitrateController::new(AimdConfig::wifi_1080p60()).expect("default aimd");
    let steps1 = abr_case_1_inputs
        .iter()
        .map(|&(loss_permille, rtt_us)| {
            let d = ctrl1.update(AbrSample {
                packet_loss_permille: loss_permille,
                rtt_us,
                decode_avg_us: None,
                frame_interval_us: None,
            });
            AbrStepVector {
                loss_permille,
                rtt_us,
                expected_kbps: d.target_kbps,
                expected_clean_streak: d.clean_streak,
            }
        })
        .collect();

    let cfg2 = AimdConfig {
        initial_kbps: 49_000,
        ..AimdConfig::wifi_1080p60()
    };
    let mut ctrl2 = AimdBitrateController::new(cfg2).expect("ceiling aimd");
    let steps2 = [(0u16, 4_000u32); 4]
        .iter()
        .map(|&(loss_permille, rtt_us)| {
            let d = ctrl2.update(AbrSample {
                packet_loss_permille: loss_permille,
                rtt_us,
                decode_avg_us: None,
                frame_interval_us: None,
            });
            AbrStepVector {
                loss_permille,
                rtt_us,
                expected_kbps: d.target_kbps,
                expected_clean_streak: d.clean_streak,
            }
        })
        .collect();

    let abr_cases = vec![
        AbrCaseVector {
            id: "wifi_aimd_full_cycle".to_owned(),
            min_kbps: 4_000,
            max_kbps: 50_000,
            initial_kbps: 18_000,
            steps: steps1,
        },
        AbrCaseVector {
            id: "wifi_aimd_ceiling_clamp".to_owned(),
            min_kbps: 4_000,
            max_kbps: 50_000,
            initial_kbps: 49_000,
            steps: steps2,
        },
    ];

    let manifest = VectorManifest {
        schema_version: 1,
        protocol_version: PROTOCOL_VERSION,
        magic_hex: format!("{MAGIC:04x}"),
        header_size: HEADER_LEN,
        wire_messages,
        auth_cases,
        invalid_pins,
        clipboard_hashes,
        aead_packets,
        udp_fragment_sets,
        avcc_to_annexb,
        ntp_cases,
        abr_cases,
    };

    (manifest, files)
}
