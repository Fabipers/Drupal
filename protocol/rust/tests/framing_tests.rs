use screenlink_protocol::*;

fn all_24_sample_frames() -> Vec<Frame> {
    vec![
        Frame::new(
            FrameFlags::NONE,
            1,
            100,
            Payload::Hello(HelloPayload {
                client_proto_ver: 1,
                caps_flags: CAP_H264 | CAP_HEVC | CAP_OPUS | CAP_AEAD_CHACHA20,
                max_w: 2560,
                max_h: 1600,
                max_fps: 120,
                dpi: 264,
                device_name: "Tablet Español".to_owned(),
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            2,
            200,
            Payload::HelloAck(HelloAckPayload {
                host_proto_ver: 1,
                caps_flags: CAP_H264 | CAP_UDP_MEDIA,
                os_type: OsType::Linux,
                auth_required: true,
                udp_media_port: DEFAULT_MEDIA_PORT,
                session_nonce: [0x11; 32],
                host_name: "Desktop-PC".to_owned(),
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            3,
            300,
            Payload::AuthRequest(AuthRequestPayload {
                auth_method: AuthMethod::PinHmac,
                client_nonce: [0x22; 32],
                hmac_sha256: [0x33; 32],
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            4,
            350,
            Payload::AuthRequest(AuthRequestPayload {
                auth_method: AuthMethod::TokenHmac,
                client_nonce: [0x24; 32],
                hmac_sha256: [0x35; 32],
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            5,
            400,
            Payload::AuthResult(AuthResultPayload {
                status: AuthStatus::Ok,
                session_token: [0x44; 32],
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            6,
            500,
            Payload::DisplayConfigReq(DisplayConfigReqPayload {
                width: 1920,
                height: 1080,
                fps: 60,
                dpi: 160,
                codec: VideoCodec::H264,
                bitrate_kbps: 18_000,
                display_mode: DisplayMode::Extend,
                rotation: Rotation::Deg90,
                audio_codec: AudioCodec::Opus,
                transport_mode: TransportMode::UdpMedia,
                client_udp_port: 50_000,
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            7,
            600,
            Payload::DisplayConfigAck(DisplayConfigAckPayload {
                status: DisplayConfigStatus::FallbackMirror,
                actual_w: 1920,
                actual_h: 1080,
                actual_fps: 60,
                actual_codec: VideoCodec::Hevc,
                actual_bitrate_kbps: 20_000,
                actual_display_mode: DisplayMode::Mirror,
                encoder_name: "OpenH264".to_owned(),
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            8,
            700,
            Payload::Ping(PingPayload {
                ping_id: 99,
                t1_sender_us: 123_456_789,
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            9,
            800,
            Payload::Pong(PongPayload {
                ping_id: 99,
                t1_sender_us: 123_456_789,
                t2_recv_us: 123_457_000,
                t3_send_us: 123_457_050,
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            10,
            900,
            Payload::Heartbeat(HeartbeatPayload { uptime_ms: 42_000 }),
        ),
        Frame::new(
            FrameFlags::NONE,
            11,
            1000,
            Payload::Disconnect(DisconnectPayload {
                reason: DisconnectReason::HostShutdown,
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            12,
            1100,
            Payload::Error(ErrorPayload {
                error_code: ErrorCode::PermissionDenied,
                msg: "TCC Screen Recording required".to_owned(),
            }),
        ),
        Frame::new(
            FrameFlags::CODEC_CONFIG,
            13,
            1200,
            Payload::VideoConfig(VideoConfigPayload {
                config_annex_b: vec![0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E],
            }),
        ),
        Frame::new(
            FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_END_OF_FRAME),
            14,
            1300,
            Payload::VideoFrame(VideoFramePayload {
                frame_id: 77,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: 1300,
                encode_us: 800,
                nalu_bytes: vec![0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84],
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            15,
            1400,
            Payload::IdrRequest(IdrRequestPayload {
                last_good_frame_id: 76,
                reason: IdrReason::Unfreeze,
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            16,
            1500,
            Payload::BitrateAdapt(BitrateAdaptPayload {
                target_bitrate_kbps: 13_500,
                packet_loss_permille: 8,
                decode_avg_us: 4_100,
                rtt_us: 12_000,
            }),
        ),
        Frame::new(
            FrameFlags::CODEC_CONFIG,
            17,
            1600,
            Payload::AudioConfig(AudioConfigPayload {
                codec: AudioCodec::Pcm16Le,
                sample_rate: 48_000,
                channels: 2,
                frame_samples: 480,
            }),
        ),
        Frame::new(
            FrameFlags::END_OF_FRAME,
            18,
            1700,
            Payload::AudioFrame(AudioFramePayload {
                audio_pts_us: 1700,
                sample_count: 480,
                data: vec![0x10, 0x20, 0x30, 0x40],
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            19,
            1800,
            Payload::InputMouseMove(InputMouseMovePayload::Absolute {
                x_norm: 65_535,
                y_norm: 0,
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            20,
            1850,
            Payload::InputMouseMove(InputMouseMovePayload::Relative {
                dx: i16::MIN,
                dy: i16::MAX,
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            21,
            1900,
            Payload::InputMouseBtn(InputMouseBtnPayload {
                button: MouseButton::Forward,
                state: ButtonState::Up,
                x_norm: 1000,
                y_norm: 2000,
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            22,
            2000,
            Payload::InputMouseScroll(InputMouseScrollPayload {
                dx_px: -240,
                dy_px: 360,
                x_norm: 32_768,
                y_norm: 32_768,
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            23,
            2100,
            Payload::InputKey(InputKeyPayload {
                usb_hid_usage: 0x0004,
                state: ButtonState::Down,
                modifiers: MOD_LEFT_CTRL | MOD_LEFT_SHIFT | MOD_RIGHT_META,
                utf8: "ñáéíóú¿¡".to_owned(),
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            24,
            2200,
            Payload::InputTouch(InputTouchPayload {
                pointers: vec![
                    TouchPointer {
                        pointer_id: 1,
                        action: TouchAction::Down,
                        x_norm: 100,
                        y_norm: 200,
                        pressure: 30_000,
                    },
                    TouchPointer {
                        pointer_id: 2,
                        action: TouchAction::Cancel,
                        x_norm: 50_000,
                        y_norm: 60_000,
                        pressure: 0,
                    },
                ],
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            25,
            2300,
            Payload::InputStylus(InputStylusPayload {
                action: StylusAction::Cancel,
                tool_flags: STYLUS_TOOL_ERASER | STYLUS_TOOL_BARREL2 | STYLUS_TOOL_INVERTED,
                x_norm: 12_345,
                y_norm: 54_321,
                pressure: 65_535,
                tilt_x_deg: -90,
                tilt_y_deg: 90,
                orientation: 65_535,
            }),
        ),
        Frame::new(
            FrameFlags::NONE,
            26,
            2400,
            Payload::ClipboardSync(ClipboardSyncPayload {
                mime_type: ClipboardMimeType::TextPlainUtf8,
                seq: 7,
                text: "¡Hola mundo! ñá¿".to_owned(),
            }),
        ),
    ]
}

#[test]
fn round_trip_all_24_message_types_byte_exact() {
    let frames = all_24_sample_frames();
    let mut seen_types = std::collections::BTreeSet::new();

    for frame in frames {
        seen_types.insert(frame.header.msg_type.as_u8());
        let wire = frame
            .encode_packet(TransportKind::Tcp)
            .expect("encode succeeds");
        assert_eq!(wire.len(), HEADER_LEN + frame.payload.encoded_len());

        let (decoded, consumed) =
            Frame::decode_packet(&wire, TransportKind::Tcp).expect("decode succeeds");
        assert_eq!(consumed, wire.len());
        assert_eq!(decoded, frame);

        let reencoded = decoded
            .encode_packet(TransportKind::Tcp)
            .expect("reencode succeeds");
        assert_eq!(reencoded, wire);
    }

    // All 24 canonical message types must have been exercised.
    assert_eq!(seen_types.len(), 24);
    for mt in MessageType::ALL {
        assert!(seen_types.contains(&mt.as_u8()), "missing {mt:?}");
    }
}

#[test]
fn tcp_stream_concatenated_frames_decode_incrementally() {
    let frames = all_24_sample_frames();
    let mut stream = Vec::new();
    for f in &frames {
        stream.extend_from_slice(&f.encode_packet(TransportKind::Tcp).unwrap());
    }

    let mut offset = 0;
    let mut decoded_all = Vec::new();
    while offset < stream.len() {
        let (frame, consumed) =
            Frame::decode_packet(&stream[offset..], TransportKind::Tcp).unwrap();
        offset += consumed;
        decoded_all.push(frame);
    }
    assert_eq!(offset, stream.len());
    assert_eq!(decoded_all, frames);
}

#[test]
fn header_rejection_matrix() {
    let valid = Frame::new(
        FrameFlags::NONE,
        1,
        100,
        Payload::Heartbeat(HeartbeatPayload { uptime_ms: 1 }),
    )
    .encode_packet(TransportKind::Tcp)
    .unwrap();

    // Truncated headers 0..23
    for len in 0..HEADER_LEN {
        assert!(matches!(
            FrameHeader::decode(&valid[..len]),
            Err(ProtocolError::Truncated { .. })
        ));
    }

    // Bad magic
    for bad_magic in [[0x00, 0x00], [0x53, 0x4D]] {
        let mut buf = valid.clone();
        buf[0..2].copy_from_slice(&bad_magic);
        assert!(matches!(
            FrameHeader::decode(&buf),
            Err(ProtocolError::InvalidMagic(_))
        ));
    }

    // Bad version
    for bad_ver in [0u8, 2u8, 255u8] {
        let mut buf = valid.clone();
        buf[2] = bad_ver;
        assert!(matches!(
            FrameHeader::decode(&buf),
            Err(ProtocolError::UnsupportedVersion(v)) if v == bad_ver
        ));
    }

    // Unknown msg_type
    for bad_type in [0x00u8, 0x0B, 0xFF] {
        let mut buf = valid.clone();
        buf[3] = bad_type;
        assert!(matches!(
            FrameHeader::decode(&buf),
            Err(ProtocolError::UnknownMessageType(t)) if t == bad_type
        ));
    }

    // Unknown channel
    let mut buf = valid.clone();
    buf[5] = 0x05;
    assert!(matches!(
        FrameHeader::decode(&buf),
        Err(ProtocolError::UnknownChannel(0x05))
    ));

    // Channel mismatch (HEARTBEAT is Control=0x00, force Video=0x01)
    let mut buf = valid.clone();
    buf[5] = Channel::Video.as_u8();
    assert!(matches!(
        FrameHeader::decode(&buf),
        Err(ProtocolError::ChannelMismatch { .. })
    ));

    // Truncated payload
    assert!(matches!(
        Frame::decode_packet(&valid[..valid.len() - 1], TransportKind::Tcp),
        Err(ProtocolError::Truncated { .. })
    ));

    // UDP trailing garbage rejected
    let mut udp_extra = valid.clone();
    udp_extra.push(0x99);
    assert!(matches!(
        Frame::decode_packet(&udp_extra, TransportKind::Udp),
        Err(ProtocolError::TrailingBytes { .. })
    ));
}

#[test]
fn payload_size_caps_and_overflow_guards() {
    // u32::MAX payload_len must fail validation without OOM
    let hdr = FrameHeader::new(MessageType::Heartbeat, FrameFlags::NONE, 1, 0, u32::MAX);
    assert!(matches!(
        hdr.validate_payload_len(TransportKind::Tcp),
        Err(ProtocolError::PayloadTooLarge { .. })
    ));
    assert!(matches!(
        hdr.validate_payload_len(TransportKind::Udp),
        Err(ProtocolError::PayloadTooLarge { .. })
    ));

    // Control cap: 1 MiB OK, 1 MiB + 1 rejected
    assert!(FrameHeader::new(
        MessageType::Error,
        FrameFlags::NONE,
        1,
        0,
        MAX_CONTROL_PAYLOAD as u32
    )
    .validate_payload_len(TransportKind::Tcp)
    .is_ok());
    assert!(matches!(
        FrameHeader::new(
            MessageType::Error,
            FrameFlags::NONE,
            1,
            0,
            (MAX_CONTROL_PAYLOAD + 1) as u32
        )
        .validate_payload_len(TransportKind::Tcp),
        Err(ProtocolError::PayloadTooLarge { .. })
    ));

    // Video TCP cap: 8 MiB OK, 8 MiB + 1 rejected
    assert!(FrameHeader::new(
        MessageType::VideoFrame,
        FrameFlags::NONE,
        1,
        0,
        MAX_VIDEO_FRAME as u32
    )
    .validate_payload_len(TransportKind::Tcp)
    .is_ok());
    assert!(matches!(
        FrameHeader::new(
            MessageType::VideoFrame,
            FrameFlags::NONE,
            1,
            0,
            (MAX_VIDEO_FRAME + 1) as u32
        )
        .validate_payload_len(TransportKind::Tcp),
        Err(ProtocolError::PayloadTooLarge { .. })
    ));

    // UDP wire payload cap: 1336 B (total datagram 1360 B) OK, 1337 B rejected
    assert!(FrameHeader::new(
        MessageType::VideoFrame,
        FrameFlags::NONE,
        1,
        0,
        MAX_UDP_WIRE_PAYLOAD_LEN as u32
    )
    .validate_payload_len(TransportKind::Udp)
    .is_ok());
    assert!(matches!(
        FrameHeader::new(
            MessageType::VideoFrame,
            FrameFlags::NONE,
            1,
            0,
            (MAX_UDP_WIRE_PAYLOAD_LEN + 1) as u32
        )
        .validate_payload_len(TransportKind::Udp),
        Err(ProtocolError::PayloadTooLarge { .. })
    ));

    // Encrypted payload < 16 B rejected
    assert!(matches!(
        FrameHeader::new(MessageType::Heartbeat, FrameFlags::ENCRYPTED, 1, 0, 15)
            .validate_payload_len(TransportKind::Tcp),
        Err(ProtocolError::InvalidCiphertextLength { actual: 15 })
    ));

    // Clipboard exact 1 MiB UTF-8 text fits inside MAX_CLIPBOARD_PAYLOAD (1 MiB + 9 B)
    let max_clip = Frame::new(
        FrameFlags::NONE,
        1,
        0,
        Payload::ClipboardSync(ClipboardSyncPayload {
            mime_type: ClipboardMimeType::TextPlainUtf8,
            seq: 1,
            text: "a".repeat(MAX_CLIPBOARD),
        }),
    );
    let wire = max_clip.encode_packet(TransportKind::Tcp).unwrap();
    assert_eq!(wire.len(), HEADER_LEN + MAX_CLIPBOARD_PAYLOAD);
    let (dec, _) = Frame::decode_packet(&wire, TransportKind::Tcp).unwrap();
    assert_eq!(dec, max_clip);

    // Clipboard 1 MiB + 1 rejected
    let over_clip = Payload::ClipboardSync(ClipboardSyncPayload {
        mime_type: ClipboardMimeType::TextPlainUtf8,
        seq: 2,
        text: "a".repeat(MAX_CLIPBOARD + 1),
    });
    assert!(matches!(
        over_clip.encode(),
        Err(ProtocolError::InvalidField {
            field: "text_utf8",
            ..
        })
    ));
}

#[test]
fn forward_compatibility_preserves_reserved_and_upper_flags_for_aad() {
    let mut wire = Frame::new(
        FrameFlags::NONE,
        5,
        1000,
        Payload::Heartbeat(HeartbeatPayload { uptime_ms: 999 }),
    )
    .encode_packet(TransportKind::Tcp)
    .unwrap();

    // Set reserved upper flags bits (0xE0) and non-zero reserved u16 (0xBEEF)
    wire[4] = 0xE0;
    wire[6] = 0xBE;
    wire[7] = 0xEF;

    let (decoded, consumed) = Frame::decode_packet(&wire, TransportKind::Tcp).unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(decoded.header.reserved, 0xBEEF);
    assert_eq!(decoded.header.flags.bits(), 0xE0);
    // Exact wire bytes preserved for AEAD AAD!
    assert_eq!(decoded.header.encode(), wire[..HEADER_LEN]);

    // Fresh headers always encode reserved = 0x0000
    let fresh = FrameHeader::new(MessageType::Heartbeat, FrameFlags::NONE, 5, 1000, 8);
    assert_eq!(fresh.reserved, 0x0000);
}

#[test]
fn field_validation_and_trailing_bytes_rejected() {
    // Trailing bytes on every structured message type (21 of 24)
    for frame in all_24_sample_frames() {
        let mt = frame.header.msg_type;
        if matches!(
            mt,
            MessageType::VideoConfig | MessageType::VideoFrame | MessageType::AudioFrame
        ) {
            continue;
        }
        let mut raw_payload = frame.payload.encode().unwrap();
        raw_payload.push(0x00);
        assert!(
            matches!(
                Payload::decode(mt, &raw_payload),
                Err(ProtocolError::TrailingBytes { .. })
            ),
            "expected TrailingBytes for {mt:?}"
        );
    }

    // Invalid UTF-8 in INPUT_KEY
    let bad_utf8_key = [0x00, 0x04, 0x01, 0x00, 0x02, 0xFF, 0xFE];
    assert!(matches!(
        Payload::decode(MessageType::InputKey, &bad_utf8_key),
        Err(ProtocolError::InvalidUtf8 { field: "utf8" })
    ));

    // Stylus tilt out of -90..=90
    let mut bad_stylus = Payload::InputStylus(InputStylusPayload {
        action: StylusAction::Move,
        tool_flags: 0,
        x_norm: 0,
        y_norm: 0,
        pressure: 0,
        tilt_x_deg: 0,
        tilt_y_deg: 0,
        orientation: 0,
    })
    .encode()
    .unwrap();
    bad_stylus[8] = (-91i8) as u8;
    assert!(matches!(
        Payload::decode(MessageType::InputStylus, &bad_stylus),
        Err(ProtocolError::InvalidField {
            field: "tilt_x_deg",
            ..
        })
    ));
    bad_stylus[8] = 0;
    bad_stylus[9] = 91u8;
    assert!(matches!(
        Payload::decode(MessageType::InputStylus, &bad_stylus),
        Err(ProtocolError::InvalidField {
            field: "tilt_y_deg",
            ..
        })
    ));

    // Touch pointer_count 0 and 33
    assert!(matches!(
        Payload::decode(MessageType::InputTouch, &[0]),
        Err(ProtocolError::InvalidField {
            field: "pointer_count",
            ..
        })
    ));
    assert!(matches!(
        Payload::decode(MessageType::InputTouch, &[33]),
        Err(ProtocolError::InvalidField {
            field: "pointer_count",
            ..
        })
    ));

    // VIDEO_FRAME frag_count == 0, frag_idx >= frag_count, empty nalu_bytes
    assert!(Payload::VideoFrame(VideoFramePayload {
        frame_id: 1,
        frag_idx: 0,
        frag_count: 0,
        capture_pts_us: 0,
        encode_us: 0,
        nalu_bytes: vec![1],
    })
    .encode()
    .is_err());
    assert!(Payload::VideoFrame(VideoFramePayload {
        frame_id: 1,
        frag_idx: 2,
        frag_count: 2,
        capture_pts_us: 0,
        encode_us: 0,
        nalu_bytes: vec![1],
    })
    .encode()
    .is_err());
    assert!(Payload::VideoFrame(VideoFramePayload {
        frame_id: 1,
        frag_idx: 0,
        frag_count: 1,
        capture_pts_us: 0,
        encode_us: 0,
        nalu_bytes: vec![],
    })
    .encode()
    .is_err());

    // Empty VIDEO_CONFIG & AUDIO_FRAME rejected
    assert!(Payload::decode(MessageType::VideoConfig, &[]).is_err());
    assert!(Payload::decode(MessageType::AudioFrame, &[0; 10]).is_err());

    // AUDIO_CONFIG rejects codec=Off (0)
    assert!(Payload::AudioConfig(AudioConfigPayload {
        codec: AudioCodec::Off,
        sample_rate: 48_000,
        channels: 2,
        frame_samples: 480,
    })
    .encode()
    .is_err());

    // DisplayConfigReq preset bounds
    let valid_req = DisplayConfigReqPayload {
        width: 1920,
        height: 1080,
        fps: 60,
        dpi: 264,
        codec: VideoCodec::H264,
        bitrate_kbps: 18_000,
        display_mode: DisplayMode::Extend,
        rotation: Rotation::Deg0,
        audio_codec: AudioCodec::Off,
        transport_mode: TransportMode::TcpMedia,
        client_udp_port: 0,
    };
    assert!(valid_req.validate_preset_bounds().is_ok());

    let mut odd_w = valid_req;
    odd_w.width = 1921;
    assert!(odd_w.validate_preset_bounds().is_err());

    let mut tiny_h = valid_req;
    tiny_h.height = 478;
    assert!(tiny_h.validate_preset_bounds().is_err());

    // Unknown error code round-trips cleanly for forward compatibility
    let unknown_err = Frame::new(
        FrameFlags::NONE,
        1,
        0,
        Payload::Error(ErrorPayload {
            error_code: ErrorCode::Unknown(0x9999),
            msg: "future error".to_owned(),
        }),
    );
    let wire = unknown_err.encode_packet(TransportKind::Tcp).unwrap();
    let (dec, _) = Frame::decode_packet(&wire, TransportKind::Tcp).unwrap();
    assert_eq!(dec, unknown_err);
}
