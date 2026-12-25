use screenlink_protocol::*;
use std::cmp::Ordering;

#[test]
fn mtu_byte_budget_constants_are_exact() {
    assert_eq!(HEADER_LEN, 24);
    assert_eq!(VIDEO_FRAME_SUBHEADER_LEN, 20);
    assert_eq!(AEAD_TAG_LEN, 16);
    assert_eq!(MAX_UDP_PAYLOAD, 1360);
    assert_eq!(MAX_UDP_WIRE_PAYLOAD_LEN, 1336);
    assert_eq!(MAX_UDP_VIDEO_NALU_PLAIN, 1316);
    assert_eq!(MAX_UDP_VIDEO_NALU_ENCRYPTED, 1300);
    assert_eq!(
        HEADER_LEN + VIDEO_FRAME_SUBHEADER_LEN + MAX_UDP_VIDEO_NALU_PLAIN,
        MAX_UDP_PAYLOAD
    );
    assert_eq!(
        HEADER_LEN + VIDEO_FRAME_SUBHEADER_LEN + MAX_UDP_VIDEO_NALU_ENCRYPTED + AEAD_TAG_LEN,
        MAX_UDP_PAYLOAD
    );
}

#[test]
fn single_and_boundary_fragmentation_plain_and_encrypted() {
    let meta = VideoFrameMeta {
        frame_id: 1,
        capture_pts_us: 10_000,
        encode_us: 500,
        is_keyframe: true,
        has_codec_config: true,
    };

    // Plain boundary: 1316 -> 1 frag, 1317 -> 2 frags (1316 + 1)
    let plain = UdpVideoFragmenter::new(false);
    let f1 = plain.fragment(meta, &vec![0xAA; 1316]).unwrap();
    assert_eq!(f1.len(), 1);
    assert!(!f1[0].flags.is_fragmented());
    assert!(f1[0].flags.is_end_of_frame());
    assert!(f1[0].flags.is_keyframe());
    assert!(f1[0].flags.is_codec_config());

    let f2 = plain.fragment(meta, &vec![0xAA; 1317]).unwrap();
    assert_eq!(f2.len(), 2);
    assert_eq!(f2[0].payload.nalu_bytes.len(), 1316);
    assert_eq!(f2[1].payload.nalu_bytes.len(), 1);
    assert!(f2[0].flags.is_fragmented());
    assert!(!f2[0].flags.is_end_of_frame());
    assert!(f2[1].flags.is_fragmented());
    assert!(f2[1].flags.is_end_of_frame());

    // Encrypted boundary: 1300 -> 1 frag, 1301 -> 2 frags (1300 + 1)
    let enc = UdpVideoFragmenter::new(true);
    let e1 = enc.fragment(meta, &vec![0xBB; 1300]).unwrap();
    assert_eq!(e1.len(), 1);
    assert!(!e1[0].flags.is_fragmented());
    assert!(e1[0].flags.is_end_of_frame());
    assert!(!e1[0].flags.is_encrypted()); // AEAD layer sets FLAG_ENCRYPTED

    let e2 = enc.fragment(meta, &vec![0xBB; 1301]).unwrap();
    assert_eq!(e2.len(), 2);
    assert_eq!(e2[0].payload.nalu_bytes.len(), 1300);
    assert_eq!(e2[1].payload.nalu_bytes.len(), 1);
}

#[test]
fn multi_fragment_64kib_packet_sizing_and_encrypted_udp_fit() {
    let data: Vec<u8> = (0..65_536).map(|i| (i % 251) as u8).collect();
    let meta = VideoFrameMeta {
        frame_id: 99,
        capture_pts_us: 1_234_567,
        encode_us: 2_345,
        is_keyframe: true,
        has_codec_config: false,
    };

    // Plain packets <= 1360 bytes total
    let frag_plain = UdpVideoFragmenter::new(false);
    let mut seq = 10u32;
    let packets = frag_plain.fragment_packets(meta, &data, &mut seq).unwrap();
    assert_eq!(packets.len(), 65_536usize.div_ceil(1316));
    assert_eq!(seq, 10 + packets.len() as u32);
    for (i, (hdr, payload)) in packets.iter().enumerate() {
        assert_eq!(hdr.seq, 10 + i as u32);
        assert!(hdr.flags.is_keyframe());
        assert_eq!(payload.frame_id, 99);
        assert_eq!(payload.frag_idx, i as u16);
        assert_eq!(payload.frag_count, packets.len() as u16);
        let wire = Frame {
            header: *hdr,
            payload: Payload::VideoFrame(payload.clone()),
        }
        .encode_packet(TransportKind::Udp)
        .unwrap();
        assert!(wire.len() <= MAX_UDP_PAYLOAD);
    }

    // Encrypted packets <= 1360 bytes total AFTER ChaCha20-Poly1305 AEAD tag
    let frag_enc = UdpVideoFragmenter::new(true);
    let cipher = AeadCipher::new(SessionKey::new([0x42; 32]));
    let mut seq = 100u32;
    let enc_packets = frag_enc.fragment_packets(meta, &data, &mut seq).unwrap();
    for (hdr, payload) in enc_packets {
        let raw = Frame {
            header: hdr,
            payload: Payload::VideoFrame(payload),
        }
        .to_raw()
        .unwrap();
        let encrypted = cipher
            .encrypt_frame_for_transport(&raw, Direction::HostToClient, TransportKind::Udp)
            .unwrap();
        let wire = encrypted.encode_packet(TransportKind::Udp).unwrap();
        assert!(wire.len() <= MAX_UDP_PAYLOAD);
    }
}

#[test]
fn fragmenter_error_cases() {
    let f = UdpVideoFragmenter::new(false);
    let meta = VideoFrameMeta {
        frame_id: 1,
        capture_pts_us: 0,
        encode_us: 0,
        is_keyframe: false,
        has_codec_config: false,
    };

    assert_eq!(f.fragment(meta, &[]), Err(MediaError::EmptyVideoFrame));
    assert!(matches!(
        f.fragment(meta, &vec![0u8; MAX_VIDEO_FRAME + 1]),
        Err(MediaError::FrameTooLarge { .. })
    ));

    assert!(matches!(
        UdpVideoFragmenter::with_max_udp_payload(44, false),
        Err(MediaError::InvalidMaxUdpPayload { .. })
    ));
    assert!(matches!(
        UdpVideoFragmenter::with_max_udp_payload(60, true),
        Err(MediaError::InvalidMaxUdpPayload { .. })
    ));
    assert!(matches!(
        UdpVideoFragmenter::with_max_udp_payload(1361, false),
        Err(MediaError::InvalidMaxUdpPayload { .. })
    ));

    // Tiny MTU -> TooManyFragments (> 65535)
    let tiny = UdpVideoFragmenter::with_max_udp_payload(45, false).unwrap(); // 1 B/frag
    assert!(matches!(
        tiny.fragment(meta, &vec![1u8; 65_536]),
        Err(MediaError::TooManyFragments { needed: 65_536, .. })
    ));
}

#[test]
fn reassembly_out_of_order_and_duplicate_safety() {
    let original: Vec<u8> = (0..6_000).map(|i| ((i * 19 + 7) & 0xFF) as u8).collect();
    let fragmenter = UdpVideoFragmenter::new(false);
    let frags = fragmenter
        .fragment(
            VideoFrameMeta {
                frame_id: 5,
                capture_pts_us: 55_000,
                encode_us: 900,
                is_keyframe: true,
                has_codec_config: false,
            },
            &original,
        )
        .unwrap();
    assert_eq!(frags.len(), 5);

    let mut reassembler = UdpVideoReassembler::new();
    // Feed in order [3, 0, duplicate 3, 4, 1, 2]
    assert_eq!(
        reassembler
            .push_fragment(frags[3].flags, frags[3].payload.clone(), 1000)
            .unwrap(),
        ReassembleEvent::FragmentBuffered {
            frame_id: 5,
            received: 1,
            frag_count: 5
        }
    );
    assert_eq!(
        reassembler
            .push_fragment(frags[0].flags, frags[0].payload.clone(), 1100)
            .unwrap(),
        ReassembleEvent::FragmentBuffered {
            frame_id: 5,
            received: 2,
            frag_count: 5
        }
    );
    assert_eq!(
        reassembler
            .push_fragment(frags[3].flags, frags[3].payload.clone(), 1200)
            .unwrap(),
        ReassembleEvent::DuplicateIgnored {
            frame_id: 5,
            frag_idx: 3
        }
    );
    assert_eq!(
        reassembler
            .push_fragment(frags[4].flags, frags[4].payload.clone(), 1300)
            .unwrap(),
        ReassembleEvent::FragmentBuffered {
            frame_id: 5,
            received: 3,
            frag_count: 5
        }
    );
    assert_eq!(
        reassembler
            .push_fragment(frags[1].flags, frags[1].payload.clone(), 1400)
            .unwrap(),
        ReassembleEvent::FragmentBuffered {
            frame_id: 5,
            received: 4,
            frag_count: 5
        }
    );
    match reassembler
        .push_fragment(frags[2].flags, frags[2].payload.clone(), 1500)
        .unwrap()
    {
        ReassembleEvent::FrameComplete(frame) => {
            assert_eq!(frame.frame_id, 5);
            assert_eq!(frame.capture_pts_us, 55_000);
            assert_eq!(frame.encode_us, 900);
            assert!(frame.is_keyframe);
            assert_eq!(frame.data, original);
        }
        other => panic!("expected FrameComplete, got {other:?}"),
    }
    assert_eq!(reassembler.stats().frames_completed, 1);
    assert_eq!(reassembler.stats().duplicate_fragments, 1);
}

#[test]
fn invalid_and_dos_fragments_rejected_safely() {
    let mut r = UdpVideoReassembler::new();

    // frag_count == 0
    assert_eq!(
        r.push_fragment(
            FrameFlags::NONE,
            VideoFramePayload {
                frame_id: 1,
                frag_idx: 0,
                frag_count: 0,
                capture_pts_us: 0,
                encode_us: 0,
                nalu_bytes: vec![1],
            },
            0
        ),
        Err(MediaError::ZeroFragCount)
    );

    // frag_idx >= frag_count
    assert_eq!(
        r.push_fragment(
            FrameFlags::NONE,
            VideoFramePayload {
                frame_id: 1,
                frag_idx: 3,
                frag_count: 3,
                capture_pts_us: 0,
                encode_us: 0,
                nalu_bytes: vec![1],
            },
            0
        ),
        Err(MediaError::FragIdxOutOfBounds {
            frag_idx: 3,
            frag_count: 3
        })
    );

    // Empty fragment
    assert_eq!(
        r.push_fragment(
            FrameFlags::NONE,
            VideoFramePayload {
                frame_id: 1,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: 0,
                encode_us: 0,
                nalu_bytes: vec![],
            },
            0
        ),
        Err(MediaError::EmptyFragment)
    );

    // Bogus frag_count = 65535 (BTreeMap holds only 1 entry, zero OOM!)
    assert_eq!(
        r.push_fragment(
            FrameFlags::FRAGMENTED,
            VideoFramePayload {
                frame_id: 10,
                frag_idx: 65_534,
                frag_count: u16::MAX,
                capture_pts_us: 100,
                encode_us: 10,
                nalu_bytes: vec![1, 2, 3],
            },
            1000
        )
        .unwrap(),
        ReassembleEvent::FragmentBuffered {
            frame_id: 10,
            received: 1,
            frag_count: u16::MAX
        }
    );

    // Inconsistent metadata for same frame_id
    assert_eq!(
        r.push_fragment(
            FrameFlags::FRAGMENTED,
            VideoFramePayload {
                frame_id: 10,
                frag_idx: 0,
                frag_count: 2, // mismatch!
                capture_pts_us: 100,
                encode_us: 10,
                nalu_bytes: vec![1],
            },
            1100
        ),
        Err(MediaError::InconsistentFragmentMetadata { frame_id: 10 })
    );

    // Cumulative size exceeding MAX_VIDEO_FRAME
    r.reset();
    let half_plus = vec![0xCC; (MAX_VIDEO_FRAME / 2) + 1];
    r.push_fragment(
        FrameFlags::FRAGMENTED,
        VideoFramePayload {
            frame_id: 20,
            frag_idx: 0,
            frag_count: 2,
            capture_pts_us: 200,
            encode_us: 10,
            nalu_bytes: half_plus.clone(),
        },
        2000,
    )
    .unwrap();
    assert!(matches!(
        r.push_fragment(
            FrameFlags::FRAGMENTED,
            VideoFramePayload {
                frame_id: 20,
                frag_idx: 1,
                frag_count: 2,
                capture_pts_us: 200,
                encode_us: 10,
                nalu_bytes: half_plus,
            },
            2100
        ),
        Err(MediaError::FrameTooLarge { .. })
    ));
    assert!(r.needs_idr());
}

#[test]
fn gap_detection_idr_rate_limiting_and_recovery() {
    let mut r = UdpVideoReassembler::new();

    // Frame 10: 1/3 fragments buffered
    r.push_fragment(
        FrameFlags::FRAGMENTED,
        VideoFramePayload {
            frame_id: 10,
            frag_idx: 0,
            frag_count: 3,
            capture_pts_us: 1000,
            encode_us: 100,
            nalu_bytes: vec![1; 100],
        },
        1_000_000,
    )
    .unwrap();

    // Frame 11 (non-keyframe) supersedes incomplete Frame 10 -> triggers IDR
    assert_eq!(
        r.push_fragment(
            FrameFlags::END_OF_FRAME,
            VideoFramePayload {
                frame_id: 11,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: 16_000,
                encode_us: 100,
                nalu_bytes: vec![2; 100],
            },
            1_016_000
        )
        .unwrap(),
        ReassembleEvent::FrameDroppedNeedIdr {
            dropped_frame_id: 10,
            last_good_frame_id: 0,
            reason: DropReason::IncompleteSuperseded { newer_frame_id: 11 },
            should_send_idr: true,
        }
    );
    assert!(r.needs_idr());

    // Frame 12 (non-keyframe) within 150ms -> suppressed, should_send_idr = false
    assert_eq!(
        r.push_fragment(
            FrameFlags::END_OF_FRAME,
            VideoFramePayload {
                frame_id: 12,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: 32_000,
                encode_us: 100,
                nalu_bytes: vec![3; 100],
            },
            1_050_000
        )
        .unwrap(),
        ReassembleEvent::SuppressedAwaitingIdr {
            frame_id: 12,
            last_good_frame_id: 0,
            should_send_idr: false,
        }
    );

    // Frame 13 (non-keyframe) after >= 150ms -> suppressed, should_send_idr = true (retry)
    assert_eq!(
        r.push_fragment(
            FrameFlags::END_OF_FRAME,
            VideoFramePayload {
                frame_id: 13,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: 200_000,
                encode_us: 100,
                nalu_bytes: vec![4; 100],
            },
            1_200_000
        )
        .unwrap(),
        ReassembleEvent::SuppressedAwaitingIdr {
            frame_id: 13,
            last_good_frame_id: 0,
            should_send_idr: true,
        }
    );

    // Frame 14 (KEYFRAME) heals stream cleanly!
    match r
        .push_fragment(
            FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_END_OF_FRAME),
            VideoFramePayload {
                frame_id: 14,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: 216_000,
                encode_us: 100,
                nalu_bytes: vec![5; 100],
            },
            1_216_000,
        )
        .unwrap()
    {
        ReassembleEvent::FrameComplete(f) => {
            assert_eq!(f.frame_id, 14);
            assert!(f.is_keyframe);
        }
        other => panic!("expected FrameComplete, got {other:?}"),
    }
    assert!(!r.needs_idr());

    // Frame 15 (non-keyframe) now completes normally
    assert!(matches!(
        r.push_fragment(
            FrameFlags::END_OF_FRAME,
            VideoFramePayload {
                frame_id: 15,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: 232_000,
                encode_us: 100,
                nalu_bytes: vec![6; 100],
            },
            1_232_000
        )
        .unwrap(),
        ReassembleEvent::FrameComplete(_)
    ));
}

#[test]
fn whole_frame_gap_timeout_wraparound_and_stale_protection() {
    let mut r = UdpVideoReassembler::new();

    // Complete frame u32::MAX
    assert!(matches!(
        r.push_fragment(
            FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_END_OF_FRAME),
            VideoFramePayload {
                frame_id: u32::MAX,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: 1000,
                encode_us: 50,
                nalu_bytes: vec![1],
            },
            1_000_000
        )
        .unwrap(),
        ReassembleEvent::FrameComplete(_)
    ));

    // Frame 0 wraps seamlessly without false gap!
    assert_eq!(frame_id_cmp(0, u32::MAX), Ordering::Greater);
    assert_eq!(frame_id_cmp(u32::MAX, 0), Ordering::Less);
    assert!(matches!(
        r.push_fragment(
            FrameFlags::END_OF_FRAME,
            VideoFramePayload {
                frame_id: 0,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: 2000,
                encode_us: 50,
                nalu_bytes: vec![2],
            },
            1_016_000
        )
        .unwrap(),
        ReassembleEvent::FrameComplete(_)
    ));

    // Late stale fragment from u32::MAX is silently ignored (NO IDR!)
    assert_eq!(
        r.push_fragment(
            FrameFlags::END_OF_FRAME,
            VideoFramePayload {
                frame_id: u32::MAX,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: 1000,
                encode_us: 50,
                nalu_bytes: vec![1],
            },
            1_020_000
        )
        .unwrap(),
        ReassembleEvent::IgnoredStale { frame_id: u32::MAX }
    );
    assert!(!r.needs_idr());

    // Whole-frame gap: frame 1 missing, frame 2 (non-keyframe) arrives
    assert_eq!(
        r.push_fragment(
            FrameFlags::END_OF_FRAME,
            VideoFramePayload {
                frame_id: 2,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: 4000,
                encode_us: 50,
                nalu_bytes: vec![3],
            },
            1_048_000
        )
        .unwrap(),
        ReassembleEvent::FrameDroppedNeedIdr {
            dropped_frame_id: 1,
            last_good_frame_id: 0,
            reason: DropReason::FrameGap {
                expected_frame_id: 1,
                received_frame_id: 2,
            },
            should_send_idr: true,
        }
    );

    // Timeout recovery on incomplete keyframe 3
    r.push_fragment(
        FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_FRAGMENTED),
        VideoFramePayload {
            frame_id: 3,
            frag_idx: 0,
            frag_count: 2,
            capture_pts_us: 5000,
            encode_us: 50,
            nalu_bytes: vec![4],
        },
        2_000_000,
    )
    .unwrap();
    assert_eq!(r.check_timeout(2_049_999), None);
    assert_eq!(
        r.check_timeout(2_050_000),
        Some(ReassembleEvent::FrameDroppedNeedIdr {
            dropped_frame_id: 3,
            last_good_frame_id: 0,
            reason: DropReason::Timeout,
            should_send_idr: true,
        })
    );
    assert_eq!(r.stats().frames_timed_out, 1);
}

#[test]
fn idr_rate_limiter_semantics() {
    let mut lim = IdrRateLimiter::default();
    assert_eq!(lim.remaining_cooldown_us(0), 0);
    assert!(lim.try_acquire(1_000_000));
    assert!(!lim.try_acquire(1_149_999));
    assert_eq!(lim.remaining_cooldown_us(1_149_999), 1);
    // Non-monotonic timestamp rejected cleanly
    assert!(!lim.try_acquire(900_000));
    assert!(lim.try_acquire(1_150_000));
    lim.reset();
    assert!(lim.try_acquire(0));
}

#[test]
fn late_fragment_after_keyframe_timeout_is_stale_and_recovers_on_next_keyframe() {
    let mut r = UdpVideoReassembler::new();

    // Complete initial keyframe 1
    assert!(matches!(
        r.push_fragment(
            FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_END_OF_FRAME),
            VideoFramePayload {
                frame_id: 1,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: 1000,
                encode_us: 100,
                nalu_bytes: vec![0x00, 0x00, 0x00, 0x01, 0x65, 0x01],
            },
            1_000_000,
        )
        .unwrap(),
        ReassembleEvent::FrameComplete(_)
    ));

    // Multi-fragment keyframe 3 (frag_count = 3): only frag_idx = 0 arrives
    assert_eq!(
        r.push_fragment(
            FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_FRAGMENTED),
            VideoFramePayload {
                frame_id: 3,
                frag_idx: 0,
                frag_count: 3,
                capture_pts_us: 5000,
                encode_us: 200,
                nalu_bytes: vec![0xAA; 100],
            },
            2_000_000,
        )
        .unwrap(),
        ReassembleEvent::FragmentBuffered {
            frame_id: 3,
            received: 1,
            frag_count: 3,
        }
    );

    // Timeout drops incomplete keyframe 3
    assert_eq!(
        r.check_timeout(2_050_000),
        Some(ReassembleEvent::FrameDroppedNeedIdr {
            dropped_frame_id: 3,
            last_good_frame_id: 1,
            reason: DropReason::Timeout,
            should_send_idr: true,
        })
    );
    assert!(r.needs_idr());
    assert_eq!(r.stats().frames_dropped, 1);
    assert_eq!(r.stats().frames_timed_out, 1);
    assert_eq!(r.stats().stale_fragments, 0);

    // Late frag_idx = 2 of timed-out keyframe 3 MUST be ignored as stale (no zombie ActiveFrame!)
    assert_eq!(
        r.push_fragment(
            FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_FRAGMENTED | FLAG_END_OF_FRAME),
            VideoFramePayload {
                frame_id: 3,
                frag_idx: 2,
                frag_count: 3,
                capture_pts_us: 5000,
                encode_us: 200,
                nalu_bytes: vec![0xCC; 100],
            },
            2_051_000,
        )
        .unwrap(),
        ReassembleEvent::IgnoredStale { frame_id: 3 }
    );
    // No active slot was re-opened, and counters were NOT double-incremented
    assert_eq!(r.check_timeout(2_200_000), None);
    assert!(r.needs_idr());
    assert_eq!(r.stats().frames_dropped, 1);
    assert_eq!(r.stats().frames_timed_out, 1);
    assert_eq!(r.stats().stale_fragments, 1);

    // Recovery on the next fresh multi-fragment keyframe (frame_id = 4) succeeds cleanly
    assert_eq!(
        r.push_fragment(
            FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_FRAGMENTED),
            VideoFramePayload {
                frame_id: 4,
                frag_idx: 0,
                frag_count: 2,
                capture_pts_us: 20_000,
                encode_us: 150,
                nalu_bytes: vec![0x00, 0x00, 0x00, 0x01, 0x65],
            },
            2_210_000,
        )
        .unwrap(),
        ReassembleEvent::FragmentBuffered {
            frame_id: 4,
            received: 1,
            frag_count: 2,
        }
    );
    match r
        .push_fragment(
            FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_FRAGMENTED | FLAG_END_OF_FRAME),
            VideoFramePayload {
                frame_id: 4,
                frag_idx: 1,
                frag_count: 2,
                capture_pts_us: 20_000,
                encode_us: 150,
                nalu_bytes: vec![0x88, 0x84, 0x21],
            },
            2_211_000,
        )
        .unwrap()
    {
        ReassembleEvent::FrameComplete(frame) => {
            assert_eq!(frame.frame_id, 4);
            assert!(frame.is_keyframe);
            assert_eq!(frame.data, vec![0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21]);
        }
        other => panic!("expected FrameComplete for keyframe 4, got {other:?}"),
    }
    assert!(!r.needs_idr());
    assert_eq!(r.stats().frames_completed, 2);
    assert_eq!(r.stats().frames_dropped, 1);
    assert_eq!(r.stats().frames_timed_out, 1);
}

#[test]
fn late_fragments_after_oversized_keyframe_and_suppressed_pframes_are_stale() {
    let mut r = UdpVideoReassembler::new();

    // Part A: Oversized multi-fragment keyframe 10 dropped via FrameTooLarge
    let half_plus = vec![0xDD; (MAX_VIDEO_FRAME / 2) + 1];
    assert_eq!(
        r.push_fragment(
            FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_FRAGMENTED),
            VideoFramePayload {
                frame_id: 10,
                frag_idx: 0,
                frag_count: 3,
                capture_pts_us: 1000,
                encode_us: 50,
                nalu_bytes: half_plus.clone(),
            },
            1_000_000,
        )
        .unwrap(),
        ReassembleEvent::FragmentBuffered {
            frame_id: 10,
            received: 1,
            frag_count: 3,
        }
    );
    assert!(matches!(
        r.push_fragment(
            FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_FRAGMENTED),
            VideoFramePayload {
                frame_id: 10,
                frag_idx: 1,
                frag_count: 3,
                capture_pts_us: 1000,
                encode_us: 50,
                nalu_bytes: half_plus,
            },
            1_001_000,
        ),
        Err(MediaError::FrameTooLarge { .. })
    ));
    assert!(r.needs_idr());
    assert_eq!(r.stats().frames_dropped, 1);

    // Late frag_idx = 2 of oversized keyframe 10 MUST be ignored as stale (no zombie ActiveFrame)
    assert_eq!(
        r.push_fragment(
            FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_FRAGMENTED | FLAG_END_OF_FRAME),
            VideoFramePayload {
                frame_id: 10,
                frag_idx: 2,
                frag_count: 3,
                capture_pts_us: 1000,
                encode_us: 50,
                nalu_bytes: vec![0xEE; 64],
            },
            1_002_000,
        )
        .unwrap(),
        ReassembleEvent::IgnoredStale { frame_id: 10 }
    );
    assert_eq!(r.check_timeout(1_200_000), None);
    assert_eq!(r.stats().frames_dropped, 1);
    assert_eq!(r.stats().frames_timed_out, 0);
    assert_eq!(r.stats().stale_fragments, 1);

    // Next fresh keyframe 11 recovers cleanly
    assert!(matches!(
        r.push_fragment(
            FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_END_OF_FRAME),
            VideoFramePayload {
                frame_id: 11,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: 2000,
                encode_us: 50,
                nalu_bytes: vec![0x00, 0x00, 0x00, 0x01, 0x65, 0x02],
            },
            1_210_000,
        )
        .unwrap(),
        ReassembleEvent::FrameComplete(_)
    ));
    assert!(!r.needs_idr());

    // Part B: Gapped multi-fragment P-frame 13 (frame 12 missing)
    assert_eq!(
        r.push_fragment(
            FrameFlags::FRAGMENTED,
            VideoFramePayload {
                frame_id: 13,
                frag_idx: 0,
                frag_count: 3,
                capture_pts_us: 4000,
                encode_us: 50,
                nalu_bytes: vec![0x11; 50],
            },
            1_226_000,
        )
        .unwrap(),
        ReassembleEvent::FrameDroppedNeedIdr {
            dropped_frame_id: 12,
            last_good_frame_id: 11,
            reason: DropReason::FrameGap {
                expected_frame_id: 12,
                received_frame_id: 13,
            },
            should_send_idr: true,
        }
    );
    assert_eq!(r.stats().suppressed_non_keyframes, 1);

    // Trailing fragments of gapped P-frame 13 are IgnoredStale without inflating suppressed_non_keyframes
    for frag_idx in [1u16, 2u16] {
        let flags = if frag_idx == 2 {
            FrameFlags::from_bits(FLAG_FRAGMENTED | FLAG_END_OF_FRAME)
        } else {
            FrameFlags::FRAGMENTED
        };
        assert_eq!(
            r.push_fragment(
                flags,
                VideoFramePayload {
                    frame_id: 13,
                    frag_idx,
                    frag_count: 3,
                    capture_pts_us: 4000,
                    encode_us: 50,
                    nalu_bytes: vec![0x11; 50],
                },
                1_227_000 + u64::from(frag_idx),
            )
            .unwrap(),
            ReassembleEvent::IgnoredStale { frame_id: 13 }
        );
    }
    assert_eq!(r.stats().suppressed_non_keyframes, 1);
    assert_eq!(r.check_timeout(1_400_000), None);

    // Part C: Suppressed multi-fragment P-frame 14 while awaiting IDR
    assert_eq!(
        r.push_fragment(
            FrameFlags::FRAGMENTED,
            VideoFramePayload {
                frame_id: 14,
                frag_idx: 0,
                frag_count: 3,
                capture_pts_us: 5000,
                encode_us: 50,
                nalu_bytes: vec![0x22; 50],
            },
            1_410_000,
        )
        .unwrap(),
        ReassembleEvent::SuppressedAwaitingIdr {
            frame_id: 14,
            last_good_frame_id: 11,
            should_send_idr: true,
        }
    );
    assert_eq!(r.stats().suppressed_non_keyframes, 2);

    // Trailing fragments of suppressed P-frame 14 are IgnoredStale without inflating suppressed_non_keyframes
    for frag_idx in [1u16, 2u16] {
        let flags = if frag_idx == 2 {
            FrameFlags::from_bits(FLAG_FRAGMENTED | FLAG_END_OF_FRAME)
        } else {
            FrameFlags::FRAGMENTED
        };
        assert_eq!(
            r.push_fragment(
                flags,
                VideoFramePayload {
                    frame_id: 14,
                    frag_idx,
                    frag_count: 3,
                    capture_pts_us: 5000,
                    encode_us: 50,
                    nalu_bytes: vec![0x22; 50],
                },
                1_411_000 + u64::from(frag_idx),
            )
            .unwrap(),
            ReassembleEvent::IgnoredStale { frame_id: 14 }
        );
    }
    assert_eq!(r.stats().suppressed_non_keyframes, 2);
    assert_eq!(r.stats().stale_fragments, 5);

    // Fresh keyframe 15 heals stream cleanly
    match r
        .push_fragment(
            FrameFlags::from_bits(FLAG_KEYFRAME | FLAG_END_OF_FRAME),
            VideoFramePayload {
                frame_id: 15,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: 6000,
                encode_us: 50,
                nalu_bytes: vec![0x00, 0x00, 0x00, 0x01, 0x65, 0x03],
            },
            1_420_000,
        )
        .unwrap()
    {
        ReassembleEvent::FrameComplete(frame) => {
            assert_eq!(frame.frame_id, 15);
            assert!(frame.is_keyframe);
        }
        other => panic!("expected FrameComplete for keyframe 15, got {other:?}"),
    }
    assert!(!r.needs_idr());
    assert_eq!(r.stats().frames_completed, 2);
}

