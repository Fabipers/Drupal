use screenlink_protocol::vectors::{generate_all_vectors, VectorManifest};
use screenlink_protocol::*;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors")
}

fn load_manifest() -> VectorManifest {
    let raw = fs::read_to_string(vectors_dir().join("manifest.json"))
        .expect("protocol/vectors/manifest.json must exist");
    serde_json::from_str(&raw).expect("valid manifest.json")
}

fn decode_hex_32(s: &str) -> [u8; 32] {
    let bytes = hex::decode(s).expect("valid hex");
    assert_eq!(bytes.len(), 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

#[test]
fn test_manifest_checksums_and_all_24_message_types_covered() {
    let dir = vectors_dir();
    let manifest = load_manifest();

    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.protocol_version, PROTOCOL_VERSION);
    assert_eq!(manifest.magic_hex, "534c");
    assert_eq!(manifest.header_size, HEADER_LEN);

    let mut seen_msg_types = BTreeSet::new();
    for entry in &manifest.wire_messages {
        let data = fs::read(dir.join(&entry.file)).expect(&entry.file);
        assert_eq!(data.len(), entry.byte_len, "byte_len mismatch for {}", entry.file);
        assert_eq!(sha256_hex(&data), entry.sha256, "sha256 mismatch for {}", entry.file);
        seen_msg_types.insert(entry.msg_type);
    }

    assert_eq!(seen_msg_types.len(), 24);
    for mt in MessageType::ALL {
        assert!(
            seen_msg_types.contains(&mt.as_u8()),
            "manifest wire_messages missing {:?}",
            mt
        );
    }

    for entry in &manifest.aead_packets {
        let enc = fs::read(dir.join(&entry.file)).expect(&entry.file);
        let plain = fs::read(dir.join(&entry.plaintext_file)).expect(&entry.plaintext_file);
        assert_eq!(sha256_hex(&enc), entry.sha256);
        assert_eq!(sha256_hex(&plain), entry.plaintext_sha256);
    }

    for set in &manifest.udp_fragment_sets {
        for frag in &set.fragments {
            let data = fs::read(dir.join(&frag.file)).expect(&frag.file);
            assert_eq!(data.len(), frag.byte_len);
            assert_eq!(sha256_hex(&data), frag.sha256);
        }
        let reassembled =
            fs::read(dir.join(&set.expected_reassembled_file)).expect(&set.expected_reassembled_file);
        assert_eq!(reassembled.len(), set.expected_reassembled_len);
        assert_eq!(sha256_hex(&reassembled), set.expected_reassembled_sha256);
    }

    for avcc in &manifest.avcc_to_annexb {
        let inp = fs::read(dir.join(&avcc.input_avcc_file)).expect(&avcc.input_avcc_file);
        let exp = fs::read(dir.join(&avcc.expected_annexb_file)).expect(&avcc.expected_annexb_file);
        assert_eq!(sha256_hex(&inp), avcc.input_avcc_sha256);
        assert_eq!(sha256_hex(&exp), avcc.expected_annexb_sha256);
    }
}

#[test]
fn test_wire_messages_decode_reencode_byte_for_byte() {
    let dir = vectors_dir();
    let manifest = load_manifest();

    for entry in &manifest.wire_messages {
        let bytes = fs::read(dir.join(&entry.file)).expect(&entry.file);
        let (frame, consumed) = Frame::decode_packet(&bytes, TransportKind::Tcp)
            .unwrap_or_else(|e| panic!("failed to decode {}: {e}", entry.file));
        assert_eq!(consumed, bytes.len());

        assert_eq!(frame.header.msg_type.as_u8(), entry.msg_type);
        assert_eq!(frame.header.msg_type.name(), entry.msg_name);
        assert_eq!(frame.header.channel.as_u8(), entry.channel);
        assert_eq!(frame.header.flags.bits(), entry.flags);
        assert_eq!(frame.header.reserved, entry.reserved);
        assert_eq!(frame.header.seq, entry.seq);
        assert_eq!(frame.header.timestamp_us, entry.timestamp_us);
        assert_eq!(frame.header.payload_len, entry.payload_len);

        let reencoded = frame
            .encode_packet(TransportKind::Tcp)
            .expect("reencode golden wire message");
        assert_eq!(reencoded, bytes, "byte mismatch after round-trip on {}", entry.file);
    }
}

#[test]
fn test_aead_packets_derive_decrypt_reencrypt_and_tamper() {
    let dir = vectors_dir();
    let manifest = load_manifest();

    for entry in &manifest.aead_packets {
        let enc_bytes = fs::read(dir.join(&entry.file)).expect(&entry.file);
        let plain_bytes = fs::read(dir.join(&entry.plaintext_file)).expect(&entry.plaintext_file);

        let session_nonce = decode_hex_32(&entry.session_nonce_hex);
        let client_nonce = decode_hex_32(&entry.client_nonce_hex);
        let ikm = match AuthMethod::from_u8(entry.auth_method).unwrap() {
            AuthMethod::PinHmac => derive_pin_key(entry.pin.as_deref().unwrap()).unwrap(),
            AuthMethod::TokenHmac => decode_hex_32(entry.session_token_hex.as_deref().unwrap()),
        };

        let (prk, key) = derive_aead_key_with_prk(&ikm, &session_nonce, &client_nonce).unwrap();
        assert_eq!(hex::encode(prk), entry.hkdf_prk_hex);
        assert_eq!(hex::encode(key.as_bytes()), entry.derived_key_hex);

        let direction = match entry.direction {
            0 => Direction::HostToClient,
            1 => Direction::ClientToHost,
            other => panic!("unexpected direction {other}"),
        };
        let nonce = build_aead_nonce(entry.channel, entry.seq, direction).unwrap();
        assert_eq!(hex::encode(nonce), entry.nonce_hex);

        let (enc_raw, consumed) = RawFrame::decode_packet(&enc_bytes, TransportKind::Tcp).unwrap();
        assert_eq!(consumed, enc_bytes.len());
        assert_eq!(hex::encode(enc_raw.header.encode()), entry.aad_hex);
        assert_eq!(enc_raw.payload.len(), entry.ciphertext_len);

        let cipher = AeadCipher::new(key);
        let dec_raw = cipher.decrypt_frame(&enc_raw, direction).unwrap();
        let dec_bytes = dec_raw.encode_packet(TransportKind::Tcp).unwrap();
        assert_eq!(dec_bytes, plain_bytes);

        let reenc_raw = cipher.encrypt_frame(&dec_raw, direction).unwrap();
        let reenc_bytes = reenc_raw.encode_packet(TransportKind::Tcp).unwrap();
        assert_eq!(reenc_bytes, enc_bytes);

        // Tamper check on header & tag
        let mut tampered = enc_raw.clone();
        tampered.header.timestamp_us ^= 1;
        assert_eq!(
            cipher.decrypt_frame(&tampered, direction),
            Err(CryptoError::AuthenticationFailed)
        );
        let mut tampered_tag = enc_raw;
        let last = tampered_tag.payload.len() - 1;
        tampered_tag.payload[last] ^= 0x01;
        assert_eq!(
            cipher.decrypt_frame(&tampered_tag, direction),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}

#[test]
fn test_udp_fragment_set_reassembly() {
    let dir = vectors_dir();
    let manifest = load_manifest();

    for set in &manifest.udp_fragment_sets {
        assert_eq!(set.max_udp_payload, MAX_UDP_PAYLOAD);
        let expected = fs::read(dir.join(&set.expected_reassembled_file)).unwrap();
        let mut reassembler = UdpVideoReassembler::new();
        let mut completed = None;

        for (i, frag_entry) in set.fragments.iter().enumerate() {
            let wire = fs::read(dir.join(&frag_entry.file)).unwrap();
            assert!(
                wire.len() <= MAX_UDP_PAYLOAD,
                "UDP datagram {} exceeds 1360B MTU: {}",
                frag_entry.file,
                wire.len()
            );
            let (frame, consumed) = Frame::decode_packet(&wire, TransportKind::Udp).unwrap();
            assert_eq!(consumed, wire.len());
            assert!(frame.header.payload_len as usize <= MAX_UDP_WIRE_PAYLOAD_LEN);

            let Payload::VideoFrame(vf) = frame.payload else {
                panic!("expected VideoFrame payload");
            };
            assert_eq!(vf.frag_idx, frag_entry.frag_idx);
            assert_eq!(vf.frag_count, frag_entry.frag_count);
            assert_eq!(vf.nalu_bytes.len(), frag_entry.nalu_len);

            let ev = reassembler
                .push_fragment(frame.header.flags, vf, 1_000_000 + (i as u64) * 500)
                .unwrap();
            if let ReassembleEvent::FrameComplete(done) = ev {
                completed = Some(done);
            }
        }

        let done = completed.expect("UDP fragments must reassemble completely");
        assert_eq!(done.frame_id, set.frame_id);
        assert_eq!(done.capture_pts_us, set.capture_pts_us);
        assert_eq!(done.encode_us, set.encode_us);
        assert_eq!(done.is_keyframe, set.is_keyframe);
        assert_eq!(done.data, expected);
    }
}

#[test]
fn test_avcc_to_annexb_h264_and_hevc() {
    let dir = vectors_dir();
    let manifest = load_manifest();

    for entry in &manifest.avcc_to_annexb {
        let codec = match entry.codec.as_str() {
            "h264" => VideoCodec::H264,
            "hevc" => VideoCodec::Hevc,
            other => panic!("unexpected codec {other}"),
        };
        let input_avcc = fs::read(dir.join(&entry.input_avcc_file)).unwrap();
        let expected_annexb = fs::read(dir.join(&entry.expected_annexb_file)).unwrap();

        let param_vecs: Vec<Vec<u8>> = entry
            .parameter_sets_hex
            .iter()
            .map(|h| hex::decode(h).unwrap())
            .collect();
        let param_refs: Vec<&[u8]> = param_vecs.iter().map(Vec::as_slice).collect();

        let converted = avcc4_to_annexb(&input_avcc, &param_refs).unwrap();
        assert_eq!(converted, expected_annexb);

        let actual_types: Vec<u8> = parse_annexb(&converted)
            .into_iter()
            .map(|n| nalu_type_code(codec, n.payload).unwrap())
            .collect();
        assert_eq!(actual_types, entry.expected_nalu_types);
    }
}

#[test]
fn test_ntp_and_abr_parity_cases() {
    let manifest = load_manifest();

    for case in &manifest.ntp_cases {
        let sample = compute_ntp_sample(case.t1_us, case.t2_us, case.t3_us, case.t4_us).unwrap();
        assert_eq!(sample.rtt_us, case.expected_rtt_us, "ntp rtt mismatch: {}", case.id);
        assert_eq!(
            sample.clock_offset_us, case.expected_offset_us,
            "ntp offset mismatch: {}",
            case.id
        );
    }

    for case in &manifest.abr_cases {
        let cfg = AimdConfig {
            min_kbps: case.min_kbps,
            max_kbps: case.max_kbps,
            initial_kbps: case.initial_kbps,
            ..AimdConfig::wifi_1080p60()
        };
        let mut ctrl = AimdBitrateController::new(cfg).unwrap();
        for (idx, step) in case.steps.iter().enumerate() {
            let d = ctrl.update(AbrSample {
                packet_loss_permille: step.loss_permille,
                rtt_us: step.rtt_us,
                decode_avg_us: None,
                frame_interval_us: None,
            });
            assert_eq!(
                d.target_kbps, step.expected_kbps,
                "abr kbps mismatch in {} step {}",
                case.id, idx
            );
            assert_eq!(
                d.clean_streak, step.expected_clean_streak,
                "abr streak mismatch in {} step {}",
                case.id, idx
            );
        }
    }
}

#[test]
fn test_auth_and_clipboard_cases() {
    let manifest = load_manifest();

    for case in &manifest.auth_cases {
        let session_nonce = decode_hex_32(&case.session_nonce_hex);
        let client_nonce = decode_hex_32(&case.client_nonce_hex);
        let expected_mac = decode_hex_32(&case.expected_mac_hex);

        match AuthMethod::from_u8(case.auth_method).unwrap() {
            AuthMethod::PinHmac => {
                let pin = case.pin.as_deref().unwrap();
                let pin_key = derive_pin_key(pin).unwrap();
                assert_eq!(Some(hex::encode(pin_key)), case.pin_key_hex);
                let mac = compute_pin_challenge_mac(pin, &session_nonce, &client_nonce).unwrap();
                assert_eq!(mac, expected_mac);
                assert!(
                    verify_pin_challenge_mac(pin, &session_nonce, &client_nonce, &expected_mac)
                        .unwrap()
                );
            }
            AuthMethod::TokenHmac => {
                let token = decode_hex_32(case.session_token_hex.as_deref().unwrap());
                let mac = compute_token_challenge_mac(&token, &session_nonce, &client_nonce).unwrap();
                assert_eq!(mac, expected_mac);
                assert!(verify_token_challenge_mac(
                    &token,
                    &session_nonce,
                    &client_nonce,
                    &expected_mac
                )
                .unwrap());
            }
        }
    }

    for bad_pin in &manifest.invalid_pins {
        assert_eq!(validate_pin(bad_pin), Err(CryptoError::InvalidPin));
    }

    for clip in &manifest.clipboard_hashes {
        assert_eq!(clipboard_sha256_hex(&clip.text), clip.expected_sha256_hex);
    }
}

#[test]
fn test_checked_in_vectors_match_generator_zero_drift() {
    let dir = vectors_dir();
    let (generated_manifest, generated_files) = generate_all_vectors();

    assert_eq!(generated_files.len(), 37);

    let mut expected_manifest_json = serde_json::to_string_pretty(&generated_manifest).unwrap();
    expected_manifest_json.push('\n');
    let disk_manifest_json = fs::read_to_string(dir.join("manifest.json")).unwrap();
    assert_eq!(
        disk_manifest_json, expected_manifest_json,
        "manifest.json on disk has drifted from generate_all_vectors()"
    );

    for (name, expected_bytes) in &generated_files {
        let disk_bytes = fs::read(dir.join(name))
            .unwrap_or_else(|e| panic!("missing golden file {name}: {e}"));
        assert_eq!(
            &disk_bytes, expected_bytes,
            "golden vector {name} on disk has drifted from generate_all_vectors()"
        );
    }
}
