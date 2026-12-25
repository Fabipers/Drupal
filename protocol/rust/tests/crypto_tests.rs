use hkdf::Hkdf;
use screenlink_protocol::*;
use sha2::Sha256;
use std::collections::BTreeSet;

#[test]
fn pin_validation_and_rejection_sampled_generation() {
    for valid in ["000000", "482913", "999999"] {
        assert!(validate_pin(valid).is_ok());
    }
    for invalid in [
        "",
        "12345",
        "1234567",
        "12345a",
        " 12345",
        "+12345",
        "١٢٣٤٥٦",
    ] {
        assert_eq!(validate_pin(invalid), Err(CryptoError::InvalidPin));
    }

    let mut unique = BTreeSet::new();
    for _ in 0..1000 {
        let p = generate_pin();
        assert!(validate_pin(&p).is_ok());
        unique.insert(p);
    }
    assert!(unique.len() > 900, "PIN generator must have high entropy");
}

#[test]
fn hmac_challenge_response_pin_and_token_constant_time() {
    let session_nonce = [0x11; 32];
    let client_nonce = [0x22; 32];
    let token = [0x55; 32];

    let pin_mac = compute_pin_challenge_mac("482913", &session_nonce, &client_nonce).unwrap();
    assert!(verify_pin_challenge_mac("482913", &session_nonce, &client_nonce, &pin_mac).unwrap());
    // Wrong PIN
    assert!(!verify_pin_challenge_mac("482914", &session_nonce, &client_nonce, &pin_mac).unwrap());
    // Swapped nonces
    assert!(!verify_pin_challenge_mac("482913", &client_nonce, &session_nonce, &pin_mac).unwrap());
    // Flipped MAC bit
    let mut bad_mac = pin_mac;
    bad_mac[31] ^= 0x01;
    assert!(!verify_pin_challenge_mac("482913", &session_nonce, &client_nonce, &bad_mac).unwrap());

    // All-zero nonces & tokens rejected
    assert_eq!(
        compute_pin_challenge_mac("482913", &[0u8; 32], &client_nonce),
        Err(CryptoError::InvalidNonce)
    );
    assert_eq!(
        compute_pin_challenge_mac("482913", &session_nonce, &[0u8; 32]),
        Err(CryptoError::InvalidNonce)
    );
    assert_eq!(
        compute_token_challenge_mac(&[0u8; 32], &session_nonce, &client_nonce),
        Err(CryptoError::InvalidToken)
    );

    // Token challenge & constant-time candidate matching
    let tok_mac = compute_token_challenge_mac(&token, &session_nonce, &client_nonce).unwrap();
    assert!(verify_token_challenge_mac(&token, &session_nonce, &client_nonce, &tok_mac).unwrap());

    let candidates = vec![
        ("dev-1", [0x10; 32]),
        ("dev-2", [0x20; 32]),
        ("dev-3", token),
        ("dev-4", [0x40; 32]),
        ("dev-5", [0x60; 32]),
    ];
    assert_eq!(
        match_token_challenge(&candidates, &session_nonce, &client_nonce, &tok_mac).unwrap(),
        Some(&"dev-3")
    );
    assert_eq!(
        match_token_challenge(&candidates, &session_nonce, &client_nonce, &bad_mac).unwrap(),
        None
    );
}

#[test]
fn hkdf_rfc5869_test_case_1_and_session_key_redaction() {
    // RFC 5869 Appendix A.1 Test Case 1 cross-check
    let ikm = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
    let salt = hex::decode("000102030405060708090a0b0c").unwrap();
    let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
    let expected_prk = "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5";
    let expected_okm =
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";

    let (prk, hk) = Hkdf::<Sha256>::extract(Some(&salt), &ikm);
    assert_eq!(hex::encode(prk), expected_prk);
    let mut okm = [0u8; 42];
    hk.expand(&info, &mut okm).unwrap();
    assert_eq!(hex::encode(okm), expected_okm);

    // Domain-separated key derivation produces unique keys per input
    let sn1 = [0x11; 32];
    let sn2 = [0x12; 32];
    let cn1 = [0xA1; 32];
    let cn2 = [0xA2; 32];

    let k1 = derive_aead_key_from_pin("482913", &sn1, &cn1).unwrap();
    let k2 = derive_aead_key_from_pin("482913", &sn2, &cn1).unwrap();
    let k3 = derive_aead_key_from_pin("482913", &sn1, &cn2).unwrap();
    let k4 = derive_aead_key_from_pin("482914", &sn1, &cn1).unwrap();
    let k5 = derive_aead_key_from_token(&[0x55; 32], &sn1, &cn1).unwrap();
    assert_ne!(k1, k2);
    assert_ne!(k1, k3);
    assert_ne!(k1, k4);
    assert_ne!(k1, k5);

    // Debug output MUST redact secret bytes
    let key_dbg = format!("{k1:?}");
    assert!(key_dbg.contains("REDACTED"));
    assert!(!key_dbg.contains(&hex::encode(k1.as_bytes())));

    let cipher = AeadCipher::new(k1);
    let cipher_dbg = format!("{cipher:?}");
    assert!(cipher_dbg.contains("REDACTED"));
}

#[test]
fn aead_nonce_layout_roundtrip_tamper_matrix_and_guards() {
    // Nonce layout check
    let n_h2c = build_aead_nonce(0x04, 0x0102_0304, Direction::HostToClient).unwrap();
    assert_eq!(
        n_h2c,
        [0x04, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00]
    );
    let n_c2h = build_aead_nonce(0x03, 0x0102_0304, Direction::ClientToHost).unwrap();
    assert_eq!(
        n_c2h,
        [0x03, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x01]
    );
    assert_eq!(
        build_aead_nonce(0x00, u32::MAX, Direction::HostToClient),
        Err(CryptoError::NonceExhausted)
    );

    let key = derive_aead_key_from_pin("482913", &[0x11; 32], &[0x22; 32]).unwrap();
    let cipher = AeadCipher::new(key);

    let plain_frame = Frame::new(
        FrameFlags::NONE,
        42,
        9_876_543,
        Payload::InputKey(InputKeyPayload {
            usb_hid_usage: 0x0033,
            state: ButtonState::Down,
            modifiers: MOD_LEFT_SHIFT,
            utf8: "Ñ".to_owned(),
        }),
    )
    .to_raw()
    .unwrap();

    let encrypted = cipher
        .encrypt_frame(&plain_frame, Direction::ClientToHost)
        .unwrap();
    assert!(encrypted.header.flags.is_encrypted());
    assert_eq!(
        encrypted.payload.len(),
        plain_frame.payload.len() + AEAD_TAG_LEN
    );
    assert_eq!(
        encrypted.header.payload_len as usize,
        encrypted.payload.len()
    );

    // Round-trip decrypt
    let decrypted = cipher
        .decrypt_frame(&encrypted, Direction::ClientToHost)
        .unwrap();
    assert_eq!(decrypted, plain_frame);

    // Tamper matrix: every header field, ciphertext byte, tag byte, direction, and wrong key
    // 1. Magic
    let mut t = encrypted.clone();
    t.header.magic ^= 0x0001;
    assert_eq!(
        cipher.decrypt_frame(&t, Direction::ClientToHost),
        Err(CryptoError::AuthenticationFailed)
    );
    // 2. Version
    let mut t = encrypted.clone();
    t.header.version ^= 0x01;
    assert_eq!(
        cipher.decrypt_frame(&t, Direction::ClientToHost),
        Err(CryptoError::AuthenticationFailed)
    );
    // 3. MsgType
    let mut t = encrypted.clone();
    t.header.msg_type = MessageType::InputMouseBtn;
    assert_eq!(
        cipher.decrypt_frame(&t, Direction::ClientToHost),
        Err(CryptoError::AuthenticationFailed)
    );
    // 4. Flags (flip KEYFRAME bit while keeping ENCRYPTED set)
    let mut t = encrypted.clone();
    t.header.flags = t.header.flags.with(FLAG_KEYFRAME);
    assert_eq!(
        cipher.decrypt_frame(&t, Direction::ClientToHost),
        Err(CryptoError::AuthenticationFailed)
    );
    // 5. Channel
    let mut t = encrypted.clone();
    t.header.channel = Channel::Control;
    assert_eq!(
        cipher.decrypt_frame(&t, Direction::ClientToHost),
        Err(CryptoError::AuthenticationFailed)
    );
    // 6. Reserved
    let mut t = encrypted.clone();
    t.header.reserved ^= 0x0001;
    assert_eq!(
        cipher.decrypt_frame(&t, Direction::ClientToHost),
        Err(CryptoError::AuthenticationFailed)
    );
    // 7. Seq
    let mut t = encrypted.clone();
    t.header.seq += 1;
    assert_eq!(
        cipher.decrypt_frame(&t, Direction::ClientToHost),
        Err(CryptoError::AuthenticationFailed)
    );
    // 8. Timestamp
    let mut t = encrypted.clone();
    t.header.timestamp_us ^= 0x01;
    assert_eq!(
        cipher.decrypt_frame(&t, Direction::ClientToHost),
        Err(CryptoError::AuthenticationFailed)
    );
    // 9. Ciphertext body flip
    let mut t = encrypted.clone();
    t.payload[0] ^= 0x80;
    assert_eq!(
        cipher.decrypt_frame(&t, Direction::ClientToHost),
        Err(CryptoError::AuthenticationFailed)
    );
    // 10. Poly1305 tag flip
    let mut t = encrypted.clone();
    let last = t.payload.len() - 1;
    t.payload[last] ^= 0x01;
    assert_eq!(
        cipher.decrypt_frame(&t, Direction::ClientToHost),
        Err(CryptoError::AuthenticationFailed)
    );
    // 11. Wrong direction
    assert_eq!(
        cipher.decrypt_frame(&encrypted, Direction::HostToClient),
        Err(CryptoError::AuthenticationFailed)
    );
    // 12. Wrong key
    let other_cipher = AeadCipher::new(SessionKey::new([0x99; 32]));
    assert_eq!(
        other_cipher.decrypt_frame(&encrypted, Direction::ClientToHost),
        Err(CryptoError::AuthenticationFailed)
    );

    // Empty plaintext (0 bytes -> 16-byte tag-only ciphertext) round-trips cleanly
    let empty_raw = RawFrame::new(MessageType::Heartbeat, FrameFlags::NONE, 1, 0, vec![]).unwrap();
    let enc_empty = cipher
        .encrypt_frame(&empty_raw, Direction::HostToClient)
        .unwrap();
    assert_eq!(enc_empty.payload.len(), AEAD_TAG_LEN);
    assert_eq!(
        cipher
            .decrypt_frame(&enc_empty, Direction::HostToClient)
            .unwrap(),
        empty_raw
    );

    // Guards: AlreadyEncrypted, NotEncrypted, NonceExhausted, InvalidCiphertextLength, PayloadTooLarge
    assert_eq!(
        cipher.encrypt_frame(&encrypted, Direction::ClientToHost),
        Err(CryptoError::AlreadyEncrypted)
    );
    assert_eq!(
        cipher.decrypt_frame(&plain_frame, Direction::ClientToHost),
        Err(CryptoError::NotEncrypted)
    );

    let mut exhausted = plain_frame.clone();
    exhausted.header.seq = u32::MAX;
    assert_eq!(
        cipher.encrypt_frame(&exhausted, Direction::ClientToHost),
        Err(CryptoError::NonceExhausted)
    );

    let mut short_ct = encrypted.clone();
    short_ct.payload.truncate(15);
    short_ct.header.payload_len = 15;
    assert_eq!(
        cipher.decrypt_frame(&short_ct, Direction::ClientToHost),
        Err(CryptoError::InvalidCiphertextLength)
    );

    // UDP cap exceeded when plaintext > 1320 B (1321 + 16 = 1337 > 1336)
    let over_udp = RawFrame::new(
        MessageType::VideoFrame,
        FrameFlags::NONE,
        1,
        0,
        vec![0u8; 1321],
    )
    .unwrap();
    assert_eq!(
        cipher.encrypt_frame_for_transport(&over_udp, Direction::HostToClient, TransportKind::Udp),
        Err(CryptoError::PayloadTooLarge(1337, MAX_UDP_WIRE_PAYLOAD_LEN))
    );
}

#[test]
fn clipboard_sha256_nist_and_spanish_utf8() {
    assert_eq!(
        clipboard_sha256_hex(""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let h = clipboard_sha256_hex("¡Hola desde ScreenLink! España: ñ, á, é, í, ó, ú, ¿qué tal?");
    assert_eq!(h.len(), 64);
    assert!(h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
}

#[test]
fn aead_forward_compat_reserved_and_upper_flags_roundtrip_and_tamper() {
    let key = derive_aead_key_from_pin("482913", &[0x33; 32], &[0x44; 32]).unwrap();
    let cipher = AeadCipher::new(key);

    let mut plain_raw = Frame::new(
        FrameFlags::from_bits(0xA0),
        77,
        1_234_567_890,
        Payload::Heartbeat(HeartbeatPayload { uptime_ms: 42_000 }),
    )
    .to_raw()
    .unwrap();
    plain_raw.header.reserved = 0x1234;

    let encrypted = cipher
        .encrypt_frame(&plain_raw, Direction::HostToClient)
        .unwrap();
    assert_eq!(encrypted.header.reserved, 0x1234);
    assert_eq!(encrypted.header.flags.bits(), 0xA0 | FLAG_ENCRYPTED);

    // Wire encode -> decode -> decrypt preserves both fields verbatim
    let wire = encrypted.encode_packet(TransportKind::Tcp).unwrap();
    assert_eq!(wire[4], 0xA0 | FLAG_ENCRYPTED);
    assert_eq!(&wire[6..8], &[0x12, 0x34]);

    let (decoded, consumed) = RawFrame::decode_packet(&wire, TransportKind::Tcp).unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(decoded.header.reserved, 0x1234);
    assert_eq!(decoded.header.flags.bits(), 0xA0 | FLAG_ENCRYPTED);

    let decrypted = cipher
        .decrypt_frame(&decoded, Direction::HostToClient)
        .unwrap();
    assert_eq!(decrypted.header.reserved, 0x1234);
    assert_eq!(decrypted.header.flags.bits(), 0xA0);
    assert_eq!(decrypted, plain_raw);

    // Flipping a bit in wire `reserved` fails AEAD authentication
    let mut bad_reserved_wire = wire.clone();
    bad_reserved_wire[7] ^= 0x01;
    let (bad_reserved_frame, _) =
        RawFrame::decode_packet(&bad_reserved_wire, TransportKind::Tcp).unwrap();
    assert_eq!(bad_reserved_frame.header.reserved, 0x1235);
    assert_eq!(
        cipher.decrypt_frame(&bad_reserved_frame, Direction::HostToClient),
        Err(CryptoError::AuthenticationFailed)
    );

    // Flipping a bit in wire upper reserved `flags` (0xA0) fails AEAD authentication
    for mask in [0x20u8, 0x40u8, 0x80u8] {
        let mut bad_flags_wire = wire.clone();
        bad_flags_wire[4] ^= mask;
        let (bad_flags_frame, _) =
            RawFrame::decode_packet(&bad_flags_wire, TransportKind::Tcp).unwrap();
        assert_eq!(bad_flags_frame.header.flags.bits(), (0xA0 | FLAG_ENCRYPTED) ^ mask);
        assert_eq!(
            cipher.decrypt_frame(&bad_flags_frame, Direction::HostToClient),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}

