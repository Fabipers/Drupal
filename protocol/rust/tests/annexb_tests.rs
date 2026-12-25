use screenlink_protocol::*;

#[test]
fn annexb_start_codes_padding_and_emulation_prevention() {
    // 4-byte start codes: NO trailing 0x00 leaked into SPS
    let sps_pps_4 = [
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E, 0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x38,
        0x80,
    ];
    let nalus = parse_annexb(&sps_pps_4);
    assert_eq!(nalus.len(), 2);
    assert_eq!(nalus[0].start_code_len, 4);
    assert_eq!(nalus[0].payload, &[0x67, 0x42, 0x00, 0x1E]);
    assert_eq!(nalus[1].start_code_len, 4);
    assert_eq!(nalus[1].payload, &[0x68, 0xCE, 0x38, 0x80]);

    // Mixed 4-byte and 3-byte start codes
    let mixed = [
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x00, 0x01, 0x68, 0xCE,
    ];
    let nalus = parse_annexb(&mixed);
    assert_eq!(nalus.len(), 2);
    assert_eq!(nalus[0].start_code_len, 4);
    assert_eq!(nalus[0].payload, &[0x67, 0x42]);
    assert_eq!(nalus[1].start_code_len, 3);
    assert_eq!(nalus[1].payload, &[0x68, 0xCE]);

    // Extra leading zeros + intermediate zeros + trailing zero padding
    let padded = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x00, 0x00, 0x00, 0x01, 0x68, 0xCE,
        0x00, 0x00, 0x00,
    ];
    let nalus = parse_annexb(&padded);
    assert_eq!(nalus.len(), 2);
    assert_eq!(nalus[0].payload, &[0x67, 0x42]);
    assert_eq!(nalus[1].payload, &[0x68, 0xCE]);

    // Emulation prevention 00 00 03 (00/01/02/03) preserved byte-for-byte
    let epb = [
        0x00, 0x00, 0x00, 0x01, 0x65, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x03, 0x01, 0x00,
        0x00, 0x03, 0x02, 0x00, 0x00, 0x03, 0x03, 0x80,
    ];
    let nalus = parse_annexb(&epb);
    assert_eq!(nalus.len(), 1);
    assert_eq!(nalus[0].payload, &epb[4..]);

    // Empty / no start code / back-to-back / trailing bare start code
    assert!(parse_annexb(&[]).is_empty());
    assert!(parse_annexb(&[0x67, 0x42, 0x00, 0x1E]).is_empty());
    let back_to_back = [
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x00, 0x01,
    ];
    let nalus = parse_annexb(&back_to_back);
    assert_eq!(nalus.len(), 1);
    assert_eq!(nalus[0].payload, &[0x67, 0x42]);
}

#[test]
fn h264_and_hevc_classification_and_config_extraction() {
    // H.264 classifications
    assert_eq!(classify_nalu(VideoCodec::H264, &[0x67, 0x42]), Ok(NaluKind::Sps));
    assert_eq!(classify_nalu(VideoCodec::H264, &[0x68, 0xCE]), Ok(NaluKind::Pps));
    assert_eq!(classify_nalu(VideoCodec::H264, &[0x65, 0x88]), Ok(NaluKind::IdrSlice));
    assert_eq!(classify_nalu(VideoCodec::H264, &[0x41, 0x9A]), Ok(NaluKind::NonIdrSlice));
    assert_eq!(classify_nalu(VideoCodec::H264, &[0x06, 0x05]), Ok(NaluKind::Sei));
    assert_eq!(classify_nalu(VideoCodec::H264, &[0x09, 0x10]), Ok(NaluKind::Aud));
    assert_eq!(
        classify_nalu(VideoCodec::H264, &[0x87, 0x42]),
        Err(MediaError::MalformedNaluHeader)
    );
    assert_eq!(
        classify_nalu(VideoCodec::H264, &[]),
        Err(MediaError::MalformedNaluHeader)
    );

    // HEVC 2-byte header classifications
    assert_eq!(classify_nalu(VideoCodec::Hevc, &[0x40, 0x01]), Ok(NaluKind::Vps));
    assert_eq!(classify_nalu(VideoCodec::Hevc, &[0x42, 0x01]), Ok(NaluKind::Sps));
    assert_eq!(classify_nalu(VideoCodec::Hevc, &[0x44, 0x01]), Ok(NaluKind::Pps));
    assert_eq!(classify_nalu(VideoCodec::Hevc, &[0x26, 0x01]), Ok(NaluKind::IdrSlice));
    assert_eq!(classify_nalu(VideoCodec::Hevc, &[0x28, 0x01]), Ok(NaluKind::IdrSlice));
    assert_eq!(classify_nalu(VideoCodec::Hevc, &[0x2A, 0x01]), Ok(NaluKind::CraSlice));
    assert_eq!(classify_nalu(VideoCodec::Hevc, &[0x00, 0x01]), Ok(NaluKind::NonIdrSlice));
    assert_eq!(classify_nalu(VideoCodec::Hevc, &[0x02, 0x01]), Ok(NaluKind::NonIdrSlice));
    assert!(NaluKind::CraSlice.is_keyframe());
    assert!(NaluKind::Vps.is_codec_config());
    // 1-byte truncated HEVC NALU rejected
    assert_eq!(
        classify_nalu(VideoCodec::Hevc, &[0x40]),
        Err(MediaError::MalformedNaluHeader)
    );

    // H.264 config extraction requires BOTH SPS and PPS, normalizes 3B -> 4B in SPS+PPS order
    let only_sps = [0x00, 0x00, 0x01, 0x67, 0x42];
    assert_eq!(extract_codec_config(VideoCodec::H264, &only_sps), None);

    let pps_then_sps_3b = [
        0x00, 0x00, 0x01, 0x68, 0xCE, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x00, 0x01, 0x65, 0x88,
    ];
    let cfg = extract_codec_config(VideoCodec::H264, &pps_then_sps_3b).unwrap();
    assert_eq!(
        cfg,
        vec![0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68, 0xCE]
    );
    assert!(contains_keyframe(VideoCodec::H264, &pps_then_sps_3b));
    assert!(contains_codec_config(VideoCodec::H264, &pps_then_sps_3b));

    // Prepending does not duplicate if already present, and prepends when missing
    let idr_only = [0x00, 0x00, 0x00, 0x01, 0x65, 0x88];
    let with_cfg = prepend_codec_config_if_missing(VideoCodec::H264, &idr_only, &cfg);
    assert_eq!(with_cfg, [cfg.as_slice(), idr_only.as_slice()].concat());
    let no_dup = prepend_codec_config_if_missing(VideoCodec::H264, &with_cfg, &cfg);
    assert_eq!(no_dup, with_cfg);

    // HEVC config extraction requires VPS + SPS + PPS
    let hevc_missing_vps = [
        0, 0, 0, 1, 0x42, 0x01, 0xAA, 0, 0, 0, 1, 0x44, 0x01, 0xBB,
    ];
    assert_eq!(extract_codec_config(VideoCodec::Hevc, &hevc_missing_vps), None);

    let hevc_full = [
        0, 0, 1, 0x44, 0x01, 0xCC, 0, 0, 1, 0x40, 0x01, 0xAA, 0, 0, 1, 0x42, 0x01, 0xBB,
    ];
    let hevc_cfg = extract_codec_config(VideoCodec::Hevc, &hevc_full).unwrap();
    assert_eq!(
        hevc_cfg,
        vec![
            0, 0, 0, 1, 0x40, 0x01, 0xAA, 0, 0, 0, 1, 0x42, 0x01, 0xBB, 0, 0, 0, 1, 0x44, 0x01,
            0xCC
        ]
    );
}

#[test]
fn avcc_to_annexb_1_2_4_byte_and_error_guards() {
    let sps: &[u8] = &[0x67, 0x42, 0x00, 0x1E];
    let pps: &[u8] = &[0x68, 0xCE, 0x38, 0x80];
    let idr: &[u8] = &[0x65, 0x88, 0x84, 0x00, 0x11];

    // 4-byte length prefix
    let mut avcc4 = Vec::new();
    avcc4.extend_from_slice(&(idr.len() as u32).to_be_bytes());
    avcc4.extend_from_slice(idr);
    let out4 = avcc4_to_annexb(&avcc4, &[sps, pps]).unwrap();
    let parsed = parse_annexb(&out4);
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].payload, sps);
    assert_eq!(parsed[1].payload, pps);
    assert_eq!(parsed[2].payload, idr);

    // 2-byte length prefix
    let mut avcc2 = Vec::new();
    avcc2.extend_from_slice(&(idr.len() as u16).to_be_bytes());
    avcc2.extend_from_slice(idr);
    assert_eq!(avcc_to_annexb(&avcc2, 2, &[sps, pps]).unwrap(), out4);

    // 1-byte length prefix
    let mut avcc1 = vec![idr.len() as u8];
    avcc1.extend_from_slice(idr);
    assert_eq!(avcc_to_annexb(&avcc1, 1, &[sps, pps]).unwrap(), out4);

    // encode_param_sets_annexb + normalize_annexb_start_codes
    let ps_annexb = encode_param_sets_annexb(&[sps, pps]).unwrap();
    assert_eq!(
        normalize_annexb_start_codes(&[0, 0, 1, 0x67, 0x42, 0x00, 0x1E, 0, 0, 1, 0x68, 0xCE, 0x38, 0x80]),
        ps_annexb
    );

    // Error cases (zero panics)
    for bad_ls in [0, 3, 5, 8] {
        assert_eq!(
            avcc_to_annexb(&avcc4, bad_ls, &[]),
            Err(MediaError::InvalidAvccLengthSize(bad_ls))
        );
    }
    assert_eq!(avcc4_to_annexb(&[], &[]), Err(MediaError::EmptyVideoFrame));
    assert_eq!(
        avcc4_to_annexb(&avcc4, &[&[]]),
        Err(MediaError::EmptyParameterSet)
    );
    assert!(matches!(
        avcc4_to_annexb(&[0x00, 0x00, 0x01], &[]),
        Err(MediaError::TruncatedAvccLength { .. })
    ));
    assert_eq!(
        avcc4_to_annexb(&[0, 0, 0, 0], &[]),
        Err(MediaError::ZeroLengthAvccNalu { offset: 4 })
    );
    assert!(matches!(
        avcc4_to_annexb(&[0xFF, 0xFF, 0xFF, 0xFF, 0x65], &[]),
        Err(MediaError::TruncatedAvccNalu { .. })
    ));
}
