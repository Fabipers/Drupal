use screenlink_protocol::*;

#[test]
fn ntp_sample_positive_negative_zero_skew_and_errors() {
    // Positive offset (remote ahead)
    let s1 = compute_ntp_sample(1_000_000, 1_050_000, 1_050_500, 1_004_500).unwrap();
    assert_eq!(s1.rtt_us, 4_000);
    assert_eq!(s1.clock_offset_us, 48_000);
    assert_eq!(s1.local_elapsed_us, 4_500);
    assert_eq!(s1.remote_processing_us, 500);

    // Negative offset (remote behind)
    let s2 = compute_ntp_sample(2_000_000, 1_900_000, 1_900_200, 2_001_200).unwrap();
    assert_eq!(s2.rtt_us, 1_000);
    assert_eq!(s2.clock_offset_us, -100_500);

    // Zero offset
    let s3 = compute_ntp_sample(1000, 1500, 1600, 2100).unwrap();
    assert_eq!(s3.rtt_us, 1_000);
    assert_eq!(s3.clock_offset_us, 0);

    // Anomalous negative RTT clamps cleanly to 0
    let s4 = compute_ntp_sample(1_000_000, 1_000_500, 1_005_000, 1_002_000).unwrap();
    assert_eq!(s4.rtt_us, 0);
    assert_eq!(s4.clock_offset_us, 1_750);

    // Non-monotonic errors
    assert!(matches!(
        compute_ntp_sample(2000, 1000, 1500, 1999),
        Err(TelemetryError::NonMonotonicLocalClock { .. })
    ));
    assert!(matches!(
        compute_ntp_sample(1000, 2000, 1999, 2500),
        Err(TelemetryError::NonMonotonicRemoteClock { .. })
    ));

    // Extreme u64::MAX boundary (no overflow, ClockOffsetOutOfRange when outside i64)
    assert_eq!(
        compute_ntp_sample(0, u64::MAX, u64::MAX, 10),
        Err(TelemetryError::ClockOffsetOutOfRange)
    );
    let near_max = compute_ntp_sample(u64::MAX - 100, u64::MAX - 50, u64::MAX - 40, u64::MAX - 10).unwrap();
    assert_eq!(near_max.rtt_us, 80);
    assert_eq!(near_max.clock_offset_us, 10);
}

#[test]
fn ntp_rolling_estimator_ewma_min_jitter_and_reset() {
    let mut est = NtpRttEstimator::new();
    assert_eq!(est.stats(), None);

    // First sample seeds EWMA and min, jitter = 0
    est.record(1000, 1500, 1500, 5000).unwrap(); // rtt = 4000, offset = -1500
    let s1 = est.stats().unwrap();
    assert_eq!(s1.sample_count, 1);
    assert_eq!(s1.ewma_rtt_us, 4000);
    assert_eq!(s1.min_rtt_us, 4000);
    assert_eq!(s1.jitter_us, 0);
    assert_eq!(s1.ewma_clock_offset_us, -1500);

    // Second sample: rtt = 2000 (delta = 2000)
    est.record(10_000, 11_000, 11_000, 12_000).unwrap(); // rtt = 2000, offset = 0
    let s2 = est.stats().unwrap();
    assert_eq!(s2.sample_count, 2);
    assert_eq!(s2.last_rtt_us, 2000);
    assert_eq!(s2.min_rtt_us, 2000);
    // (7 * 4000 + 2000 + 4) / 8 = 30004 / 8 = 3750
    assert_eq!(s2.ewma_rtt_us, 3750);
    // (15 * 0 + 2000 + 8) / 16 = 2008 / 16 = 125
    assert_eq!(s2.jitter_us, 125);

    est.reset();
    assert_eq!(est.stats(), None);
}

#[test]
fn aimd_config_validation_and_clamping() {
    assert!(AimdBitrateController::new(AimdConfig {
        min_kbps: 0,
        ..AimdConfig::default()
    })
    .is_err());
    assert!(AimdBitrateController::new(AimdConfig {
        min_kbps: 20_000,
        max_kbps: 10_000,
        ..AimdConfig::default()
    })
    .is_err());
    assert!(AimdBitrateController::new(AimdConfig {
        decrease_num: 4,
        decrease_den: 4,
        ..AimdConfig::default()
    })
    .is_err());
    assert!(AimdBitrateController::new(AimdConfig {
        rtt_clean_us: 20_000,
        rtt_high_us: 15_000,
        ..AimdConfig::default()
    })
    .is_err());
    assert!(AimdBitrateController::new(AimdConfig {
        clean_intervals_required: 0,
        ..AimdConfig::default()
    })
    .is_err());

    // Initial clamping
    let c = AimdBitrateController::new(AimdConfig {
        initial_kbps: 100_000,
        ..AimdConfig::default()
    })
    .unwrap();
    assert_eq!(c.current_kbps(), 50_000);

    // Preset constructor
    let p1440 = AimdBitrateController::new(AimdConfig::wifi_1440p60()).unwrap();
    assert_eq!(p1440.current_kbps(), 28_000);
}

#[test]
fn aimd_decrease_increase_hysteresis_and_decoder_overload() {
    let mut ctrl = AimdBitrateController::new(AimdConfig::wifi_1080p60()).unwrap();
    assert_eq!(ctrl.current_kbps(), 18_000);

    // Loss > 5 permille -> PacketLoss, 18000 * 3 / 4 = 13500
    let d = ctrl.update(AbrSample {
        packet_loss_permille: 6,
        rtt_us: 5_000,
        decode_avg_us: None,
        frame_interval_us: None,
    });
    assert_eq!(d.action, AbrAction::Decrease(DecreaseReason::PacketLoss));
    assert_eq!(d.target_kbps, 13_500);
    assert!(d.changed);

    // RTT > 15_000 us -> HighRtt, 13500 * 3 / 4 = 10125
    let d = ctrl.update(AbrSample {
        packet_loss_permille: 0,
        rtt_us: 15_001,
        decode_avg_us: None,
        frame_interval_us: None,
    });
    assert_eq!(d.action, AbrAction::Decrease(DecreaseReason::HighRtt));
    assert_eq!(d.target_kbps, 10_125);

    // Both high loss & high RTT -> LossAndHighRtt, 10125 * 3 / 4 = 7593
    let d = ctrl.update(AbrSample {
        packet_loss_permille: 10,
        rtt_us: 20_000,
        decode_avg_us: None,
        frame_interval_us: None,
    });
    assert_eq!(d.action, AbrAction::Decrease(DecreaseReason::LossAndHighRtt));
    assert_eq!(d.target_kbps, 7_593);

    // Decoder overload guard: 13_333 * 5 = 66_665 > 16_666 * 4 = 66_664 -> Decrease(DecoderOverload)
    let d = ctrl.update(AbrSample {
        packet_loss_permille: 0,
        rtt_us: 4_000,
        decode_avg_us: Some(13_333),
        frame_interval_us: Some(16_666),
    });
    assert_eq!(
        d.action,
        AbrAction::Decrease(DecreaseReason::DecoderOverload)
    );
    assert_eq!(d.target_kbps, 5_694);

    // Just below decoder overload (13_332 * 5 = 66_660 <= 66_664): clean interval 1!
    let d = ctrl.update(AbrSample {
        packet_loss_permille: 0,
        rtt_us: 4_000,
        decode_avg_us: Some(13_332),
        frame_interval_us: Some(16_666),
    });
    assert_eq!(d.action, AbrAction::Hold);
    assert_eq!(d.clean_streak, 1);

    // Hysteresis zone (loss == 5, or rtt == 8_000, or rtt == 15_000) holds AND resets clean_streak!
    let d = ctrl.update(AbrSample {
        packet_loss_permille: 5,
        rtt_us: 4_000,
        decode_avg_us: None,
        frame_interval_us: None,
    });
    assert_eq!(d.action, AbrAction::Hold);
    assert_eq!(d.clean_streak, 0);

    // 4 consecutive clean intervals trigger +2000 kbps additive increase
    for expected_streak in 1..=3 {
        let d = ctrl.update(AbrSample {
            packet_loss_permille: 0,
            rtt_us: 7_999,
            decode_avg_us: None,
            frame_interval_us: None,
        });
        assert_eq!(d.action, AbrAction::Hold);
        assert_eq!(d.clean_streak, expected_streak);
    }
    let d = ctrl.update(AbrSample {
        packet_loss_permille: 0,
        rtt_us: 7_999,
        decode_avg_us: None,
        frame_interval_us: None,
    });
    assert_eq!(d.action, AbrAction::Increase);
    assert_eq!(d.target_kbps, 7_694);
    assert_eq!(d.clean_streak, 0);

    // set_bitrate_kbps clamps and resets streak; reset restores initial_kbps
    ctrl.set_bitrate_kbps(1_000);
    assert_eq!(ctrl.current_kbps(), 4_000);
    ctrl.set_bitrate_kbps(99_999);
    assert_eq!(ctrl.current_kbps(), 50_000);
    ctrl.reset();
    assert_eq!(ctrl.current_kbps(), 18_000);
}
