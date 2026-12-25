use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by NTP RTT/offset calculation and AIMD controller configuration.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TelemetryError {
    #[error("non-monotonic local clock: t4_us ({t4_us}) < t1_us ({t1_us})")]
    NonMonotonicLocalClock { t1_us: u64, t4_us: u64 },

    #[error("non-monotonic remote clock: t3_us ({t3_us}) < t2_us ({t2_us})")]
    NonMonotonicRemoteClock { t2_us: u64, t3_us: u64 },

    #[error("computed clock offset is outside i64 range")]
    ClockOffsetOutOfRange,

    #[error("invalid AIMD configuration: {0}")]
    InvalidAimdConfig(&'static str),
}

/// Single NTP-style 4-timestamp RTT & clock-offset measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtpSample {
    pub rtt_us: u64,
    /// Positive means remote clock is ahead of local clock (`remote ≈ local + clock_offset_us`).
    pub clock_offset_us: i64,
    pub local_elapsed_us: u64,
    pub remote_processing_us: u64,
}

/// Rolling integer EWMA/min-RTT/jitter summary from `NtpRttEstimator`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttStats {
    pub sample_count: u64,
    pub last_rtt_us: u64,
    pub ewma_rtt_us: u64,
    pub min_rtt_us: u64,
    pub jitter_us: u64,
    pub last_clock_offset_us: i64,
    pub ewma_clock_offset_us: i64,
}

/// Computes exact `i128`-safe NTP 4-timestamp RTT and clock offset.
///
/// - `t1_us`: local send timestamp of `PING`
/// - `t2_us`: remote receive timestamp of `PING`
/// - `t3_us`: remote send timestamp of `PONG`
/// - `t4_us`: local receive timestamp of `PONG`
///
/// If remote processing time exceeds local elapsed time due to clock skew, `rtt_us` clamps to `0`.
pub fn compute_ntp_sample(
    t1_us: u64,
    t2_us: u64,
    t3_us: u64,
    t4_us: u64,
) -> Result<NtpSample, TelemetryError> {
    if t4_us < t1_us {
        return Err(TelemetryError::NonMonotonicLocalClock { t1_us, t4_us });
    }
    if t3_us < t2_us {
        return Err(TelemetryError::NonMonotonicRemoteClock { t2_us, t3_us });
    }

    let local_elapsed = i128::from(t4_us) - i128::from(t1_us);
    let remote_proc = i128::from(t3_us) - i128::from(t2_us);
    let raw_rtt = local_elapsed - remote_proc;
    let rtt_us = if raw_rtt <= 0 { 0 } else { raw_rtt as u64 };

    let raw_offset =
        ((i128::from(t2_us) - i128::from(t1_us)) + (i128::from(t3_us) - i128::from(t4_us))) / 2;
    let clock_offset_us =
        i64::try_from(raw_offset).map_err(|_| TelemetryError::ClockOffsetOutOfRange)?;

    Ok(NtpSample {
        rtt_us,
        clock_offset_us,
        local_elapsed_us: local_elapsed as u64,
        remote_processing_us: remote_proc as u64,
    })
}

/// Integer-exact rolling RTT, jitter, and clock-offset estimator (100% Rust <-> Kotlin parity).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NtpRttEstimator {
    stats: Option<RttStats>,
}

impl NtpRttEstimator {
    pub const fn new() -> Self {
        Self { stats: None }
    }

    /// Records a 4-timestamp NTP exchange and updates EWMA RTT (`α=1/8`), min RTT,
    /// RFC 3550 jitter (`α=1/16`), and EWMA clock offset (`α=1/8`).
    pub fn record(
        &mut self,
        t1_us: u64,
        t2_us: u64,
        t3_us: u64,
        t4_us: u64,
    ) -> Result<NtpSample, TelemetryError> {
        let sample = compute_ntp_sample(t1_us, t2_us, t3_us, t4_us)?;
        match &mut self.stats {
            None => {
                self.stats = Some(RttStats {
                    sample_count: 1,
                    last_rtt_us: sample.rtt_us,
                    ewma_rtt_us: sample.rtt_us,
                    min_rtt_us: sample.rtt_us,
                    jitter_us: 0,
                    last_clock_offset_us: sample.clock_offset_us,
                    ewma_clock_offset_us: sample.clock_offset_us,
                });
            }
            Some(s) => {
                let delta = sample.rtt_us.abs_diff(s.last_rtt_us);
                s.sample_count = s.sample_count.saturating_add(1);
                s.last_rtt_us = sample.rtt_us;
                s.ewma_rtt_us = ((7u128 * u128::from(s.ewma_rtt_us) + u128::from(sample.rtt_us) + 4)
                    / 8) as u64;
                s.min_rtt_us = s.min_rtt_us.min(sample.rtt_us);
                s.jitter_us =
                    ((15u128 * u128::from(s.jitter_us) + u128::from(delta) + 8) / 16) as u64;
                s.last_clock_offset_us = sample.clock_offset_us;
                s.ewma_clock_offset_us = ((7i128 * i128::from(s.ewma_clock_offset_us)
                    + i128::from(sample.clock_offset_us))
                    / 8) as i64;
            }
        }
        Ok(sample)
    }

    pub fn stats(&self) -> Option<RttStats> {
        self.stats
    }

    pub fn reset(&mut self) {
        self.stats = None;
    }
}

/// Configuration for the integer-exact AIMD adaptive bitrate controller (`PROTO-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AimdConfig {
    pub min_kbps: u32,
    pub max_kbps: u32,
    pub initial_kbps: u32,
    pub loss_threshold_permille: u16,
    pub rtt_high_us: u32,
    pub rtt_clean_us: u32,
    pub decrease_num: u32,
    pub decrease_den: u32,
    pub increase_step_kbps: u32,
    pub clean_intervals_required: u32,
}

impl Default for AimdConfig {
    fn default() -> Self {
        Self::wifi_1080p60()
    }
}

impl AimdConfig {
    /// Default Wi-Fi 1080p@60Hz AIMD profile (`4..=50 Mbps`, start `18 Mbps`, `3/4` decrease, `+2 Mbps`).
    pub const fn wifi_1080p60() -> Self {
        Self {
            min_kbps: 4_000,
            max_kbps: 50_000,
            initial_kbps: 18_000,
            loss_threshold_permille: 5,
            rtt_high_us: 15_000,
            rtt_clean_us: 8_000,
            decrease_num: 3,
            decrease_den: 4,
            increase_step_kbps: 2_000,
            clean_intervals_required: 4,
        }
    }

    /// Wi-Fi 1440p/1600p@60Hz AIMD profile (`4..=50 Mbps`, start `28 Mbps`).
    pub const fn wifi_1440p60() -> Self {
        Self {
            initial_kbps: 28_000,
            ..Self::wifi_1080p60()
        }
    }
}

/// Periodic link and decoder health observation passed to `AimdBitrateController::update`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbrSample {
    pub packet_loss_permille: u16,
    pub rtt_us: u32,
    pub decode_avg_us: Option<u32>,
    pub frame_interval_us: Option<u32>,
}

/// Cause of an AIMD multiplicative decrease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecreaseReason {
    PacketLoss,
    HighRtt,
    LossAndHighRtt,
    DecoderOverload,
}

/// Action decided by `AimdBitrateController::update`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AbrAction {
    Decrease(DecreaseReason),
    Increase,
    Hold,
}

/// Complete decision output from a single AIMD evaluation interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbrDecision {
    pub previous_kbps: u32,
    pub target_kbps: u32,
    pub action: AbrAction,
    pub clean_streak: u32,
    pub changed: bool,
}

/// Integer-exact Additive-Increase / Multiplicative-Decrease (AIMD) bitrate controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AimdBitrateController {
    config: AimdConfig,
    current_kbps: u32,
    clean_streak: u32,
}

impl AimdBitrateController {
    pub fn new(config: AimdConfig) -> Result<Self, TelemetryError> {
        if config.min_kbps == 0 {
            return Err(TelemetryError::InvalidAimdConfig("min_kbps must be > 0"));
        }
        if config.min_kbps > config.max_kbps {
            return Err(TelemetryError::InvalidAimdConfig(
                "min_kbps must be <= max_kbps",
            ));
        }
        if config.decrease_den == 0
            || config.decrease_num == 0
            || config.decrease_num >= config.decrease_den
        {
            return Err(TelemetryError::InvalidAimdConfig(
                "decrease ratio must satisfy 0 < decrease_num < decrease_den",
            ));
        }
        if config.rtt_clean_us > config.rtt_high_us {
            return Err(TelemetryError::InvalidAimdConfig(
                "rtt_clean_us must be <= rtt_high_us",
            ));
        }
        if config.clean_intervals_required == 0 {
            return Err(TelemetryError::InvalidAimdConfig(
                "clean_intervals_required must be > 0",
            ));
        }

        let current_kbps = config.initial_kbps.clamp(config.min_kbps, config.max_kbps);
        Ok(Self {
            config,
            current_kbps,
            clean_streak: 0,
        })
    }

    /// Evaluates one telemetry interval using exact integer arithmetic for Rust <-> Kotlin parity.
    pub fn update(&mut self, sample: AbrSample) -> AbrDecision {
        let previous_kbps = self.current_kbps;

        let high_loss = sample.packet_loss_permille > self.config.loss_threshold_permille;
        let high_rtt = sample.rtt_us > self.config.rtt_high_us;
        let decoder_overload = match (sample.decode_avg_us, sample.frame_interval_us) {
            (Some(dec), Some(fi)) if fi > 0 => u64::from(dec) * 5 > u64::from(fi) * 4,
            _ => false,
        };

        let action = if high_loss || high_rtt || decoder_overload {
            let next = ((u64::from(self.current_kbps) * u64::from(self.config.decrease_num))
                / u64::from(self.config.decrease_den)) as u32;
            self.current_kbps = next.max(self.config.min_kbps);
            self.clean_streak = 0;

            let reason = match (high_loss, high_rtt) {
                (true, true) => DecreaseReason::LossAndHighRtt,
                (true, false) => DecreaseReason::PacketLoss,
                (false, true) => DecreaseReason::HighRtt,
                (false, false) => DecreaseReason::DecoderOverload,
            };
            AbrAction::Decrease(reason)
        } else if sample.packet_loss_permille == 0 && sample.rtt_us < self.config.rtt_clean_us {
            self.clean_streak = self.clean_streak.saturating_add(1);
            if self.clean_streak >= self.config.clean_intervals_required {
                self.current_kbps = self
                    .current_kbps
                    .saturating_add(self.config.increase_step_kbps)
                    .min(self.config.max_kbps);
                self.clean_streak = 0;
                AbrAction::Increase
            } else {
                AbrAction::Hold
            }
        } else {
            self.clean_streak = 0;
            AbrAction::Hold
        };

        AbrDecision {
            previous_kbps,
            target_kbps: self.current_kbps,
            action,
            clean_streak: self.clean_streak,
            changed: self.current_kbps != previous_kbps,
        }
    }

    #[inline]
    pub fn current_kbps(&self) -> u32 {
        self.current_kbps
    }

    #[inline]
    pub fn clean_streak(&self) -> u32 {
        self.clean_streak
    }

    #[inline]
    pub fn config(&self) -> &AimdConfig {
        &self.config
    }

    /// Manually overrides current bitrate (clamped to `min_kbps..=max_kbps`) and resets clean streak.
    pub fn set_bitrate_kbps(&mut self, kbps: u32) {
        self.current_kbps = kbps.clamp(self.config.min_kbps, self.config.max_kbps);
        self.clean_streak = 0;
    }

    /// Resets bitrate to clamped `initial_kbps` and clears clean streak.
    pub fn reset(&mut self) {
        self.current_kbps = self
            .config
            .initial_kbps
            .clamp(self.config.min_kbps, self.config.max_kbps);
        self.clean_streak = 0;
    }
}
