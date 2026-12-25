//! Shared runtime state for the ScreenLink desktop host:
//! - Configuration, display/quality presets, paired device store & token revocation
//! - Per-IP exponential PIN rate limiter (5 failures -> 60s -> 120s -> ... -> 900s)
//! - Live telemetry snapshot broadcasted over `/ws` at ~2 Hz
//! - QR pairing URI + inline SVG generation

use host_platform::{DisplaySpec, PreflightItem};
use qrcode::{render::svg, QrCode};
use screenlink_protocol::{
    clipboard_sha256_hex, generate_pin, generate_session_token, match_token_challenge,
    validate_pin, AudioCodec, DisplayMode, OsType, Rotation, VideoCodec,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const HOST_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Runtime configuration passed from CLI flags to `host-core`.
#[derive(Debug, Clone)]
pub struct HostRuntimeConfig {
    pub control_port: u16,
    pub media_port: u16,
    pub ui_port: u16,
    pub bind_ip: IpAddr,
    pub usb_only: bool,
    pub initial_pin: Option<String>,
    pub display_backend_pref: String,
    pub host_name: String,
    pub os_type: OsType,
    pub disable_mdns: bool,
    pub grace_hold_secs: u64,
}

impl Default for HostRuntimeConfig {
    fn default() -> Self {
        let host_name = hostname::get()
            .ok()
            .and_then(|s| s.into_string().ok())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "ScreenLink-Host".to_string());
        Self {
            control_port: screenlink_protocol::DEFAULT_CONTROL_PORT,
            media_port: screenlink_protocol::DEFAULT_MEDIA_PORT,
            ui_port: screenlink_protocol::DEFAULT_UI_PORT,
            bind_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            usb_only: false,
            initial_pin: None,
            display_backend_pref: "auto".to_string(),
            host_name,
            os_type: detect_os_type(),
            disable_mdns: false,
            grace_hold_secs: 10,
        }
    }
}

pub fn detect_os_type() -> OsType {
    if cfg!(target_os = "macos") {
        OsType::MacOs
    } else if cfg!(target_os = "windows") {
        OsType::Windows
    } else {
        OsType::Linux
    }
}

pub fn os_type_slug(os: OsType) -> &'static str {
    match os {
        OsType::MacOs => "macos",
        OsType::Windows => "windows",
        OsType::Linux => "linux",
    }
}

/// Quality preset selectable from Web Dashboard or Android HUD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityPreset {
    UltraLowLatency,
    Balanced,
    CrispText,
    Cinema,
}

impl QualityPreset {
    pub fn default_bitrate_kbps(self) -> u32 {
        match self {
            QualityPreset::UltraLowLatency => 12_000,
            QualityPreset::Balanced => 18_000,
            QualityPreset::CrispText => 28_000,
            QualityPreset::Cinema => 35_000,
        }
    }
}

/// Mutable host display & feature configuration exposed via `/api/status` & `POST /api/config`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostDisplayConfig {
    pub mode: String, // "extend" | "mirror"
    pub width: u16,
    pub height: u16,
    pub fps: u16,
    pub dpi: u16,
    pub codec: String, // "h264" | "hevc"
    pub quality_preset: QualityPreset,
    pub bitrate_kbps: u32,
    pub abr_enabled: bool,
    pub audio_enabled: bool,
    pub clipboard_enabled: bool,
    pub input_enabled: bool,
    pub rotation: u8,
}

impl Default for HostDisplayConfig {
    fn default() -> Self {
        Self {
            mode: "extend".to_string(),
            width: 1920,
            height: 1080,
            fps: 60,
            dpi: 240,
            codec: "h264".to_string(),
            quality_preset: QualityPreset::UltraLowLatency,
            bitrate_kbps: 18_000,
            abr_enabled: true,
            audio_enabled: true,
            clipboard_enabled: true,
            input_enabled: true,
            rotation: 0,
        }
    }
}

impl HostDisplayConfig {
    pub fn to_display_spec(&self) -> DisplaySpec {
        let mode = if self.mode.eq_ignore_ascii_case("mirror") {
            DisplayMode::Mirror
        } else {
            DisplayMode::Extend
        };
        let rotation = Rotation::from_u8(self.rotation).unwrap_or(Rotation::Deg0);
        DisplaySpec {
            width: self.width,
            height: self.height,
            fps: self.fps,
            dpi: self.dpi,
            mode,
            rotation,
        }
        .sanitized()
    }

    pub fn video_codec(&self) -> VideoCodec {
        if self.codec.eq_ignore_ascii_case("hevc") {
            VideoCodec::Hevc
        } else {
            VideoCodec::H264
        }
    }

    pub fn audio_codec(&self) -> AudioCodec {
        if self.audio_enabled {
            AudioCodec::Pcm16Le
        } else {
            AudioCodec::Off
        }
    }
}

/// Partial update payload accepted by `POST /api/config`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ConfigPatch {
    pub mode: Option<String>,
    pub display_mode: Option<String>,
    pub width: Option<u16>,
    pub height: Option<u16>,
    pub fps: Option<u16>,
    pub dpi: Option<u16>,
    pub codec: Option<String>,
    pub quality_preset: Option<QualityPreset>,
    pub bitrate_kbps: Option<u32>,
    pub abr_enabled: Option<bool>,
    pub abr: Option<bool>,
    pub audio_enabled: Option<bool>,
    pub audio: Option<bool>,
    pub clipboard_enabled: Option<bool>,
    pub clipboard: Option<bool>,
    pub input_enabled: Option<bool>,
    pub input: Option<bool>,
    pub rotation: Option<u8>,
}

/// Paired tablet device record (token secret never serialized over HTTP).
#[derive(Debug, Clone)]
pub struct PairedDeviceRecord {
    pub id: String,
    pub name: String,
    pub token: [u8; 32],
    pub revoked: bool,
    pub paired_at_unix: u64,
    pub last_seen_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDeviceView {
    pub id: String,
    pub name: String,
    pub revoked: bool,
    pub paired_at_unix: u64,
    pub last_seen_unix: u64,
}

impl From<&PairedDeviceRecord> for PairedDeviceView {
    fn from(r: &PairedDeviceRecord) -> Self {
        Self {
            id: r.id.clone(),
            name: r.name.clone(),
            revoked: r.revoked,
            paired_at_unix: r.paired_at_unix,
            last_seen_unix: r.last_seen_unix,
        }
    }
}

/// Active tablet session summary exposed in `/api/status` and `/ws`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveSessionView {
    pub session_id: String,
    pub device_id: String,
    pub device_name: String,
    pub peer_ip: String,
    pub transport: String, // "tcp" | "udp"
    pub encrypted: bool,
    pub encoder_name: String,
    pub actual_width: u16,
    pub actual_height: u16,
    pub actual_fps: u16,
    pub actual_mode: String,
    pub connected_at_unix: u64,
}

/// Live telemetry metrics exposed in `/api/status` and `/ws`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub fps: f32,
    pub encode_ms: f32,
    pub rtt_ms: f32,
    pub bitrate_kbps: u32,
    pub frames_sent: u64,
    pub frames_dropped: u64,
    pub idr_count: u64,
    pub audio_frames_sent: u64,
    pub input_events_received: u64,
    pub clipboard_syncs: u64,
    pub encoder_name: String,
    pub is_hardware_encoder: bool,
    pub transport: String,
    pub encrypted: bool,
}

/// USB ADB status detected by host ADB monitor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdbStatusView {
    pub available: bool,
    pub state: String, // "connected" | "no-device" | "unauthorized" | "offline" | "adb-missing"
    pub device_serial: Option<String>,
    pub reverse_active: bool,
    pub detail: String,
}

impl Default for AdbStatusView {
    fn default() -> Self {
        Self {
            available: false,
            state: "no-device".to_string(),
            device_serial: None,
            reverse_active: false,
            detail: "Waiting for Android tablet over USB".to_string(),
        }
    }
}

/// Full status payload returned by `GET /api/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostStatusResponse {
    pub version: String,
    pub os: String,
    pub host_name: String,
    pub host_id: String,
    pub control_port: u16,
    pub media_port: u16,
    pub ui_port: u16,
    pub usb_only: bool,
    pub pin: String,
    pub qr_uri: String,
    pub qr_svg: String,
    pub adb_status: AdbStatusView,
    pub active_session: Option<ActiveSessionView>,
    pub display_config: HostDisplayConfig,
    pub telemetry: TelemetrySnapshot,
    pub preflight: Vec<PreflightItem>,
    pub paired_devices: Vec<PairedDeviceView>,
}

/// Per-IP exponential PIN lockout tracker (`5` fails -> `60s`, doubling up to `900s`).
#[derive(Debug, Default)]
pub struct PinRateLimiter {
    entries: HashMap<IpAddr, RateLimitEntry>,
}

#[derive(Debug, Clone)]
struct RateLimitEntry {
    consecutive_failures: u32,
    lockout_cycles: u32,
    locked_until: Option<Instant>,
}

impl PinRateLimiter {
    pub const MAX_FAILURES: u32 = 5;
    pub const BASE_LOCKOUT_SECS: u64 = 60;
    pub const MAX_LOCKOUT_SECS: u64 = 900;

    pub fn is_locked(&mut self, ip: IpAddr, now: Instant) -> bool {
        if let Some(entry) = self.entries.get_mut(&ip) {
            if let Some(until) = entry.locked_until {
                if now < until {
                    return true;
                }
                // Lockout expired; allow next attempt.
                entry.locked_until = None;
                entry.consecutive_failures = 0;
            }
        }
        false
    }

    /// Records a failed PIN attempt and returns `true` if the IP is now locked out.
    pub fn record_failure(&mut self, ip: IpAddr, now: Instant) -> bool {
        let entry = self.entries.entry(ip).or_insert(RateLimitEntry {
            consecutive_failures: 0,
            lockout_cycles: 0,
            locked_until: None,
        });
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if entry.consecutive_failures >= Self::MAX_FAILURES {
            let shift = entry.lockout_cycles.min(4);
            let secs = (Self::BASE_LOCKOUT_SECS << shift).min(Self::MAX_LOCKOUT_SECS);
            entry.locked_until = Some(now + Duration::from_secs(secs));
            entry.lockout_cycles = entry.lockout_cycles.saturating_add(1);
            entry.consecutive_failures = 0;
            true
        } else {
            false
        }
    }

    pub fn record_success(&mut self, ip: IpAddr) {
        self.entries.remove(&ip);
    }
}

/// Shared clipboard state with SHA-256 anti-echo deduplication.
#[derive(Debug, Default)]
pub struct ClipboardState {
    pub last_hash: Option<String>,
    pub last_text: String,
    pub seq: u32,
}

impl ClipboardState {
    /// Returns `true` if the incoming text is new (different SHA-256 hash) and updates state.
    pub fn accept_remote(&mut self, text: &str, seq: u32) -> bool {
        let hash = clipboard_sha256_hex(text);
        if self.last_hash.as_deref() == Some(hash.as_str()) {
            return false;
        }
        self.last_hash = Some(hash);
        self.last_text = text.to_string();
        self.seq = self.seq.max(seq);
        true
    }
}

/// Mutable host state guarded behind a `tokio::sync::RwLock`.
pub struct HostState {
    pub config: HostRuntimeConfig,
    pub host_id: String,
    pub pin: String,
    pub fingerprint_sha256: String,
    pub display_config: HostDisplayConfig,
    pub active_session: Option<ActiveSessionView>,
    pub telemetry: TelemetrySnapshot,
    pub adb_status: AdbStatusView,
    pub preflight: Vec<PreflightItem>,
    pub paired_devices: Vec<PairedDeviceRecord>,
    pub rate_limiter: PinRateLimiter,
    pub clipboard: ClipboardState,
    pub disconnect_signal: Option<tokio::sync::watch::Sender<bool>>,
    pub force_idr_signal: Option<tokio::sync::watch::Sender<u64>>,
    pub bitrate_signal: Option<tokio::sync::watch::Sender<u32>>,
}

impl HostState {
    pub fn new(config: HostRuntimeConfig, preflight: Vec<PreflightItem>) -> Self {
        let pin = match &config.initial_pin {
            Some(p) if validate_pin(p).is_ok() => p.clone(),
            _ => generate_pin(),
        };
        let host_id = Uuid::new_v4().to_string();
        let fingerprint_sha256 = screenlink_protocol::sha256_hex(host_id.as_bytes());
        Self {
            config,
            host_id,
            pin,
            fingerprint_sha256,
            display_config: HostDisplayConfig::default(),
            active_session: None,
            telemetry: TelemetrySnapshot::default(),
            adb_status: AdbStatusView::default(),
            preflight,
            paired_devices: Vec::new(),
            rate_limiter: PinRateLimiter::default(),
            clipboard: ClipboardState::default(),
            disconnect_signal: None,
            force_idr_signal: None,
            bitrate_signal: None,
        }
    }

    pub fn rotate_pin(&mut self) -> String {
        let old = self.pin.clone();
        let mut next = generate_pin();
        if next == old {
            next = generate_pin();
        }
        self.pin = next.clone();
        next
    }

    pub fn issue_paired_device(&mut self, device_name: &str) -> (String, [u8; 32]) {
        let token = generate_session_token();
        let now = unix_now();
        let id = Uuid::new_v4().to_string();
        self.paired_devices.push(PairedDeviceRecord {
            id: id.clone(),
            name: if device_name.trim().is_empty() {
                "Android Tablet".to_string()
            } else {
                device_name.to_string()
            },
            token,
            revoked: false,
            paired_at_unix: now,
            last_seen_unix: now,
        });
        (id, token)
    }

    /// Constant-time token verification across all paired devices (distinguishing
    /// revoked vs unknown tokens).
    pub fn verify_token_challenge(
        &mut self,
        session_nonce: &[u8; 32],
        client_nonce: &[u8; 32],
        mac: &[u8; 32],
    ) -> TokenAuthOutcome {
        let candidates: Vec<(usize, [u8; 32])> = self
            .paired_devices
            .iter()
            .enumerate()
            .map(|(i, d)| (i, d.token))
            .collect();
        if let Ok(Some(&idx)) =
            match_token_challenge(&candidates, session_nonce, client_nonce, mac)
        {
            let rec = &mut self.paired_devices[idx];
            if rec.revoked {
                return TokenAuthOutcome::Revoked;
            }
            rec.last_seen_unix = unix_now();
            return TokenAuthOutcome::Valid {
                device_id: rec.id.clone(),
                device_name: rec.name.clone(),
                token: rec.token,
            };
        }
        TokenAuthOutcome::Invalid
    }

    pub fn revoke_device(&mut self, device_id: &str) -> bool {
        let mut found = false;
        for d in &mut self.paired_devices {
            if d.id == device_id {
                d.revoked = true;
                found = true;
            }
        }
        if found {
            if let Some(ref active) = self.active_session {
                if active.device_id == device_id {
                    if let Some(ref tx) = self.disconnect_signal {
                        let _ = tx.send(true);
                    }
                }
            }
        }
        found
    }

    pub fn apply_config_patch(&mut self, patch: ConfigPatch) {
        if let Some(m) = patch.mode.or(patch.display_mode) {
            if m.eq_ignore_ascii_case("mirror") {
                self.display_config.mode = "mirror".to_string();
            } else if m.eq_ignore_ascii_case("extend") {
                self.display_config.mode = "extend".to_string();
            }
        }
        if let Some(w) = patch.width {
            self.display_config.width = w.clamp(640, 3840) & !1;
        }
        if let Some(h) = patch.height {
            self.display_config.height = h.clamp(480, 2400) & !1;
        }
        if let Some(fps) = patch.fps {
            self.display_config.fps = fps.clamp(15, 120);
        }
        if let Some(dpi) = patch.dpi {
            self.display_config.dpi = dpi.clamp(72, 640);
        }
        if let Some(codec) = patch.codec {
            if codec.eq_ignore_ascii_case("hevc") {
                self.display_config.codec = "hevc".to_string();
            } else if codec.eq_ignore_ascii_case("h264") {
                self.display_config.codec = "h264".to_string();
            }
        }
        if let Some(preset) = patch.quality_preset {
            self.display_config.quality_preset = preset;
            if patch.bitrate_kbps.is_none() {
                self.display_config.bitrate_kbps = preset.default_bitrate_kbps();
            }
        }
        if let Some(br) = patch.bitrate_kbps {
            self.display_config.bitrate_kbps = br.clamp(1_000, 80_000);
        }
        if let Some(abr) = patch.abr_enabled.or(patch.abr) {
            self.display_config.abr_enabled = abr;
        }
        if let Some(audio) = patch.audio_enabled.or(patch.audio) {
            self.display_config.audio_enabled = audio;
        }
        if let Some(clip) = patch.clipboard_enabled.or(patch.clipboard) {
            self.display_config.clipboard_enabled = clip;
        }
        if let Some(inp) = patch.input_enabled.or(patch.input) {
            self.display_config.input_enabled = inp;
        }
        if let Some(rot) = patch.rotation {
            if rot <= 3 {
                self.display_config.rotation = rot;
            }
        }
        if let Some(ref tx) = self.bitrate_signal {
            let _ = tx.send(self.display_config.bitrate_kbps);
        }
    }

    pub fn qr_uri(&self) -> String {
        let host_ip = if self.config.usb_only {
            "127.0.0.1".to_string()
        } else {
            detect_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string())
        };
        let encoded_name = url_encode(&self.config.host_name);
        format!(
            "screenlink://pair?host={}&port={}&pin={}&fp={}&name={}&os={}",
            host_ip,
            self.config.control_port,
            self.pin,
            &self.fingerprint_sha256[..16],
            encoded_name,
            os_type_slug(self.config.os_type),
        )
    }

    pub fn qr_svg(&self) -> String {
        let uri = self.qr_uri();
        QrCode::new(uri.as_bytes())
            .map(|code| {
                code.render::<svg::Color>()
                    .min_dimensions(180, 180)
                    .dark_color(svg::Color("#0f172a"))
                    .light_color(svg::Color("#ffffff"))
                    .build()
            })
            .unwrap_or_default()
    }

    pub fn status_response(&self) -> HostStatusResponse {
        HostStatusResponse {
            version: HOST_VERSION.to_string(),
            os: os_type_slug(self.config.os_type).to_string(),
            host_name: self.config.host_name.clone(),
            host_id: self.host_id.clone(),
            control_port: self.config.control_port,
            media_port: self.config.media_port,
            ui_port: self.config.ui_port,
            usb_only: self.config.usb_only,
            pin: self.pin.clone(),
            qr_uri: self.qr_uri(),
            qr_svg: self.qr_svg(),
            adb_status: self.adb_status.clone(),
            active_session: self.active_session.clone(),
            display_config: self.display_config.clone(),
            telemetry: self.telemetry.clone(),
            preflight: self.preflight.clone(),
            paired_devices: self
                .paired_devices
                .iter()
                .map(PairedDeviceView::from)
                .collect(),
        }
    }
}

pub enum TokenAuthOutcome {
    Valid {
        device_id: String,
        device_name: String,
        token: [u8; 32],
    },
    Revoked,
    Invalid,
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn detect_lan_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    Some(sock.local_addr().ok()?.ip().to_string())
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn rate_limiter_locks_after_five_failures_and_doubles() {
        let mut rl = PinRateLimiter::default();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let t0 = Instant::now();
        for _ in 0..4 {
            assert!(!rl.record_failure(ip, t0));
            assert!(!rl.is_locked(ip, t0));
        }
        assert!(rl.record_failure(ip, t0));
        assert!(rl.is_locked(ip, t0 + Duration::from_secs(30)));
        assert!(!rl.is_locked(ip, t0 + Duration::from_secs(61)));
    }

    #[test]
    fn qr_uri_and_svg_are_valid() {
        let state = HostState::new(
            HostRuntimeConfig {
                initial_pin: Some("123456".to_string()),
                ..Default::default()
            },
            vec![],
        );
        let uri = state.qr_uri();
        assert!(uri.starts_with("screenlink://pair?"));
        assert!(uri.contains("pin=123456"));
        assert!(state.qr_svg().contains("<svg"));
    }
}
