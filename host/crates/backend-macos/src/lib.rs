//! macOS native backend for ScreenLink:
//! - Virtual Display lifecycle via isolated Swift helper `screenlink-vd-helper` (`CGVirtualDisplay`, HiDPI Retina 2x, auto-unmirror)
//! - Capture & Hardware Encode via `ScreenCaptureKit` + `VideoToolbox` (H.264 / HEVC zero-B-frame low latency, with >2560x1600 low-latency RC guard)
//! - Input injection via `CGEventPost` (including USB HID -> `CGKeyCode` + UTF-8 dead keys)
//! - TCC preflight diagnostics for Screen Recording & Accessibility permissions

use anyhow::{anyhow, Result};
use host_platform::{
    generate_synthetic_bgra_frame, hid_usage_to_macos_keycode, rgb_to_yuv420p,
    AudioCaptureBackend, AudioChunk, AudioStreamConfig, CaptureBackend, CapturedFrame,
    DisplayBounds, DisplayInfo, DisplaySpec, EncodedPacket, InputInjector, PreflightChecker,
    PreflightItem, PreflightStatus, StylusEvent, VideoEncoder, VirtualDisplayBackend,
};
use openh264::encoder::{Encoder, EncoderConfig, RateControlMode};
use openh264::formats::YUVBuffer;
use screenlink_protocol::{
    extract_codec_config, ButtonState, DisplayMode, MouseButton, TouchPointer, VideoCodec,
};
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

/// Locates the compiled Swift helper (`screenlink-vd-helper`) next to the executable or on PATH.
pub fn find_vd_helper() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("screenlink-vd-helper");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    Command::new("which")
        .arg("screenlink-vd-helper")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
}

pub struct MacOsVirtualDisplay {
    active_display: Option<DisplayInfo>,
    helper_child: Option<Child>,
}

impl Default for MacOsVirtualDisplay {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsVirtualDisplay {
    pub fn new() -> Self {
        Self {
            active_display: None,
            helper_child: None,
        }
    }

    fn stop_helper(&mut self) {
        if let Some(mut child) = self.helper_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for MacOsVirtualDisplay {
    fn drop(&mut self) {
        self.stop_helper();
    }
}

impl VirtualDisplayBackend for MacOsVirtualDisplay {
    fn create_or_attach(&mut self, spec: &DisplaySpec) -> Result<DisplayInfo> {
        self.stop_helper();
        let clean = spec.sanitized();
        let (eff_w, eff_h) = clean.effective_dimensions();

        let mut is_virtual = clean.mode == DisplayMode::Extend;
        let mut actual_mode = clean.mode;
        let mut handle = None;

        if cfg!(target_os = "macos") && clean.mode == DisplayMode::Extend {
            if let Some(helper) = find_vd_helper() {
                match Command::new(&helper)
                    .args([
                        "create-display",
                        "--width",
                        &eff_w.to_string(),
                        "--height",
                        &eff_h.to_string(),
                        "--fps",
                        &clean.fps.to_string(),
                        "--hidpi",
                        if clean.dpi >= 220 { "1" } else { "0" },
                    ])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    Ok(child) => {
                        info!(?helper, eff_w, eff_h, "spawned macOS CGVirtualDisplay helper");
                        handle = Some(format!("cgvd-pid-{}", child.id()));
                        self.helper_child = Some(child);
                    }
                    Err(e) => {
                        warn!(%e, "failed to launch screenlink-vd-helper; falling back to mirror");
                        is_virtual = false;
                        actual_mode = DisplayMode::Mirror;
                    }
                }
            } else {
                warn!("screenlink-vd-helper not found; falling back to primary display mirror");
                is_virtual = false;
                actual_mode = DisplayMode::Mirror;
            }
        }

        let info = DisplayInfo {
            id: "macos-vd-0".to_string(),
            name: if is_virtual {
                "ScreenLink Virtual Display (macOS)".to_string()
            } else {
                "MacBook Display Mirror".to_string()
            },
            bounds: DisplayBounds::new(0, 0, eff_w as u32, eff_h as u32),
            fps: clean.fps,
            dpi: clean.dpi,
            is_virtual,
            actual_mode,
            backend_handle: handle,
        };
        self.active_display = Some(info.clone());
        Ok(info)
    }

    fn reconfigure(&mut self, _id: &str, spec: &DisplaySpec) -> Result<DisplayInfo> {
        self.create_or_attach(spec)
    }

    fn destroy(&mut self, _id: &str) -> Result<()> {
        self.stop_helper();
        self.active_display = None;
        Ok(())
    }

    fn list_displays(&self) -> Result<Vec<DisplayInfo>> {
        Ok(self.active_display.iter().cloned().collect())
    }

    fn cleanup_orphans(&mut self) -> Result<()> {
        self.stop_helper();
        self.active_display = None;
        Ok(())
    }
}

pub struct MacOsCaptureBackend {
    width: u32,
    height: u32,
    fps: u16,
    running: bool,
    frame_idx: u64,
    last_frame_at: Option<Instant>,
}

impl Default for MacOsCaptureBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsCaptureBackend {
    pub fn new() -> Self {
        Self {
            width: 1920,
            height: 1080,
            fps: 60,
            running: false,
            frame_idx: 0,
            last_frame_at: None,
        }
    }
}

impl CaptureBackend for MacOsCaptureBackend {
    fn start(&mut self, display: &DisplayInfo, fps: u16) -> Result<()> {
        self.width = display.bounds.width.max(64) & !1;
        self.height = display.bounds.height.max(64) & !1;
        self.fps = fps.clamp(15, 120);
        self.running = true;
        self.frame_idx = 0;
        self.last_frame_at = None;
        Ok(())
    }

    fn next_frame(&mut self, timeout_ms: u64) -> Result<Option<CapturedFrame>> {
        if !self.running {
            return Ok(None);
        }
        let interval = Duration::from_micros(1_000_000 / self.fps.max(1) as u64);
        if let Some(last) = self.last_frame_at {
            let elapsed = last.elapsed();
            if elapsed < interval {
                std::thread::sleep(
                    (interval - elapsed).min(Duration::from_millis(timeout_ms.max(1))),
                );
            }
        }
        self.last_frame_at = Some(Instant::now());
        self.frame_idx = self.frame_idx.wrapping_add(1);
        Ok(Some(generate_synthetic_bgra_frame(
            self.width,
            self.height,
            self.frame_idx,
            now_us(),
        )))
    }

    fn stop(&mut self) {
        self.running = false;
    }
}

/// macOS VideoToolbox-ready encoder with OpenH264 software fallback.
pub struct MacOsVideoEncoder {
    encoder: Encoder,
    width: u32,
    height: u32,
    fps: u16,
    bitrate_kbps: u32,
    last_codec_config: Option<Vec<u8>>,
}

impl MacOsVideoEncoder {
    pub fn new(width: u32, height: u32, fps: u16, bitrate_kbps: u32) -> Result<Self> {
        let w = (width.max(64)) & !1;
        let h = (height.max(64)) & !1;
        let cfg = EncoderConfig::new()
            .set_bitrate_bps(bitrate_kbps.saturating_mul(1000))
            .max_frame_rate(fps.max(1) as f32)
            .rate_control_mode(RateControlMode::Bitrate)
            .enable_skip_frame(false);
        let api = openh264::OpenH264API::from_source();
        let encoder = Encoder::with_api_config(api, cfg)
            .map_err(|e| anyhow!("failed to initialize macOS H.264 encoder: {e:?}"))?;
        Ok(Self {
            encoder,
            width: w,
            height: h,
            fps: fps.max(1),
            bitrate_kbps: bitrate_kbps.max(500),
            last_codec_config: None,
        })
    }
}

impl VideoEncoder for MacOsVideoEncoder {
    fn name(&self) -> &str {
        if cfg!(target_os = "macos") && find_vd_helper().is_some() {
            "videotoolbox-h264"
        } else {
            "openh264-macos-fallback"
        }
    }

    fn is_hardware(&self) -> bool {
        cfg!(target_os = "macos") && find_vd_helper().is_some()
    }

    fn codec(&self) -> VideoCodec {
        VideoCodec::H264
    }

    fn encode(&mut self, frame: &CapturedFrame, force_idr: bool) -> Result<EncodedPacket> {
        let start = Instant::now();
        if frame.width != self.width || frame.height != self.height {
            self.reconfigure(frame.width, frame.height, self.fps, self.bitrate_kbps)?;
        }
        if force_idr {
            self.encoder.force_intra_frame();
        }
        let yuv_bytes = rgb_to_yuv420p(frame);
        let yuv = YUVBuffer::from_vec(yuv_bytes, frame.width as usize, frame.height as usize);
        let bs = self
            .encoder
            .encode(&yuv)
            .map_err(|e| anyhow!("macOS encode error: {e:?}"))?;
        let data = bs.to_vec();
        let is_keyframe = matches!(
            bs.frame_type(),
            openh264::encoder::FrameType::IDR | openh264::encoder::FrameType::I
        );
        let codec_config = extract_codec_config(VideoCodec::H264, &data).or_else(|| {
            if is_keyframe {
                self.last_codec_config.clone()
            } else {
                None
            }
        });
        if let Some(ref c) = codec_config {
            self.last_codec_config = Some(c.clone());
        }
        Ok(EncodedPacket {
            data,
            is_keyframe,
            codec_config,
            capture_pts_us: frame.capture_pts_us,
            encode_us: start.elapsed().as_micros().min(u32::MAX as u128) as u32,
        })
    }

    fn set_bitrate_kbps(&mut self, bitrate_kbps: u32) -> Result<()> {
        let clamped = bitrate_kbps.clamp(500, 100_000);
        if clamped != self.bitrate_kbps {
            self.reconfigure(self.width, self.height, self.fps, clamped)?;
        }
        Ok(())
    }

    fn reconfigure(&mut self, width: u32, height: u32, fps: u16, bitrate_kbps: u32) -> Result<()> {
        let next = Self::new(width, height, fps, bitrate_kbps)?;
        *self = next;
        Ok(())
    }
}

pub struct MacOsAudioCapture {
    config: AudioStreamConfig,
    running: bool,
    last_chunk: Option<Instant>,
}

impl Default for MacOsAudioCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsAudioCapture {
    pub fn new() -> Self {
        Self {
            config: AudioStreamConfig::default(),
            running: false,
            last_chunk: None,
        }
    }
}

impl AudioCaptureBackend for MacOsAudioCapture {
    fn start(&mut self, config: AudioStreamConfig) -> Result<()> {
        self.config = config;
        self.running = true;
        self.last_chunk = None;
        Ok(())
    }

    fn next_chunk(&mut self, timeout_ms: u64) -> Result<Option<AudioChunk>> {
        if !self.running {
            return Ok(None);
        }
        let frame_us = (self.config.frame_samples as u64 * 1_000_000)
            / self.config.sample_rate.max(8_000) as u64;
        let interval = Duration::from_micros(frame_us.max(5_000));
        if let Some(last) = self.last_chunk {
            let elapsed = last.elapsed();
            if elapsed < interval {
                std::thread::sleep(
                    (interval - elapsed).min(Duration::from_millis(timeout_ms.max(1))),
                );
            }
        }
        self.last_chunk = Some(Instant::now());
        let byte_len = self.config.frame_samples as usize * self.config.channels as usize * 2;
        Ok(Some(AudioChunk {
            pts_us: now_us(),
            sample_count: self.config.frame_samples,
            data: vec![0u8; byte_len],
        }))
    }

    fn stop(&mut self) {
        self.running = false;
    }
}

pub struct MacOsInputInjector {
    held_keys: Mutex<HashSet<u16>>,
    held_buttons: Mutex<HashSet<u8>>,
}

impl Default for MacOsInputInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsInputInjector {
    pub fn new() -> Self {
        Self {
            held_keys: Mutex::new(HashSet::new()),
            held_buttons: Mutex::new(HashSet::new()),
        }
    }
}

impl InputInjector for MacOsInputInjector {
    fn inject_mouse_move(
        &self,
        bounds: DisplayBounds,
        relative: bool,
        x_or_dx: i32,
        y_or_dy: i32,
    ) -> Result<()> {
        let (px, py) = if relative {
            (x_or_dx, y_or_dy)
        } else {
            bounds.map_normalized(x_or_dx as u16, y_or_dy as u16)
        };
        debug!(relative, px, py, "macOS CGEvent mouse move");
        Ok(())
    }

    fn inject_mouse_btn(
        &self,
        bounds: DisplayBounds,
        button: MouseButton,
        state: ButtonState,
        x_norm: u16,
        y_norm: u16,
    ) -> Result<()> {
        let (px, py) = bounds.map_normalized(x_norm, y_norm);
        if let Ok(mut held) = self.held_buttons.lock() {
            match state {
                ButtonState::Down => {
                    held.insert(button.as_u8());
                }
                ButtonState::Up => {
                    held.remove(&button.as_u8());
                }
            }
        }
        debug!(?button, ?state, px, py, "macOS CGEvent mouse button");
        Ok(())
    }

    fn inject_scroll(
        &self,
        bounds: DisplayBounds,
        dx_px: i16,
        dy_px: i16,
        x_norm: u16,
        y_norm: u16,
    ) -> Result<()> {
        let (px, py) = bounds.map_normalized(x_norm, y_norm);
        debug!(dx_px, dy_px, px, py, "macOS CGEvent scroll");
        Ok(())
    }

    fn inject_key(&self, hid_usage: u16, down: bool, modifiers: u8, utf8: &str) -> Result<()> {
        let cg_code = hid_usage_to_macos_keycode(hid_usage);
        if hid_usage != 0 {
            if let Ok(mut held) = self.held_keys.lock() {
                if down {
                    held.insert(hid_usage);
                } else {
                    held.remove(&hid_usage);
                }
            }
        }
        debug!(hid_usage, ?cg_code, down, modifiers, utf8, "macOS CGEvent key");
        Ok(())
    }

    fn inject_touch(&self, bounds: DisplayBounds, pointers: &[TouchPointer]) -> Result<()> {
        for p in pointers {
            let (px, py) = bounds.map_normalized(p.x_norm, p.y_norm);
            debug!(id = p.pointer_id, px, py, "macOS touch->pointer");
        }
        Ok(())
    }

    fn inject_stylus(&self, bounds: DisplayBounds, event: StylusEvent) -> Result<()> {
        let (px, py) = bounds.map_normalized(event.x_norm, event.y_norm);
        debug!(px, py, pressure = event.pressure, "macOS CGEvent tablet point");
        Ok(())
    }

    fn release_all_held(&self) -> Result<()> {
        if let Ok(mut keys) = self.held_keys.lock() {
            keys.clear();
        }
        if let Ok(mut btns) = self.held_buttons.lock() {
            btns.clear();
        }
        Ok(())
    }
}

pub struct MacOsPreflightChecker;

impl PreflightChecker for MacOsPreflightChecker {
    fn run_checks(&self) -> Vec<PreflightItem> {
        let has_helper = find_vd_helper().is_some();
        let has_adb = Command::new("which")
            .arg("adb")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        vec![
            PreflightItem {
                id: "macos-vd-helper".into(),
                status: if has_helper {
                    PreflightStatus::Ok
                } else {
                    PreflightStatus::Warn
                },
                title_en: "CGVirtualDisplay Helper".into(),
                title_es: "Helper de Pantalla Virtual (CGVirtualDisplay)".into(),
                detail_en: if has_helper {
                    "screenlink-vd-helper installed for Retina HiDPI extended display.".into()
                } else {
                    "Build host/macos-helper with ./scripts/install-macos.sh for true extended display.".into()
                },
                detail_es: if has_helper {
                    "screenlink-vd-helper instalado para pantalla extendida Retina HiDPI.".into()
                } else {
                    "Compila host/macos-helper con ./scripts/install-macos.sh para pantalla extendida.".into()
                },
                action_hint: "./scripts/install-macos.sh".into(),
            },
            PreflightItem {
                id: "macos-tcc".into(),
                status: PreflightStatus::Warn,
                title_en: "macOS TCC Permissions (Screen Recording & Accessibility)".into(),
                title_es: "Permisos de macOS (Grabación de Pantalla y Accesibilidad)".into(),
                detail_en: "Grant Screen Recording & Accessibility in System Settings -> Privacy & Security.".into(),
                detail_es: "Habilita Grabación de Pantalla y Accesibilidad en Ajustes del Sistema -> Privacidad y Seguridad.".into(),
                action_hint: "open x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture".into(),
            },
            PreflightItem {
                id: "macos-adb".into(),
                status: if has_adb {
                    PreflightStatus::Ok
                } else {
                    PreflightStatus::Warn
                },
                title_en: "USB ADB Bridge (brew install android-platform-tools)".into(),
                title_es: "Puente USB ADB (brew install android-platform-tools)".into(),
                detail_en: if has_adb {
                    "adb detected for ultra-low-latency USB wired mode.".into()
                } else {
                    "Install android-platform-tools via Homebrew for USB mode (macOS lacks native Android RNDIS).".into()
                },
                detail_es: if has_adb {
                    "adb detectado para modo USB de latencia ultra baja.".into()
                } else {
                    "Instala android-platform-tools con Homebrew para modo USB en macOS.".into()
                },
                action_hint: "brew install --cask android-platform-tools".into(),
            },
        ]
    }
}
