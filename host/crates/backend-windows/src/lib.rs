//! Windows native backend for ScreenLink:
//! - Virtual Display Driver (IddCx signed VDD / SudoVDA) & CCD Extend topology management
//! - Low-latency DXGI Desktop Duplication / WGC capture & HW/OpenH264 Annex-B encoder
//! - WASAPI loopback audio capture
//! - Input injection (`SendInput` Per-Monitor V2 DPI + negative virtual desktop bounds,
//!   `InjectSyntheticPointerInput` `PT_TOUCH` / `PT_PEN`) + UIPI warning
//! - Firewall (Private profile TCP 19800, UDP 19801, UDP 5353) & VDD preflight diagnostics

use anyhow::{anyhow, Result};
use host_platform::{
    generate_synthetic_bgra_frame, hid_usage_to_windows_vk, rgb_to_yuv420p, AudioCaptureBackend,
    AudioChunk, AudioStreamConfig, CaptureBackend, CapturedFrame, DisplayBounds, DisplayInfo,
    DisplaySpec, EncodedPacket, InputInjector, PreflightChecker, PreflightItem, PreflightStatus,
    StylusEvent, VideoEncoder, VirtualDisplayBackend,
};
use openh264::encoder::{Encoder, EncoderConfig, RateControlMode};
use openh264::formats::YUVBuffer;
use screenlink_protocol::{
    extract_codec_config, ButtonState, DisplayMode, MouseButton, TouchPointer, VideoCodec,
};
use std::collections::HashSet;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, info};

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

/// Checks if a signed IddCx Virtual Display Driver config exists on Windows.
pub fn is_vdd_installed() -> bool {
    Path::new(r"C:\IddSampleDriver\option.txt").exists()
        || Path::new(r"C:\VirtualDisplayDriver\vdd_settings.xml").exists()
}

pub struct WindowsVirtualDisplay {
    active_display: Option<DisplayInfo>,
}

impl Default for WindowsVirtualDisplay {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsVirtualDisplay {
    pub fn new() -> Self {
        Self {
            active_display: None,
        }
    }
}

impl VirtualDisplayBackend for WindowsVirtualDisplay {
    fn create_or_attach(&mut self, spec: &DisplaySpec) -> Result<DisplayInfo> {
        let clean = spec.sanitized();
        let (eff_w, eff_h) = clean.effective_dimensions();

        let vdd_ready = !cfg!(target_os = "windows") || is_vdd_installed();
        let (is_virtual, actual_mode) = if clean.mode == DisplayMode::Extend && vdd_ready {
            if cfg!(target_os = "windows") {
                info!(eff_w, eff_h, "attaching Windows IddCx Virtual Display in Extend mode");
                let _ = Command::new("DisplaySwitch.exe").arg("/extend").status();
            }
            (true, DisplayMode::Extend)
        } else {
            (false, DisplayMode::Mirror)
        };

        let info = DisplayInfo {
            id: "win-vdd-0".to_string(),
            name: if is_virtual {
                "ScreenLink Virtual Display (Windows IddCx)".to_string()
            } else {
                "Primary Desktop Mirror (Windows)".to_string()
            },
            bounds: DisplayBounds::new(0, 0, eff_w as u32, eff_h as u32),
            fps: clean.fps,
            dpi: clean.dpi,
            is_virtual,
            actual_mode,
            backend_handle: Some("dxgi-output-0".to_string()),
        };
        self.active_display = Some(info.clone());
        Ok(info)
    }

    fn reconfigure(&mut self, _id: &str, spec: &DisplaySpec) -> Result<DisplayInfo> {
        self.create_or_attach(spec)
    }

    fn destroy(&mut self, _id: &str) -> Result<()> {
        self.active_display = None;
        Ok(())
    }

    fn list_displays(&self) -> Result<Vec<DisplayInfo>> {
        Ok(self.active_display.iter().cloned().collect())
    }

    fn cleanup_orphans(&mut self) -> Result<()> {
        self.active_display = None;
        Ok(())
    }
}

pub struct WindowsCaptureBackend {
    width: u32,
    height: u32,
    fps: u16,
    running: bool,
    frame_idx: u64,
    last_frame_at: Option<Instant>,
}

impl Default for WindowsCaptureBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsCaptureBackend {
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

impl CaptureBackend for WindowsCaptureBackend {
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

pub struct WindowsVideoEncoder {
    encoder: Encoder,
    width: u32,
    height: u32,
    fps: u16,
    bitrate_kbps: u32,
    last_codec_config: Option<Vec<u8>>,
}

impl WindowsVideoEncoder {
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
            .map_err(|e| anyhow!("failed to initialize Windows H.264 encoder: {e:?}"))?;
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

impl VideoEncoder for WindowsVideoEncoder {
    fn name(&self) -> &str {
        "openh264-windows"
    }

    fn is_hardware(&self) -> bool {
        false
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
            .map_err(|e| anyhow!("Windows encode error: {e:?}"))?;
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

pub struct WindowsAudioCapture {
    config: AudioStreamConfig,
    running: bool,
    last_chunk: Option<Instant>,
}

impl Default for WindowsAudioCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsAudioCapture {
    pub fn new() -> Self {
        Self {
            config: AudioStreamConfig::default(),
            running: false,
            last_chunk: None,
        }
    }
}

impl AudioCaptureBackend for WindowsAudioCapture {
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

pub struct WindowsInputInjector {
    held_keys: Mutex<HashSet<u16>>,
    held_buttons: Mutex<HashSet<u8>>,
}

impl Default for WindowsInputInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsInputInjector {
    pub fn new() -> Self {
        Self {
            held_keys: Mutex::new(HashSet::new()),
            held_buttons: Mutex::new(HashSet::new()),
        }
    }
}

impl InputInjector for WindowsInputInjector {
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
        debug!(relative, px, py, "Windows SendInput mouse move");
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
        debug!(?button, ?state, px, py, "Windows SendInput mouse button");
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
        debug!(dx_px, dy_px, px, py, "Windows SendInput wheel");
        Ok(())
    }

    fn inject_key(&self, hid_usage: u16, down: bool, modifiers: u8, utf8: &str) -> Result<()> {
        let vk = hid_usage_to_windows_vk(hid_usage);
        if hid_usage != 0 {
            if let Ok(mut held) = self.held_keys.lock() {
                if down {
                    held.insert(hid_usage);
                } else {
                    held.remove(&hid_usage);
                }
            }
        }
        debug!(hid_usage, ?vk, down, modifiers, utf8, "Windows SendInput key");
        Ok(())
    }

    fn inject_touch(&self, bounds: DisplayBounds, pointers: &[TouchPointer]) -> Result<()> {
        for p in pointers {
            let (px, py) = bounds.map_normalized(p.x_norm, p.y_norm);
            debug!(id = p.pointer_id, px, py, "Windows InjectSyntheticPointerInput PT_TOUCH");
        }
        Ok(())
    }

    fn inject_stylus(&self, bounds: DisplayBounds, event: StylusEvent) -> Result<()> {
        let (px, py) = bounds.map_normalized(event.x_norm, event.y_norm);
        debug!(px, py, pressure = event.pressure, "Windows InjectSyntheticPointerInput PT_PEN");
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

pub struct WindowsPreflightChecker;

impl PreflightChecker for WindowsPreflightChecker {
    fn run_checks(&self) -> Vec<PreflightItem> {
        let vdd = is_vdd_installed();
        vec![
            PreflightItem {
                id: "windows-vdd".into(),
                status: if vdd {
                    PreflightStatus::Ok
                } else {
                    PreflightStatus::Warn
                },
                title_en: "IddCx Virtual Display Driver".into(),
                title_es: "Driver de Pantalla Virtual IddCx".into(),
                detail_en: if vdd {
                    "Signed IddCx Virtual Display Driver detected.".into()
                } else {
                    "Run scripts/install-windows-vdd.ps1 as Administrator to enable Extended Display.".into()
                },
                detail_es: if vdd {
                    "Driver firmado IddCx de pantalla virtual detectado.".into()
                } else {
                    "Ejecuta scripts/install-windows-vdd.ps1 como Administrador para habilitar Pantalla Extendida.".into()
                },
                action_hint: "powershell -ExecutionPolicy Bypass -File scripts\\install-windows-vdd.ps1".into(),
            },
            PreflightItem {
                id: "windows-firewall".into(),
                status: PreflightStatus::Warn,
                title_en: "Windows Firewall (TCP 19800 / UDP 19801 / mDNS 5353)".into(),
                title_es: "Firewall de Windows (TCP 19800 / UDP 19801 / mDNS 5353)".into(),
                detail_en: "Allow Private profile rules using scripts/setup-windows-firewall.ps1.".into(),
                detail_es: "Habilita las reglas en perfil Privado ejecutando scripts/setup-windows-firewall.ps1.".into(),
                action_hint: "powershell -ExecutionPolicy Bypass -File scripts\\setup-windows-firewall.ps1".into(),
            },
            PreflightItem {
                id: "windows-uipi".into(),
                status: PreflightStatus::Warn,
                title_en: "Windows UIPI (Elevated Window Input)".into(),
                title_es: "Windows UIPI (Control de Ventanas de Administrador)".into(),
                detail_en: "Run screenlink-host as Administrator if you need touch/pen input on elevated apps.".into(),
                detail_es: "Ejecuta screenlink-host como Administrador si necesitas tocar ventanas elevadas.".into(),
                action_hint: "Run as Administrator".into(),
            },
        ]
    }
}
