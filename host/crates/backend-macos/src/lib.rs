//! macOS native backend for ScreenLink:
//! - Virtual Display lifecycle via isolated Swift/ObjC helper `screenlink-vd-helper`
//!   (`CGVirtualDisplay` HiDPI Retina 2x, extended non-mirrored arrangement right of main screen)
//! - Real-time hardware capture & H.264 encoding via `ScreenCaptureKit` (`SCStream`) +
//!   `VideoToolbox` (`VTCompressionSession`, zero B-frames, low latency)
//! - Live native input injection via `CoreGraphics` FFI (`CGEventPost` mouse, drag,
//!   right-click, 2-finger pixel scroll, USB HID keyboard + UTF-8 Spanish accents)
//! - Automatic retry when macOS Screen Recording TCC permission is granted live

use anyhow::{anyhow, Result};
use host_platform::{
    generate_synthetic_bgra_frame, hid_usage_to_macos_keycode, rgb_to_yuv420p,
    AudioCaptureBackend, AudioChunk, AudioStreamConfig, CaptureBackend, CapturedFrame,
    DisplayBounds, DisplayInfo, DisplaySpec, EncodedPacket, InputInjector, PixelFormat,
    PreflightChecker, PreflightItem, PreflightStatus, StylusEvent, VideoEncoder,
    VirtualDisplayBackend,
};
use openh264::encoder::{Encoder, EncoderConfig, RateControlMode};
use openh264::formats::YUVBuffer;
use screenlink_protocol::{
    contains_keyframe, extract_codec_config, ButtonState, DisplayMode, MouseButton, TouchAction,
    TouchPointer, VideoCodec,
};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

/// Active macOS `CGDirectDisplayID` targeted by `MacOsInputInjector` (`0` = `CGMainDisplayID()`).
static ACTIVE_MACOS_DISPLAY_ID: AtomicU32 = AtomicU32::new(0);

/// Shared stdin control pipe to the active `screenlink-vd-helper stream` process (`"IDR\n"`, `"BITRATE <kbps>\n"`).
fn stream_stdin_slot() -> &'static Mutex<Option<ChildStdin>> {
    static SLOT: OnceLock<Mutex<Option<ChildStdin>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

fn send_helper_cmd(cmd: &str) {
    if let Ok(mut guard) = stream_stdin_slot().lock() {
        if let Some(ref mut stdin) = *guard {
            let _ = stdin.write_all(cmd.as_bytes());
            let _ = stdin.flush();
        }
    }
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

/// Locates `screenlink-vd-helper` next to `screenlink-host`, in `~/ScreenLink/`, `~/.local/bin/`, or on `PATH`.
pub fn find_vd_helper() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("screenlink-vd-helper");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        for rel in [
            "ScreenLink/screenlink-vd-helper",
            ".local/bin/screenlink-vd-helper",
        ] {
            let p = PathBuf::from(&home).join(rel);
            if p.exists() {
                return Some(p);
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

fn parse_json_u32(line: &str, key: &str) -> Option<u32> {
    let needle = format!("\"{key}\":");
    let idx = line.find(&needle)? + needle.len();
    let rest = line[idx..].trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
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
        ACTIVE_MACOS_DISPLAY_ID.store(0, Ordering::SeqCst);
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

        let mut is_virtual = false;
        let mut actual_mode = DisplayMode::Mirror;
        let mut target_display_id: u32 = 0;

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
                        if clean.dpi >= 200 { "1" } else { "0" },
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    .spawn()
                {
                    Ok(mut child) => {
                        let mut created_id = 0u32;
                        if let Some(stdout) = child.stdout.take() {
                            let mut reader = BufReader::new(stdout);
                            let mut line = String::new();
                            if reader.read_line(&mut line).is_ok() {
                                created_id = parse_json_u32(&line, "display_id").unwrap_or(0);
                            }
                        }
                        if created_id != 0 {
                            info!(
                                display_id = created_id,
                                eff_w,
                                eff_h,
                                "created macOS CGVirtualDisplay extended monitor"
                            );
                            target_display_id = created_id;
                            is_virtual = true;
                            actual_mode = DisplayMode::Extend;
                            self.helper_child = Some(child);
                        } else {
                            warn!("CGVirtualDisplay helper exited without display_id; falling back to MacBook mirror");
                            let _ = child.kill();
                            let _ = child.wait();
                        }
                    }
                    Err(e) => {
                        warn!(%e, "failed to launch screenlink-vd-helper create-display; falling back to mirror");
                    }
                }
            } else {
                warn!("screenlink-vd-helper not found; mirroring main MacBook display");
            }
        } else if !cfg!(target_os = "macos") {
            is_virtual = clean.mode == DisplayMode::Extend;
            actual_mode = clean.mode;
        }

        ACTIVE_MACOS_DISPLAY_ID.store(target_display_id, Ordering::SeqCst);

        let info = DisplayInfo {
            id: format!("macos-disp-{target_display_id}"),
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
            backend_handle: Some(target_display_id.to_string()),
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

struct SlvfFrame {
    encode_us: u32,
    data: Vec<u8>,
}

/// Captures live macOS display frames via `screenlink-vd-helper stream` (`ScreenCaptureKit` + `VideoToolbox`).
/// Automatically retries helper launch every 3 seconds if macOS Screen Recording permission was not yet granted.
pub struct MacOsCaptureBackend {
    display_id: u32,
    width: u32,
    height: u32,
    fps: u16,
    running: bool,
    frame_idx: u64,
    last_frame_at: Option<Instant>,
    last_real_frame_at: Option<Instant>,
    last_spawn_attempt: Option<Instant>,
    stream_child: Option<Child>,
    frame_rx: Option<Receiver<SlvfFrame>>,
}

impl Default for MacOsCaptureBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsCaptureBackend {
    pub fn new() -> Self {
        Self {
            display_id: 0,
            width: 1920,
            height: 1080,
            fps: 60,
            running: false,
            frame_idx: 0,
            last_frame_at: None,
            last_real_frame_at: None,
            last_spawn_attempt: None,
            stream_child: None,
            frame_rx: None,
        }
    }

    fn try_spawn_helper_stream(&mut self) {
        if !cfg!(target_os = "macos") {
            return;
        }
        let Some(helper) = find_vd_helper() else {
            return;
        };
        self.stop_helper_stream();
        let now = Instant::now();
        self.last_spawn_attempt = Some(now);
        self.last_real_frame_at = Some(now);

        let mut child = match Command::new(&helper)
            .args([
                "stream",
                "--display-id",
                &self.display_id.to_string(),
                "--width",
                &self.width.to_string(),
                "--height",
                &self.height.to_string(),
                "--fps",
                &self.fps.to_string(),
                "--bitrate-kbps",
                "18000",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                warn!(%e, "failed to spawn screenlink-vd-helper stream");
                return;
            }
        };

        if let Some(stdin) = child.stdin.take() {
            if let Ok(mut slot) = stream_stdin_slot().lock() {
                *slot = Some(stdin);
            }
        }

        if let Some(mut stdout) = child.stdout.take() {
            let (tx, rx) = sync_channel::<SlvfFrame>(3);
            std::thread::spawn(move || {
                let mut hdr = [0u8; 17];
                while stdout.read_exact(&mut hdr).is_ok() {
                    if &hdr[0..4] != b"SLVF" {
                        break;
                    }
                    let is_keyframe = (hdr[4] & 0x01) != 0;
                    let encode_us = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
                    let cfg_len = u32::from_be_bytes([hdr[9], hdr[10], hdr[11], hdr[12]]) as usize;
                    let dat_len = u32::from_be_bytes([hdr[13], hdr[14], hdr[15], hdr[16]]) as usize;
                    if cfg_len > 65_536 || dat_len == 0 || dat_len > 8_388_608 {
                        break;
                    }
                    if cfg_len > 0 {
                        let mut skip_cfg = vec![0u8; cfg_len];
                        if stdout.read_exact(&mut skip_cfg).is_err() {
                            break;
                        }
                    }
                    let mut data = vec![0u8; dat_len];
                    if stdout.read_exact(&mut data).is_err() {
                        break;
                    }
                    let frame = SlvfFrame { encode_us, data };
                    if is_keyframe {
                        // NEVER drop an IDR keyframe; losing SPS/PPS+IDR blanks the decoder!
                        if tx.send(frame).is_err() {
                            break;
                        }
                    } else if tx.try_send(frame).is_err() {
                        // Dropped a P-frame to keep queue latency near zero; request fresh IDR so reference chain stays clean.
                        send_helper_cmd("IDR\n");
                    }
                }
            });
            self.frame_rx = Some(rx);
        }

        self.stream_child = Some(child);
    }

    fn stop_helper_stream(&mut self) {
        if let Ok(mut slot) = stream_stdin_slot().lock() {
            if let Some(mut stdin) = slot.take() {
                let _ = stdin.write_all(b"QUIT\n");
                let _ = stdin.flush();
            }
        }
        self.frame_rx = None;
        if let Some(mut child) = self.stream_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for MacOsCaptureBackend {
    fn drop(&mut self) {
        self.stop_helper_stream();
    }
}

impl CaptureBackend for MacOsCaptureBackend {
    fn start(&mut self, display: &DisplayInfo, fps: u16) -> Result<()> {
        self.display_id = display
            .backend_handle
            .as_deref()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        self.width = display.bounds.width.max(64) & !1;
        self.height = display.bounds.height.max(64) & !1;
        self.fps = fps.clamp(15, 120);
        self.running = true;
        self.frame_idx = 0;
        self.last_frame_at = None;
        self.last_real_frame_at = None;
        self.try_spawn_helper_stream();
        Ok(())
    }

    fn next_frame(&mut self, timeout_ms: u64) -> Result<Option<CapturedFrame>> {
        if !self.running {
            return Ok(None);
        }

        if let Some(ref rx) = self.frame_rx {
            match rx.recv_timeout(Duration::from_millis(timeout_ms.max(5))) {
                Ok(slvf) => {
                    self.last_real_frame_at = Some(Instant::now());
                    return Ok(Some(CapturedFrame {
                        width: self.width,
                        height: self.height,
                        stride: slvf.encode_us,
                        format: PixelFormat::AnnexBH264,
                        capture_pts_us: now_us(),
                        data: slvf.data,
                    }));
                }
                Err(RecvTimeoutError::Timeout) => {
                    let stalled = self
                        .last_real_frame_at
                        .map(|t| t.elapsed() >= Duration::from_millis(3500))
                        .unwrap_or(false);
                    if !stalled {
                        return Ok(None);
                    }
                    warn!("screenlink-vd-helper produced 0 frames for 3.5s (check macOS Screen Recording permission); restarting stream & emitting diagnostic frame");
                    self.stop_helper_stream();
                }
                Err(RecvTimeoutError::Disconnected) => {
                    warn!("ScreenCaptureKit stream disconnected (check macOS Screen Recording permission); will retry");
                    self.stop_helper_stream();
                }
            }
        }

        // Retry spawning ScreenCaptureKit every 3s so granting Screen Recording in System Settings activates live!
        if cfg!(target_os = "macos")
            && self
                .last_spawn_attempt
                .map(|t| t.elapsed() >= Duration::from_secs(3))
                .unwrap_or(true)
        {
            self.try_spawn_helper_stream();
        }

        // Fallback frame while waiting for macOS Screen Recording permission approval.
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
        self.stop_helper_stream();
    }
}

/// Hardware VideoToolbox pass-through encoder with OpenH264 software fallback.
pub struct MacOsVideoEncoder {
    sw_encoder: Encoder,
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
        let sw_encoder = Encoder::with_api_config(api, cfg)
            .map_err(|e| anyhow!("failed to initialize fallback H.264 encoder: {e:?}"))?;
        Ok(Self {
            sw_encoder,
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
            "videotoolbox-hw-h264"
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
        // Zero-copy pass-through for hardware VideoToolbox Annex-B frames from screenlink-vd-helper!
        if frame.format == PixelFormat::AnnexBH264 {
            if force_idr {
                send_helper_cmd("IDR\n");
            }
            let is_keyframe = contains_keyframe(VideoCodec::H264, &frame.data);
            let codec_config = extract_codec_config(VideoCodec::H264, &frame.data).or_else(|| {
                if is_keyframe {
                    self.last_codec_config.clone()
                } else {
                    None
                }
            });
            if let Some(ref cfg) = codec_config {
                self.last_codec_config = Some(cfg.clone());
            }
            return Ok(EncodedPacket {
                data: frame.data.clone(),
                is_keyframe,
                codec_config,
                capture_pts_us: frame.capture_pts_us,
                encode_us: frame.stride,
            });
        }

        // Software fallback when Screen Recording permission is still pending.
        let start = Instant::now();
        if frame.width != self.width || frame.height != self.height {
            self.reconfigure(frame.width, frame.height, self.fps, self.bitrate_kbps)?;
        }
        if force_idr {
            self.sw_encoder.force_intra_frame();
        }
        let yuv_bytes = rgb_to_yuv420p(frame);
        let yuv = YUVBuffer::from_vec(yuv_bytes, frame.width as usize, frame.height as usize);
        let bs = self
            .sw_encoder
            .encode(&yuv)
            .map_err(|e| anyhow!("macOS fallback encode error: {e:?}"))?;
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
        let clamped = bitrate_kbps.clamp(1_000, 80_000);
        if clamped != self.bitrate_kbps {
            self.bitrate_kbps = clamped;
            send_helper_cmd(&format!("BITRATE {clamped}\n"));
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

// MARK: - CoreGraphics Native Input Injection (`CGEventPost`)

#[cfg(target_os = "macos")]
mod cg_ffi {
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Copy, Clone, Debug)]
    pub struct CGPoint {
        pub x: f64,
        pub y: f64,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Debug)]
    pub struct CGSize {
        pub width: f64,
        pub height: f64,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Debug)]
    pub struct CGRect {
        pub origin: CGPoint,
        pub size: CGSize,
    }

    pub const K_CG_HID_EVENT_TAP: u32 = 0;
    pub const K_CG_SCROLL_UNIT_PIXEL: u32 = 0;

    pub const K_CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
    pub const K_CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
    pub const K_CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
    pub const K_CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
    pub const K_CG_EVENT_MOUSE_MOVED: u32 = 5;
    pub const K_CG_EVENT_LEFT_MOUSE_DRAGGED: u32 = 6;
    pub const K_CG_EVENT_RIGHT_MOUSE_DRAGGED: u32 = 7;
    pub const K_CG_EVENT_OTHER_MOUSE_DOWN: u32 = 25;
    pub const K_CG_EVENT_OTHER_MOUSE_UP: u32 = 26;
    pub const K_CG_EVENT_OTHER_MOUSE_DRAGGED: u32 = 27;

    pub const K_CG_MOUSE_BUTTON_LEFT: u32 = 0;
    pub const K_CG_MOUSE_BUTTON_RIGHT: u32 = 1;
    pub const K_CG_MOUSE_BUTTON_CENTER: u32 = 2;

    pub const K_CG_FLAG_SHIFT: u64 = 0x0002_0000;
    pub const K_CG_FLAG_CONTROL: u64 = 0x0004_0000;
    pub const K_CG_FLAG_ALTERNATE: u64 = 0x0008_0000;
    pub const K_CG_FLAG_COMMAND: u64 = 0x0010_0000;

    #[link(name = "CoreGraphics", kind = "framework")]
    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        pub fn CGMainDisplayID() -> u32;
        pub fn CGDisplayBounds(display: u32) -> CGRect;
        pub fn CGEventCreate(source: *const c_void) -> *mut c_void;
        pub fn CGEventGetLocation(event: *const c_void) -> CGPoint;
        pub fn CGEventCreateMouseEvent(
            source: *const c_void,
            mouseType: u32,
            mouseCursorPosition: CGPoint,
            mouseButton: u32,
        ) -> *mut c_void;
        pub fn CGEventCreateScrollWheelEvent2(
            source: *const c_void,
            units: u32,
            wheelCount: u32,
            wheel1: i32,
            wheel2: i32,
            wheel3: i32,
        ) -> *mut c_void;
        pub fn CGEventCreateKeyboardEvent(
            source: *const c_void,
            virtualKey: u16,
            keyDown: bool,
        ) -> *mut c_void;
        pub fn CGEventKeyboardSetUnicodeString(
            event: *mut c_void,
            stringLength: usize,
            unicodeString: *const u16,
        );
        pub fn CGEventSetFlags(event: *mut c_void, flags: u64);
        pub fn CGEventPost(tap: u32, event: *mut c_void);
        pub fn CFRelease(cf: *const c_void);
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

    #[cfg(target_os = "macos")]
    fn map_norm_to_cg_point(&self, x_norm: u16, y_norm: u16) -> cg_ffi::CGPoint {
        unsafe {
            let target_id = ACTIVE_MACOS_DISPLAY_ID.load(Ordering::Relaxed);
            let disp_id = if target_id != 0 {
                target_id
            } else {
                cg_ffi::CGMainDisplayID()
            };
            let mut rect = cg_ffi::CGDisplayBounds(disp_id);
            if rect.size.width <= 1.0 || rect.size.height <= 1.0 {
                rect = cg_ffi::CGDisplayBounds(cg_ffi::CGMainDisplayID());
            }
            let nx = (x_norm as f64) / 65535.0;
            let ny = (y_norm as f64) / 65535.0;
            cg_ffi::CGPoint {
                x: rect.origin.x + nx * (rect.size.width - 1.0).max(0.0),
                y: rect.origin.y + ny * (rect.size.height - 1.0).max(0.0),
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn post_mouse(&self, event_type: u32, pt: cg_ffi::CGPoint, btn: u32) {
        unsafe {
            let ev = cg_ffi::CGEventCreateMouseEvent(std::ptr::null(), event_type, pt, btn);
            if !ev.is_null() {
                cg_ffi::CGEventPost(cg_ffi::K_CG_HID_EVENT_TAP, ev);
                cg_ffi::CFRelease(ev);
            }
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
        #[cfg(target_os = "macos")]
        {
            let _ = bounds;
            let pt = if relative {
                unsafe {
                    let cur_ev = cg_ffi::CGEventCreate(std::ptr::null());
                    let cur = if !cur_ev.is_null() {
                        let p = cg_ffi::CGEventGetLocation(cur_ev);
                        cg_ffi::CFRelease(cur_ev);
                        p
                    } else {
                        cg_ffi::CGPoint { x: 400.0, y: 300.0 }
                    };
                    cg_ffi::CGPoint {
                        x: cur.x + (x_or_dx as f64),
                        y: cur.y + (y_or_dy as f64),
                    }
                }
            } else {
                self.map_norm_to_cg_point(x_or_dx as u16, y_or_dy as u16)
            };

            let (ev_type, btn) = if let Ok(held) = self.held_buttons.lock() {
                if held.contains(&1) {
                    (cg_ffi::K_CG_EVENT_LEFT_MOUSE_DRAGGED, cg_ffi::K_CG_MOUSE_BUTTON_LEFT)
                } else if held.contains(&2) {
                    (cg_ffi::K_CG_EVENT_RIGHT_MOUSE_DRAGGED, cg_ffi::K_CG_MOUSE_BUTTON_RIGHT)
                } else if held.contains(&3) {
                    (cg_ffi::K_CG_EVENT_OTHER_MOUSE_DRAGGED, cg_ffi::K_CG_MOUSE_BUTTON_CENTER)
                } else {
                    (cg_ffi::K_CG_EVENT_MOUSE_MOVED, cg_ffi::K_CG_MOUSE_BUTTON_LEFT)
                }
            } else {
                (cg_ffi::K_CG_EVENT_MOUSE_MOVED, cg_ffi::K_CG_MOUSE_BUTTON_LEFT)
            };
            self.post_mouse(ev_type, pt, btn);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let (px, py) = if relative {
                (x_or_dx, y_or_dy)
            } else {
                bounds.map_normalized(x_or_dx as u16, y_or_dy as u16)
            };
            debug!(relative, px, py, "macOS CGEvent mouse move");
        }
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

        #[cfg(target_os = "macos")]
        {
            let _ = bounds;
            let pt = self.map_norm_to_cg_point(x_norm, y_norm);
            let down = state == ButtonState::Down;
            let (ev_type, cg_btn) = match button {
                MouseButton::Right => (
                    if down {
                        cg_ffi::K_CG_EVENT_RIGHT_MOUSE_DOWN
                    } else {
                        cg_ffi::K_CG_EVENT_RIGHT_MOUSE_UP
                    },
                    cg_ffi::K_CG_MOUSE_BUTTON_RIGHT,
                ),
                MouseButton::Middle => (
                    if down {
                        cg_ffi::K_CG_EVENT_OTHER_MOUSE_DOWN
                    } else {
                        cg_ffi::K_CG_EVENT_OTHER_MOUSE_UP
                    },
                    cg_ffi::K_CG_MOUSE_BUTTON_CENTER,
                ),
                _ => (
                    if down {
                        cg_ffi::K_CG_EVENT_LEFT_MOUSE_DOWN
                    } else {
                        cg_ffi::K_CG_EVENT_LEFT_MOUSE_UP
                    },
                    cg_ffi::K_CG_MOUSE_BUTTON_LEFT,
                ),
            };
            self.post_mouse(ev_type, pt, cg_btn);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let (px, py) = bounds.map_normalized(x_norm, y_norm);
            debug!(?button, ?state, px, py, "macOS CGEvent mouse button");
        }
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
        #[cfg(target_os = "macos")]
        {
            let _ = (bounds, x_norm, y_norm);
            unsafe {
                let ev = cg_ffi::CGEventCreateScrollWheelEvent2(
                    std::ptr::null(),
                    cg_ffi::K_CG_SCROLL_UNIT_PIXEL,
                    2,
                    dy_px as i32,
                    dx_px as i32,
                    0,
                );
                if !ev.is_null() {
                    cg_ffi::CGEventPost(cg_ffi::K_CG_HID_EVENT_TAP, ev);
                    cg_ffi::CFRelease(ev);
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let (px, py) = bounds.map_normalized(x_norm, y_norm);
            debug!(dx_px, dy_px, px, py, "macOS CGEvent scroll");
        }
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

        #[cfg(target_os = "macos")]
        unsafe {
            let keycode = cg_code.unwrap_or(0);
            let ev = cg_ffi::CGEventCreateKeyboardEvent(std::ptr::null(), keycode, down);
            if !ev.is_null() {
                let mut flags = 0u64;
                if (modifiers & 0x22) != 0 {
                    flags |= cg_ffi::K_CG_FLAG_SHIFT;
                }
                if (modifiers & 0x11) != 0 {
                    flags |= cg_ffi::K_CG_FLAG_CONTROL;
                }
                if (modifiers & 0x44) != 0 {
                    flags |= cg_ffi::K_CG_FLAG_ALTERNATE;
                }
                if (modifiers & 0x88) != 0 {
                    flags |= cg_ffi::K_CG_FLAG_COMMAND;
                }
                if flags != 0 {
                    cg_ffi::CGEventSetFlags(ev, flags);
                }
                if cg_code.is_none() && !utf8.is_empty() {
                    let utf16: Vec<u16> = utf8.encode_utf16().collect();
                    cg_ffi::CGEventKeyboardSetUnicodeString(ev, utf16.len(), utf16.as_ptr());
                }
                cg_ffi::CGEventPost(cg_ffi::K_CG_HID_EVENT_TAP, ev);
                cg_ffi::CFRelease(ev);
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            debug!(hid_usage, ?cg_code, down, modifiers, utf8, "macOS CGEvent key");
        }
        Ok(())
    }

    fn inject_touch(&self, bounds: DisplayBounds, pointers: &[TouchPointer]) -> Result<()> {
        // Primary touch pointer fallback when INPUT_TOUCH arrives without separate mouse packet
        if let Some(p) = pointers.first() {
            let _ = match p.action {
                TouchAction::Down | TouchAction::Move => {
                    self.inject_mouse_move(bounds, false, p.x_norm as i32, p.y_norm as i32)
                }
                TouchAction::Up | TouchAction::Cancel => Ok(()),
            };
        }
        Ok(())
    }

    fn inject_stylus(&self, bounds: DisplayBounds, event: StylusEvent) -> Result<()> {
        use screenlink_protocol::StylusAction;
        match event.action {
            StylusAction::Hover => {
                self.inject_mouse_move(bounds, false, event.x_norm as i32, event.y_norm as i32)?;
            }
            StylusAction::Down => {
                self.inject_mouse_move(bounds, false, event.x_norm as i32, event.y_norm as i32)?;
                self.inject_mouse_btn(
                    bounds,
                    MouseButton::Left,
                    ButtonState::Down,
                    event.x_norm,
                    event.y_norm,
                )?;
            }
            StylusAction::Move => {
                self.inject_mouse_move(bounds, false, event.x_norm as i32, event.y_norm as i32)?;
            }
            StylusAction::Up | StylusAction::Exit | StylusAction::Cancel => {
                self.inject_mouse_btn(
                    bounds,
                    MouseButton::Left,
                    ButtonState::Up,
                    event.x_norm,
                    event.y_norm,
                )?;
            }
        }
        Ok(())
    }

    fn release_all_held(&self) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            let held_btns: Vec<u8> = self
                .held_buttons
                .lock()
                .map(|mut g| g.drain().collect())
                .unwrap_or_default();
            for b in held_btns {
                if let Ok(btn) = MouseButton::from_u8(b) {
                    let _ = self.inject_mouse_btn(
                        DisplayBounds::new(0, 0, 1920, 1080),
                        btn,
                        ButtonState::Up,
                        32768,
                        32768,
                    );
                }
            }
            let held_k: Vec<u16> = self
                .held_keys
                .lock()
                .map(|mut g| g.drain().collect())
                .unwrap_or_default();
            for k in held_k {
                let _ = self.inject_key(k, false, 0, "");
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            if let Ok(mut keys) = self.held_keys.lock() {
                keys.clear();
            }
            if let Ok(mut btns) = self.held_buttons.lock() {
                btns.clear();
            }
        }
        Ok(())
    }
}

pub struct MacOsPreflightChecker;

impl PreflightChecker for MacOsPreflightChecker {
    fn run_checks(&self) -> Vec<PreflightItem> {
        let helper_path = find_vd_helper();
        let has_helper = helper_path.is_some();
        let mut screen_ok = false;
        let mut ax_ok = false;

        if cfg!(target_os = "macos") {
            if let Some(ref h) = helper_path {
                if let Ok(out) = Command::new(h).arg("preflight").output() {
                    let txt = String::from_utf8_lossy(&out.stdout);
                    screen_ok = txt.contains("\"screen_recording_granted\":true");
                    ax_ok = txt.contains("\"accessibility_granted\":true");
                }
            }
        }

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
                    PreflightStatus::Error
                },
                title_en: "ScreenCaptureKit + CGVirtualDisplay Helper".into(),
                title_es: "Motor Nativo macOS (ScreenCaptureKit + Pantalla Virtual)".into(),
                detail_en: if has_helper {
                    "screenlink-vd-helper active (Hardware VideoToolbox H.264 + Virtual Display).".into()
                } else {
                    "screenlink-vd-helper missing next to screenlink-host.".into()
                },
                detail_es: if has_helper {
                    "screenlink-vd-helper listo (VideoToolbox H.264 por hardware + Pantalla Virtual).".into()
                } else {
                    "Falta screenlink-vd-helper junto a screenlink-host.".into()
                },
                action_hint: "./scripts/install-macos.sh".into(),
            },
            PreflightItem {
                id: "macos-tcc-screen".into(),
                status: if screen_ok {
                    PreflightStatus::Ok
                } else {
                    PreflightStatus::Warn
                },
                title_en: "Screen Recording Permission".into(),
                title_es: "Permiso de Grabación de Pantalla".into(),
                detail_en: if screen_ok {
                    "Screen Recording granted — real macOS desktop streaming enabled.".into()
                } else {
                    "Enable ScreenLink / screenlink-vd-helper in System Settings -> Privacy & Security -> Screen Recording.".into()
                },
                detail_es: if screen_ok {
                    "Permiso concedido — transmitiendo escritorio real de tu MacBook.".into()
                } else {
                    "Activa ScreenLink / screenlink-vd-helper en Ajustes del Sistema -> Privacidad y Seguridad -> Grabación de pantalla.".into()
                },
                action_hint: "open x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture".into(),
            },
            PreflightItem {
                id: "macos-tcc-ax".into(),
                status: if ax_ok {
                    PreflightStatus::Ok
                } else {
                    PreflightStatus::Warn
                },
                title_en: "Accessibility Permission (Touch & Keyboard Control)".into(),
                title_es: "Permiso de Accesibilidad (Control Táctil y Teclado)".into(),
                detail_en: if ax_ok {
                    "Accessibility granted — touch, trackpad, and keyboard active.".into()
                } else {
                    "Enable ScreenLink / screenlink-host in System Settings -> Privacy & Security -> Accessibility.".into()
                },
                detail_es: if ax_ok {
                    "Accesibilidad activa — control táctil, trackpad y teclado habilitados.".into()
                } else {
                    "Activa ScreenLink / screenlink-host en Ajustes del Sistema -> Privacidad y Seguridad -> Accesibilidad.".into()
                },
                action_hint: "open x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility".into(),
            },
            PreflightItem {
                id: "macos-adb".into(),
                status: if has_adb {
                    PreflightStatus::Ok
                } else {
                    PreflightStatus::Warn
                },
                title_en: "USB ADB Cable Mode (Optional)".into(),
                title_es: "Modo Cable USB ADB (Opcional)".into(),
                detail_en: if has_adb {
                    "adb detected for USB wired mode.".into()
                } else {
                    "Optional: brew install --cask android-platform-tools for USB cable mode.".into()
                },
                detail_es: if has_adb {
                    "adb detectado para conexión por cable USB.".into()
                } else {
                    "Opcional: brew install --cask android-platform-tools para usar por cable USB.".into()
                },
                action_hint: "brew install --cask android-platform-tools".into(),
            },
        ]
    }
}
