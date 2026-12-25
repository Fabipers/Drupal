//! Shared platform traits, geometry/coordinate mappers, and USB HID translation
//! tables used by `host-core` and OS-specific backends (`backend-linux`,
//! `backend-macos`, `backend-windows`).

use anyhow::Result;
use screenlink_protocol::{
    AudioCodec, ButtonState, DisplayMode, MouseButton, Rotation, StylusAction, TouchPointer,
    VideoCodec,
};
use serde::{Deserialize, Serialize};

/// Pixel format produced by a `CaptureBackend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PixelFormat {
    Bgra8,
    Rgba8,
    Yuv420p,
    /// Pre-encoded ITU-T Annex-B H.264 bitstream produced by an OS hardware helper (e.g. VideoToolbox).
    AnnexBH264,
}

/// Rectangular bounds of a display in virtual desktop pixel space.
/// `origin_x` and `origin_y` may be negative on multi-monitor setups where a
/// secondary display sits left of or above the primary monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayBounds {
    pub origin_x: i32,
    pub origin_y: i32,
    pub width: u32,
    pub height: u32,
}

impl DisplayBounds {
    pub fn new(origin_x: i32, origin_y: i32, width: u32, height: u32) -> Self {
        Self {
            origin_x,
            origin_y,
            width,
            height,
        }
    }

    /// Maps normalized `[0..=65535]` wire coordinates into absolute desktop pixel
    /// coordinates inside this display's rectangle, preserving negative origins.
    pub fn map_normalized(&self, x_norm: u16, y_norm: u16) -> (i32, i32) {
        let max_x = self.width.saturating_sub(1) as u64;
        let max_y = self.height.saturating_sub(1) as u64;
        let rel_x = ((x_norm as u64 * max_x) + 32_767) / 65_535;
        let rel_y = ((y_norm as u64 * max_y) + 32_767) / 65_535;
        (
            self.origin_x.saturating_add(rel_x as i32),
            self.origin_y.saturating_add(rel_y as i32),
        )
    }

    /// Maps normalized `[0..=65535]` coordinates into local `[0..width, 0..height)`
    /// coordinates relative to the display origin.
    pub fn map_local(&self, x_norm: u16, y_norm: u16) -> (u32, u32) {
        let max_x = self.width.saturating_sub(1) as u64;
        let max_y = self.height.saturating_sub(1) as u64;
        let rel_x = ((x_norm as u64 * max_x) + 32_767) / 65_535;
        let rel_y = ((y_norm as u64 * max_y) + 32_767) / 65_535;
        (rel_x as u32, rel_y as u32)
    }
}

/// Desired display configuration requested by the client or dashboard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplaySpec {
    pub width: u16,
    pub height: u16,
    pub fps: u16,
    pub dpi: u16,
    pub mode: DisplayMode,
    pub rotation: Rotation,
}

impl DisplaySpec {
    /// Clamps dimensions to valid even values within `[640..=3840] x [480..=2400]`
    /// and refresh rate within `[15..=120]`.
    pub fn sanitized(&self) -> Self {
        let w = (self.width.clamp(640, 3840)) & !1;
        let h = (self.height.clamp(480, 2400)) & !1;
        let fps = self.fps.clamp(15, 120);
        let dpi = self.dpi.clamp(72, 640);
        Self {
            width: w,
            height: h,
            fps,
            dpi,
            mode: self.mode,
            rotation: self.rotation,
        }
    }

    /// Effective pixel dimensions after applying 90/270 degree rotation.
    pub fn effective_dimensions(&self) -> (u16, u16) {
        match self.rotation {
            Rotation::Deg0 | Rotation::Deg180 => (self.width, self.height),
            Rotation::Deg90 | Rotation::Deg270 => (self.height, self.width),
        }
    }
}

/// Active display descriptor returned by `VirtualDisplayBackend`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayInfo {
    pub id: String,
    pub name: String,
    pub bounds: DisplayBounds,
    pub fps: u16,
    pub dpi: u16,
    pub is_virtual: bool,
    pub actual_mode: DisplayMode,
    /// Optional X11 display string (e.g. `:99`) or OS native handle string.
    pub backend_handle: Option<String>,
}

/// Raw video frame captured from the display.
#[derive(Debug, Clone)]
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: PixelFormat,
    pub capture_pts_us: u64,
    pub data: Vec<u8>,
}

/// Annex-B encoded video packet emitted by a `VideoEncoder`.
#[derive(Debug, Clone)]
pub struct EncodedPacket {
    pub data: Vec<u8>,
    pub is_keyframe: bool,
    pub codec_config: Option<Vec<u8>>,
    pub capture_pts_us: u64,
    pub encode_us: u32,
}

/// Audio stream parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioStreamConfig {
    pub codec: AudioCodec,
    pub sample_rate: u32,
    pub channels: u8,
    pub frame_samples: u16,
}

impl Default for AudioStreamConfig {
    fn default() -> Self {
        Self {
            codec: AudioCodec::Pcm16Le,
            sample_rate: 48_000,
            channels: 2,
            frame_samples: 480, // 10ms at 48kHz
        }
    }
}

/// Captured/encoded audio chunk.
#[derive(Debug, Clone)]
pub struct AudioChunk {
    pub pts_us: u64,
    pub sample_count: u16,
    pub data: Vec<u8>,
}

/// Stylus event delivered to `InputInjector`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StylusEvent {
    pub action: StylusAction,
    pub tool_flags: u8,
    pub x_norm: u16,
    pub y_norm: u16,
    pub pressure: u16,
    pub tilt_x_deg: i8,
    pub tilt_y_deg: i8,
    pub orientation: u16,
}

/// Preflight check severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PreflightStatus {
    Ok,
    Warn,
    Error,
}

/// Single bilingual preflight diagnostic item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightItem {
    pub id: String,
    pub status: PreflightStatus,
    pub title_en: String,
    pub title_es: String,
    pub detail_en: String,
    pub detail_es: String,
    pub action_hint: String,
}

/// Virtual display lifecycle manager.
pub trait VirtualDisplayBackend: Send + Sync {
    fn create_or_attach(&mut self, spec: &DisplaySpec) -> Result<DisplayInfo>;
    fn reconfigure(&mut self, id: &str, spec: &DisplaySpec) -> Result<DisplayInfo>;
    fn destroy(&mut self, id: &str) -> Result<()>;
    fn list_displays(&self) -> Result<Vec<DisplayInfo>>;
    fn cleanup_orphans(&mut self) -> Result<()>;
}

/// Low-latency display frame capture backend.
pub trait CaptureBackend: Send {
    fn start(&mut self, display: &DisplayInfo, fps: u16) -> Result<()>;
    fn next_frame(&mut self, timeout_ms: u64) -> Result<Option<CapturedFrame>>;
    fn stop(&mut self);
}

/// Video encoder producing ITU-T Annex-B H.264 or HEVC NALUs.
pub trait VideoEncoder: Send {
    fn name(&self) -> &str;
    fn is_hardware(&self) -> bool;
    fn codec(&self) -> VideoCodec;
    fn encode(&mut self, frame: &CapturedFrame, force_idr: bool) -> Result<EncodedPacket>;
    fn set_bitrate_kbps(&mut self, bitrate_kbps: u32) -> Result<()>;
    fn reconfigure(&mut self, width: u32, height: u32, fps: u16, bitrate_kbps: u32) -> Result<()>;
}

/// System audio capture backend.
pub trait AudioCaptureBackend: Send {
    fn start(&mut self, config: AudioStreamConfig) -> Result<()>;
    fn next_chunk(&mut self, timeout_ms: u64) -> Result<Option<AudioChunk>>;
    fn stop(&mut self);
}

/// OS input injection backend.
pub trait InputInjector: Send + Sync {
    fn inject_mouse_move(
        &self,
        bounds: DisplayBounds,
        relative: bool,
        x_or_dx: i32,
        y_or_dy: i32,
    ) -> Result<()>;
    fn inject_mouse_btn(
        &self,
        bounds: DisplayBounds,
        button: MouseButton,
        state: ButtonState,
        x_norm: u16,
        y_norm: u16,
    ) -> Result<()>;
    fn inject_scroll(
        &self,
        bounds: DisplayBounds,
        dx_px: i16,
        dy_px: i16,
        x_norm: u16,
        y_norm: u16,
    ) -> Result<()>;
    fn inject_key(&self, hid_usage: u16, down: bool, modifiers: u8, utf8: &str) -> Result<()>;
    fn inject_touch(&self, bounds: DisplayBounds, pointers: &[TouchPointer]) -> Result<()>;
    fn inject_stylus(&self, bounds: DisplayBounds, event: StylusEvent) -> Result<()>;
    fn release_all_held(&self) -> Result<()>;
}

/// OS permission and capability preflight checker.
pub trait PreflightChecker: Send + Sync {
    fn run_checks(&self) -> Vec<PreflightItem>;
}

/// Generates an animated BGRA8 test pattern frame (gradient + moving indicator bar)
/// used when no physical display or Xvfb server is active, guaranteeing real video
/// motion for end-to-end validation and fallback preview.
pub fn generate_synthetic_bgra_frame(
    width: u32,
    height: u32,
    frame_idx: u64,
    capture_pts_us: u64,
) -> CapturedFrame {
    let stride = width * 4;
    let mut data = vec![0u8; (stride * height) as usize];
    let bar_x = ((frame_idx * 12) % width.max(1) as u64) as u32;
    let bar_w = (width / 16).max(8);

    for y in 0..height {
        let row_off = (y * stride) as usize;
        let g = ((y * 200) / height.max(1)) as u8;
        for x in 0..width {
            let off = row_off + (x * 4) as usize;
            let in_bar = x >= bar_x && x < bar_x.saturating_add(bar_w);
            if in_bar {
                data[off] = 255; // B
                data[off + 1] = 220; // G
                data[off + 2] = 64; // R
                data[off + 3] = 255; // A
            } else {
                let b = ((x * 220) / width.max(1)) as u8;
                let r = (((x + y + (frame_idx as u32 * 4)) / 4) & 0x7F) as u8;
                data[off] = b;
                data[off + 1] = g;
                data[off + 2] = r;
                data[off + 3] = 255;
            }
        }
    }

    CapturedFrame {
        width,
        height,
        stride,
        format: PixelFormat::Bgra8,
        capture_pts_us,
        data,
    }
}

/// Converts BGRA8 or RGBA8 buffer into tightly packed planar YUV420p (`I420`),
/// required by OpenH264 and software/VA-API encoders.
pub fn rgb_to_yuv420p(frame: &CapturedFrame) -> Vec<u8> {
    if frame.format == PixelFormat::Yuv420p {
        return frame.data.clone();
    }
    let w = frame.width as usize;
    let h = frame.height as usize;
    let stride = frame.stride as usize;
    let y_size = w * h;
    let uv_size = (w / 2) * (h / 2);
    let mut yuv = vec![0u8; y_size + 2 * uv_size];
    let (y_plane, uv_planes) = yuv.split_at_mut(y_size);
    let (u_plane, v_plane) = uv_planes.split_at_mut(uv_size);

    let is_bgra = frame.format == PixelFormat::Bgra8;

    for row in 0..h {
        let row_start = row * stride;
        let y_row = row * w;
        for col in 0..w {
            let px = row_start + col * 4;
            if px + 2 >= frame.data.len() {
                continue;
            }
            let (r, g, b) = if is_bgra {
                (
                    frame.data[px + 2] as i32,
                    frame.data[px + 1] as i32,
                    frame.data[px] as i32,
                )
            } else {
                (
                    frame.data[px] as i32,
                    frame.data[px + 1] as i32,
                    frame.data[px + 2] as i32,
                )
            };

            let y_val = ((66 * r + 129 * g + 25 * b + 128) >> 8) + 16;
            y_plane[y_row + col] = y_val.clamp(0, 255) as u8;

            if (row & 1) == 0 && (col & 1) == 0 {
                let uv_idx = (row / 2) * (w / 2) + (col / 2);
                if uv_idx < uv_size {
                    let u_val = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
                    let v_val = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
                    u_plane[uv_idx] = u_val.clamp(0, 255) as u8;
                    v_plane[uv_idx] = v_val.clamp(0, 255) as u8;
                }
            }
        }
    }

    yuv
}

/// Maps USB HID Usage Page 0x07 code to Linux evdev `KEY_*` scancode.
pub fn hid_usage_to_evdev(hid: u16) -> Option<u16> {
    match hid {
        0x04 => Some(30),  // A
        0x05 => Some(48),  // B
        0x06 => Some(46),  // C
        0x07 => Some(32),  // D
        0x08 => Some(18),  // E
        0x09 => Some(33),  // F
        0x0A => Some(34),  // G
        0x0B => Some(35),  // H
        0x0C => Some(23),  // I
        0x0D => Some(36),  // J
        0x0E => Some(37),  // K
        0x0F => Some(38),  // L
        0x10 => Some(50),  // M
        0x11 => Some(49),  // N
        0x12 => Some(24),  // O
        0x13 => Some(25),  // P
        0x14 => Some(16),  // Q
        0x15 => Some(19),  // R
        0x16 => Some(31),  // S
        0x17 => Some(20),  // T
        0x18 => Some(22),  // U
        0x19 => Some(47),  // V
        0x1A => Some(17),  // W
        0x1B => Some(45),  // X
        0x1C => Some(21),  // Y
        0x1D => Some(44),  // Z
        0x1E => Some(2),   // 1
        0x1F => Some(3),   // 2
        0x20 => Some(4),   // 3
        0x21 => Some(5),   // 4
        0x22 => Some(6),   // 5
        0x23 => Some(7),   // 6
        0x24 => Some(8),   // 7
        0x25 => Some(9),   // 8
        0x26 => Some(10),  // 9
        0x27 => Some(11),  // 0
        0x28 => Some(28),  // Enter
        0x29 => Some(1),   // Escape
        0x2A => Some(14),  // Backspace
        0x2B => Some(15),  // Tab
        0x2C => Some(57),  // Space
        0x2D => Some(12),  // -
        0x2E => Some(13),  // =
        0x2F => Some(26),  // [
        0x30 => Some(27),  // ]
        0x31 => Some(43),  // \
        0x33 => Some(39),  // ;
        0x34 => Some(40),  // '
        0x35 => Some(41),  // `
        0x36 => Some(51),  // ,
        0x37 => Some(52),  // .
        0x38 => Some(53),  // /
        0x39 => Some(58),  // CapsLock
        0x3A..=0x43 => Some(59 + (hid - 0x3A)), // F1..F10
        0x44 => Some(87),  // F11
        0x45 => Some(88),  // F12
        0x4A => Some(102), // Home
        0x4B => Some(104), // PageUp
        0x4C => Some(111), // Delete
        0x4D => Some(107), // End
        0x4E => Some(109), // PageDown
        0x4F => Some(106), // Right
        0x50 => Some(105), // Left
        0x51 => Some(108), // Down
        0x52 => Some(103), // Up
        _ => None,
    }
}

/// Maps USB HID Usage Page 0x07 code to macOS `CGKeyCode`.
pub fn hid_usage_to_macos_keycode(hid: u16) -> Option<u16> {
    match hid {
        0x04 => Some(0),   // A
        0x05 => Some(11),  // B
        0x06 => Some(8),   // C
        0x07 => Some(2),   // D
        0x08 => Some(14),  // E
        0x09 => Some(3),   // F
        0x0A => Some(5),   // G
        0x0B => Some(4),   // H
        0x0C => Some(34),  // I
        0x0D => Some(38),  // J
        0x0E => Some(40),  // K
        0x0F => Some(37),  // L
        0x10 => Some(46),  // M
        0x11 => Some(45),  // N
        0x12 => Some(31),  // O
        0x13 => Some(35),  // P
        0x14 => Some(12),  // Q
        0x15 => Some(15),  // R
        0x16 => Some(1),   // S
        0x17 => Some(17),  // T
        0x18 => Some(32),  // U
        0x19 => Some(9),   // V
        0x1A => Some(13),  // W
        0x1B => Some(7),   // X
        0x1C => Some(16),  // Y
        0x1D => Some(6),   // Z
        0x1E => Some(18),  // 1
        0x1F => Some(19),  // 2
        0x20 => Some(20),  // 3
        0x21 => Some(21),  // 4
        0x22 => Some(23),  // 5
        0x23 => Some(22),  // 6
        0x24 => Some(26),  // 7
        0x25 => Some(28),  // 8
        0x26 => Some(25),  // 9
        0x27 => Some(29),  // 0
        0x28 => Some(36),  // Return
        0x29 => Some(53),  // Escape
        0x2A => Some(51),  // Delete (Backspace)
        0x2B => Some(48),  // Tab
        0x2C => Some(49),  // Space
        0x4F => Some(124), // Right
        0x50 => Some(123), // Left
        0x51 => Some(125), // Down
        0x52 => Some(126), // Up
        _ => None,
    }
}

/// Maps USB HID Usage Page 0x07 code to Windows Virtual-Key (`VK_*`) code.
pub fn hid_usage_to_windows_vk(hid: u16) -> Option<u16> {
    match hid {
        0x04..=0x1D => Some(0x41 + (hid - 0x04)), // A..Z
        0x1E..=0x26 => Some(0x31 + (hid - 0x1E)), // 1..9
        0x27 => Some(0x30),                        // 0
        0x28 => Some(0x0D),                        // VK_RETURN
        0x29 => Some(0x1B),                        // VK_ESCAPE
        0x2A => Some(0x08),                        // VK_BACK
        0x2B => Some(0x09),                        // VK_TAB
        0x2C => Some(0x20),                        // VK_SPACE
        0x3A..=0x45 => Some(0x70 + (hid - 0x3A)), // F1..F12
        0x4A => Some(0x24),                        // VK_HOME
        0x4B => Some(0x21),                        // VK_PRIOR
        0x4C => Some(0x2E),                        // VK_DELETE
        0x4D => Some(0x23),                        // VK_END
        0x4E => Some(0x22),                        // VK_NEXT
        0x4F => Some(0x27),                        // VK_RIGHT
        0x50 => Some(0x25),                        // VK_LEFT
        0x51 => Some(0x28),                        // VK_DOWN
        0x52 => Some(0x26),                        // VK_UP
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_negative_origin_bounds_accurately() {
        let bounds = DisplayBounds::new(-1920, -1080, 1920, 1080);
        assert_eq!(bounds.map_normalized(0, 0), (-1920, -1080));
        assert_eq!(bounds.map_normalized(65535, 65535), (-1, -1));
        assert_eq!(bounds.map_normalized(32768, 32768), (-960, -540));
    }

    #[test]
    fn sanitizes_odd_and_out_of_range_display_specs() {
        let spec = DisplaySpec {
            width: 1921,
            height: 400,
            fps: 240,
            dpi: 0,
            mode: DisplayMode::Extend,
            rotation: Rotation::Deg90,
        };
        let clean = spec.sanitized();
        assert_eq!(clean.width, 1920);
        assert_eq!(clean.height, 480);
        assert_eq!(clean.fps, 120);
        assert_eq!(clean.dpi, 72);
        assert_eq!(clean.effective_dimensions(), (480, 1920));
    }

    #[test]
    fn rgb_to_yuv420p_produces_expected_buffer_size() {
        let frame = generate_synthetic_bgra_frame(640, 480, 1, 1000);
        let yuv = rgb_to_yuv420p(&frame);
        assert_eq!(yuv.len(), 640 * 480 * 3 / 2);
    }

    #[test]
    fn hid_maps_common_keys_across_all_three_os() {
        assert_eq!(hid_usage_to_evdev(0x04), Some(30));
        assert_eq!(hid_usage_to_macos_keycode(0x04), Some(0));
        assert_eq!(hid_usage_to_windows_vk(0x04), Some(0x41));
        assert_eq!(hid_usage_to_windows_vk(0x28), Some(0x0D));
    }
}
