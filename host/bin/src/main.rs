//! `screenlink-host` — Cross-platform ultra-low-latency desktop host daemon for ScreenLink.

use anyhow::{bail, Result};
use clap::Parser;
use host_core::{
    detect_os_type, run_host, HostBackendFactory, HostRuntimeConfig, HostState, HOST_VERSION,
};
use host_platform::{
    AudioCaptureBackend, CaptureBackend, InputInjector, PreflightChecker, VideoEncoder,
    VirtualDisplayBackend,
};
use screenlink_protocol::validate_pin;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Debug, Parser)]
#[command(
    name = "screenlink-host",
    version = HOST_VERSION,
    about = "ScreenLink ultra-low-latency extended display host for Android tablets (macOS, Windows, Linux)"
)]
struct Cli {
    /// TCP port for control, input, and clipboard channel
    #[arg(long, default_value_t = screenlink_protocol::DEFAULT_CONTROL_PORT)]
    control_port: u16,

    /// UDP/TCP port for low-latency video and audio media
    #[arg(long, default_value_t = screenlink_protocol::DEFAULT_MEDIA_PORT)]
    media_port: u16,

    /// Loopback HTTP/WebSocket port for local Web Dashboard (always bound to 127.0.0.1)
    #[arg(long, default_value_t = screenlink_protocol::DEFAULT_UI_PORT)]
    ui_port: u16,

    /// Bind IP address for streaming ports (overridden to 127.0.0.1 when --usb-only is set)
    #[arg(long, default_value = "0.0.0.0")]
    bind: IpAddr,

    /// Restrict streaming ports strictly to 127.0.0.1 (USB ADB reverse only)
    #[arg(long, default_value_t = false)]
    usb_only: bool,

    /// Optional deterministic 6-digit numeric PIN (default: random CSPRNG PIN)
    #[arg(long)]
    pin: Option<String>,

    /// Display backend mode: auto, xvfb, x11, wayland, virtual, mirror, synthetic
    #[arg(long, default_value = "auto")]
    display: String,

    /// Run headless without OS tray icon (for servers, CI, and E2E tests)
    #[arg(long, default_value_t = false)]
    headless: bool,

    /// Print JSON preflight diagnostics report and exit 0
    #[arg(long, default_value_t = false)]
    preflight: bool,
}

struct PlatformBackendFactory;

impl HostBackendFactory for PlatformBackendFactory {
    fn create_virtual_display(&self, pref: &str) -> Box<dyn VirtualDisplayBackend> {
        #[cfg(target_os = "macos")]
        {
            let _ = pref;
            Box::new(backend_macos::MacOsVirtualDisplay::new())
        }
        #[cfg(target_os = "windows")]
        {
            let _ = pref;
            Box::new(backend_windows::WindowsVirtualDisplay::new())
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Box::new(backend_linux::LinuxVirtualDisplay::new(pref))
        }
    }

    fn create_capture(&self) -> Box<dyn CaptureBackend> {
        #[cfg(target_os = "macos")]
        {
            Box::new(backend_macos::MacOsCaptureBackend::new())
        }
        #[cfg(target_os = "windows")]
        {
            Box::new(backend_windows::WindowsCaptureBackend::new())
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Box::new(backend_linux::LinuxCaptureBackend::new())
        }
    }

    fn create_encoder(
        &self,
        width: u32,
        height: u32,
        fps: u16,
        bitrate_kbps: u32,
    ) -> Result<Box<dyn VideoEncoder>> {
        #[cfg(target_os = "macos")]
        {
            Ok(Box::new(backend_macos::MacOsVideoEncoder::new(
                width,
                height,
                fps,
                bitrate_kbps,
            )?))
        }
        #[cfg(target_os = "windows")]
        {
            Ok(Box::new(backend_windows::WindowsVideoEncoder::new(
                width,
                height,
                fps,
                bitrate_kbps,
            )?))
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Ok(Box::new(backend_linux::OpenH264Encoder::new(
                width,
                height,
                fps,
                bitrate_kbps,
            )?))
        }
    }

    fn create_audio_capture(&self) -> Box<dyn AudioCaptureBackend> {
        #[cfg(target_os = "macos")]
        {
            Box::new(backend_macos::MacOsAudioCapture::new())
        }
        #[cfg(target_os = "windows")]
        {
            Box::new(backend_windows::WindowsAudioCapture::new())
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Box::new(backend_linux::LinuxAudioCapture::new())
        }
    }

    fn create_input_injector(&self) -> Arc<dyn InputInjector> {
        #[cfg(target_os = "macos")]
        {
            Arc::new(backend_macos::MacOsInputInjector::new())
        }
        #[cfg(target_os = "windows")]
        {
            Arc::new(backend_windows::WindowsInputInjector::new())
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Arc::new(backend_linux::LinuxInputInjector::new())
        }
    }
}

fn run_preflight() -> Vec<host_platform::PreflightItem> {
    #[cfg(target_os = "macos")]
    {
        backend_macos::MacOsPreflightChecker.run_checks()
    }
    #[cfg(target_os = "windows")]
    {
        backend_windows::WindowsPreflightChecker.run_checks()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        backend_linux::LinuxPreflightChecker.run_checks()
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.preflight {
        let items = run_preflight();
        let report = serde_json::json!({
            "version": HOST_VERSION,
            "os": host_core::os_type_slug(detect_os_type()),
            "checks": items,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    if let Some(ref pin) = cli.pin {
        if let Err(e) = validate_pin(pin) {
            bail!("invalid --pin value (must be exactly 6 ASCII digits): {e}");
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    #[cfg(target_os = "macos")]
    {
        if let Some(helper) = backend_macos::find_vd_helper() {
            let _ = std::process::Command::new(helper)
                .arg("request-permissions")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
        }
    }

    let preflight = run_preflight();
    let cfg = HostRuntimeConfig {
        control_port: cli.control_port,
        media_port: cli.media_port,
        ui_port: cli.ui_port,
        bind_ip: cli.bind,
        usb_only: cli.usb_only,
        initial_pin: cli.pin,
        display_backend_pref: cli.display,
        ..Default::default()
    };

    let state = Arc::new(RwLock::new(HostState::new(cfg, preflight)));
    let factory = Arc::new(PlatformBackendFactory);

    run_host(state, factory).await
}
