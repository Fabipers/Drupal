pub mod server;
pub mod state;
pub mod web;

pub use server::{run_host, HostBackendFactory};
pub use state::{
    detect_os_type, os_type_slug, ActiveSessionView, AdbStatusView, ConfigPatch,
    HostDisplayConfig, HostRuntimeConfig, HostState, HostStatusResponse, PairedDeviceView,
    PinRateLimiter, QualityPreset, TelemetrySnapshot, HOST_VERSION,
};
pub use web::{bind_local_dashboard, build_router, serve_dashboard, SharedHostState};
