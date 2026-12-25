# Project: ScreenLink — Ultra-Low-Latency Android Tablet Extended Display (macOS & Desktop PC)

## Overview
**ScreenLink** turns an Android multimedia tablet into a genuine, ultra-low-latency, feature-rich extended monitor (and mirror display) for **both a MacBook (macOS) and a Desktop PC (Windows 10/11 & Linux)**. The complete system lives inside `/home/antigravity/Fabipers/Drupal` (cleanly archiving the dormant 2018 Drupal codebase under git tag `archive/drupal-2018`).

### Core Engineering Principles
1. **Zero-Perceptible-Delay Pipeline ("que no tenga delay")**:
   - Glass-to-glass target: **≤ 16–25 ms over USB Wired (`adb reverse`)** and **≤ 25–40 ms over 5/6 GHz Wi-Fi LAN**.
   - **Zero-queueing invariant**: Queue depth of 1 at every stage (latest-frame-wins capture, 0 B-frames / 0 lookahead hardware encode, shallow `SO_SNDBUF=256KB` + `TCP_NODELAY` or MTU≤1360B UDP media with instant `IDR_REQUEST` recovery, hardware `MediaCodec` `KEY_LOW_LATENCY=1` decoding directly to zero-copy `SurfaceView` with drop-if-behind rendering).
2. **True Display Extension on Both Hosts**:
   - **macOS (MacBook — Apple Silicon & Intel, 12.3+)**: Isolated `CGVirtualDisplay` helper (HiDPI Retina 2x + auto-unmirror) + `ScreenCaptureKit` (GPU `420v` NV12 + native macOS 13+ stereo audio) + `VideoToolbox` zero-reorder H.264/HEVC + `CGEventPost`.
   - **Windows 10/11 (Desktop PC)**: Signed MIT `VirtualDrivers/Virtual-Display-Driver` (IddCx 1.11) + CCD `SetDisplayConfig` Extend topology + `DXGI Desktop Duplication` (`WGC` cross-GPU fallback) + NVENC/AMF/QSV/MF-HW + WASAPI Loopback + `SendInput` & `InjectSyntheticPointerInput` (`PT_TOUCH`/`PT_PEN`).
   - **Linux (Desktop PC + Real Local VM/CI E2E Pipeline)**: X11 `xrandr`/`Xvfb`/`EVDI` + Wayland `xdg-desktop-portal` ScreenCast/RemoteDesktop + pure-Rust `x11rb` `XShmGetImage` + NVENC/VA-API/bundled Cisco `OpenH264` + PipeWire/PulseAudio monitor + `/dev/uinput` (`XTest` fallback).
3. **100% Genuine, Buildable & Verifiable**:
   - Zero dummy/mock implementations. Real H.264 encoding (Cisco OpenH264 bundled + HW encoders), real X11/Xvfb capture & input injection on Linux, real cross-language golden binary wire vectors shared between Rust & Kotlin, and real installable Android APK compiled directly in this VM.

---

## Architecture

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                    Desktop Host (`screenlink-host` — Rust)              │
│  ┌────────────────────┐  ┌───────────────────────────────────────────┐  │
│  │ Embedded Web UI    │  │ Platform Backends (`host-platform` trait) │  │
│  │ 127.0.0.1:19880    │  │ • macOS: CGVirtualDisplay + SCK + VT      │  │
│  │ (QR/PIN, Controls, │  │ • Win:   IddCx VDD + DXGI + NVENC/MF      │  │
│  │  Telemetry, ES/EN) │  │ • Linux: Xvfb/xrandr/Portal + OpenH264    │  │
│  └─────────┬──────────┘  └─────────────────────┬─────────────────────┘  │
│            │                                   │                        │
│  ┌─────────▼───────────────────────────────────▼─────────────────────┐  │
│  │ host-core: Session FSM, PIN/HMAC Auth, Rate-Limit, AEAD, ABR,     │  │
│  │            ADB Auto-Bridge, mDNS (_screenlink._tcp.), Clipboard   │  │
│  └──────────────────┬─────────────────────────────┬──────────────────┘  │
└─────────────────────┼─────────────────────────────┼─────────────────────┘
                      │ TCP :19800 (Control/Input)  │ UDP :19801 (Wi-Fi)
                      │ (USB adb reverse or LAN)    │ TCP :19801 (USB/FB)
                      ▼                             ▼
┌─────────────────────────────────────────────────────────────────────────┐
│            Android Tablet App (`com.screenlink.tablet` — Kotlin)        │
│  • Discovery: USB `127.0.0.1` + USB Tether + NsdManager (`_screenlink`) │
│  • Video: Hardware `MediaCodec` (`KEY_LOW_LATENCY`) → `SurfaceView`     │
│  • Audio: `AudioTrack` (`PERFORMANCE_MODE_LOW_LATENCY`) Opus/PCM16      │
│  • Input: Direct Touch, Precision Trackpad, Stylus (Pressure/Tilt/Hover │
│           + Palm Rejection + Stylus-Only), Soft/BT Keyboard, Clipboard  │
│  • UI: Tablet Material 3 (10 screens, Floating HUD, Telemetry, ES/EN)   │
└─────────────────────────────────────────────────────────────────────────┘
```

### Critical Environment & Build Constraints (Verified in Survey 1)
- **VM Toolchains**: Ubuntu 24.04 x86_64, OpenJDK 21, Gradle 8.8, writable Android SDK `/opt/android-sdk` (`android-34/35/36`, `build-tools 33.0.2/34.0.0/35.0.0`, `adb`, licenses accepted, **no NDK**), Rust 1.100.0 / Cargo, GCC 13 / Clang 18 / CMake, running `Xvfb :99` (`1280x1024x24`).
- **MANDATORY Gradle Repository Ordering**: `repo1.maven.org` and `repo.maven.apache.org` return **HTTP 429** from this VM. In `android/settings.gradle.kts`, BOTH `pluginManagement.repositories` AND `dependencyResolutionManagement.repositories` MUST declare:
  ```kotlin
  google()
  maven("https://maven-central.storage-download.googleapis.com/maven2/")
  mavenCentral()
  ```
  (Google Maven + Google GCS Maven Central mirror FIRST, before `mavenCentral()`).
- **Pure Kotlin Android App**: Zero NDK dependency so `./gradlew :app:testDebugUnitTest :app:assembleDebug` runs cleanly in this VM and CI. Uses Android API 29+ built-in `MediaCodec` (`audio/opus`) + PCM16LE for audio decoding.

---

## Code Layout

```text
/home/antigravity/Fabipers/Drupal/
├── PROJECT.md                       # Living master architecture, contracts & milestone index
├── TEST_INFRA.md                    # E2E Testing Track design & coverage thresholds
├── TEST_READY.md                    # Published by E2E Track when Tiers 1-4 are ready
├── README.md                        # Bilingual (ES primary + EN) project guide & quickstart
├── LICENSE                          # Project license
├── .gitignore                       # Ignores .agents/, target/, android/build/, *.apk, etc.
├── .github/
│   └── workflows/
│       ├── ci.yml                   # Linux (Rust + Xvfb E2E + Android APK), macOS, Windows CI
│       └── release.yml              # Tagged release packaging + SHA256SUMS.txt
├── protocol/
│   ├── SPEC.md                      # Canonical ScreenLink v1 wire protocol specification
│   ├── vectors/                     # Cross-language golden binary packets + manifest.json
│   └── rust/                        # `screenlink-protocol` crate (framing, crypto, ABR, Annex-B)
├── host/
│   ├── Cargo.toml                   # Rust workspace (includes ../protocol/rust)
│   ├── crates/
│   │   ├── host-platform/           # Platform traits, shared geometry/coord mapper, HID tables
│   │   ├── host-core/               # Streaming server, auth/AEAD, ADB bridge, mDNS, Web API
│   │   ├── backend-linux/           # X11/Xvfb/Wayland, XShm, OpenH264/VAAPI/NVENC, uinput/XTest
│   │   ├── backend-macos/           # CGVirtualDisplay, ScreenCaptureKit, VideoToolbox, CGEvent
│   │   └── backend-windows/         # IddCx VDD, DXGI/WGC, NVENC/AMF/QSV/MF, WASAPI, SendInput/Pen
│   ├── macos-helper/                # Isolated Swift/Obj-C `screenlink-vd-helper` (CGVirtualDisplay)
│   ├── ui/                          # Embedded bilingual (ES/EN) Web Dashboard SPA (HTML/CSS/JS)
│   └── bin/                         # `screenlink-host` CLI / daemon / tray entry point
├── android/
│   ├── settings.gradle.kts          # Google Maven + GCS Maven Central mirror FIRST!
│   ├── build.gradle.kts
│   ├── gradle.properties
│   ├── gradlew / gradle/wrapper/
│   └── app/
│       ├── build.gradle.kts         # compileSdk=35, targetSdk=35, minSdk=26, Compose M3
│       └── src/
│           ├── main/
│           │   ├── AndroidManifest.xml
│           │   ├── res/             # values/strings.xml (EN) + values-es/strings.xml (ES)
│           │   └── java/com/screenlink/tablet/
│           │       ├── protocol/    # Kotlin ScreenLink v1 binary codec, crypto, UDP reassembler
│           │       ├── network/     # USB ADB, USB tether, NsdManager mDNS, split TCP/UDP client
│           │       ├── media/       # MediaCodec KEY_LOW_LATENCY SurfaceView + AudioTrack/Opus
│           │       ├── input/       # Touch, Trackpad, Stylus+Palm, Keyboard HID, Clipboard, Mapper
│           │       ├── state/       # Connection FSM, SavedHosts (EncryptedPrefs), Thermal/Locks
│           │       └── ui/          # 10 Compose tablet screens + Floating HUD + Telemetry
│           └── test/                # JVM unit tests (golden vectors, codec FSM, touch/stylus, ABR)
├── scripts/
│   ├── install-macos.sh             # macOS setup, LaunchAgent, ADB check, TCC guidance
│   ├── install-windows-vdd.ps1      # Signed IddCx Virtual-Display-Driver installer
│   ├── setup-windows-firewall.ps1   # Windows Private firewall rules for 19800/19801/5353
│   └── install-linux.sh             # udev rules (uinput + android adb) & systemd --user unit
├── docs/
│   ├── ARCHITECTURE.md              # Deep dive on latency budget, codecs & transports
│   ├── SETUP_MACOS.md               # Bilingual MacBook setup & TCC troubleshooting
│   ├── SETUP_WINDOWS.md             # Bilingual Windows PC VDD/Firewall/UIPI guide
│   ├── SETUP_LINUX.md               # Bilingual Linux X11/Wayland/udev guide
│   └── SETUP_ANDROID.md             # Bilingual Android tablet USB/Wi-Fi/Stylus guide
└── tests/
    └── e2e/                         # Independent opaque-box E2E test suite (Tiers 1-4 + Tier 5)
```

---

## Feature Inventory

Every feature discovered across Surveys 1, 2, and 3 is assigned to an owning milestone (zero unassigned features):

| # | Feature ID | Feature | Description | Milestone | Source |
|---:|---|---|---|---|---|
| 1 | REPO-01 | Clean Repo Transition & `.gitignore` | Archive legacy 2018 Drupal HEAD as git tag `archive/drupal-2018`, remove legacy Drupal files cleanly, add comprehensive `.gitignore` (incl. `.agents/`, build artifacts). | M1 | Survey 1 |
| 2 | PROTO-01 | ScreenLink v1 Binary Framing (24B Header) | Big-endian 24-byte aligned header (`Magic 0x534C`, `Ver 1`, `MsgType`, `Flags`, `Channel`, `Seq`, `Timestamp_us`, `PayloadLen`) + all 24 message schemas + safety caps + golden cross-language binary vectors. | M1 | Survey 1, 2 |
| 3 | PROTO-02 | UDP MTU Fragmentation & Reassembly | MTU-safe (≤1360B) video frame fragmentation, out-of-order/loss gap detection, immediate incomplete-frame discard, and `IDR_REQUEST` trigger. | M1 | Survey 2 |
| 4 | PROTO-03 | Annex-B / AVCC Bitstream Normalization | Annex-B (`00 00 00 01`) NALU parser, SPS/PPS/VPS extraction, and VideoToolbox AVCC 4-byte length-prefix → Annex-B converter. | M1 | Survey 2 |
| 5 | PROTO-04 | PIN HMAC-SHA256 Auth & ChaCha20-Poly1305 AEAD | 6-digit PIN HMAC-SHA256 challenge-response, session token issuance/validation, and per-packet ChaCha20-Poly1305 AEAD encryption (`FLAG_ENCRYPTED`). | M1 | Survey 2, 3 |
| 6 | PROTO-05 | AIMD Adaptive Bitrate & NTP-Style RTT | `PING`/`PONG` 4-timestamp RTT + clock offset estimator and AIMD bitrate controller (multiplicative decrease on >0.5% loss or >15ms RTT, additive ramp on clean link). | M1 | Survey 2, 3 |
| 7 | CONN-01 | One-Tap USB Wired Mode (`adb reverse`) | Host ADB monitor auto-runs `adb reverse tcp:19800` & `tcp:19801`, reports `no-device`/`unauthorized`/`offline`/charging-only; Android 1-tap `127.0.0.1` connect while charging. | M2, M5 | Survey 1, 2, 3 |
| 8 | CONN-02 | USB Tethering Auto-Detect Fallback | Detects active USB network tether (`rndis0`/`ncm0`/`usb0`) and host gateway IP without ADB on Windows/Linux/CDC-NCM; guides macOS RNDIS users to `adb reverse`. | M2, M5 | Survey 2, 3 |
| 9 | CONN-03 | Wi-Fi LAN mDNS/NSD Discovery | Host advertises `_screenlink._tcp.local.` with TXT records (`v,host,os,id,port,udp,codecs,pin`); Android discovers via `NsdManager` (`registerServiceInfoCallback` API 34+ / `resolveService` API 26–33) + scoped `MulticastLock` + RTT ping. | M2, M5 | Survey 2, 3 |
| 10 | CONN-04 | QR Code Pairing & 6-Digit PIN Security | Host Web Dashboard generates QR (`screenlink://pair?...`) + rotating 6-digit PIN; Android scans QR or manual IP+PIN; 5 bad PINs → 60s exponential lockout up to 15 min. | M2, M5 | Survey 2, 3 |
| 11 | CONN-05 | Saved Host Profiles & 1-Tap Host Switch | Encrypted storage of paired hosts ("MacBook Pro", "Desktop PC") with OS type, token, and per-host display/keymap presets for 1-tap switching. | M5 | Survey 3 |
| 12 | CONN-06 | Auto-Reconnect, Grace Timer & Transport Failover | Heartbeat (1s interval, 2–4s timeout), non-destructive Reconnecting overlay (0.5s→4s backoff up to 30s), host 10s virtual-display grace timer, USB↔Wi-Fi failover. | M2, M5 | Survey 2, 3 |
| 13 | DISP-01 | True Extended Display & Mirror Toggle | Create/manage independent OS virtual monitor (Extended) or duplicate physical monitor (Mirror), switchable live from Host Dashboard or Android HUD, crash-safe cleanup on disconnect/exit. | M2, M3, M4, M5 | Survey 2, 3 |
| 14 | DISP-02 | Resolution, HiDPI Scaling & Refresh Rate Presets | Native Tablet, 1080p, 1440p, Retina 2x HiDPI, Custom even W×H (640×480..3840×2400); 30/60/90/120 Hz clamped to tablet max refresh rate. | M2, M3, M4, M5 | Survey 2, 3 |
| 15 | DISP-03 | Quality Presets, HW-First Encode & ABR | Ultra-Low Latency, Balanced, Crisp Text, Cinema Multimedia presets; HW-first zero-B-frame encode cascade + on-demand IDR (1/150ms rate limit) + live bitrate reconfigure + ABR toggle. | M2, M3, M4, M5 | Survey 2, 3 |
| 16 | DISP-04 | Orientation & Rotation Sync | Auto-Rotate Sync (300–400ms debounce, dynamic virtual display rotation + MediaCodec adaptive/clean reconfigure), Lock Landscape, Lock Portrait. | M2, M3, M4, M5 | Survey 2, 3 |
| 17 | DISP-05 | Aspect-Ratio Handling & Display Cutout Safe-Zone | Native Match, Fit (letterbox), Fill (crop) without resetting MediaCodec + Respect Camera Cutout toggle + pixel-accurate touch/stylus viewport coordinate transform. | M5 | Survey 3 |
| 18 | DISP-06 | Immersive Full-Screen, Keep-Awake & OLED Dim/Lock | `WindowInsetsControllerCompat` transient bars, `FLAG_KEEP_SCREEN_ON`, OLED Dim/Lock curtain, guaranteed cleanup on disconnect/pause. | M5 | Survey 2, 3 |
| 19 | MEDIA-01 | Android Hardware `MediaCodec` Zero-Latency Decode | `FEATURE_LowLatency`, `KEY_LOW_LATENCY=1`, `KEY_PRIORITY=0`, `KEY_OPERATING_RATE=Short.MAX_VALUE`, guarded SoC vendor keys, async callback, direct `SurfaceView` with drop-if-behind policy & SW fallback warning. | M5 | Survey 1, 2, 3 |
| 20 | AUDIO-01 | Low-Latency System Audio Forwarding | Native host capture (macOS SCK 13+, Windows WASAPI Loopback, Linux PipeWire/PulseAudio) → Opus 48kHz / PCM16LE → Android `AudioTrack(PERFORMANCE_MODE_LOW_LATENCY)` + built-in MediaCodec Opus, silence gap-fill on underrun (never resets video), mute/volume/A-V sync offset. | M2, M3, M4, M5 | Survey 2, 3 |
| 21 | INPUT-01 | Direct Touch Mode (Multi-Touch Gestures) | Absolute coordinate mapping (handling negative multi-monitor host bounds): tap, double-tap, long-press right-click, drag, 2-finger scroll, pinch-zoom. | M2, M3, M4, M5 | Survey 2, 3 |
| 22 | INPUT-02 | Precision Trackpad Mode | Relative cursor movement with sensitivity/acceleration, tap-to-click, 2-finger right-click, 2-finger scroll, 3-finger drag, optional local cursor reticle. | M5 | Survey 3 |
| 23 | INPUT-03 | Active Stylus / Pen & Palm Rejection | Pressure, tilt (`tiltX`/`tiltY`), hover (`AXIS_DISTANCE`), barrel buttons, eraser, Android 13+ `FLAG_CANCELED` palm rejection, Stylus-Only Drawing Mode; native host injection (`PT_PEN` Win, `CGEvent` macOS, `uinput` Linux). | M3, M4, M5 | Survey 2, 3 |
| 24 | INPUT-04 | Soft & Physical Keyboard + OS Keymap | USB HID Usage Page 0x07 + UTF-8 dead keys (Spanish `ñ`, `á`, `¿`), virtual modifier bar (`Cmd/Ctrl/Alt/Shift/F1–F12`), macOS↔Windows/Linux auto-keymap, automatic held-key release on disconnect. | M2, M3, M4, M5 | Survey 2, 3 |
| 25 | INPUT-05 | Bidirectional Clipboard Sync (Focus-Safe) | UTF-8 text sync (1 MiB cap) with SHA-256 anti-echo dedup; Android 10+ focus-safe (`onWindowFocusChanged(true)` + active listener + HUD button); toggleable per session. | M2, M5 | Survey 2, 3 |
| 26 | HUD-01 | Collapsible Floating Action Pill & Edge Drawer | Draggable snap-to-edge pill (auto-dim + Hide Completely revealed by 3-finger double-tap), quick toggles for Input mode, Keyboard, Audio, Display Settings, Stats, Screenshot, Freeze, Clipboard, OLED Dim, Switch Host, Disconnect. | M5 | Survey 3 |
| 27 | HUD-02 | Real-Time Performance Telemetry Overlay | 1–2 Hz corner pill displaying live FPS, decode ms, RTT ms, bitrate Mbps, dropped frames, codec HW/SW badge, transport badge (USB/Wi-Fi), amber/red degradation indicators. | M2, M5 | Survey 2, 3 |
| 28 | HUD-03 | Screenshot & Freeze Frame | `PixelCopy` PNG capture to `Pictures/ScreenLink/` (MediaStore); Freeze Frame locally holds frame while keeping heartbeat alive + unfreeze sends `IDR_REQUEST`. | M5 | Survey 3 |
| 29 | HOST-01 | Host Daemon + Embedded Web Dashboard & Tray | Lightweight Rust daemon + embedded bilingual Web Dashboard strictly bound to `127.0.0.1:19880` (auto-port fallback) + WebSocket live state/telemetry + OS tray/CLI controls. | M2 | Survey 1, 3 |
| 30 | HOST-02 | macOS Native Backend & Helper | Isolated `CGVirtualDisplay` Swift/Obj-C helper (HiDPI Retina 2x + auto-unmirror), `ScreenCaptureKit` video+audio, `VideoToolbox` HW H.264/HEVC (>2560×1600 low-latency RC guard), `CGEventPost`, TCC preflight, `install-macos.sh`. | M4, M6 | Survey 2, 3 |
| 31 | HOST-03 | Windows Native Backend & Helper | Signed IddCx `Virtual-Display-Driver`/`SudoVDA` manager + CCD Extend, DXGI DDA (+ WGC cross-GPU fallback), NVENC/AMF/QSV/MF-HW + OpenH264, WASAPI, `SendInput` (Per-Monitor V2 DPI, negative virtual desk) + `InjectSyntheticPointerInput(PT_TOUCH/PT_PEN)`, UIPI warning, PowerShell VDD/Firewall scripts. | M4, M6 | Survey 2, 3 |
| 32 | HOST-04 | Linux Native Backend & Helper | X11 `xrandr`/`Xvfb`/`EVDI` + Wayland `xdg-desktop-portal` ScreenCast/RemoteDesktop, pure-Rust `x11rb` `XShmGetImage`, NVENC/VA-API/bundled Cisco `OpenH264`, Pulse/PipeWire audio, `/dev/uinput` + `XTest` fallback, `install-linux.sh` (`udev` + `systemd --user`). | M3, M6 | Survey 1, 2, 3 |
| 33 | SEC-01 | Transport Security, PIN Rate-Limit & LAN Binding | Unauthenticated rejection (`401`), 5-fail PIN lockout (`429`, 60s→15m backoff), revocable tokens, ChaCha20-Poly1305 AEAD, strict `127.0.0.1` Dashboard & optional strict USB-only mode. | M2, M5 | Survey 2, 3 |
| 34 | PERF-01 | Thermal Throttling & Lock Lifecycle Hygiene | Android `OnThermalStatusChangedListener` graceful FPS/bitrate step-down, `WIFI_MODE_FULL_LOW_LATENCY` only while streaming, deterministic zero-leak teardown of `WifiLock`/`MulticastLock`/`FLAG_KEEP_SCREEN_ON`/`MediaCodec`/`AudioTrack`. | M5 | Survey 2, 3 |
| 35 | I18N-01 | Bilingual Spanish & English UX + Docs | Auto-detect + manual `es`/`en` switcher in Android App & Host Web Dashboard; comprehensive bilingual (`ES` primary + `EN`) `README.md` and `docs/SETUP_*.md`. | M2, M5, M6 | Survey 3 |
| 36 | PKG-01 | GitHub Actions CI & Release Matrix | `.github/workflows/ci.yml` & `release.yml` building verified Android APK, macOS Universal bundle, Windows x64 ZIP + scripts, Linux archive + scripts, and `SHA256SUMS.txt`. | M6 | Survey 1, 3 |

---

## Milestones

| # | Name | Scope | Dependencies | Status | Sub-Orch Conv ID |
|---|---|---|---|---|---|
| M1 | Repo Transition & Shared Wire Protocol | Archive Drupal tag, clean repo + `.gitignore`, `protocol/SPEC.md`, `protocol/rust/` (`screenlink-protocol`), `protocol/vectors/` | none | DONE (38/38 tests, 0 clippy warnings, 37 vectors) | `24e3ed21c7514080176122780637ef40` |
| M2 | Desktop Host Core, Transport, Security & Web Dashboard | `host/Cargo.toml`, `host-platform` traits, `host-core` (TCP/UDP split server, auth/rate-limit/AEAD, ADB bridge, mDNS, ABR, clipboard, telemetry, HTTP/WS API), embedded `host/ui` (ES/EN), `host/bin` CLI | M1 | IN_PROGRESS | `dd874481af054db81c00b393439b9a86` |
| M3 | Linux Real Capture, OpenH264 Encoder, Virtual Display & Input Backend | `host/crates/backend-linux` (X11/Xvfb/Wayland, `x11rb` XShm, OpenH264 real H.264 encoder + VAAPI/NVENC probe, Pulse/PipeWire audio, uinput + XTest input) | M2 | PLANNED | — |
| M4 | macOS & Windows Native Backends | `host/crates/backend-macos`, `host/macos-helper` (`CGVirtualDisplay` + SCK + VT + CGEvent + TCC), `host/crates/backend-windows` (IddCx VDD + CCD + DXGI/WGC + HW Enc + WASAPI + SendInput/PT_PEN + UIPI) | M2 | PLANNED | — |
| M5 | Native Android Tablet App (Kotlin + Compose + MediaCodec) | `android/` complete pure-Kotlin tablet app (protocol parity w/ vectors, USB+mDNS+QR/PIN, MediaCodec `KEY_LOW_LATENCY`→`SurfaceView`, AudioTrack+Opus, Touch/Trackpad/Stylus/Keyboard/Clipboard, 10 screens, Floating HUD, ES/EN, thermal/locks, APK build) | M1 | IN_PROGRESS | `1927bb66077653eff57d6b03192180aa` |
| M6 | Setup Scripts, Wiring, CI/Release Workflows & Bilingual Docs | Wire all OS backends into `host/bin`, `scripts/install-*.sh/.ps1`, `.github/workflows/ci.yml` & `release.yml`, bilingual `README.md` & `docs/*.md` | M2, M3, M4, M5 | PLANNED | — |
| M7 | Final Milestone: E2E Test Pass (Tiers 1–4) + Adversarial Hardening (Tier 5) | Phase 1: Sequential Tiers 1→2→3→4 E2E verification & fixes after `TEST_READY.md`. Phase 2: Tier 5 white-box Challenger-initiated hardening loop. | M1..M6, E2E Track | PLANNED | — |
| E2E | E2E Testing Track (Parallel) | Opaque-box E2E infrastructure (`TEST_INFRA.md`, `tests/e2e/`) + Tiers 1–4 test suite covering all 36 features → publishes `TEST_READY.md` | none (runs parallel) | IN_PROGRESS | `158bf8ae14975d1b48d98100e4766138` |

---

## Interface Contracts

### 1. ScreenLink v1 Binary Wire Protocol (`protocol/SPEC.md` ↔ `host-core` ↔ `android/.../protocol`)
- **Fixed 24-Byte Big-Endian Header**:
  - `[0..2]` `magic: u16 = 0x534C` (`"SL"`)
  - `[2]` `version: u8 = 0x01`
  - `[3]` `msg_type: u8`
  - `[4]` `flags: u8` (`0x01=KEYFRAME`, `0x02=CODEC_CONFIG`, `0x04=ENCRYPTED`, `0x08=FRAGMENTED`, `0x10=END_OF_FRAME`)
  - `[5]` `channel: u8` (`0x00=Control`, `0x01=Video`, `0x02=Audio`, `0x03=Input`, `0x04=Clipboard`)
  - `[6..8]` `reserved: u16 = 0x0000`
  - `[8..12]` `seq: u32` (monotonic per channel)
  - `[12..20]` `timestamp_us: u64` (monotonic microseconds)
  - `[20..24]` `payload_len: u32` (caps: Control ≤ 1 MiB, Video ≤ 8 MiB, UDP payload ≤ 1360 B)
- **Canonical Message Types**:
  - Control (`0x00`): `0x01 HELLO`, `0x02 HELLO_ACK`, `0x03 AUTH_REQUEST`, `0x04 AUTH_RESULT`, `0x05 DISPLAY_CONFIG_REQ`, `0x06 DISPLAY_CONFIG_ACK`, `0x07 PING`, `0x08 PONG`, `0x09 HEARTBEAT`, `0x0A DISCONNECT`, `0x0F ERROR`, `0x20 IDR_REQUEST`, `0x21 BITRATE_ADAPT`.
  - Video (`0x01`): `0x10 VIDEO_CONFIG` (Annex-B SPS/PPS/VPS), `0x11 VIDEO_FRAME` (`frame_id:u32, frag_idx:u16, frag_count:u16, capture_pts_us:u64, encode_us:u32, nalu_bytes`).
  - Audio (`0x02`): `0x30 AUDIO_CONFIG` (`codec:u8 [1=OPUS,2=PCM16LE], sample_rate:u32, channels:u8, frame_samples:u16`), `0x31 AUDIO_FRAME` (`audio_pts_us:u64, sample_count:u16, data`).
  - Input (`0x03`): `0x40 INPUT_MOUSE_MOVE`, `0x41 INPUT_MOUSE_BTN`, `0x42 INPUT_MOUSE_SCROLL`, `0x43 INPUT_KEY` (USB HID Usage Page 0x07 + modifiers + optional UTF-8), `0x44 INPUT_TOUCH` (multi-pointer), `0x45 INPUT_STYLUS` (action, tool_flags, x/y norm u16, pressure u16, tilt_x/y i8, orientation u16).
  - Clipboard (`0x04`): `0x50 CLIPBOARD_SYNC` (`mime_type:u8 [1=text/plain], seq:u32, text_len:u32, text_utf8`, capped at 1 MiB, SHA-256 anti-loop).
- **Network Ports & Discovery**:
  - Control/Input/Clipboard TCP: default `19800` (configurable via `--control-port`).
  - Media UDP (Wi-Fi) & Media TCP (USB/fallback): default `19801` (configurable via `--media-port`).
  - Local Web Dashboard HTTP/WS: default `127.0.0.1:19880` (configurable via `--ui-port`, auto-fallback on bind conflict, NEVER bound to `0.0.0.0` by default).
  - mDNS service type: `_screenlink._tcp.local.` (TXT: `v=1`, `host=...`, `os=macos|windows|linux`, `id=...`, `port=19800`, `udp=19801`, `codecs=h264,hevc`, `pin=1`).
  - QR Pairing URI: `screenlink://pair?host=<ip>&port=<ctrl>&pin=<6digit>&fp=<sha256>&name=<enc>&os=<os>`.
- **Auth & Security**:
  - `AUTH_REQUEST` carries `client_nonce: [u8; 32]` + `HMAC-SHA256(key=SHA256(pin), msg=session_nonce || client_nonce)` OR `session_token` reconnect auth.
  - Rate limit: 5 failed PIN attempts from an IP → lockout `60s` (`status=2 RATE_LIMITED`), doubling up to `900s` (15 min).
  - Optional AEAD (`FLAG_ENCRYPTED`): ChaCha20-Poly1305 keyed via HKDF-SHA256 from `(SHA256(pin), session_nonce || client_nonce)`, 12-byte nonce = `[channel, 0, 0, 0, seq_be_4, direction_4]`.

### 2. Host Platform Traits (`host/crates/host-platform` ↔ `backend-{linux,macos,windows}` ↔ `host-core`)
- `VirtualDisplayBackend`: `create_or_attach(DisplaySpec) -> Result<DisplayInfo>`, `reconfigure(DisplayId, DisplaySpec) -> Result<DisplayInfo>`, `destroy(DisplayId) -> Result<()>`, `list_displays() -> Result<Vec<DisplayInfo>>`, `cleanup_orphans() -> Result<()>`.
- `CaptureBackend`: `start(DisplayInfo, fps) -> Result<()>`, `next_frame(timeout_ms) -> Result<Option<CapturedFrame>>` (returns `None` on static/unchanged frame), `stop()`.
- `VideoEncoder`: `name() -> &str`, `is_hardware() -> bool`, `codec() -> VideoCodec`, `encode(CapturedFrame, force_idr) -> Result<EncodedPacket>` (MUST emit Annex-B NALUs + `is_keyframe` + optional `codec_config`), `set_bitrate_kbps(u32) -> Result<()>`, `reconfigure(width, height, fps, bitrate_kbps) -> Result<()>`.
- `AudioCaptureBackend`: `start(AudioConfig) -> Result<()>`, `next_chunk(timeout_ms) -> Result<Option<AudioChunk>>`, `stop()`.
- `InputInjector`: `inject_mouse_move(bounds, ...)`, `inject_mouse_btn(bounds, ...)`, `inject_scroll(bounds, ...)`, `inject_key(hid_usage, down, modifiers, utf8)`, `inject_touch(bounds, pointers)`, `inject_stylus(bounds, stylus_event)`, `release_all_held()`.
- `PreflightChecker`: `run_checks() -> Vec<PreflightItem>` (`id`, `status: Ok|Warn|Error`, `title_en`, `title_es`, `detail_en`, `detail_es`, `action_hint`).

### 3. Host Local Web Dashboard & CLI Contract (`host/bin` ↔ `host/ui` ↔ E2E Tests)
- **CLI flags (`screenlink-host`)**:
  - `--control-port <u16>` (default `19800`)
  - `--media-port <u16>` (default `19801`)
  - `--ui-port <u16>` (default `19880`)
  - `--bind <ip>` (default `0.0.0.0` for stream; `--usb-only` forces `127.0.0.1`)
  - `--pin <6-digits>` (optional deterministic PIN override; default random 6-digit PIN)
  - `--display <auto|xvfb|x11|wayland|virtual|mirror>` (default `auto`)
  - `--headless` (no tray icon; for servers/CI/E2E)
  - `--preflight` (prints JSON preflight report and exits 0)
  - `--version`
- **Local HTTP/WebSocket API (`http://127.0.0.1:<ui-port>`)**:
  - `GET /` — Bilingual (`ES`/`EN`) Web Dashboard SPA
  - `GET /api/status` — JSON: `{ version, os, host_name, control_port, media_port, usb_only, pin, qr_uri, qr_svg, adb_status, active_session, display_config, telemetry, preflight, paired_devices }`
  - `POST /api/pin/rotate` — Rotates 6-digit PIN, returns new PIN + QR
  - `POST /api/config` — Updates display mode (`extend`/`mirror`), resolution, fps, quality preset, bitrate, abr, audio toggle, clipboard toggle, input toggle
  - `POST /api/session/disconnect` — Disconnects active tablet cleanly
  - `POST /api/devices/{id}/revoke` — Revokes paired device token & disconnects if active
  - `GET /ws` — WebSocket streaming live telemetry & state updates (`1–2 Hz`)

### 4. Canonical Verification Commands
- **Protocol & Host (Linux VM)**:
  - `cargo test --workspace` (in `host/` — workspace includes `../protocol/rust`)
  - `cargo clippy --workspace --all-targets`
  - `cargo build --release --bin screenlink-host`
- **Android App (Linux VM)**:
  - `cd android && ./gradlew :app:testDebugUnitTest :app:assembleDebug`
  - `/opt/android-sdk/build-tools/35.0.0/aapt2 dump badging android/app/build/outputs/apk/debug/app-debug.apk`
- **E2E Suite**: Defined by E2E Testing Track in `TEST_READY.md`.
