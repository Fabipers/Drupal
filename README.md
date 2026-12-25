# ScreenLink — Pantalla Extendida de Ultra Baja Latencia para Tablet Android (MacBook & PC)

> **Español (Principal)** · [English Summary](#english-summary)
> *(El código antiguo de Drupal 2018 quedó preservado en la etiqueta git `archive/drupal-2018`.)*

**ScreenLink** convierte tu tablet Android en un **segundo monitor real (pantalla extendida o espejo)** para tu **MacBook (macOS)** y tu **PC de escritorio (Windows / Linux)**, diseñado desde cero para **mínima latencia (sin delay perceptible)**, soporte USB por cable (`adb reverse`) y Wi-Fi LAN (UDP), audio del sistema, táctil/trackpad/stylus y cambio de equipo en 1 toque.

---

## Arquitectura del Repositorio

- **`protocol/`** — Protocolo binario `ScreenLink v1` (cabecera fija de 24 bytes Big-Endian, 24 tipos de mensajes, fragmentación UDP ≤1360 B MTU, PIN HMAC-SHA256, cifrado ChaCha20-Poly1305 AEAD, NTP RTT y bitrate adaptativo AIMD) + 37 vectores binarios de referencia (`protocol/vectors/`).
- **`host/`** — Servidor de escritorio en **Rust** (`screenlink-host`) con:
  - Panel web local bilingüe (ES/EN) en `http://127.0.0.1:19880` con código QR, rotación de PIN, telemetría WebSocket en vivo y gestión de dispositivos.
  - Backends para **macOS** (`host/macos-helper` con `CGVirtualDisplay` + `ScreenCaptureKit`/`VideoToolbox`), **Windows** (IddCx VDD + DXGI + `SendInput`/`PT_PEN`) y **Linux** (`Xvfb`/X11 + Cisco `OpenH264`).
- **`android/`** — App nativa **Android en Kotlin + Jetpack Compose Material 3** (SDK 35, `minSdk 26`, sin NDK):
  - Decodificador por hardware `MediaCodec` (`FEATURE_LowLatency`, `KEY_LOW_LATENCY=1`, `KEY_OPERATING_RATE=Short.MAX_VALUE`) directo a `SurfaceView`.
  - Audio de baja latencia (`AudioTrack PERFORMANCE_MODE_LOW_LATENCY`).
  - Modos de entrada: **Táctil Directo**, **Trackpad de Precisión**, **Lápiz Activo / Stylus** (presión, inclinación, rechazo de palma Android 13+ `FLAG_CANCELED`, modo *Solo Lápiz*), teclado HID + acentos UTF-8 (`ñ`, `á`, `¿`) y **portapapeles bidireccional**.
  - **HUD flotante arrastrable**, telemetría en vivo (FPS/RTT/Decode/Mbps), modo OLED Dim, congelar cuadro y perfiles guardados para alternar entre tu **MacBook** y tu **PC** en 1 toque.
- **`.github/workflows/`** — Compilación automática de **APK Android**, **macOS**, **Windows** y **Linux** en GitHub Actions.

---

## Inicio Rápido

### 1. En tu MacBook (macOS)
Ver guía completa en [docs/SETUP_MACOS.md](docs/SETUP_MACOS.md):
```bash
./scripts/install-macos.sh
screenlink-host
# Abre http://127.0.0.1:19880 para ver el PIN y código QR
```

### 2. En tu PC de Escritorio (Windows 10/11)
Ver guía completa en [docs/SETUP_WINDOWS.md](docs/SETUP_WINDOWS.md):
```powershell
# 1. Instalar driver de pantalla virtual IddCx (como Administrador)
powershell -ExecutionPolicy Bypass -File scripts\install-windows-vdd.ps1
# 2. Permitir puertos privados 19800/19801/5353 (como Administrador)
powershell -ExecutionPolicy Bypass -File scripts\setup-windows-firewall.ps1
# 3. Ejecutar el host y abrir http://127.0.0.1:19880
.\screenlink-host.exe
```

### 3. En tu Tablet Android
Ver guía completa en [docs/SETUP_ANDROID.md](docs/SETUP_ANDROID.md):
- Instala el APK generado desde `android/app/build/outputs/apk/debug/app-debug.apk` (o descárgalo desde la pestaña **Actions / Releases** de GitHub).
- **Para mínimo delay (recomendado):** conecta la tablet por cable USB con Depuración USB activada → `screenlink-host` activa `adb reverse` automáticamente → toca **"Conectar USB"** en la tablet.
- **Por Wi-Fi 5/6 GHz:** abre ScreenLink en la tablet, selecciona tu MacBook o PC detectado por mDNS (o pega el enlace QR `screenlink://pair?...`) e ingresa el PIN de 6 dígitos.

---

## Compilación y Pruebas Locales

```bash
# Protocolo compartido (38 pruebas)
cd protocol/rust && cargo test

# Host de escritorio Rust + OpenH264
cd host && cargo test --workspace && cargo build --release --bin screenlink-host

# App Android (pruebas de paridad con los 37 vectores binarios + APK)
cd android && ./gradlew :app:testDebugUnitTest :app:assembleDebug
```

---

## English Summary

ScreenLink turns an Android tablet into an ultra-low-latency extended or mirrored monitor for **macOS (MacBook)**, **Windows PC**, and **Linux** using a custom binary protocol (`ScreenLink v1`), USB `adb reverse` or Wi-Fi UDP transport, ChaCha20-Poly1305 AEAD encryption, hardware `MediaCodec KEY_LOW_LATENCY` rendering, low-latency audio, multi-touch/trackpad/stylus input, and a local bilingual Web Dashboard (`http://127.0.0.1:19880`).
