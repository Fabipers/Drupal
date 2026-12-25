#!/usr/bin/env bash
set -euo pipefail

# ScreenLink macOS Setup Script (MacBook Apple Silicon & Intel)
# Installs screenlink-vd-helper (CGVirtualDisplay), verifies adb, and guides TCC permissions.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_BIN="$HOME/.local/bin"
mkdir -p "$INSTALL_BIN"

echo "==> [1/4] Building macOS CGVirtualDisplay helper (screenlink-vd-helper)..."
if command -v swift >/dev/null 2>&1; then
  (cd "$ROOT_DIR/host/macos-helper" && swift build -c release)
  cp "$ROOT_DIR/host/macos-helper/.build/release/screenlink-vd-helper" "$INSTALL_BIN/screenlink-vd-helper"
  chmod +x "$INSTALL_BIN/screenlink-vd-helper"
  echo "    Installed: $INSTALL_BIN/screenlink-vd-helper"
else
  echo "    WARNING: Swift toolchain not found. Install Xcode Command Line Tools: xcode-select --install"
fi

echo "==> [2/4] Building screenlink-host..."
if command -v cargo >/dev/null 2>&1; then
  (cd "$ROOT_DIR/host" && cargo build --release --bin screenlink-host)
  cp "$ROOT_DIR/host/target/release/screenlink-host" "$INSTALL_BIN/screenlink-host"
  chmod +x "$INSTALL_BIN/screenlink-host"
  echo "    Installed: $INSTALL_BIN/screenlink-host"
fi

echo "==> [3/4] Checking USB ADB (recommended on macOS for lowest latency)..."
if ! command -v adb >/dev/null 2>&1; then
  echo "    adb not found. Install with: brew install --cask android-platform-tools"
else
  echo "    adb found: $(command -v adb)"
fi

echo "==> [4/4] macOS Privacy Permissions (TCC):"
echo "    1. System Settings -> Privacy & Security -> Screen Recording -> Enable Terminal / screenlink-host"
echo "    2. System Settings -> Privacy & Security -> Accessibility -> Enable Terminal / screenlink-host"
echo "    3. Start ScreenLink Host: $INSTALL_BIN/screenlink-host"
echo "    4. Open local dashboard: http://127.0.0.1:19880"
