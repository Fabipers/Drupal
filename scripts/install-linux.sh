#!/usr/bin/env bash
set -euo pipefail

# ScreenLink Linux Setup Script
# Installs udev rules for /dev/uinput and Android USB ADB, plus systemd --user unit.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UDEV_RULE="/etc/udev/rules.d/99-screenlink.rules"
SYSTEMD_USER_DIR="$HOME/.config/systemd/user"

echo "==> Installing udev rules for /dev/uinput and Android USB ADB..."
if [ "$(id -u)" -eq 0 ]; then
  cat <<'EOF' > "$UDEV_RULE"
# ScreenLink virtual input device access for local desktop user
KERNEL=="uinput", MODE="0660", GROUP="input", OPTIONS+="static_node=uinput"
# Android ADB USB devices (plugdev)
SUBSYSTEM=="usb", ATTR{idVendor}=="18d1", MODE="0666", GROUP="plugdev"
SUBSYSTEM=="usb", ATTR{idVendor}=="04e8", MODE="0666", GROUP="plugdev"
SUBSYSTEM=="usb", ATTR{idVendor}=="22b8", MODE="0666", GROUP="plugdev"
SUBSYSTEM=="usb", ATTR{idVendor}=="17ef", MODE="0666", GROUP="plugdev"
EOF
  udevadm control --reload-rules || true
  udevadm trigger || true
  echo "    Installed $UDEV_RULE"
else
  echo "    Run with sudo to install $UDEV_RULE for /dev/uinput & USB ADB."
fi

echo "==> Writing systemd --user unit..."
mkdir -p "$SYSTEMD_USER_DIR"
cat <<EOF > "$SYSTEMD_USER_DIR/screenlink-host.service"
[Unit]
Description=ScreenLink Extended Display Host
After=graphical-session.target

[Service]
ExecStart=$ROOT_DIR/host/target/release/screenlink-host --headless
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
EOF
echo "    Created $SYSTEMD_USER_DIR/screenlink-host.service"
echo "    Enable with: systemctl --user enable --now screenlink-host"
