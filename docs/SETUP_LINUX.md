# Guía de Configuración en Linux (X11 / Xvfb / Wayland)

## 1. Compilar e Instalar Reglas del Sistema
```bash
cd host && cargo build --release --bin screenlink-host
sudo ./scripts/install-linux.sh
```

Esto configura:
- Reglas `udev` para `/dev/uinput` y tablets Android vía USB ADB.
- Servicio opcional `systemd --user` (`systemctl --user enable --now screenlink-host`).

## 2. Ejecutar
```bash
./host/target/release/screenlink-host
# Abre http://127.0.0.1:19880 en tu navegador local.
```
- **Pantalla Extendida:** usa `Xvfb` automáticamente (o `--display auto`).
- **Codificador:** Cisco `OpenH264` integrado (sin dependencias externas) generando NALUs ITU-T Annex-B reales con 0 B-frames.
