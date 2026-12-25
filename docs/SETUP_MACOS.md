# Guía de Configuración en MacBook (macOS 13+)

## 1. Compilar o Descargar
Puedes descargar el paquete `screenlink-host-macos` desde **GitHub Actions / Releases**, o compilarlo localmente en tu MacBook:

```bash
./scripts/install-macos.sh
```

Esto compila:
- `screenlink-host` (servidor principal + panel web `http://127.0.0.1:19880`)
- `screenlink-vd-helper` (helper Swift aislado que crea pantallas virtuales Retina HiDPI usando `CGVirtualDisplay`)

## 2. Permisos de Privacidad (TCC)
En macOS, abre **Ajustes del Sistema → Privacidad y Seguridad**:
1. **Grabación de Pantalla y Audio del Sistema:** habilita `screenlink-host` (o tu Terminal).
2. **Accesibilidad:** habilita `screenlink-host` para permitir toques, trackpad, lápiz y teclado desde la tablet.

## 3. Modo USB sin Delay (Recomendado en MacBook)
macOS no soporta tethering USB RNDIS nativo para Android; por eso ScreenLink usa **`adb reverse`**:
```bash
brew install --cask android-platform-tools
```
Al conectar tu tablet por cable USB con **Depuración USB** activada, `screenlink-host` crea el túnel `adb reverse tcp:19800` y `tcp:19801` automáticamente.

## 4. Ejecutar
```bash
screenlink-host
# Abre http://127.0.0.1:19880 en Safari/Chrome para ver el PIN y código QR.
```
