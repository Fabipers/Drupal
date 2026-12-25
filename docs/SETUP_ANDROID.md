# Guía de la App en Tablet Android

## 1. Instalación del APK
- Instala `app-debug.apk` (generado en `android/app/build/outputs/apk/debug/app-debug.apk` o descargado desde **GitHub Actions / Releases**).
- También puedes instalarlo por USB desde tu MacBook o PC:
```bash
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

## 2. Modos de Conexión
1. **USB por Cable (Mínima latencia, ~15–25 ms):**
   - Activa **Opciones de desarrollador → Depuración USB** en tu tablet.
   - Conecta la tablet a tu MacBook o PC por USB-C (se mantiene cargando mientras la usas).
   - Toca **"Conectar USB"** en ScreenLink e ingresa el PIN de 6 dígitos (solo la primera vez).
2. **Wi-Fi 5 GHz / 6 GHz (UDP baja latencia):**
   - Asegúrate de estar en la misma red local que tu MacBook o PC.
   - Selecciona el equipo detectado automáticamente o pega el enlace `screenlink://pair?...` del panel web.

## 3. Alternar entre MacBook y PC en 1 Toque
Una vez emparejados ambos equipos, aparecen en **Equipos Guardados** con su token de reconexión: toca **"Conectar"** para cambiar de pantalla sin volver a escribir el PIN.

## 4. Controles durante la Sesión (HUD Flotante)
- Arrastra el botón flotante para moverlo a cualquier esquina.
- Cambia entre **Táctil**, **Trackpad** y **Solo Lápiz (Stylus)** con rechazo de palma.
- Activa **Audio**, **Teclado rápido** (`Esc/Tab/Cmd+C/Cmd+V`), **Portapapeles**, **Congelar cuadro**, **Modo OLED** o cambia entre **Extender / Espejo** en vivo.
