# Guía de Configuración en PC de Escritorio (Windows 10/11)

## 1. Habilitar Pantalla Virtual Extendida (IddCx VDD)
Windows necesita un driver de monitor virtual firmado (IddCx) para crear una **pantalla extendida real** sin conectar un cable HDMI/DP físico:
1. Descarga el release firmado de `Virtual-Display-Driver` (IddCx).
2. Ejecuta PowerShell **como Administrador**:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-windows-vdd.ps1
```
3. En **Configuración → Sistema → Pantalla**, elige **Extender estas pantallas** y coloca la pantalla virtual al lado de tu monitor principal.

## 2. Configurar Firewall (Red Privada)
Ejecuta PowerShell **como Administrador** para habilitar TCP `19800`, UDP/TCP `19801` y mDNS UDP `5353` únicamente en redes privadas:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup-windows-firewall.ps1
```

## 3. UIPI (Control de Ventanas Elevadas / Administrador)
Por seguridad de Windows (UIPI), si quieres tocar o escribir dentro de ventanas ejecutadas como **Administrador** (ej. Administrador de Tareas), inicia `screenlink-host.exe` con clic derecho → **Ejecutar como administrador**.

## 4. Ejecutar
```powershell
.\screenlink-host.exe
# Abre http://127.0.0.1:19880 para ver el PIN, QR y controles de pantalla.
```
