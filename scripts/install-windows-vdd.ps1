#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs and configures a signed IddCx Virtual Display Driver (VDD) on Windows 10/11
  so ScreenLink can create a true Extended Display for Android tablets.
#>

$ErrorActionPreference = "Stop"
$VddDir = "C:\VirtualDisplayDriver"
$VddUrl = "https://github.com/VirtualDrivers/Virtual-Display-Driver/releases/latest"

Write-Host "==> ScreenLink Windows Virtual Display Driver (IddCx) Setup" -ForegroundColor Cyan

if (-not (Test-Path $VddDir)) {
    New-Item -ItemType Directory -Path $VddDir | Out-Null
}

$SettingsXml = @"
<?xml version="1.0" encoding="utf-8"?>
<vdd_settings>
  <monitors>
    <count>1</count>
  </monitors>
  <gpu>
    <friendlyname>default</friendlyname>
  </gpu>
  <global>
    <g_refresh_rate>60</g_refresh_rate>
    <g_refresh_rate>90</g_refresh_rate>
    <g_refresh_rate>120</g_refresh_rate>
  </global>
  <resolutions>
    <resolution><width>1920</width><height>1080</height><refresh_rate>60</refresh_rate></resolution>
    <resolution><width>2000</width><height>1200</height><refresh_rate>60</refresh_rate></resolution>
    <resolution><width>2560</width><height>1440</height><refresh_rate>60</refresh_rate></resolution>
    <resolution><width>2560</width><height>1600</height><refresh_rate>60</refresh_rate></resolution>
    <resolution><width>2560</width><height>1600</height><refresh_rate>120</refresh_rate></resolution>
  </resolutions>
</vdd_settings>
"@

Set-Content -Path (Join-Path $VddDir "vdd_settings.xml") -Value $SettingsXml -Encoding UTF8
Write-Host "    Wrote $VddDir\vdd_settings.xml with tablet resolutions (1080p, 2000x1200, 1440p, 2560x1600 @ 60/90/120Hz)." -ForegroundColor Green

$InfPath = Get-ChildItem -Path $VddDir -Filter "*.inf" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
if ($InfPath) {
    Write-Host "==> Installing driver INF via pnputil: $($InfPath.FullName)" -ForegroundColor Cyan
    pnputil /add-driver "$($InfPath.FullName)" /install
    Write-Host "==> Enabling Extended display topology..." -ForegroundColor Cyan
    Start-Process -FilePath "DisplaySwitch.exe" -ArgumentList "/extend"
} else {
    Write-Host "==> Next step:" -ForegroundColor Yellow
    Write-Host "    1. Download the signed Virtual-Display-Driver (IddCx) release from: $VddUrl"
    Write-Host "    2. Extract it into $VddDir and re-run this script to install via pnputil."
    Write-Host "    3. Also run scripts\setup-windows-firewall.ps1 to allow ScreenLink on your Private network."
}
