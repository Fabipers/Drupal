#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Configures Windows Defender Firewall Private-profile rules for ScreenLink:
  - TCP 19800 (Control, Input, Clipboard)
  - UDP/TCP 19801 (Low-latency Video & Audio Media)
  - UDP 5353 (mDNS LAN discovery)
#>

$ErrorActionPreference = "Stop"

Write-Host "==> Configuring Windows Firewall (Private profile only) for ScreenLink..." -ForegroundColor Cyan

$Rules = @(
    @{ Name = "ScreenLink Control (TCP 19800)"; Protocol = "TCP"; LocalPort = 19800 },
    @{ Name = "ScreenLink Media UDP (UDP 19801)"; Protocol = "UDP"; LocalPort = 19801 },
    @{ Name = "ScreenLink Media TCP (TCP 19801)"; Protocol = "TCP"; LocalPort = 19801 },
    @{ Name = "ScreenLink mDNS Discovery (UDP 5353)"; Protocol = "UDP"; LocalPort = 5353 }
)

foreach ($r in $Rules) {
    Get-NetFirewallRule -DisplayName $r.Name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule `
        -DisplayName $r.Name `
        -Direction Inbound `
        -Action Allow `
        -Profile Private `
        -Protocol $r.Protocol `
        -LocalPort $r.LocalPort | Out-Null
    Write-Host "    Added Private rule: $($r.Name)" -ForegroundColor Green
}

Write-Host "==> Done. Local Web Dashboard (127.0.0.1:19880) stays loopback-only." -ForegroundColor Cyan
