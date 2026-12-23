#Requires -Version 5.1
<#
.SYNOPSIS
    Hardens Windows OpenSSH Server to key-only authentication over Tailscale CGNAT (100.64.0.0/10).
    DRY-RUN BY DEFAULT; pass -Apply in an elevated Administrator PowerShell session.
#>

[CmdletBinding()]
param(
    [string]$RemoteAddress  = "100.64.0.0/10",
    [string]$InterfaceAlias = "Tailscale",
    [switch]$Apply
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$cfgPath  = "C:\ProgramData\ssh\sshd_config"
$authPath = "C:\ProgramData\ssh\administrators_authorized_keys"

Write-Host "=== Windows OpenSSH Tailscale-Only Hardening ($(if ($Apply) { 'APPLY' } else { 'DRY-RUN' })) ===" -ForegroundColor Cyan
Write-Host "Target config : $cfgPath"
Write-Host "Auth keys     : $authPath"
Write-Host "Firewall      : TCP 22 Allow strictly from $RemoteAddress on $InterfaceAlias"

if (-not $Apply) {
    Write-Host "Dry-run complete. Re-run with -Apply in an elevated Administrator PowerShell prompt." -ForegroundColor Yellow
    exit 0
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Elevated Administrator PowerShell is required for -Apply."
}

if (-not (Test-Path $authPath) -or -not ((Get-Content $authPath -Raw -Encoding UTF8).Trim())) {
    throw "Refusing to disable PasswordAuthentication because $authPath is missing or empty."
}

$ts = Get-Date -Format "yyyyMMdd-HHmmss"
$bakPath = "$cfgPath.bak-$ts"
Copy-Item -Path $cfgPath -Destination $bakPath -Force

$lines = Get-Content -Path $cfgPath -Encoding UTF8
$setPub = $false; $setPwd = $false
$newLines = foreach ($line in $lines) {
    if ($line -match '^\s*#?\s*PubkeyAuthentication\b')   { $setPub = $true; "PubkeyAuthentication yes" }
    elseif ($line -match '^\s*#?\s*PasswordAuthentication\b') { $setPwd = $true; "PasswordAuthentication no" }
    else { $line }
}
if (-not $setPub) { $newLines = @("PubkeyAuthentication yes") + $newLines }
if (-not $setPwd) { $newLines = @("PasswordAuthentication no") + $newLines }

[System.IO.File]::WriteAllText($cfgPath, (($newLines -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($false)))

$sshdExe = "$env:SystemRoot\System32\OpenSSH\sshd.exe"
$testOut = & $sshdExe -t 2>&1
if ($LASTEXITCODE -ne 0) {
    Copy-Item -Path $bakPath -Destination $cfgPath -Force
    throw "sshd -t failed; restored backup $bakPath. Output: $($testOut -join ' ')"
}
Restart-Service sshd

$broad = Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
    ($_.DisplayName -like "*OpenSSH*Server*" -or $_.Name -like "*OpenSSH*Server*") -and
    $_.DisplayName -ne "OpenSSH-SSH-Server-TailscaleOnly" -and
    $_.Direction -eq "Inbound" -and $_.Action -eq "Allow"
}
foreach ($r in $broad) { Disable-NetFirewallRule -Name $r.Name }

if (Get-NetFirewallRule -DisplayName "OpenSSH-SSH-Server-TailscaleOnly" -ErrorAction SilentlyContinue) {
    Remove-NetFirewallRule -DisplayName "OpenSSH-SSH-Server-TailscaleOnly"
}
New-NetFirewallRule `
    -DisplayName "OpenSSH-SSH-Server-TailscaleOnly" `
    -Description "Allow OpenSSH Server (TCP 22) strictly over Tailscale CGNAT $RemoteAddress" `
    -Direction Inbound -Action Allow -Protocol TCP -LocalPort 22 `
    -RemoteAddress $RemoteAddress -InterfaceAlias $InterfaceAlias -Profile Any | Out-Null

Write-Host "[OK] OpenSSH hardened (key-only + Tailscale-only TCP 22). Backup: $bakPath" -ForegroundColor Green
