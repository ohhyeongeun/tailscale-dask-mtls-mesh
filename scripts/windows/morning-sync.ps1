#Requires -Version 5.1
<#
.SYNOPSIS
    Daily morning sync & security health check for Windows cluster nodes (PC-A / PC-B).
    - Safe fast-forward git pull (skips if local working tree is dirty)
    - Checks Tailscale adapter, C:\secure\dask single-user ACL, and Dask firewall rules
    - Optionally upgrades dask[distributed]
#>

[CmdletBinding()]
param(
    [string]$RepoPath = (Get-Location).Path,
    [string]$CertDir  = "C:\secure\dask",
    [switch]$SkipPip,
    [switch]$SkipDefender
)

$ErrorActionPreference = "Continue"
$logDir = Join-Path $env:LOCALAPPDATA "tailscale-dask-mesh\logs"
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$logFile = Join-Path $logDir ("morning-sync-" + (Get-Date -Format "yyyy-MM-dd") + ".log")

function Write-Log([string]$Level, [string]$Msg) {
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$Level] $Msg"
    Add-Content -Path $logFile -Value $line -Encoding UTF8
    Write-Host $line
}

Write-Log "INFO" "=== Morning Asset Sync start (Host: $env:COMPUTERNAME) ==="

if (Test-Path (Join-Path $RepoPath ".git")) {
    Push-Location $RepoPath
    try {
        git fetch --all --prune 2>&1 | Out-Null
        if (git status --porcelain 2>&1) {
            Write-Log "WARN" "Working tree has uncommitted changes; skipping git pull."
        } else {
            git pull --ff-only 2>&1 | Out-Null
            Write-Log "OK" "Git up-to-date: $((git log -1 --oneline 2>&1).Trim())"
        }
    } finally { Pop-Location }
}

$ts = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*Tailscale*" -or $_.InterfaceDescription -like "*Tailscale*" }
if ($ts -and ($ts.Status -contains "Up")) { Write-Log "OK" "Tailscale adapter Up" } else { Write-Log "WARN" "Tailscale adapter not Up" }

if (Test-Path $CertDir) {
    $ids = @((Get-Acl $CertDir).Access | Select-Object -ExpandProperty IdentityReference -Unique)
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    if ($ids.Count -eq 1 -and $ids[0].ToString() -eq $me) { Write-Log "OK" "TLS ACL restricted to current user ($CertDir)" }
    else { Write-Log "WARN" "Review TLS ACL on $CertDir" }
}

$fw = Get-NetFirewallRule -DisplayName "*Dask*" -ErrorAction SilentlyContinue
$blk = $fw | Where-Object { $_.DisplayName -eq "Dask-Dashboard-Inbound-Block" -and $_.Enabled -eq "True" -and $_.Action -eq "Block" }
$alw = @($fw | Where-Object { $_.Action -eq "Allow" -and $_.Enabled -eq "True" }).Count
if ($blk -and $alw -ge 2) { Write-Log "OK" "Firewall rules healthy (allow=$alw, 8787 block active)" }
else { Write-Log "WARN" "Firewall rules incomplete; inspect firewall-tailscale-only.ps1" }

if (-not $SkipPip -and (Get-Command python -ErrorAction SilentlyContinue)) {
    python -m pip install --upgrade --quiet "dask[distributed]" 2>&1 | Out-Null
    Write-Log "OK" "Python/Dask check complete ($(python --version 2>&1))"
}

if (-not $SkipDefender) {
    $mp = "C:\Program Files\Windows Defender\MpCmdRun.exe"
    if (Test-Path $mp) {
        & $mp -SignatureUpdate 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { Write-Log "OK" "Microsoft Defender signatures updated" }
        else { Write-Log "WARN" "Defender signature update exited with code $LASTEXITCODE" }
    }
}

Write-Log "INFO" "=== Morning Asset Sync complete (log: $logFile) ==="
