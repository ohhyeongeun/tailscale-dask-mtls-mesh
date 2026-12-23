#Requires -Version 5.1
<#
.SYNOPSIS
    Restricts Dask cluster inbound TCP ports strictly to Tailscale CGNAT (100.64.0.0/10)
    and explicitly blocks inbound access to dashboard port 8787.
    DRY-RUN BY DEFAULT; pass -Apply in an elevated Administrator PowerShell session.
#>

[CmdletBinding()]
param(
    [string]$RemoteAddress = "100.64.0.0/10",
    [string]$InterfaceAlias = "Tailscale",
    [ValidateRange(1024, 65535)] [int]$SchedulerPort = 8786,
    [string]$WorkerPortRange = "8788-8789",
    [ValidateRange(1024, 65535)] [int]$DashboardPort = 8787,
    [switch]$Apply
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-TailscaleCidr([string]$Cidr) {
    if ($Cidr -notmatch '^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]{1,2})$') { return $false }
    $o1 = [int]$Matches[1]; $o2 = [int]$Matches[2]; $o3 = [int]$Matches[3]; $o4 = [int]$Matches[4]; $p = [int]$Matches[5]
    return ($o1 -eq 100 -and $o2 -ge 64 -and $o2 -le 127 -and $o3 -le 255 -and $o4 -le 255 -and $p -ge 10 -and $p -le 32)
}

if (-not (Test-TailscaleCidr $RemoteAddress)) {
    throw "RemoteAddress '$RemoteAddress' must be strictly inside Tailscale CGNAT 100.64.0.0/10."
}

if ($Apply) {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Elevated Administrator PowerShell is required for -Apply."
    }
}

$rules = @(
    @{ DisplayName = "Dask-mTLS-Scheduler-TailscaleOnly"; LocalPort = "$SchedulerPort"; Action = "Allow"; RemoteAddress = $RemoteAddress; InterfaceAlias = $InterfaceAlias; Description = "Allow Dask mTLS scheduler strictly over Tailscale" },
    @{ DisplayName = "Dask-mTLS-Worker-TailscaleOnly";    LocalPort = $WorkerPortRange;  Action = "Allow"; RemoteAddress = $RemoteAddress; InterfaceAlias = $InterfaceAlias; Description = "Allow Dask mTLS worker/nanny strictly over Tailscale" },
    @{ DisplayName = "Dask-Dashboard-Inbound-Block";      LocalPort = "$DashboardPort";  Action = "Block"; RemoteAddress = "Any";          InterfaceAlias = "Any";           Description = "Explicitly block inbound Dask dashboard (bind 127.0.0.1 only)" }
)

Write-Host "=== Dask Tailscale-Only Firewall Plan ($(if ($Apply) { 'APPLY' } else { 'DRY-RUN' })) ===" -ForegroundColor Cyan
foreach ($r in $rules) {
    Write-Host "Rule: $($r.DisplayName) | TCP $($r.LocalPort) | Remote=$($r.RemoteAddress) | Interface=$($r.InterfaceAlias) | Action=$($r.Action)"
    if ($Apply) {
        if (Get-NetFirewallRule -DisplayName $r.DisplayName -ErrorAction SilentlyContinue) {
            Remove-NetFirewallRule -DisplayName $r.DisplayName
        }
        $params = @{
            DisplayName = $r.DisplayName; Description = $r.Description; Direction = "Inbound"
            Action = $r.Action; Protocol = "TCP"; LocalPort = $r.LocalPort; RemoteAddress = $r.RemoteAddress; Profile = "Any"
        }
        if ($r.InterfaceAlias -ne "Any") { $params["InterfaceAlias"] = $r.InterfaceAlias }
        New-NetFirewallRule @params | Out-Null
    }
}
if (-not $Apply) { Write-Host "Dry-run complete. Re-run with -Apply in an elevated PowerShell prompt to enforce." -ForegroundColor Yellow }
