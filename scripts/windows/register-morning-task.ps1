#Requires -Version 5.1
<#
.SYNOPSIS
    Registers a daily Windows Task Scheduler job for morning-sync.ps1. Dry-run by default.
#>

[CmdletBinding()]
param(
    [string]$TaskName   = "TailscaleDask-Morning-Sync",
    [string]$RunAt      = "08:00",
    [string]$ScriptPath = "",
    [switch]$Apply
)

$ErrorActionPreference = "Stop"
if (-not $ScriptPath) { $ScriptPath = Join-Path $PSScriptRoot "morning-sync.ps1" }
if (-not (Test-Path $ScriptPath)) { throw "morning-sync.ps1 not found at $ScriptPath" }

Write-Host "Task: $TaskName | Daily at $RunAt | Script: $ScriptPath | Mode: $(if ($Apply) { 'APPLY' } else { 'DRY-RUN' })"
if (-not $Apply) { exit 0 }

$action   = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$ScriptPath`""
$trigger  = New-ScheduledTaskTrigger -Daily -At $RunAt
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RunOnlyIfNetworkAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 20)
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
Write-Host "[OK] Registered scheduled task '$TaskName' at $RunAt." -ForegroundColor Green
