#Requires -Version 5.1
<#
.SYNOPSIS
    Starts a Tailscale-only Dask mTLS scheduler with a loopback-only dashboard (127.0.0.1:8787),
    or queries connected workers if already running.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SchedulerHost,
    [int]$SchedulerPort = 8786,
    [string]$DashboardAddr = "127.0.0.1:8787",
    [string]$CertDir = "C:\secure\dask"
)

$ErrorActionPreference = "Stop"
$CaFile   = Join-Path $CertDir "ca.pem"
$CertFile = Join-Path $CertDir "scheduler-cert.pem"
$KeyFile  = Join-Path $CertDir "scheduler-key.pem"

foreach ($f in @($CaFile, $CertFile, $KeyFile)) {
    if (-not (Test-Path $f)) { throw "Missing required TLS file: $f" }
}

$pyExe = (Get-Command python -ErrorAction Stop).Source
$prevEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"
& $pyExe -c "import dask, distributed" 2>$null
$ok = ($LASTEXITCODE -eq 0)
$ErrorActionPreference = $prevEap
if (-not $ok) { throw "dask[distributed] is not installed in $pyExe. Run: python -m pip install --upgrade `"dask[distributed]`"" }

$existing = Get-NetTCPConnection -LocalAddress $SchedulerHost -LocalPort $SchedulerPort -State Listen -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "[RUNNING] Dask mTLS scheduler already active (PID: $($existing.OwningProcess -join ', '))" -ForegroundColor Cyan
    & $pyExe -c "
from dask.distributed import Client
from distributed.security import Security
sec = Security(tls_ca_file=r'$CaFile', tls_client_cert=r'$CertFile', tls_client_key=r'$KeyFile', require_encryption=True)
with Client('tls://${SchedulerHost}:${SchedulerPort}', security=sec, timeout='5s') as c:
    info = c.scheduler_info()
    print('Workers:', list(info['workers'].keys()))
"
    exit 0
}

Write-Host "[START] tls://${SchedulerHost}:${SchedulerPort} (dashboard: http://${DashboardAddr}/status)" -ForegroundColor Green
& $pyExe -m distributed.cli.dask_scheduler `
    --host $SchedulerHost --port $SchedulerPort --dashboard-address $DashboardAddr `
    --tls-ca-file $CaFile --tls-cert $CertFile --tls-key $KeyFile
