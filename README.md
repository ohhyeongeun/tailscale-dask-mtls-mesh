# Tailscale + Dask mTLS Personal Compute Mesh

Turn your personal devices — **Windows PCs, Android phones (Termux), and iPads (iSH)** — into a zero-trust, mutual-TLS (mTLS) distributed Python compute cluster over **Tailscale**.

## Architecture

```mermaid
flowchart LR
    subgraph Tailnet["Tailscale CGNAT (100.64.0.0/10)"]
        PCA["PC-A (Windows)\nDask mTLS Scheduler\ntls://<PC-A-IP>:8786\nDashboard: 127.0.0.1:8787"]
        PCB["PC-B (Windows)\nDask mTLS Worker\n8788-8789"]
        AND["Android (Termux)\nDask mTLS Worker\n8788-8789 (2 threads / 2GB)"]
        IPAD["iPad (iSH)\nSSH + Local Tunnel\n-L 8787:127.0.0.1:8787"]
    end

    PCB <-->|"mTLS (TLSv1.3)"| PCA
    AND <-->|"mTLS (TLSv1.3)"| PCA
    IPAD -->|"SSH Key Auth + 8787 Tunnel"| PCA
```

## Security Model

- **Mutual TLS (mTLS) Everywhere:** Scheduler, workers, and clients authenticate each other using a private CA (`ca.pem`) with IP SANs strictly inside Tailscale CGNAT (`100.64.0.0/10`) and dual `serverAuth + clientAuth` EKU.
- **Least-Privilege Key Distribution:** `ca-key.pem` and `scheduler-key.pem` **never leave PC-A**. Workers receive only `ca.pem`, `<node>-cert.pem`, and `<node>-key.pem`.
- **Tailscale-Only Firewall:** Windows Firewall allows TCP `8786` and `8788-8789` **only** from `100.64.0.0/10` on the `Tailscale` adapter, and **explicitly blocks** inbound TCP `8787`.
- **Local-Only Dashboard:** Dask dashboard binds strictly to `127.0.0.1:8787`. Remote viewing (e.g., from iPad Safari) uses an encrypted SSH local port forward (`-L 8787:127.0.0.1:8787`).
- **Strict File Permissions:** NTFS single-user ACLs on Windows (`C:\secure\dask`) and `chmod 700` / `chmod 600` on Android Termux and iPad iSH.

## Repository Layout

```text
tailscale-dask-mtls-mesh/
├── config/
│   └── tailscale-acl-policy.example.hujson  # Least-privilege Tailscale ACL + built-in tests
├── scripts/
│   ├── certs/
│   │   ├── init-ca-and-certs.py             # Bootstrap private CA + scheduler/worker mTLS certs
│   │   ├── issue-node-cert.py               # Issue per-device mTLS certs (PC, Android, iPad)
│   │   └── one-shot-cert-transfer.py        # Single-client Tailscale-only cert bundle transfer
│   ├── windows/
│   │   ├── firewall-tailscale-only.ps1      # Dry-run by default; -Apply enforces Tailscale-only rules
│   │   ├── harden-ssh-tailscale-only.ps1    # Key-only OpenSSH + Tailscale-only TCP 22 firewall
│   │   ├── start-dask-scheduler.ps1         # One-click mTLS scheduler launcher + status check
│   │   ├── morning-sync.ps1                 # Daily Git, Dask, Defender, ACL, and firewall sync
│   │   └── register-morning-task.ps1        # Register 08:00 Windows Task Scheduler job
│   ├── android/
│   │   ├── termux-dask-worker.sh            # Android Termux mTLS Dask worker setup & runner
│   │   └── userland-ubuntu-dask-worker.sh   # Older Android (e.g., Android 10) UserLAnd Ubuntu worker
│   └── ipad/
│       └── ish-dashboard-tunnel.sh          # iPad iSH SSH + 127.0.0.1:8787 dashboard tunnel
├── workloads/
│   └── monte_carlo_pi.py                    # Deterministic sharded Monte Carlo pi demo over mTLS
├── SECURITY.md
└── LICENSE
```

## Quickstart

### 1. Generate Private CA & Node Certificates (on Scheduler PC-A)

```powershell
python -m pip install --upgrade "dask[distributed]" cryptography
python scripts/certs/init-ca-and-certs.py --scheduler-ip 100.64.0.10 --worker-ip 100.64.0.20 --out-dir C:\secure\dask
```

### 2. Apply Tailscale-Only Firewall (on PC-A & PC-B, Administrator PowerShell)

```powershell
# Dry-run first (no changes made)
powershell -ExecutionPolicy Bypass -File scripts/windows/firewall-tailscale-only.ps1

# Apply after verifying the plan
powershell -ExecutionPolicy Bypass -File scripts/windows/firewall-tailscale-only.ps1 -Apply
```

### 3. Start Scheduler (PC-A) & Worker (PC-B)

```powershell
# PC-A
powershell -ExecutionPolicy Bypass -File scripts/windows/start-dask-scheduler.ps1 -SchedulerHost 100.64.0.10

# PC-B (after securely copying ONLY ca.pem, worker-cert.pem, worker-key.pem to C:\secure\dask)
python -m distributed.cli.dask_worker "tls://100.64.0.10:8786" `
  --worker-port 8788 --nanny-port 8789 --memory-limit "8GB" `
  --tls-ca-file C:\secure\dask\ca.pem `
  --tls-cert C:\secure\dask\worker-cert.pem `
  --tls-key C:\secure\dask\worker-key.pem
```

### 4. Add an Android Phone Worker (Termux + Tailscale)

```powershell
# On PC-A: issue phone cert (exports ONLY ca.pem, phone-cert.pem, phone-key.pem)
python scripts/certs/issue-node-cert.py --node-name phone --node-ip 100.64.0.30 --out-dir C:\secure\dask\phone-export
```

Copy those 3 files into Termux `~/.secure/dask/`, then run:

```bash
SCHEDULER_URL="tls://100.64.0.10:8786" bash scripts/android/termux-dask-worker.sh
```

### 5. Monitor from iPad (iSH + SSH Tunnel)

```sh
SSH_USER="<your-windows-user>" SCHEDULER_IP="100.64.0.10" sh scripts/ipad/ish-dashboard-tunnel.sh
```

Then open `http://127.0.0.1:8787/status` in iPad Safari.

### 6. Run a Distributed mTLS Workload

```powershell
python workloads/monte_carlo_pi.py `
  --samples 100000 --shards 4 `
  --scheduler "tls://100.64.0.10:8786" `
  --ca C:\secure\dask\ca.pem `
  --cert C:\secure\dask\scheduler-cert.pem `
  --key C:\secure\dask\scheduler-key.pem
```

### 7. Optional: Daily 08:00 Morning Sync (Windows Task Scheduler)

```powershell
powershell -ExecutionPolicy Bypass -File scripts/windows/register-morning-task.ps1 -RunAt "08:00" -Apply
```

## Notes on Python Versions

For custom user-defined functions (`cloudpickle` bytecode serialization), keep matching Python minor versions (e.g., Python 3.15 on both PC-A and PC-B). Mixed versions (such as Android Termux Python 3.13 with Windows Python 3.15) still work cleanly for standard-library and pre-installed module tasks.

## License

MIT License — see [LICENSE](LICENSE).
