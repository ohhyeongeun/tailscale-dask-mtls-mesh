# Security Policy & Hardening Checklist

## Core Rules

1. **Never commit private keys or certificates** (`*.pem`, `*.key`, `tls-config.json`) to Git.
2. **Never copy `ca-key.pem` or `scheduler-key.pem` to workers, phones, or tablets.** Workers should only receive `ca.pem`, `<node>-cert.pem`, and `<node>-key.pem`.
3. **Restrict key file permissions:**
   - Windows: `icacls C:\secure\dask /inheritance:r /grant:r "%USERNAME%:(OI)(CI)(F)"`
   - Linux / Android Termux / iPad iSH: `chmod 700 ~/.secure/dask && chmod 600 ~/.secure/dask/*-key.pem`
4. **Enforce Tailscale-only firewall rules:**
   - Allow TCP `8786` and `8788-8789` strictly from `100.64.0.0/10` on the `Tailscale` interface.
   - Explicitly **block** inbound TCP `8787` (Dask dashboard).
5. **Bind the dashboard to loopback only (`127.0.0.1:8787`):**
   - Access remotely only via SSH local port forwarding (`ssh -L 8787:127.0.0.1:8787 <user>@<scheduler-ip>`).
6. **Use dual Extended Key Usage (`serverAuth` + `clientAuth`)** on Dask scheduler and worker certificates so bidirectional mTLS (including scheduler-to-worker result gathering) succeeds without disabling verification.
7. **Always dry-run firewall and SSH hardening scripts** before running with `-Apply` in an elevated Administrator shell.
8. **Disable SSH password authentication and restrict TCP 22 to Tailscale (`100.64.0.0/10`)** using `scripts/windows/harden-ssh-tailscale-only.ps1` once key-based SSH login is verified.
9. **Isolate EOL/older Android workers via Tailscale ACLs:** Use `config/tailscale-acl-policy.example.hujson` so workers can only reach `scheduler:8786`, and remove temporary cert copies from Android's shared `Download` folder once copied into private app storage (`~/.secure/dask/`, `chmod 600`).
