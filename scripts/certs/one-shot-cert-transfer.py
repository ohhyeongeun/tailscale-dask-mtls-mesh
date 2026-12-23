#!/usr/bin/env python3
"""
One-shot, single-client, Tailscale-only certificate transfer helper.
Useful when Android Scoped Storage blocks UserLAnd/proot from reading /sdcard/Download.
- Binds strictly to the scheduler's Tailscale IP (100.64.0.0/10)
- Accepts ONLY the single target node Tailscale IP (--allowed-ip) + random URL token
- Serves ONLY ca.pem, <node>-cert.pem, <node>-key.pem (NEVER ca-key.pem or scheduler-key.pem)
- Automatically shuts down immediately after 1 download or after --timeout seconds
"""

from __future__ import annotations

import argparse
import http.server
import io
import ipaddress
import secrets
import tarfile
import threading
from pathlib import Path

TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")


def validate_ts_ip(ip_str: str) -> str:
    ip = ipaddress.ip_address(ip_str)
    if not isinstance(ip, ipaddress.IPv4Address) or ip not in TAILSCALE_NET:
        raise ValueError(f"IP '{ip_str}' must be strictly inside Tailscale CGNAT 100.64.0.0/10.")
    return str(ip)


def main() -> int:
    parser = argparse.ArgumentParser(description="One-shot Tailscale-only cert bundle transfer.")
    parser.add_argument("--bind-ip", required=True, help="Local Tailscale IP (e.g., 100.64.0.10)")
    parser.add_argument("--port", type=int, default=8788, help="Port allowed on Tailscale firewall (default: 8788)")
    parser.add_argument("--allowed-ip", required=True, help="Target node Tailscale IP (e.g., 100.64.0.31)")
    parser.add_argument("--export-dir", required=True, help="Directory with ca.pem, <prefix>-cert.pem, <prefix>-key.pem")
    parser.add_argument("--prefix", default="phone", help="Cert/key filename prefix (default: phone)")
    parser.add_argument("--timeout", type=int, default=180, help="Auto-shutdown timeout in seconds")
    args = parser.parse_args()

    bind_ip = validate_ts_ip(args.bind_ip)
    allowed_ip = validate_ts_ip(args.allowed_ip)
    export_dir = Path(args.export_dir)
    expected = ("ca.pem", f"{args.prefix}-cert.pem", f"{args.prefix}-key.pem")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name in expected:
            p = export_dir / name
            if not p.exists():
                raise FileNotFoundError(f"Missing required export file: {p}")
            tf.add(p, arcname=name)
    payload = buf.getvalue()
    token = secrets.token_urlsafe(18)

    class OneShotHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.client_address[0] != allowed_ip or self.path != f"/{token}/certs.tar":
                self.send_response(403)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/x-tar")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            print(f"[OK] Delivered cert bundle to {allowed_ip}; shutting down.", flush=True)
            threading.Thread(target=self.server.shutdown, daemon=True).start()

        def log_message(self, fmt: str, *a: object) -> None:
            pass

    httpd = http.server.HTTPServer((bind_ip, args.port), OneShotHandler)
    timer = threading.Timer(args.timeout, httpd.shutdown)
    timer.daemon = True
    timer.start()

    url = f"http://{bind_ip}:{args.port}/{token}/certs.tar"
    print(f"[READY] Allowed client: {allowed_ip} (auto-closes in {args.timeout}s or after 1 download)")
    print(f"Run on target node:\n  python3 -c \"import io,os,tarfile,urllib.request; d=os.path.expanduser('~/.secure/dask'); os.makedirs(d,0o700,exist_ok=True); tarfile.open(fileobj=io.BytesIO(urllib.request.urlopen('{url}').read())).extractall(d); os.chmod(d+'/{args.prefix}-key.pem',0o600)\"", flush=True)
    httpd.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
