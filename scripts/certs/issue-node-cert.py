#!/usr/bin/env python3
"""Issue a per-node mTLS certificate (PC worker, Android Termux worker, or iPad client) signed by local CA."""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import os
import shutil
import subprocess
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")


def validate_tailscale_ip(ip_str: str) -> ipaddress.IPv4Address:
    ip = ipaddress.ip_address(ip_str)
    if not isinstance(ip, ipaddress.IPv4Address) or ip not in TAILSCALE_NET:
        raise ValueError(f"Node IP '{ip_str}' must be inside Tailscale CGNAT 100.64.0.0/10.")
    return ip


def main() -> int:
    parser = argparse.ArgumentParser(description="Issue a Tailscale-scoped mTLS cert for an additional node.")
    parser.add_argument("--node-name", required=True, help="Logical node prefix (e.g., phone, ipad, worker2)")
    parser.add_argument("--node-ip", required=True, help="Node Tailscale IPv4 address (100.64.0.0/10)")
    parser.add_argument("--ca-dir", default=r"C:\secure\dask", help="Directory containing ca.pem and ca-key.pem")
    parser.add_argument("--out-dir", default="", help="Export directory (default: <ca-dir>/<node-name>-export)")
    parser.add_argument("--days", type=int, default=365, help="Validity in days")
    args = parser.parse_args()

    node_ip = validate_tailscale_ip(args.node_ip)
    ca_dir = Path(args.ca_dir)
    out_dir = Path(args.out_dir) if args.out_dir else ca_dir / f"{args.node_name}-export"
    ca_cert_path = ca_dir / "ca.pem"
    ca_key_path = ca_dir / "ca-key.pem"

    if not ca_cert_path.exists() or not ca_key_path.exists():
        raise FileNotFoundError(f"CA files missing in {ca_dir}")

    ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)

    node_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"dask-{args.node_name}")]))
        .issuer_name(ca_cert.subject)
        .public_key(node_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=args.days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(node_ip)]), critical=False)
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ca_cert_path, out_dir / "ca.pem")
    (out_dir / f"{args.node_name}-cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (out_dir / f"{args.node_name}-key.pem").write_bytes(
        node_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )

    if os.name == "nt" and os.environ.get("USERNAME"):
        subprocess.run(
            ["icacls", str(out_dir), "/inheritance:r", "/grant:r", f"{os.environ['USERNAME']}:(OI)(CI)(F)"],
            check=False,
            capture_output=True,
        )

    print(f"[OK] Exported 3 files for '{args.node_name}' ({node_ip}) to {out_dir}")
    print(f"     Files: ca.pem, {args.node_name}-cert.pem, {args.node_name}-key.pem")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
