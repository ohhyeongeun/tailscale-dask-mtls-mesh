#!/usr/bin/env python3
"""Bootstrap a private CA plus scheduler and worker mTLS certs for Tailscale CGNAT (100.64.0.0/10)."""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import os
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
        raise ValueError(f"IP '{ip_str}' must be an IPv4 address inside Tailscale CGNAT 100.64.0.0/10.")
    return ip


def issue_signed_cert(
    ca_cert: x509.Certificate,
    ca_key: rsa.RSAPrivateKey,
    cn: str,
    ip_addr: ipaddress.IPv4Address,
    days: int,
) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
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
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_addr)]), critical=False)
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    return cert, key


def write_pem(path: Path, data: bytes) -> None:
    path.write_bytes(data)


def main() -> int:
    parser = argparse.ArgumentParser(description="Bootstrap CA, scheduler, and worker mTLS certs.")
    parser.add_argument("--scheduler-ip", required=True, help="Scheduler Tailscale IP (100.64.0.0/10)")
    parser.add_argument("--worker-ip", required=True, help="Primary worker Tailscale IP (100.64.0.0/10)")
    parser.add_argument("--out-dir", default=r"C:\secure\dask", help="Output directory for certs and keys")
    parser.add_argument("--days", type=int, default=365, help="Leaf certificate validity in days")
    args = parser.parse_args()

    sched_ip = validate_tailscale_ip(args.scheduler_ip)
    worker_ip = validate_tailscale_ip(args.worker_ip)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    ca_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dask-tailscale-local-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    sched_cert, sched_key = issue_signed_cert(ca_cert, ca_key, "dask-scheduler", sched_ip, args.days)
    work_cert, work_key = issue_signed_cert(ca_cert, ca_key, "dask-worker", worker_ip, args.days)

    write_pem(out_dir / "ca.pem", ca_cert.public_bytes(serialization.Encoding.PEM))
    write_pem(
        out_dir / "ca-key.pem",
        ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    )
    write_pem(out_dir / "scheduler-cert.pem", sched_cert.public_bytes(serialization.Encoding.PEM))
    write_pem(
        out_dir / "scheduler-key.pem",
        sched_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    )
    write_pem(out_dir / "worker-cert.pem", work_cert.public_bytes(serialization.Encoding.PEM))
    write_pem(
        out_dir / "worker-key.pem",
        work_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    )

    if os.name == "nt" and os.environ.get("USERNAME"):
        subprocess.run(
            ["icacls", str(out_dir), "/inheritance:r", "/grant:r", f"{os.environ['USERNAME']}:(OI)(CI)(F)"],
            check=False,
            capture_output=True,
        )

    print(f"[OK] Generated CA, scheduler ({sched_ip}), and worker ({worker_ip}) mTLS certs in {out_dir}")
    print("     NEVER copy ca-key.pem or scheduler-key.pem to other machines.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
