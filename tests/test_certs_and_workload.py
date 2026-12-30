"""Unit tests for Tailscale mTLS certificate helpers and Monte Carlo workload."""

from __future__ import annotations

import datetime as dt
import importlib.util
import ipaddress
import math
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_validate_tailscale_ip_accepts_cgnat_and_rejects_others() -> None:
    init_mod = _load_module("init_ca_and_certs", "scripts/certs/init-ca-and-certs.py")
    node_mod = _load_module("issue_node_cert", "scripts/certs/issue-node-cert.py")

    for mod in (init_mod, node_mod):
        assert mod.validate_tailscale_ip("100.64.0.1") == ipaddress.IPv4Address("100.64.0.1")
        assert mod.validate_tailscale_ip("100.127.255.254") == ipaddress.IPv4Address(
            "100.127.255.254"
        )
        for bad_ip in ("192.168.1.10", "10.0.0.5", "8.8.8.8", "fd7a:115c:a1e0::1"):
            with pytest.raises(ValueError):
                mod.validate_tailscale_ip(bad_ip)


def test_issue_signed_cert_sets_san_eku_and_valid_signature() -> None:
    init_mod = _load_module("init_ca_and_certs", "scripts/certs/init-ca-and-certs.py")

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.UTC)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-dask-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    target_ip = ipaddress.IPv4Address("100.100.10.20")
    leaf_cert, leaf_key = init_mod.issue_signed_cert(
        ca_cert=ca_cert,
        ca_key=ca_key,
        cn="dask-scheduler",
        ip_addr=target_ip,
        days=90,
    )

    assert leaf_key.key_size == 2048
    bc = leaf_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca is False

    san = leaf_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.IPAddress) == [target_ip]

    eku = leaf_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.SERVER_AUTH in eku
    assert ExtendedKeyUsageOID.CLIENT_AUTH in eku

    ca_cert.public_key().verify(
        leaf_cert.signature,
        leaf_cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        leaf_cert.signature_hash_algorithm,
    )


def test_monte_carlo_pi_determinism_and_tls_enforcement() -> None:
    mc = _load_module("monte_carlo_pi", "workloads/monte_carlo_pi.py")

    s1 = mc.derive_shard_seed(20261224, 0)
    s2 = mc.derive_shard_seed(20261224, 0)
    s3 = mc.derive_shard_seed(20261224, 1)
    assert s1 == s2
    assert s1 != s3

    hits = mc.estimate_shard_hits(s1, 20000)
    pi_est = 4.0 * hits / 20000
    assert abs(pi_est - math.pi) < 0.08

    with pytest.raises(ValueError, match="tls://"):
        mc.run_dask(1000, 2, "tcp://100.64.0.1:8786", "ca.pem", "c.pem", "k.pem")


def test_acl_policy_example_exists() -> None:
    acl_path = REPO_ROOT / "config" / "tailscale-acl-policy.example.hujson"
    assert acl_path.exists()
    text = acl_path.read_text(encoding="utf-8")
    assert "acls" in text or "tagOwners" in text
