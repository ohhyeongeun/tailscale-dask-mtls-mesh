#!/usr/bin/env python3
"""Deterministic sharded Monte Carlo pi estimator runnable locally or over a Dask mTLS cluster."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random


def derive_shard_seed(base_seed: int, shard_index: int) -> int:
    digest = hashlib.sha256(f"{base_seed}:{shard_index}".encode()).digest()
    return int.from_bytes(digest[:8], "big")


def estimate_shard_hits(seed: int, samples: int) -> int:
    rng = random.Random(seed)
    hits = 0
    for _ in range(samples):
        x = rng.random()
        y = rng.random()
        if x * x + y * y <= 1.0:
            hits += 1
    return hits


def run_dask(
    total_samples: int, shards: int, scheduler: str, ca: str, cert: str, key: str
) -> dict[str, object]:
    if not scheduler.startswith("tls://"):
        raise ValueError("scheduler URL must start with 'tls://' for mTLS security")
    from dask.distributed import Client
    from distributed.security import Security

    sec = Security(
        tls_ca_file=ca,
        tls_client_cert=cert,
        tls_client_key=key,
        require_encryption=True,
    )
    base, rem = divmod(total_samples, shards)
    counts = [base + (1 if i < rem else 0) for i in range(shards)]
    with Client(scheduler, security=sec, timeout="20s") as client:
        futs = [
            client.submit(estimate_shard_hits, derive_shard_seed(20261224, i), counts[i])
            for i in range(shards)
        ]
        total_hits = sum(f.result(timeout=60) for f in futs)
    estimate = 4.0 * total_hits / total_samples
    return {
        "mode": "dask-mtls",
        "total_samples": total_samples,
        "shards": shards,
        "total_hits": total_hits,
        "pi_estimate": round(estimate, 6),
        "reference_pi": round(math.pi, 6),
        "abs_error": round(abs(estimate - math.pi), 6),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic Monte Carlo pi demo for Dask mTLS.")
    parser.add_argument("--samples", type=int, default=100000)
    parser.add_argument("--shards", type=int, default=4)
    parser.add_argument("--scheduler", required=True, help="tls://<scheduler-ip>:8786")
    parser.add_argument("--ca", required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    args = parser.parse_args(argv)
    print(
        json.dumps(
            run_dask(args.samples, args.shards, args.scheduler, args.ca, args.cert, args.key),
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
