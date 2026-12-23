#!/usr/bin/env bash
# UserLAnd (Ubuntu) Dask mTLS worker setup & launcher for older Android devices (e.g., Android 10)
# Usage: SCHEDULER_URL="tls://100.64.0.10:8786" bash userland-ubuntu-dask-worker.sh

set -euo pipefail

SCHEDULER_URL="${SCHEDULER_URL:-}"
if [ -z "$SCHEDULER_URL" ]; then
  echo "Usage: SCHEDULER_URL='tls://<scheduler-tailscale-ip>:8786' bash $0"
  exit 1
fi

CERT_DIR="${CERT_DIR:-$HOME/.secure/dask}"
WORK_DIR="${WORK_DIR:-$HOME/.cache/dask-worker}"
NTHREADS="${DASK_PHONE_THREADS:-2}"
MEMORY_LIMIT="${DASK_PHONE_MEMORY:-2GB}"

mkdir -p "$CERT_DIR" "$WORK_DIR"
chmod 700 "$CERT_DIR"

if ! command -v python3 >/dev/null 2>&1 || ! command -v pip3 >/dev/null 2>&1; then
  sudo apt update && sudo apt install -y python3 python3-pip
fi
if ! python3 -c "import dask, distributed" 2>/dev/null; then
  pip3 install --break-system-packages "dask[distributed]" 2>/dev/null || pip3 install "dask[distributed]"
fi

for f in ca.pem phone-cert.pem phone-key.pem; do
  if [ ! -f "$CERT_DIR/$f" ]; then
    echo "[ERROR] Missing $CERT_DIR/$f"
    echo "        Use scripts/certs/one-shot-cert-transfer.py over Tailscale if Android Scoped Storage blocks /sdcard."
    exit 1
  fi
done
chmod 600 "$CERT_DIR/phone-key.pem"
chmod 644 "$CERT_DIR/ca.pem" "$CERT_DIR/phone-cert.pem"

exec python3 -m distributed.cli.dask_worker "$SCHEDULER_URL" \
  --worker-port 8788 \
  --nanny-port 8789 \
  --nthreads "$NTHREADS" \
  --memory-limit "$MEMORY_LIMIT" \
  --local-directory "$WORK_DIR" \
  --tls-ca-file "$CERT_DIR/ca.pem" \
  --tls-cert "$CERT_DIR/phone-cert.pem" \
  --tls-key "$CERT_DIR/phone-key.pem"
