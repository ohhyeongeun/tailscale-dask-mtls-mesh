#!/data/data/com.termux/files/usr/bin/bash
# Android Termux Dask mTLS worker setup and launcher
# Usage: SCHEDULER_URL="tls://100.64.0.10:8786" bash termux-dask-worker.sh

set -euo pipefail

SCHEDULER_URL="${SCHEDULER_URL:-}"
if [ -z "$SCHEDULER_URL" ]; then
  echo "Usage: SCHEDULER_URL='tls://<scheduler-tailscale-ip>:8786' bash $0"
  exit 1
fi

CERT_DIR="${CERT_DIR:-$HOME/.secure/dask}"
NTHREADS="${DASK_PHONE_THREADS:-2}"
MEMORY_LIMIT="${DASK_PHONE_MEMORY:-2GB}"

mkdir -p "$CERT_DIR"
chmod 700 "$CERT_DIR"

for f in ca.pem phone-cert.pem phone-key.pem; do
  if [ ! -f "$CERT_DIR/$f" ]; then
    echo "[ERROR] Missing $CERT_DIR/$f (copy ONLY ca.pem, phone-cert.pem, phone-key.pem — never ca-key.pem)"
    exit 1
  fi
done
chmod 600 "$CERT_DIR/phone-key.pem"
chmod 644 "$CERT_DIR/ca.pem" "$CERT_DIR/phone-cert.pem"

if ! command -v python >/dev/null 2>&1; then
  pkg update -y && pkg install -y python openssl
fi
if ! python -c "import dask, distributed" 2>/dev/null; then
  pip install --upgrade "dask[distributed]"
fi

if command -v termux-wake-lock >/dev/null 2>&1; then
  termux-wake-lock || true
  trap 'termux-wake-unlock || true' EXIT
fi

exec python -m distributed.cli.dask_worker "$SCHEDULER_URL" \
  --worker-port 8788 \
  --nanny-port 8789 \
  --nthreads "$NTHREADS" \
  --memory-limit "$MEMORY_LIMIT" \
  --local-directory "${TMPDIR:-/tmp}/dask-worker" \
  --tls-ca-file "$CERT_DIR/ca.pem" \
  --tls-cert "$CERT_DIR/phone-cert.pem" \
  --tls-key "$CERT_DIR/phone-key.pem"
