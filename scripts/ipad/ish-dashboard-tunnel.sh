#!/bin/sh
# iPad iSH one-click SSH + Dask dashboard (127.0.0.1:8787) tunnel
# Usage: SSH_USER="<user>" SCHEDULER_IP="100.64.0.10" sh ish-dashboard-tunnel.sh
set -e

if [ -z "${SSH_USER:-}" ] || [ -z "${SCHEDULER_IP:-}" ]; then
  echo "Usage: SSH_USER='<windows-user>' SCHEDULER_IP='100.64.0.10' sh $0"
  exit 1
fi

if ! command -v ssh >/dev/null 2>&1; then
  apk update && apk add --no-cache openssh-client
fi

if [ ! -f "$HOME/.ssh/id_ed25519" ]; then
  mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
  ssh-keygen -t ed25519 -f "$HOME/.ssh/id_ed25519" -N ""
  echo "Add this public key to your scheduler PC's authorized_keys, then re-run:"
  cat "$HOME/.ssh/id_ed25519.pub"
  exit 0
fi

echo "Connecting to ${SSH_USER}@${SCHEDULER_IP} with local dashboard tunnel (http://127.0.0.1:8787/status)..."
exec ssh -i "$HOME/.ssh/id_ed25519" -L 8787:127.0.0.1:8787 -o StrictHostKeyChecking=accept-new "${SSH_USER}@${SCHEDULER_IP}"
