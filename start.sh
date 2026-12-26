#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
HOST="${1:-127.0.0.1}"
PORT="${2:-8000}"
if [[ "$HOST" != "127.0.0.1" && "$HOST" != "localhost" ]]; then
  echo "WARNING: Binding beyond localhost exposes a deliberately vulnerable training API to your network."
  echo "Use only on an isolated workshop network. Press Ctrl+C now if this is not intended."
fi
if [[ ! -d .venv ]]; then
  python3 -m venv .venv
fi
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if [[ ! -f app/data/trusted_signing_public.pem || ! -f app/data/ota_packages/valid-update.arcota ]]; then
  python tools/build_ota_samples.py
fi
exec uvicorn app.main:app --host "$HOST" --port "$PORT"
