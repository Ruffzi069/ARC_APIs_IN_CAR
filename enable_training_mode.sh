#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
export ARC_ENABLE_VULNERABLE_MODE=1
exec ./start.sh "${1:-127.0.0.1}" "${2:-8000}"
