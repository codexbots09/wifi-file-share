#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

if command -v python3 >/dev/null 2>&1; then
  PY=python3
elif command -v python >/dev/null 2>&1; then
  PY=python
else
  echo "Error: Python 3 is required. Install Python 3.9+ and try again."
  exit 1
fi

if ! "$PY" -c "import cryptography" >/dev/null 2>&1; then
  if [ -f "requirements.txt" ]; then
    echo "[*] First-time setup: installing HTTPS dependencies..."
    "$PY" -m pip install -q -r requirements.txt || true
  fi
fi

exec "$PY" server.py "$@"
