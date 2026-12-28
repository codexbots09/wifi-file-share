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
    if ! "$PY" -m pip install -q -r requirements.txt 2>/dev/null; then
      if [ -n "${TERMUX_VERSION:-}" ] || echo "${PREFIX:-}" | grep -q "com.termux" || command -v pkg >/dev/null 2>&1; then
        echo "[!] Could not install 'cryptography' via pip on Termux."
        echo "[!] Run: pkg install python-cryptography"
      else
        echo "[!] Could not install 'cryptography' via pip. Install it or run with --no-https."
      fi
    fi
  fi
fi

exec "$PY" server.py "$@"
