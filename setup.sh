#!/usr/bin/env bash
# One-shot setup: local .venv + pinned deps + CloakBrowser stealth Chromium binary.
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

PY="${PYTHON:-python3}"
echo "[setup] using interpreter: $PY"

if [ ! -d "$DIR/.venv" ]; then
  echo "[setup] creating .venv ..."
  "$PY" -m venv "$DIR/.venv"
fi

echo "[setup] upgrading pip ..."
"$DIR/.venv/bin/python3" -m pip install --upgrade pip >/dev/null

echo "[setup] installing pinned deps from requirements.txt ..."
"$DIR/.venv/bin/pip" install -r "$DIR/requirements.txt"

echo "[setup] downloading CloakBrowser stealth Chromium binary ..."
"$DIR/.venv/bin/python3" -m cloakbrowser install

echo ""
echo "[setup] DONE. Next:"
echo "  1. cp .env.example .env   && fill GMAIL_USER / GMAIL_APP_PASSWORD"
echo "  2. edit domains.txt       && add your catch-all domains"
echo "  3. (optional) edit proxies.txt for OAuth/provision rotation"
echo "  4. ./run.sh --jumlah 3 --proxy proxies.txt"
