#!/usr/bin/env bash
# Self-contained runner — uses local .venv (pattern: auto-book-kas-keliling)
DIR="$(cd "$(dirname "$0")" && pwd)"
if [ ! -x "$DIR/.venv/bin/python3" ]; then
  echo "[run.sh] .venv not found — run ./setup.sh first" >&2
  exit 1
fi
exec "$DIR/.venv/bin/python3" "$DIR/grok_farm.py" "$@"
