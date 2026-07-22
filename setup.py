#!/usr/bin/env python3
"""Cross-platform one-shot setup for grok-farm (Linux/macOS/Windows).

Pure-stdlib: creates .venv, installs pinned deps, downloads the CloakBrowser
stealth Chromium binary. Works anywhere `python`/`python3` runs — no bash/bat needed.

Usage:
    python setup.py          # or: python3 setup.py
"""
import os
import subprocess
import sys
import venv
from pathlib import Path

DIR = Path(__file__).resolve().parent
VENV = DIR / ".venv"


def venv_python() -> Path:
    if os.name == "nt":  # Windows
        return VENV / "Scripts" / "python.exe"
    return VENV / "bin" / "python3"


def run(cmd, **kw):
    print("[setup] $", " ".join(str(c) for c in cmd))
    subprocess.run([str(c) for c in cmd], check=True, **kw)


def main():
    print(f"[setup] interpreter: {sys.executable} ({sys.version.split()[0]})")
    if sys.version_info < (3, 10):
        sys.exit("[setup] ERROR: Python 3.10+ required")

    if not VENV.exists():
        print("[setup] creating .venv ...")
        venv.create(VENV, with_pip=True)

    py = venv_python()
    run([py, "-m", "pip", "install", "--upgrade", "pip"],
        stdout=subprocess.DEVNULL)
    run([py, "-m", "pip", "install", "-r", str(DIR / "requirements.txt")])
    run([py, "-m", "cloakbrowser", "install"])

    runner = "run.bat" if os.name == "nt" else "./run.sh"
    print()
    print("[setup] DONE. Next:")
    print("  1. copy .env.example .env   && fill GMAIL_USER / GMAIL_APP_PASSWORD")
    print("  2. edit domains.txt         add your catch-all domains")
    print("  3. (optional) edit proxies.txt for OAuth/provision rotation")
    print(f"  4. {runner} --jumlah 3 --proxy proxies.txt")


if __name__ == "__main__":
    main()
