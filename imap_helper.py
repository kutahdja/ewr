#!/usr/bin/env python3
"""IMAP helper for Grok verification code extraction.
Reads Gmail IMAP for XAI verification emails.

Usage:
  from imap_helper import get_verification_code
  code = get_verification_code("grok-re-001@cilok.web.id")
"""
import imaplib
import re
import time
import os
import sys


def get_gmail_creds():
    """Read Gmail credentials from environment or .env file."""
    gmail_user = os.environ.get("GMAIL_USER", "")
    gmail_pw = os.environ.get("GMAIL_APP_PASSWORD", "")
    if not gmail_user or not gmail_pw:
        # Self-contained: prefer local .env next to the scripts, fall back to ~/.hermes/.env
        here = os.path.dirname(os.path.abspath(__file__))
        for env_path in (os.path.join(here, ".env"), os.path.expanduser("~/.hermes/.env")):
            if not os.path.exists(env_path):
                continue
            with open(env_path) as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("GMAIL_USER="):
                        gmail_user = line.split("=", 1)[1].strip().strip('"').strip("'")
                    elif line.startswith("GMAIL_APP_PASSWORD="):
                        gmail_pw = line.split("=", 1)[1].strip().strip('"').strip("'")
            if gmail_user and gmail_pw:
                break
    return gmail_user, gmail_pw


def get_verification_code(target_email, timeout=120, interval=5):
    """Poll Gmail IMAP for XAI verification code sent to target_email (via catch-all).
    
    XAI sends from: noreply@x.ai (or similar)
    Subject pattern: "XXX-XXX xAI Verification Code" (code in subject)
    Body pattern: XXX-XXX (3 chars - 3 chars, alphanumeric)
    """
    gmail_user, gmail_pw = get_gmail_creds()
    if not gmail_user or not gmail_pw:
        print("[IMAP] ERROR: GMAIL_USER / GMAIL_APP_PASSWORD not set")
        return None

    deadline = time.time() + timeout
    print(f"[IMAP] Waiting for XAI verification code -> {target_email} (timeout {timeout}s)")

    while time.time() < deadline:
        imap = None
        try:
            imap = imaplib.IMAP4_SSL("imap.gmail.com")
            imap.login(gmail_user, gmail_pw)
            for folder in ('INBOX', '[Gmail]/Spam'):
                try:
                    imap.select(folder)
                    # Search for emails from x.ai to our target
                    _, data = imap.search(
                        None,
                        f'(FROM "x.ai" TO "{target_email}" UNSEEN)'
                    )
                    if not data[0]:
                        # Try broader search
                        _, data = imap.search(
                            None,
                            f'(FROM "x.ai" TO "{target_email}")'
                        )
                    if not data[0]:
                        continue
                    # Check latest messages (newest first)
                    ids = data[0].split()
                    # IMAP UIDs are monotonically increasing — highest = newest
                    # Take only the LAST message (newest) to avoid stale codes
                    ids = ids[-1:]
                    for msg_id in ids:
                        _, msg_data = imap.fetch(msg_id, "(RFC822)")
                        if not msg_data or not msg_data[0]:
                            continue
                        raw = msg_data[0][1].decode("utf-8", errors="replace")
                        # Extract code from subject: "ABC-DEF xAI Verification Code"
                        subject_match = re.search(
                            r"Subject:.*?([A-Z0-9]{3}-[A-Z0-9]{3})\s+xAI",
                            raw, re.IGNORECASE
                        )
                        if subject_match:
                            code = subject_match.group(1)
                            print(f"[IMAP] Found code in subject: {code}")
                            imap.logout()
                            return code
                        # Extract from body
                        body_match = re.search(
                            r"\b([A-Z0-9]{3}-[A-Z0-9]{3})\b",
                            raw
                        )
                        if body_match:
                            code = body_match.group(1)
                            print(f"[IMAP] Found code in body: {code}")
                            imap.logout()
                            return code
                except Exception as e:
                    print(f"[IMAP] folder {folder} error: {e}")
                    continue
            if imap:
                try:
                    imap.logout()
                except Exception:
                    pass
        except Exception as e:
            print(f"[IMAP] connection error: {e}")
        time.sleep(interval)

    print(f"[IMAP] Timeout after {timeout}s — no code found")
    return None


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "grok-re-001@cilok.web.id"
    timeout = int(sys.argv[2]) if len(sys.argv) > 2 else 120
    code = get_verification_code(target, timeout=timeout)
    if code:
        print(f"\nCODE: {code}")
    else:
        print("\nNO CODE FOUND")
