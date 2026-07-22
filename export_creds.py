#!/usr/bin/env python3
"""Export harvested Grok credentials to CPA-compatible auth files (for 9Router-fork import).

Per account we emit TWO CPA-style files from the SAME harvest (sso_*.json + oauth_*.json):

1. xai-oauth-<email>.json   — Build provider (cli-chat-proxy.grok.com, grok-4.5)
     EXACT CLIProxyAPI internal/auth/xai TokenStorage schema (matches grok-auto-register
     cpa_xai/schema.py build_cpa_xai_auth). Drop-in compatible with real CPA importers.

2. xai-sso-<email>.json    — Web/Console provider (grok.com / console.x.ai, grok-4.3/4.20)
     CPA-STYLE schema (auth_kind:"sso") carrying the SSO cookie + cf_clearance.
     NOTE: upstream CLIProxyAPI is OAuth-centric; this SSO shape is OUR convention
     (mirrors grok2api AuthTypeSSO) for the 9Router-fork to consume. Same envelope,
     different credential payload, so one importer can switch on auth_kind.

Zero network. Pure local JSON transform. All outputs chmod 600.

Usage:
  export_creds.py <acct_json>              # uses sso_file/oauth_file refs inside
  export_creds.py --sso <f> --oauth <f> --email <e> --outdir <dir>
"""
import json, os, sys, base64, re
from pathlib import Path
from datetime import datetime, timezone

# ── constants matching CLIProxyAPI / cpa_xai/schema.py ──
CLIENT_ID = "b1a00492-073a-47ea-816f-4c329264a828"
TOKEN_ENDPOINT = "https://auth.x.ai/oauth2/token"
REDIRECT_URI = "http://127.0.0.1:56121/callback"
BUILD_BASE_URL = "https://cli-chat-proxy.grok.com/v1"   # free Build promo path
WEB_BASE_URL = "https://grok.com"
CONSOLE_BASE_URL = "https://console.x.ai"

DEFAULT_CLIENT_HEADERS = {
    "x-grok-client-version": "0.2.93",
    "x-xai-token-auth": "xai-grok-cli",
    "x-authenticateresponse": "authenticate-response",
    "x-grok-client-identifier": "grok-shell",
    "User-Agent": "grok-shell/0.2.93 (linux; x86_64)",
}

def _jwt_payload(token):
    parts = token.split(".")
    if len(parts) < 2:
        raise ValueError("not a JWT")
    pad = "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(parts[1] + pad))

def _expired_from_access_token(at):
    """Return (expired_rfc3339_z, expires_in, sub). Mirrors cpa_xai/schema.py."""
    pl = _jwt_payload(at)
    exp = int(pl["exp"])
    iat = int(pl["iat"]) if pl.get("iat") is not None else exp - 21600
    expired = datetime.fromtimestamp(exp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sub = str(pl.get("sub") or pl.get("principal_id") or "").strip()
    return expired, max(exp - iat, 0), sub

def _sanitize(value):
    value = (value or "").strip()
    return "".join(ch if (ch.isalnum() or ch in "@._-") else "-" for ch in value).strip("-")

def _now_z():
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

# ── 1. Build provider: EXACT CPA OAuth schema ──
def build_cpa_oauth(email, oauth_tokens):
    at = (oauth_tokens.get("access_token") or "").strip()
    rt = (oauth_tokens.get("refresh_token") or "").strip()
    if not at:
        raise ValueError("access_token required")
    if not rt:
        raise ValueError("refresh_token required (CPA cannot renew without it)")
    try:
        exp_s, exp_in, sub = _expired_from_access_token(at)
    except Exception:
        exp_s, exp_in, sub = "", 21600, ""
    payload = {
        "type": "xai",
        "access_token": at,
        "refresh_token": rt,
        "token_type": "Bearer",
        "expires_in": int(oauth_tokens.get("expires_in") or exp_in or 21600),
        "expired": exp_s,
        "last_refresh": _now_z(),
        "email": email.strip(),
        "sub": sub,
        "base_url": BUILD_BASE_URL,
        "redirect_uri": REDIRECT_URI,
        "token_endpoint": TOKEN_ENDPOINT,
        "auth_kind": "oauth",
        "headers": dict(DEFAULT_CLIENT_HEADERS),
    }
    if oauth_tokens.get("id_token"):
        payload["id_token"] = oauth_tokens["id_token"]
    return payload

# ── 2. Web/Console provider: CPA-style SSO schema (OUR convention for 9Router-fork) ──
def build_cpa_sso(email, sso_flat):
    sso = (sso_flat.get("sso") or "").strip()
    if not sso:
        raise ValueError("sso cookie required")
    cf = (sso_flat.get("cf_clearance") or "").strip()
    payload = {
        "type": "xai",
        "auth_kind": "sso",                    # <-- importer switches on this
        "provider": "grok_web",                # grok_web | grok_console (same SSO works for both)
        "email": email.strip(),
        # credential payload = raw cookies (grok2api BuildSSOCookie equivalent)
        "sso": sso,
        "sso_rw": (sso_flat.get("sso-rw") or sso).strip(),
        "cf_clearance": cf,
        # convenience for routing/refresh logic
        "base_url_web": WEB_BASE_URL,
        "base_url_console": CONSOLE_BASE_URL,
        "last_refresh": _now_z(),
        # note: SSO cookie lifetime is long (session), no exp embedded here.
        # 9Router-fork should treat cf_clearance as short-lived (re-mint on 403/CF challenge).
    }
    return payload

def _atomic_write(path, payload):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return path

def export_account(email, sso_flat=None, oauth_tokens=None, outdir="."):
    out = {}
    if oauth_tokens:
        p = build_cpa_oauth(email, oauth_tokens)
        f = _atomic_write(Path(outdir) / f"xai-oauth-{_sanitize(email)}.json", p)
        out["oauth_file"] = str(f)
    if sso_flat:
        p = build_cpa_sso(email, sso_flat)
        f = _atomic_write(Path(outdir) / f"xai-sso-{_sanitize(email)}.json", p)
        out["sso_file"] = str(f)
    return out

def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        sys.exit(2)
    # mode A: from acct ledger json
    if len(args) == 1 and args[0].endswith(".json") and "--" not in args[0]:
        acct = json.load(open(args[0]))
        run = Path(args[0]).parent
        email = acct["email"]
        sso_flat = json.load(open(run / acct["sso_file"])) if acct.get("sso_file") else None
        oauth = json.load(open(run / acct["oauth_file"])) if acct.get("oauth_file") else None
        out = export_account(email, sso_flat=sso_flat, oauth_tokens=oauth, outdir=run / "cpa_export")
        print(json.dumps({"email": email, **out}, indent=2))
        return
    # mode B: explicit
    def opt(flag):
        return args[args.index(flag) + 1] if flag in args and args.index(flag) + 1 < len(args) else None
    email = opt("--email")
    sso_f, oauth_f = opt("--sso"), opt("--oauth")
    outdir = opt("--outdir") or "."
    sso_flat = json.load(open(sso_f)) if sso_f else None
    oauth = json.load(open(oauth_f)) if oauth_f else None
    out = export_account(email, sso_flat=sso_flat, oauth_tokens=oauth, outdir=outdir)
    print(json.dumps({"email": email, **out}, indent=2))

if __name__ == "__main__":
    main()
