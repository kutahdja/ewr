#!/usr/bin/env python3
"""Post-registration provisioning — TOS + birth date + NSFW (PURE HTTP, no browser).

Encoding reverse-engineered from grok-auto-register/grok_register_ttk.py
(enable_nsfw_for_token flow: set_tos -> set_birth_date -> update_nsfw).
This script reads an existing harvested SSO flat dict and runs all 3 steps
against the LIVE xAI server to VERIFY the gRPC-web/JSON encodings actually work.

CF-block aware: 403/429/503 + cloudflare markers = egress block, NOT bad creds.

Usage:
  provision_account.py <sso_file.json> [--verbose]
"""
import json, struct, sys, random, datetime
from pathlib import Path
from curl_cffi import requests as cr

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"

def log(*a):
    print(f"[{time_str()}]", *a, flush=True)

def time_str():
    return __import__("time").strftime("%H:%M:%S")

def is_cf_block(res):
    try:
        if res.status_code not in (403, 429, 503):
            return False
        text = (res.text or "").lower()
        ct = res.headers.get("content-type", "").lower()
        srv = res.headers.get("server", "").lower()
        return ("cloudflare" in text or "cf-error" in text or "__cf_chl" in text
                or "text/html" in ct or "cloudflare" in srv)
    except Exception:
        return False

def make_session(sso, cf_clearance, proxy_url=None):
    s = cr.Session(impersonate="chrome120")
    cookie = f"sso={sso}; sso-rw={sso}"
    if cf_clearance:
        cookie += f"; cf_clearance={cf_clearance}"
    s.headers.update({"user-agent": UA, "cookie": cookie})
    if proxy_url:
        s.proxies = {"http": proxy_url, "https": proxy_url}
    return s

# ── STEP 1: TOS accepted (gRPC-web proto) ──
def set_tos_accepted(s, verbose=False):
    url = "https://accounts.x.ai/auth_mgmt.AuthManagement/SetTosAcceptedVersion"
    payload = struct.pack("B", (2 << 3) | 0) + struct.pack("B", 1)   # field2 varint = 1
    data = b"\x00" + struct.pack(">I", len(payload)) + payload
    h = {"content-type": "application/grpc-web+proto", "x-grpc-web": "1",
         "x-user-agent": "connect-es/2.1.1", "origin": "https://accounts.x.ai",
         "referer": "https://accounts.x.ai/accept-tos"}
    r = s.post(url, data=data, headers=h, timeout=15)
    if verbose:
        log(f"  [tos] status={r.status_code} body={r.text[:200]!r}")
    if 200 <= r.status_code < 300:
        return True, "ok"
    if is_cf_block(r):
        return False, f"CF-BLOCK http {r.status_code}"
    return False, f"http {r.status_code}: {r.text[:200]}"

# ── STEP 2: birth date (plain JSON) ──
def random_birthdate():
    today = datetime.date.today()
    age = random.randint(20, 40)
    return f"{today.year - age}-{random.randint(1,12):02d}-{random.randint(1,28):02d}T16:00:00.000Z"

def set_birth_date(s, verbose=False):
    url = "https://grok.com/rest/auth/set-birth-date"
    bd = random_birthdate()
    h = {"content-type": "application/json", "origin": "https://grok.com",
         "referer": "https://grok.com/"}
    r = s.post(url, json={"birthDate": bd}, headers=h, timeout=15)
    if verbose:
        log(f"  [birth] birthDate={bd} status={r.status_code} body={r.text[:200]!r}")
    if 200 <= r.status_code < 300:
        return True, f"ok ({bd})"
    if is_cf_block(r):
        return False, f"CF-BLOCK http {r.status_code}"
    return False, f"http {r.status_code}: {r.text[:200]}"

# ── STEP 3: NSFW enable (gRPC-web proto) ──
def encode_grpc_nsfw_settings():
    field1 = bytes([0x0A, 2, 0x10, 0x01])                      # field1 { field1: true }
    nsfw = b"always_show_nsfw_content"
    field2_inner = bytes([0x0A, len(nsfw)]) + nsfw
    field2 = bytes([0x12, len(field2_inner)]) + field2_inner   # field2 { nsfw flag }
    payload = field1 + field2
    return b"\x00" + struct.pack(">I", len(payload)) + payload

def update_nsfw_settings(s, verbose=False):
    url = "https://grok.com/auth_mgmt.AuthManagement/UpdateUserFeatureControls"
    data = encode_grpc_nsfw_settings()
    h = {"content-type": "application/grpc-web+proto", "x-grpc-web": "1",
         "origin": "https://grok.com", "referer": "https://grok.com/"}
    r = s.post(url, data=data, headers=h, timeout=15)
    if verbose:
        log(f"  [nsfw] status={r.status_code} body={r.text[:200]!r}")
    if 200 <= r.status_code < 300:
        return True, "ok"
    if is_cf_block(r):
        return False, f"CF-BLOCK http {r.status_code}"
    return False, f"http {r.status_code}: {r.text[:200]}"

def provision(sso_flat, verbose=False, proxy_url=None):
    """Run TOS + birth + NSFW against live server using a harvested SSO flat dict.
    Returns (results_dict, all_ok_bool). Importable + CLI-usable."""
    sso = sso_flat.get("sso", "")
    cf = sso_flat.get("cf_clearance", "")
    if not sso:
        return {"error": {"ok": False, "msg": "no sso"}}, False
    s = make_session(sso, cf, proxy_url=proxy_url)
    results = {}
    for name, fn in (("tos", set_tos_accepted), ("birth", set_birth_date), ("nsfw", update_nsfw_settings)):
        ok, msg = fn(s, verbose=verbose)
        results[name] = {"ok": ok, "msg": msg}
        if not ok:
            break
    allok = all(v["ok"] for v in results.values()) and len(results) == 3
    return results, allok

def main():
    if len(sys.argv) < 2:
        print("usage: provision_account.py <sso_file.json> [--verbose]")
        sys.exit(2)
    sso_file = sys.argv[1]
    verbose = "--verbose" in sys.argv
    flat = json.load(open(sso_file))
    sso = flat.get("sso", "")
    cf = flat.get("cf_clearance", "")
    if not sso:
        print("ERROR: no 'sso' in file")
        sys.exit(1)
    log(f"provision <- {Path(sso_file).name} (sso {len(sso)} ch, cf {len(cf)} ch)")
    s = make_session(sso, cf)

    results = {}
    for name, fn in (("tos", set_tos_accepted), ("birth", set_birth_date), ("nsfw", update_nsfw_settings)):
        ok, msg = fn(s, verbose=verbose)
        results[name] = {"ok": ok, "msg": msg}
        log(f"  {name:6s}: {'OK' if ok else 'FAIL'} — {msg}")
        if not ok:
            log(f"  STOPPING at {name} (sequential flow)")
            break

    allok = all(v["ok"] for v in results.values()) and len(results) == 3
    print("\nRESULT:", "PROVISION COMPLETE — TOS+birth+NSFW all OK" if allok else "PROVISION INCOMPLETE (see steps)")
    print(json.dumps(results, indent=2))

if __name__ == "__main__":
    main()
