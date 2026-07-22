#!/usr/bin/env python3
"""Grok (xAI) account farm — PRODUCTION (asyncio + concurrent + proxy).

Architecture (mirrors the proven cf_farm.py pattern):
  - FRESH CloakBrowser per account (Playwright async, HOME IP, NEVER proxied)
    runs the FULL signup UI (React Server Action + Turnstile + Castle need a
    real browser), harvests the SSO cookie, then CLOSES. Browser = signup+token
    factory only.
  - Pure-HTTP (curl_cffi) for everything after signup, via a per-account
    SEQUENTIAL proxy (no reuse until the pool is exhausted):
      OAuth device flow -> access/refresh token
      provisioning      -> TOS accept + birth date + NSFW enable
  - CPA export is a local zero-network JSON transform (2 files per account).

Concurrency: asyncio.gather() over worker buckets. Each worker launches its OWN
fresh browser per account (no shared file-IPC — the old /tmp controller used
hardcoded /tmp/grok_re_cmd.txt + result.json which collided across workers).

OUTPUT:
  data/grok_keys.txt   -> email|password|sso_len|oauth_access_len|cpa_oauth|cpa_sso
  data/grok_runs.jsonl -> full per-account audit (password + raw tokens stripped)
  data/run/            -> sso_*.json / oauth_*.json / acct_*.json (chmod 600)
  data/run/cpa_export/ -> xai-oauth-<email>.json + xai-sso-<email>.json (chmod 600)

FLAGS: see --help.
"""
import argparse, asyncio, json, os, random, re, string, sys, time
from collections import Counter
from pathlib import Path

from faker import Faker
from cloakbrowser import launch_async
from curl_cffi import requests as cr

SCRIPT_DIR = Path(__file__).resolve().parent
DATA_DIR = SCRIPT_DIR / "data"
RUN_DIR = DATA_DIR / "run"
CPA_DIR = RUN_DIR / "cpa_export"
for _d in (DATA_DIR, RUN_DIR, CPA_DIR):
    _d.mkdir(parents=True, exist_ok=True)
# Self-contained: config lives next to the scripts (override via GROK_DOMAINS_FILE / GROK_ENV_PATH)
DOMAINS_FILE = Path(os.environ.get("GROK_DOMAINS_FILE", str(SCRIPT_DIR / "domains.txt")))
ENV_PATH = Path(os.environ.get("GROK_ENV_PATH", str(SCRIPT_DIR / ".env")))
RUNS_FILE = DATA_DIR / "grok_runs.jsonl"

sys.path.insert(0, str(SCRIPT_DIR))
from imap_helper import get_verification_code  # noqa: E402
from provision_account import provision  # noqa: E402
from export_creds import export_account  # noqa: E402

_fake = Faker()
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36")

# OAuth device-flow constants (proven exp1b / batch_farmer)
CID = "b1a00492-073a-47ea-816f-4c329264a828"
SCOPE = ("openid profile email offline_access grok-cli:access api:access "
         "conversations:read conversations:write")

# Name pool proven non-triggering (from batch_farmer)
_first = ["Neo","Ethan","Liam","Noah","Lucas","Mason","Ryan","Leo","Owen","Aiden",
          "Elio","Ivan","Nolan","Evan","Kai","Caleb","Adam","Ezra","Miles","Logan",
          "Felix","Aaron","Damian","Colin","Blake","Gavin","Henry","Julian","Kevin","Louis"]
_last = ["Walker","Reyes","Morgan","Hayes","Brooks","Bennett","Coleman","Fletcher",
         "Griffin","Hart","Keller","Larsen","Mercer","Nash","Osborne","Parrish",
         "Quinn","Roach","Slater"]

# ── env / domains ──────────────────────────────────────────────────────
def load_env():
    env = {}
    if ENV_PATH.exists():
        for ln in ENV_PATH.read_text().splitlines():
            ln = ln.strip()
            if "=" in ln and not ln.startswith("#"):
                k, v = ln.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env

def load_domains():
    if not DOMAINS_FILE.exists():
        return []
    return [ln.strip() for ln in DOMAINS_FILE.read_text().splitlines()
            if ln.strip() and not ln.strip().startswith("#")]

# ── proxy (sequential per account; values never logged) ────────────────
def normalize_proxy(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    proto = "http"
    if "://" in line:
        proto, line = line.split("://", 1)
    if "@" in line:
        a, b = line.rsplit("@", 1)
        if re.match(r"^[\w.-]+:\d+$", a):   # host:port@user:pass (Rajiv format)
            host, creds = a, b
        else:                                # user:pass@host:port (standard)
            creds, host = a, b
        user, pw = (creds.split(":", 1) + [""])[:2]
        return f"{proto}://{user}:{pw}@{host}"
    return f"{proto}://{line}"

def load_proxies(path):
    p = Path(path)
    if not p.exists():
        return []
    return [u for u in (normalize_proxy(l) for l in p.read_text().splitlines()) if u]

def scrub(msg):
    return re.sub(r'https?://[^@\s]+@', 'http://***@', str(msg))

# ── gen ────────────────────────────────────────────────────────────────
def gen_password():
    # 8 letters + 4 digits + 2 symbols (meets xAI min-14 mixed rule; proven)
    return ("".join(random.choices(string.ascii_letters, k=8))
            + "".join(random.choices(string.digits, k=4))
            + "".join(random.choices("!@#$%^&*", k=2)))

def make_creds(domain):
    first, last = random.choice(_first), random.choice(_last)
    user = (first + last).lower() + str(random.randint(10, 99))
    return first, last, f"{user}@{domain}", gen_password()

def log(w, msg):
    print(f"[{time.strftime('%H:%M:%S')}][{w}] {msg}", flush=True)

# ── CF-block detection (for per-step rotate-proxy retry) ─────────────
class CFBlockError(RuntimeError):
    """Raised when an HTTP step hits a Cloudflare egress/IP block (403/429/503
    + challenge markers). Signals the caller to rotate to the next proxy and
    retry — the credential is NOT dead, just that egress IP is dirty."""

def _looks_like_cf_block(status_code, text, headers):
    try:
        if status_code not in (403, 429, 503):
            return False
        t = (text or "").lower()
        ct = (headers.get("content-type", "") or "").lower()
        srv = (headers.get("server", "") or "").lower()
        return ("cloudflare" in t or "cf-error" in t or "__cf_chl" in t
                or "just a moment" in t or "text/html" in ct or "cloudflare" in srv)
    except Exception:
        return False

def _cf_in_msg(msg):
    """Detect a CF-block from an exception/result message string."""
    m = (msg or "").lower()
    return ("cf-block" in m or "just a moment" in m or "__cf_chl" in m
            or "cf-error" in m or ("403" in m and "cloudflare" in m))


# ════════════════════════════════════════════════════════════════════════
# BROWSER SIGNUP — async Playwright (NO file-IPC). Ported from the proven
# /tmp/grok-farm-re/signup_driver.py flow + cloakbrowser_re.py handlers.
# All form interaction via page-level handlers (type_js native setter, humanized
# bezier mouse, keyboard). eval used ONLY for read-only state checks.
# ════════════════════════════════════════════════════════════════════════

async def pw_present(page, sel):
    """Read-only presence check."""
    try:
        r = await page.evaluate("(() => !!document.querySelector(" + json.dumps(sel) + "))()")
        return r is True
    except Exception:
        return False

async def pw_wait_present(page, sel, timeout=20, poll=0.9):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if await pw_present(page, sel):
            return True
        await asyncio.sleep(poll)
    return False

async def pw_field_value(page, sel):
    try:
        r = await page.evaluate(
            "(() => String((document.querySelector(" + json.dumps(sel) + ")||{}).value || ''))()")
        return r if isinstance(r, str) else ""
    except Exception:
        return ""

async def pw_type_js(page, sel, val):
    """Native setter + React fiber tracker (controller-side handler equivalent).
    The ONLY reliable fill for xAI React CONTROLLED inputs (el.fill / first-burst
    kb_type are rejected). Dispatches input/change/blur."""
    js_code = (
        "(() => {"
        "  const el = document.querySelector(" + json.dumps(sel) + ");"
        "  if (el) {"
        "    el.focus();"
        "    const setter = Object.getOwnPropertyDescriptor("
        "      window.HTMLInputElement.prototype, 'value').set;"
        "    setter.call(el, " + json.dumps(val) + ");"
        "    el.dispatchEvent(new Event('input', {bubbles: true}));"
        "    el.dispatchEvent(new Event('change', {bubbles: true}));"
        "    el.dispatchEvent(new Event('blur', {bubbles: true}));"
        "    return true;"
        "  }"
        "  return false;"
        "})()"
    )
    try:
        return await page.evaluate(js_code) is True
    except Exception:
        return False

async def pw_hclick(page, x, y):
    """Humanized bezier mouse click (ported from cloakbrowser_re.py hclick)."""
    sx = x - random.uniform(80, 200)
    sy = y - random.uniform(60, 160)
    cxp = (sx + x) / 2 + random.uniform(-120, 120)
    cyp = (sy + y) / 2 + random.uniform(-90, 90)
    N = random.randint(18, 28)
    for i in range(1, N + 1):
        t = i / N
        te = t * t * (3 - 2 * t)
        mt = 1 - te
        px = mt * mt * sx + 2 * mt * te * cxp + te * te * x
        py = mt * mt * sy + 2 * mt * te * cyp + te * te * y
        await page.mouse.move(px + random.uniform(-0.6, 0.6),
                              py + random.uniform(-0.6, 0.6))
        await asyncio.sleep(random.uniform(0.006, 0.02))
    await asyncio.sleep(random.uniform(0.06, 0.16))
    await page.mouse.down()
    await asyncio.sleep(random.uniform(0.05, 0.12))
    await page.mouse.up()

async def pw_fill_verified(page, sel, val, worker):
    """Primary type_js; verify read-back; fallback focus-click + keyboard-type with clear-retry."""
    await pw_type_js(page, sel, val)
    got = await pw_field_value(page, sel)
    if got == val:
        return True
    # fallback keyboard path
    try:
        el = await page.query_selector(sel)
        if el:
            await el.click()
    except Exception:
        pass
    await asyncio.sleep(0.4)
    await page.keyboard.type(val, delay=50)
    got = await pw_field_value(page, sel)
    if got == val:
        return True
    # clear (Ctrl+A + Backspace — Delete does NOT clear React inputs) then retype
    try:
        el = await page.query_selector(sel)
        if el:
            await el.click()
    except Exception:
        pass
    await page.keyboard.press("Control+a")
    await page.keyboard.press("Backspace")
    await asyncio.sleep(0.3)
    await page.keyboard.type(val, delay=50)
    got = await pw_field_value(page, sel)
    log(worker, f"    fill_verified {sel}: final match={got == val}")
    return got == val

async def pw_button_coords(page, text):
    """Exact trimmed innerText + visible (width/height>0) -> rect center."""
    js = ("() => { const b=[...document.querySelectorAll('button')].find(x => { "
          "const r = x.getBoundingClientRect(); "
          "return (x.innerText||'').trim() === " + json.dumps(text) + " && r.width > 0 && r.height > 0; }); "
          "if (!b) return null; const r = b.getBoundingClientRect(); "
          "return {x: r.x + r.width/2, y: r.y + r.height/2}; }")
    try:
        pt = await page.evaluate("(" + js + ")()")
    except Exception:
        pt = None
    return pt if isinstance(pt, dict) and "x" in pt else None

async def pw_click_button(page, text, worker, retries=4):
    for i in range(retries):
        pt = await pw_button_coords(page, text)
        if pt:
            await pw_hclick(page, pt["x"], pt["y"])
            log(worker, f"    clicked '{text}' @ ({pt['x']:.0f},{pt['y']:.0f})")
            return True
        await asyncio.sleep(0.8)
    log(worker, f"    '{text}' button not found after {retries} tries")
    return False

async def pw_turnstile_token(page, timeout):
    """Poll for cf-turnstile-response token (auto-solve primary)."""
    poll_js = """
(() => {
    const input = document.querySelector('input[name="cf-turnstile-response"]');
    if (input && input.value) return {found: true, token: input.value, length: input.value.length};
    if (window.turnstile && typeof turnstile.getResponse === 'function') {
        const t = turnstile.getResponse();
        if (t) return {found: true, token: t, length: t.length, source: 'getResponse'};
    }
    return {found: false, inputPresent: !!input};
})()
"""
    deadline = time.time() + timeout
    token_result = {"found": False}
    while time.time() < deadline:
        try:
            r = await page.evaluate(poll_js)
            if r.get("found"):
                token_result = r
                break
        except Exception:
            pass
        await asyncio.sleep(0.5)
    return token_result

async def pw_turnstile_click(page):
    """Click Turnstile widget via grandparent rect (fallback when not auto-solved)."""
    rect_js = """
(() => {
    const input = document.querySelector('input[name="cf-turnstile-response"]');
    if (!input) return {found: false, reason: 'no input'};
    let el = input;
    for (let i = 0; i < 5; i++) {
        el = el.parentElement;
        if (!el) break;
        const rect = el.getBoundingClientRect();
        if (rect.width > 50 && rect.height > 20) {
            return {found: true, x: rect.x, y: rect.y, w: rect.width, h: rect.height, level: i+1};
        }
    }
    const iframe = document.querySelector('iframe[src*="turnstile"], iframe[src*="challenge"]');
    if (iframe) {
        const rect = iframe.getBoundingClientRect();
        return {found: true, x: rect.x, y: rect.y, w: rect.width, h: rect.height, source: 'iframe'};
    }
    return {found: false, reason: 'no widget rect'};
})()
"""
    try:
        rect = await page.evaluate(rect_js)
    except Exception:
        return False
    if not rect.get("found"):
        return False
    click_x = rect["x"] + 30
    click_y = rect["y"] + rect["h"] / 2
    await pw_hclick(page, click_x, click_y)
    return True


# ── FULL signup UI sequence (ported from signup_driver.py:135-241) ──
async def signup_flow(worker, page, first, last, email, pw, verify_timeout=150):
    """Run the full xAI signup UI on an already-open page. Returns SSO flat dict.
    Raises RuntimeError on any step failure."""
    await page.goto("https://accounts.x.ai/sign-up?redirect=grok-com",
                    wait_until="domcontentloaded", timeout=60000)
    if not await pw_wait_present(page, "input", timeout=20):
        raise RuntimeError("signup page no input (redirected? not fresh?)")
    await pw_click_button(page, "Reject All", worker)
    await asyncio.sleep(0.8)
    await pw_click_button(page, "Sign up with email", worker)

    esel = 'input[data-testid="email"]'
    if not await pw_wait_present(page, esel, timeout=18):
        raise RuntimeError("email input not found")
    if not await pw_fill_verified(page, esel, email, worker):
        raise RuntimeError("email fill failed")
    log(worker, "    email filled+verified")
    await pw_click_button(page, "Sign up", worker)

    if not await pw_wait_present(page, 'input[name="code"]', timeout=15):
        raise RuntimeError("code boxes not found after email submit")
    log(worker, "    email submitted; polling IMAP")

    # IMAP code (blocking) -> offload to thread
    code = await asyncio.to_thread(get_verification_code, email, verify_timeout, 5)
    if not code:
        raise RuntimeError("IMAP no code")
    code6 = code.replace("-", "")
    log(worker, f"    IMAP code {code}")
    # focus first code box + type (auto-advance at 6th char)
    try:
        el = await page.query_selector('input[name="code"]')
        if el:
            await el.click()
    except Exception:
        pass
    await page.keyboard.type(code6, delay=60)

    if not await pw_wait_present(page, 'input[data-testid="givenName"]', timeout=25):
        raise RuntimeError("profile form not found (code wrong?)")
    for sel, val in (('input[data-testid="givenName"]', first),
                     ('input[data-testid="familyName"]', last),
                     ('input[data-testid="password"]', pw)):
        if not await pw_fill_verified(page, sel, val, worker):
            raise RuntimeError(f"fill failed: {sel}")
    log(worker, "    profile filled+verified")

    # Turnstile: auto-solve primary (poll token), click fallback
    tok = {}
    for attempt in range(3):
        tok = await pw_turnstile_token(page, 25)
        log(worker, f"    ts try{attempt+1}: found={tok.get('found')} len={tok.get('length')}")
        if tok.get("found"):
            break
        await pw_turnstile_click(page)
    if not tok.get("found"):
        raise RuntimeError("no Turnstile token")

    if not await pw_click_button(page, "Complete sign up", worker):
        raise RuntimeError("Complete sign up button not found")

    # wait land on grok.com or account page
    deadline = time.time() + 45
    landed = False
    while time.time() < deadline:
        u = page.url or ""
        if ("grok.com" in u and "accounts.x.ai" not in u) or "accounts.x.ai/account" in u:
            landed = True
            log(worker, f"    LANDED {u[:50]}")
            break
        await asyncio.sleep(2)
    if not landed:
        raise RuntimeError(f"no redirect; stuck at {page.url}")

    # harvest SSO
    await asyncio.sleep(3)
    cookies = await page.context.cookies()
    sso_names = {"sso", "sso-rw", "cf_clearance", "sso_jwt", "__cf_bm"}
    flat = {c["name"]: c["value"] for c in cookies if c.get("name") in sso_names}
    if not flat.get("sso"):
        raise RuntimeError("SSO harvest empty")
    return flat

# ── browser lifecycle: FRESH process per account (Rajiv requirement) ──
async def browser_signup_sso(worker, first, last, email, pw, headful=False,
                             verify_timeout=150, browser_proxy=None):
    """Launch a FRESH CloakBrowser, run full signup, harvest SSO, close.
    Browser = signup+token factory only.
    browser_proxy: None (default) = HOME IP. Set to a proxy URL to route the
    browser through it (--proxy-browser). CloakBrowser 0.3.32 accepts a full
    'http://user:pass@host:port' string (creds auto-extracted). Never logged."""
    lk = {"headless": not headful, "humanize": True}
    if browser_proxy:
        lk["proxy"] = browser_proxy
    browser = await launch_async(**lk)
    try:
        page = await browser.new_page()
        log(worker, f"    browser fresh (async, {'proxied' if browser_proxy else 'home IP'})")
        return await signup_flow(worker, page, first, last, email, pw, verify_timeout)
    finally:
        try:
            await browser.close()
        except Exception:
            pass


# ════════════════════════════════════════════════════════════════════════
# PURE-HTTP steps (curl_cffi, sync) — wrapped via asyncio.to_thread.
# These run through the per-account SEQUENTIAL proxy (browser stays home IP).
# ════════════════════════════════════════════════════════════════════════

def _oauth_sync(sso_flat, proxy_url=None):
    """exp1b-proven OAuth device flow. Returns token dict. Raises on failure.
    All network errors scrubbed so proxy creds never leak."""
    sso = sso_flat["sso"]
    cf = sso_flat.get("cf_clearance", "")
    s = cr.Session(impersonate="chrome120")
    s.headers.update({"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"})
    for dom in (".x.ai", ".grok.com"):
        s.cookies.set("sso", sso, domain=dom)
        s.cookies.set("sso-rw", sso, domain=dom)
    if cf:
        s.cookies.set("cf_clearance", cf, domain=".x.ai")
    if proxy_url:
        s.proxies = {"http": proxy_url, "https": proxy_url}
    try:
        r = s.get("https://accounts.x.ai/", timeout=30, allow_redirects=True)
        if r.status_code == 401 or "sign-in" in str(r.url):
            raise RuntimeError("SSO rejected at validate")
        r = s.post("https://auth.x.ai/oauth2/device/code",
                   data={"client_id": CID, "scope": SCOPE}, timeout=30)
        d = r.json()
        uc = d["user_code"]
        vuri = d.get("verification_uri_complete") or (d.get("verification_uri") + "?user_code=" + uc)
        s.get(vuri, timeout=30, allow_redirects=True)
        s.post("https://auth.x.ai/oauth2/device/verify", data={"user_code": uc},
               timeout=30, allow_redirects=True)
        s.post("https://auth.x.ai/oauth2/device/approve",
               data={"user_code": uc, "action": "allow", "principal_type": "User", "principal_id": ""},
               timeout=30, allow_redirects=True)
        deadline = time.time() + 70
        while time.time() < deadline:
            time.sleep(max(int(d.get("interval", 5)), 2))
            r = s.post("https://auth.x.ai/oauth2/token", data={
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": CID, "device_code": d["device_code"]}, timeout=30)
            try:
                j = r.json()
            except Exception:
                j = {}
            if r.status_code == 200 and j.get("access_token"):
                return j
            if j.get("error") in ("authorization_pending", "slow_down"):
                continue
            raise RuntimeError(f"token poll err {r.status_code}: {j.get('error')}")
        raise RuntimeError("OAuth token poll timeout")
    except RuntimeError:
        raise
    except Exception as e:
        raise RuntimeError(scrub(e))

async def oauth_flow(sso_flat, proxy_url=None):
    return await asyncio.to_thread(_oauth_sync, sso_flat, proxy_url)

async def provision_flow(sso_flat, proxy_url=None):
    # provision(sso_flat, verbose, proxy_url) -> (results_dict, all_ok)
    return await asyncio.to_thread(provision, sso_flat, False, proxy_url)

async def cpa_export_flow(email, sso_flat, oauth_tok, outdir):
    # export_account(email, sso_flat=..., oauth_tokens=..., outdir=...) local, no network
    return await asyncio.to_thread(
        export_account, email, sso_flat, oauth_tok, outdir)


# ════════════════════════════════════════════════════════════════════════
# PER-ACCOUNT CYCLE — orchestrate: browser signup -> SSO save -> OAuth ->
# provision -> CPA export -> persist. Mirrors cf_farm do_one + batch_farmer farm_one.
# ════════════════════════════════════════════════════════════════════════

# Fields never written to the ledger/keys (raw secrets stay in chmod-600 files only)
_SECRET_KEYS = ("password", "sso", "sso-rw", "cf_clearance", "access_token",
                "refresh_token", "id_token")

def persist(out_file, res):
    """Append audit to grok_runs.jsonl (secrets stripped) + keys line on complete."""
    audit = {k: v for k, v in res.items() if k not in _SECRET_KEYS}
    with open(RUNS_FILE, "a") as f:
        f.write(json.dumps(audit, default=str) + "\n")
    if res.get("status") == "complete":
        cpa = res.get("cpa_export") or {}
        line = "|".join([
            res["email"], res["password"],
            str(res.get("sso_len", 0)), str(res.get("access_token_len", 0)),
            str(cpa.get("oauth_file", "")), str(cpa.get("sso_file", "")),
        ])
        with open(out_file, "a") as f:
            f.write(line + "\n")

def _save_json600(path, obj):
    path.write_text(json.dumps(obj))
    os.chmod(path, 0o600)

async def do_one(worker, domain, env, proxy_url, args, proxy_list=None):
    first, last, email, pw = make_creds(domain)
    tag = (first + last).lower()
    ts = time.strftime("%Y%m%d_%H%M%S")
    log(worker, f"=== {email} ({first} {last}) ===")
    res = {"email": email, "password": pw, "domain": domain,
           "first_name": first, "last_name": last,
           "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "status": "started",
           "proxied": bool(proxy_url), "browser_proxied": bool(args.proxy_browser and proxy_url)}

    # browser egress: --proxy-browser -> route signup browser through the SAME
    # per-account proxy as the API steps; default (flag off) -> HOME IP.
    browser_proxy = proxy_url if args.proxy_browser else None

    # 1. browser signup (fresh process) with retries
    sso_flat = None
    for attempt in range(args.browser_retries + 1):
        try:
            sso_flat = await browser_signup_sso(
                worker, first, last, email, pw,
                headful=args.headful, verify_timeout=args.verify_timeout,
                browser_proxy=browser_proxy)
            break
        except Exception as e:
            log(worker, f"[retry] signup attempt {attempt+1}: {scrub(e)}")
            if attempt < args.browser_retries:
                await asyncio.sleep(5 + attempt * 5)
    if not sso_flat:
        res["status"] = "signup_failed"
        log(worker, "[FAIL] signup")
        return res
    res["status"] = "signup_ok"
    res["sso_len"] = len(sso_flat.get("sso", ""))
    res["cf_len"] = len(sso_flat.get("cf_clearance", ""))
    sso_path = RUN_DIR / f"sso_{tag}_{ts}.json"
    _save_json600(sso_path, sso_flat)
    res["sso_file"] = sso_path.name
    log(worker, f"    SSO saved ({res['sso_len']} ch) -> {sso_path.name}")

    # helper: per-step rotate-proxy retry. cf_clearance is NOT IP-bound, so rotating
    # egress IP mid-account is safe for provision/OAuth — we just need a clean
    # residential egress. Rotate on CFBlockError / 'CF-BLOCK' marker.
    async def with_proxy_retry(step_name, fn):
        nonlocal proxy_url
        max_rot = args.proxy_rotate_retries
        for rot in range(max_rot + 1):
            try:
                return await fn(proxy_url)
            except Exception as e:
                msg = str(e)
                is_cf = isinstance(e, CFBlockError) or ("CF-BLOCK" in msg) or _cf_in_msg(msg)
                if is_cf and rot < max_rot and proxy_list:
                    proxy_url = await next_proxy(proxy_list)
                    res["proxy_rotations"] = res.get("proxy_rotations", 0) + 1
                    log(worker, f"    [rotate] {step_name} CF-blocked; retry on next proxy "
                                f"(rot {rot+1}/{max_rot}, value hidden)")
                    continue
                raise

    # 2. OAuth (proxied, rotate on CF-block) — failure does NOT kill account
    oauth_tok = None
    try:
        async def _oauth(px):
            return await oauth_flow(sso_flat, px)
        oauth_tok = await with_proxy_retry("oauth", _oauth)
        tok_path = RUN_DIR / f"oauth_{tag}_{ts}.json"
        _save_json600(tok_path, oauth_tok)
        res["oauth_file"] = tok_path.name
        res["access_token_len"] = len(oauth_tok.get("access_token", ""))
        res["refresh_token_len"] = len(oauth_tok.get("refresh_token", ""))
        res["status"] = "oauth_ok"
        log(worker, f"    OAuth ok (access {res['access_token_len']} ch) -> {tok_path.name}")
    except Exception as oe:
        res["oauth_error"] = scrub(oe)
        res["status"] = "signup_ok_oauth_fail"
        log(worker, f"    OAuth FAIL: {scrub(oe)} (signup+SSO still good)")

    # 3. provision TOS+birth+NSFW (proxied, rotate on CF-block)
    prov_ok = False
    try:
        async def _prov(px):
            r, ok = await provision_flow(sso_flat, px)
            # provision returns CF-BLOCK as a result msg (not an exception) — surface
            # it as CFBlockError so with_proxy_retry can rotate.
            if not ok:
                for step, v in (r.items() if isinstance(r, dict) else []):
                    m = (v.get("msg", "") if isinstance(v, dict) else "")
                    if "CF-BLOCK" in m:
                        raise CFBlockError(f"{step}: {m}")
            return r, ok
        prov, prov_ok = await with_proxy_retry("provision", _prov)
        res["provision"] = prov
        res["provision_ok"] = prov_ok
        summary = ",".join(f"{k}:{('Y' if v['ok'] else 'N')}" for k, v in prov.items())
        log(worker, f"    provision [{summary}]")
        if not prov_ok:
            res["status"] += "_prov_incomplete"
    except Exception as pe:
        res["provision_error"] = scrub(pe)
        log(worker, f"    provision FAIL: {scrub(pe)}")

    # 4. CPA export (local, no network)
    try:
        exp = await cpa_export_flow(email, sso_flat, oauth_tok, CPA_DIR)
        res["cpa_export"] = exp
        log(worker, f"    cpa export: {len(exp)} file(s) -> run/cpa_export/")
    except Exception as ee:
        res["cpa_export_error"] = scrub(ee)
        log(worker, f"    cpa export FAIL: {scrub(ee)}")

    if oauth_tok and prov_ok and res.get("cpa_export"):
        res["status"] = "complete"

    # persist per-account json (secrets in) + ledger (secrets out via persist)
    (RUN_DIR / f"acct_{tag}_{ts}.json").write_text(json.dumps(
        {k: v for k, v in res.items() if k not in ("password",)}, indent=2, default=str))
    return res


# ════════════════════════════════════════════════════════════════════════
# WORKER + sequential proxy rotation + throttle/backoff (verbatim cf_farm pattern)
# ════════════════════════════════════════════════════════════════════════
_proxy_counter = 0
_proxy_lock = asyncio.Lock()

async def next_proxy(proxy_list):
    """Sequential consumption. No reuse until entire pool exhausted."""
    global _proxy_counter
    if not proxy_list:
        return None
    async with _proxy_lock:
        idx = _proxy_counter % len(proxy_list)
        p = proxy_list[idx]
        _proxy_counter += 1
        return p

async def worker_run(wid, jobs, env, proxy_list, args, stats):
    wname = f"w{wid}"
    consecutive_fail = 0
    for i, domain in enumerate(jobs):
        proxy_url = await next_proxy(proxy_list)
        if proxy_url:
            log(wname, f"[proxy] API via proxy #{(_proxy_counter - 1) % len(proxy_list)} (value hidden)")
        try:
            r = await do_one(wname, domain, env, proxy_url, args, proxy_list=proxy_list)
        except Exception as e:
            r = {"email": "?", "domain": domain, "status": "exception", "error": scrub(e)}
            log(wname, f"[EXC] {scrub(e)}")
        r["worker"] = wname
        persist(args.out, r)
        stats.append(r)

        if r["status"] == "complete":
            consecutive_fail = 0
        else:
            consecutive_fail += 1

        if r["status"] == "rate_limited" or consecutive_fail >= 3:
            log(wname, f"[backoff] cooling {args.backoff} min (consec_fail={consecutive_fail})")
            await asyncio.sleep(args.backoff * 60)
            consecutive_fail = 0

        if i < len(jobs) - 1:
            wait = max(5, args.throttle + random.uniform(-args.throttle_jitter, args.throttle_jitter))
            await asyncio.sleep(wait)

# ── main ──
def build_jobs(domains, jumlah, per_domain):
    if jumlah:
        return [domains[i % len(domains)] for i in range(jumlah)]
    out = []
    for d in domains:
        out += [d] * per_domain
    return out

async def main():
    ap = argparse.ArgumentParser(
        description="Grok (xAI) account farm — PRODUCTION (asyncio + concurrent + proxy). "
                    "Fresh CloakBrowser per account (HOME IP) runs the full signup UI + "
                    "harvests SSO; OAuth + provisioning run pure-HTTP via a per-account "
                    "sequential proxy; CPA export is local.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("--domains", default=None,
                    help="comma-separated catch-all domains (overrides domains.txt)")
    ap.add_argument("--jumlah", type=int, default=None,
                    help="TOTAL accounts, round-robin across domains (overrides --per-domain)")
    ap.add_argument("--per-domain", type=int, default=1,
                    help="accounts per domain when --jumlah is not set")
    ap.add_argument("--workers", type=int, default=1,
                    help="parallel workers; each launches its OWN fresh browser per account (home IP)")
    ap.add_argument("--proxy", default=None,
                    help="proxy file (one per line); sequential per account for OAuth/provision "
                         "(no reuse until pool exhausted). Browser is NEVER proxied unless "
                         "--proxy-browser is set. Formats: host:port@user:pass / "
                         "user:pass@host:port / proto://... RESIDENTIAL recommended for grok.com.")
    ap.add_argument("--proxy-browser", action="store_true",
                    help="also route the signup BROWSER through the per-account proxy "
                         "(default: disabled = browser uses HOME IP). cf_clearance is NOT "
                         "IP-bound, so a residential browser egress is safe.")
    ap.add_argument("--proxy-rotate-retries", type=int, default=3,
                    help="per-step rotate-to-next-proxy retries when an HTTP step "
                         "(OAuth/provision) hits a Cloudflare egress block")
    ap.add_argument("--verify-timeout", type=int, default=150,
                    help="seconds to wait for the xAI verification code via Gmail IMAP")
    ap.add_argument("--throttle", type=int, default=50,
                    help="base seconds between accounts in a worker")
    ap.add_argument("--throttle-jitter", type=int, default=20,
                    help="+/- random jitter (seconds) applied to --throttle")
    ap.add_argument("--backoff", type=int, default=30,
                    help="cooldown MINUTES on rate-limit or 3 consecutive failures")
    ap.add_argument("--browser-retries", type=int, default=2,
                    help="retries for the browser signup step")
    ap.add_argument("--headful", action="store_true",
                    help="show the browser window (debug; default headless)")
    ap.add_argument("--out", default=str(DATA_DIR / "grok_keys.txt"),
                    help="keys output file (email|password|sso_len|access_len|cpa_oauth|cpa_sso)")
    args = ap.parse_args()

    env = load_env()
    if not env.get("GMAIL_USER") or not env.get("GMAIL_APP_PASSWORD"):
        print("ERROR: GMAIL_USER / GMAIL_APP_PASSWORD missing in ~/.hermes/.env")
        sys.exit(1)

    domains = args.domains.split(",") if args.domains else load_domains()
    if not domains:
        print("ERROR: no domains (domains.txt empty or --domains unset)")
        sys.exit(1)

    proxy_list = load_proxies(args.proxy) if args.proxy else []
    jobs = build_jobs(domains, args.jumlah, args.per_domain)

    print(f"Domains: {domains}")
    print(f"Total accounts: {len(jobs)} | workers: {args.workers} | proxy pool: {len(proxy_list)}")
    print(f"Browser: {'proxied (--proxy-browser)' if args.proxy_browser else 'HOME IP'} "
          f"(fresh per account, signup+SSO harvest) | "
          f"API: {'sequential proxy + rotate-on-CF-block (x' + str(args.proxy_rotate_retries) + ')' if proxy_list else 'home IP'}")
    print(f"Throttle: {args.throttle}+/-{args.throttle_jitter}s | backoff: {args.backoff}min")
    print(f"Output: {args.out}")
    print("=" * 60)

    buckets = [[] for _ in range(args.workers)]
    for i, j in enumerate(jobs):
        buckets[i % args.workers].append(j)

    stats = []
    t0 = time.time()
    await asyncio.gather(*[
        worker_run(w, buckets[w], env, proxy_list, args, stats)
        for w in range(args.workers) if buckets[w]
    ])

    elapsed = time.time() - t0
    ok = [r for r in stats if r.get("status") == "complete"]
    print("=" * 60)
    print(f"DONE in {elapsed:.0f}s | total={len(stats)} complete={len(ok)}")
    print("status breakdown:", dict(Counter(r.get("status") for r in stats)))
    for r in ok:
        cpa = r.get("cpa_export") or {}
        print(f"  {r['email']} | sso={r.get('sso_len')} | access={r.get('access_token_len')} | "
              f"cpa={bool(cpa.get('oauth_file'))}/{bool(cpa.get('sso_file'))}")

if __name__ == "__main__":
    asyncio.run(main())
