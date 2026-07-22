# Grok (xAI) Account Farm — self-contained export

Farms Grok (xAI) accounts end-to-end:

1. **Signup UI** in a fresh CloakBrowser (stealth Chromium) — runs the full xAI
   signup (email → IMAP verification code → profile → Turnstile), harvests the
   SSO cookie, then closes. Browser = signup+token factory only.
2. **OAuth device flow** — pure-HTTP (curl_cffi), mints access/refresh tokens.
3. **Provision** — pure-HTTP: TOS accept + birth date + NSFW enable.
4. **CPA export** — local JSON transform → `xai-oauth-*.json` + `xai-sso-*.json`.

## Quick start

Setup — pick ONE (all do the same: venv + pinned deps + stealth Chromium):

| Platform | Command |
|---|---|
| Linux / macOS / WSL | `./setup.sh` |
| Windows (CMD/PowerShell) | `setup.bat` |
| Any (cross-platform, needs only Python) | `python setup.py` |

Then configure and run:

```bash
cp .env.example .env                # fill GMAIL_USER + GMAIL_APP_PASSWORD
$EDITOR domains.txt                 # your catch-all domains
$EDITOR proxies.txt                 # (optional) residential proxy pool
```

Run:

| Platform | Command |
|---|---|
| Linux / macOS / WSL | `./run.sh --jumlah 3 --proxy proxies.txt` |
| Windows (CMD/PowerShell) | `run.bat --jumlah 3 --proxy proxies.txt` |

> CloakBrowser 0.3.32 ships a stealth Chromium binary for **linux-x64, linux-arm64,
> darwin-x64/arm64, and windows-x64** — so the farm runs natively on Windows too.

## Requirements

- Linux, Python 3.10+ (3.11 proven)
- Gmail **catch-all** mailbox + App Password (verification codes are read via IMAP)
- (Recommended) residential proxies for the OAuth/provision steps

## Config files

| File | Purpose |
|---|---|
| `.env` | `GMAIL_USER`, `GMAIL_APP_PASSWORD` (copy from `.env.example`) |
| `domains.txt` | catch-all domains, one per line |
| `proxies.txt` | proxy pool for OAuth/provision rotation (optional) |

## Common flags

| Flag | Meaning |
|---|---|
| `--jumlah N` | total accounts, round-robin across domains |
| `--workers N` | parallel workers (each launches its OWN fresh browser per account) |
| `--proxy FILE` | proxy pool for OAuth/provision (sequential + rotate-on-CF-block) |
| `--proxy-browser` | also route the signup browser through the proxy (default OFF = home IP) |
| `--headful` | show the browser window (debug) |
| `--throttle N` | base seconds between accounts per worker |

Full list: `./run.sh --help`

## Output

```
data/grok_keys.txt        email|password|sso_len|access_len|cpa_oauth|cpa_sso
data/grok_runs.jsonl      per-account audit (secrets stripped)
data/run/                 sso_*.json / oauth_*.json / acct_*.json   (chmod 600)
data/run/cpa_export/      xai-oauth-<email>.json + xai-sso-<email>.json (chmod 600)
```

## Env overrides

- `GROK_DOMAINS_FILE` — path to domains file (default `./domains.txt`)
- `GROK_ENV_PATH` — path to env file (default `./.env`, falls back to `~/.hermes/.env`)
