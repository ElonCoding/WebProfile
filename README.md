# WebProfile

WebProfile is an authorized, passive website profiling tool. Given a hostname you are permitted to check, it records HTTP status and non-cookie headers, inspects five core security headers, detects technology hints from `signatures.json`, summarizes Wayback Machine archive history, and writes sanitized JSON and Markdown reports.

## Authorized-Use & Security Rules

Follow `docs/SECURITY_RULES.md` on every run:

1. Check only sites you own or have written permission for.
2. **No scope record, zero network calls**: DNS resolution and HTTP/Wayback requests never run unless the host exists in `scope.json`.
3. A scope record is a claim, not proof of ownership — retain written permission separately.
4. Every redirect target is re-validated for `http`/`https` syntax, scope membership, and public IP safety (max 3 redirects).
5. Private, loopback, link-local, CGNAT, multicast, reserved, IP literals, and userinfo URLs (`user:pass@host`) are blocked.
6. Passive inspection only: no logins, form submissions, crawling, port scanning, or exploitation.
7. Obey `robots.txt` (`404`/`410` allows; `200` parsed via `urllib.robotparser`; `5xx`/timeout skips page fetch) and enforce `>= 1.0s` delay per host with a polite `User-Agent`.
8. Never execute fetched scripts; never store raw HTML bodies or `Set-Cookie`/`Set-Cookie2` values; escape site-derived text in Markdown and HTML outputs.
9. Never commit `scope.json`, `reports/`, or secrets.
10. Share reports only with the site owner.

### Known Gap: DNS Rebinding

As documented in `docs/SECURITY_RULES.md`, DNS resolution (`safety.py`) and the HTTP connection (`httpx`) are separate steps, so a malicious DNS server with a short TTL could rebind a hostname between check time and connect time. Before deploying WebProfile as a public multi-user web service, connect directly to the validated IP address with a pinned TLS SNI / `Host` header.

## Setup (`.venv`)

Create and activate a virtual environment in `d:\WebProfile`, then install `requirements.txt` (`httpx`, `pytest`, `respx`):

```powershell
python -m venv d:\WebProfile\.venv
d:\WebProfile\.venv\Scripts\python.exe -m pip install -r d:\WebProfile\requirements.txt
```

Or with `uv`:

```powershell
uv venv d:\WebProfile\.venv
uv pip install --python d:\WebProfile\.venv\Scripts\python.exe -r d:\WebProfile\requirements.txt
```

## CLI Commands

Manage scope and run checks from `d:\WebProfile`:

```powershell
# Add an authorized host to scope.json
d:\WebProfile\.venv\Scripts\python.exe main.py scope add example.com --approved-by "Owner Name"

# List scoped hosts
d:\WebProfile\.venv\Scripts\python.exe main.py scope list

# Remove a host from scope
d:\WebProfile\.venv\Scripts\python.exe main.py scope remove example.com

# Run a passive check (writes JSON + Markdown to reports/)
d:\WebProfile\.venv\Scripts\python.exe main.py check example.com
```

Optional flags:
- `--scope-file <path>` (default: `scope.json`)
- `--reports-dir <dir>` (default: `reports`)
- `--signatures <path>` (default: `<repo>/signatures.json`)
- `--scheme https|http` (default: `https` for `check`)

## Simple Local Web Interface (`serve`)

Start the stdlib-only local web UI on `http://127.0.0.1:8000`:

```powershell
d:\WebProfile\.venv\Scripts\python.exe main.py serve --host 127.0.0.1 --port 8000
```

If port `8000` is in use, pass `--port <other_port>` (avoiding occupied ports such as `3000` or `8080`).

### Endpoints & Security Controls

- `GET /health` — returns `200` JSON (`{"status": "ok", "service": "webprofile", "version": "0.1"}`).
- `GET /` — local dashboard for managing scope, running checks, and viewing saved reports.
- `POST /scope/add` & `POST /scope/remove` — CSRF-protected scope updates.
- `POST /check` — runs the `main.run_check` pipeline and redirects to `/?report=<json_filename>`.
- `GET /reports/<filename>` — serves validated `.json` or `.md` files inside `reports/`.

All responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy`. All POST endpoints enforce a 64 KB body limit (`MAX_POST_BYTES = 65536`) and per-server CSRF token validation via `hmac.compare_digest`.

## Report Format

Each `check` run writes two files in `reports/` using Windows-safe UTC timestamps (`YYYYMMDDTHHMMSSZ`, with `_1`, `_2`, ... suffixes if needed to avoid collisions):

- `<host>_<YYYYMMDDTHHMMSSZ>.json`
- `<host>_<YYYYMMDDTHHMMSSZ>.md`

Every finding includes all 8 keys:
`type`, `value`, `host`, `source`, `confidence`, `risk`, `fix`, `seen_at` (UTC ISO-8601 `YYYY-MM-DDTHH:MM:SSZ`).
Raw page bodies and `Set-Cookie`/`Set-Cookie2` headers are stripped/redacted by `fetch.py`, `headers.py`, `tech.py`, and `report.py`.

## Running Tests

Run the offline test suite (mocked DNS and `respx` HTTP mocks, no live internet calls):

```powershell
d:\WebProfile\.venv\Scripts\python.exe -m pytest -v
```
