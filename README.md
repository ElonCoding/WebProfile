# WebProfile

WebProfile is an authorized, passive website profiling tool. Given a domain you own or have written permission to check, it records HTTP status and non-cookie headers, inspects five core security headers, detects technology hints from `signatures.json`, summarizes Wayback Machine archive history, and writes sanitized JSON and Markdown reports.

## Key Features

- **Scope-first safety gate**: Zero DNS lookups or HTTP calls unless the hostname is explicitly recorded in `scope.json`.
- **SSRF & IP protection**: Blocks private, loopback, link-local, CGNAT, multicast, reserved, IP literals, non-standard numeric/hex IPs, and userinfo URLs (`user:pass@host`). Re-validates every redirect target (max 3 redirects).
- **Polite passive fetching**: Obeys `robots.txt`, enforces `>= 1.0s` delay per host, caps response bodies at 2 MB, never executes scripts, and strips `Set-Cookie`/`Set-Cookie2`.
- **Header & tech analysis**: Evaluates 5 core security headers and matches response headers/body markers against `signatures.json`.
- **Wayback Machine summary**: Queries the Wayback CDX API for archive sample count and first/last dates (gracefully adds a note if unreachable).
- **Sanitized reports**: Writes collision-safe UTC-timestamped `.json` and `.md` reports with HTML/Markdown escaping and cookie redaction.
- **Simple local web UI**: Stdlib-only dashboard (`127.0.0.1:8000`) with CSRF protection, strict CSP, zero JavaScript, and one-click host checks.

## Tech Stack

- **Language**: Python 3.12+ (tested on Python 3.12.14 in `.venv`)
- **HTTP Client**: `httpx>=0.27.0`
- **Web UI**: Python stdlib (`http.server.ThreadingHTTPServer`, HTML + inline CSS, strict CSP)
- **Testing**: `pytest>=8.0.0`, `respx>=0.21.0` (100% offline with mocked DNS & HTTP)

## Prerequisites

- Python 3.12+ installed
- Windows PowerShell (or compatible shell)
- Written permission from the owner of any target domain you inspect

## Getting Started

### 1. Create `.venv` and Install Dependencies

```powershell
python -m venv d:\WebProfile\.venv
d:\WebProfile\.venv\Scripts\python.exe -m pip install -r d:\WebProfile\requirements.txt
```

Or with `uv`:

```powershell
uv venv d:\WebProfile\.venv
uv pip install --python d:\WebProfile\.venv\Scripts\python.exe -r d:\WebProfile\requirements.txt
```

### 2. Add an Authorized Host

Replace `example.com` and `"Owner Name"` with your real values (do not type `<` or `>` in PowerShell):

```powershell
d:\WebProfile\.venv\Scripts\python.exe main.py scope add example.com --approved-by "Owner Name"
```

### 3. Run a Passive Check

```powershell
d:\WebProfile\.venv\Scripts\python.exe main.py check example.com
```

### 4. Or Start the Local Web UI

```powershell
d:\WebProfile\.venv\Scripts\python.exe main.py serve --host 127.0.0.1 --port 8000
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) in your browser.

---

## Architecture

### Passive Check Pipeline

```mermaid
flowchart TD
    A["CLI / Web UI Request"] --> B{"Host in scope.json?"}
    B -- "No" --> X1["Raise ScopeError<br/>(0 DNS / 0 HTTP calls)"]
    B -- "Yes" --> C{"URL valid & DNS IP public?"}
    C -- "No" --> X2["Raise SafetyError<br/>(Blocked before connect)"]
    C -- "Yes" --> D["Fetch robots.txt<br/>(rate limit >= 1.0s)"]
    D -- "Disallowed / 5xx / timeout" --> N1["Skip page fetch<br/>Record note finding"]
    D -- "Allowed / 404 / 410" --> E["GET home page<br/>(max 3 redirects, 2 MB cap,<br/>strip Set-Cookie)"]
    E --> F["headers.py<br/>Status + 5 security headers"]
    E --> G["tech.py<br/>Match signatures.json"]
    N1 --> H["wayback.py<br/>CDX archive summary"]
    F --> H
    G --> H
    H --> I["report.py<br/>Sanitize & escape findings"]
    I --> J["reports/<host>_<UTC>.json<br/>reports/<host>_<UTC>.md"]
```

### Local Web UI Flow

```mermaid
sequenceDiagram
    participant U as Browser
    participant W as web.py (127.0.0.1:8000)
    participant S as scope.py (scope.json)
    participant M as main.run_check
    participant R as reports/

    U->>W: GET /
    W->>S: load_scope()
    W-->>U: 200 HTML (CSRF token + CSP headers)

    U->>W: POST /scope/add (host, approved_by, csrf_token)
    W->>W: Verify CSRF + 64 KB body limit
    W->>S: add_scope()
    W-->>U: 303 Redirect /?msg=...&host=...

    U->>W: POST /check (host, scheme, csrf_token)
    W->>M: run_check(host, scheme)
    M->>S: require_scope(host)
    M->>R: write_reports(.json, .md)
    W-->>U: 303 Redirect /?report=<file>.json

    U->>W: GET /?report=<file>.json
    W->>R: Read validated report file
    W-->>U: 200 HTML (Stats + escaped findings)
```

### Directory Structure

```text
WebProfile/
├── main.py              # CLI entrypoint (scope, check, serve) & pipeline orchestration
├── web.py               # Stdlib-only local web dashboard (CSRF, CSP, responsive UI)
├── scope.py             # scope.json CRUD, host normalization, atomic writes
├── safety.py            # URL validation, IP literal blocking, public IP DNS check
├── fetch.py             # robots.txt check, rate limiter, redirects, 2 MB cap, cookie strip
├── headers.py           # HTTP status & 5 core security headers analyzer
├── tech.py              # Technology detection using signatures.json
├── wayback.py           # Wayback Machine CDX summary & graceful error notes
├── report.py            # Finding sanitization, Markdown escaping, JSON/MD writer
├── signatures.json      # Technology fingerprint rules
├── requirements.txt     # httpx, pytest, respx
├── docs/                # PRD, SRS, TRD, SYSTEM_DESIGN, SECURITY_RULES, TEST_PLAN, WORKFLOW
├── reports/             # Generated reports (gitignored)
└── tests/               # Offline pytest suite (150 tests)
```

---

## CLI Reference

Run from `d:\WebProfile` using `.venv` Python:

| Command | Description |
| --- | --- |
| `main.py scope add example.com --approved-by "Owner Name"` | Add or update a scoped host |
| `main.py scope list` | List all authorized hosts |
| `main.py scope remove example.com` | Remove a host from `scope.json` |
| `main.py check example.com` | Run passive check and write JSON + MD reports |
| `main.py serve --host 127.0.0.1 --port 8000` | Start local web UI |

Optional flags:

- `--scope-file <path>` (default: `scope.json`)
- `--reports-dir <dir>` (default: `reports`)
- `--signatures <path>` (default: `signatures.json`)
- `--scheme https|http` (default: `https`, for `check`)

## Local Web UI Endpoints

| Method & Path | Purpose |
| --- | --- |
| `GET /health` | Returns `200` JSON `{"status": "ok", "service": "webprofile", "version": "0.1"}` |
| `GET /` | Minimal dashboard to run checks, manage hosts, and view saved reports |
| `POST /scope/add` | CSRF-protected host add/update |
| `POST /scope/remove` | CSRF-protected host removal |
| `POST /check` | Runs `main.run_check` and redirects to `/?report=<json_filename>` |
| `GET /reports/<filename>` | Serves validated `.json` or `.md` report files from `reports/` |

All responses include:
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'`

All `POST` routes enforce a 64 KB body limit (`MAX_POST_BYTES = 65536`) and constant-time CSRF validation (`hmac.compare_digest`).

---

## Authorized-Use & Security Rules

Follow `docs/SECURITY_RULES.md` on every run:

1. Check only sites you own or have written permission for.
2. **No scope record, zero network calls**: DNS resolution and HTTP/Wayback requests never run unless the host exists in `scope.json`.
3. Retain written permission separately; `scope.json` is an operator claim, not proof of ownership.
4. Every redirect target is re-validated for `http`/`https` syntax, scope membership, and public IP safety (max 3 redirects).
5. Private, loopback, link-local, CGNAT, multicast, reserved, IP literals, and userinfo URLs (`user:pass@host`) are blocked.
6. Passive inspection only: no logins, form submissions, crawling, port scanning, or exploitation.
7. Obey `robots.txt` (`404`/`410` allows; `200` parsed with `urllib.robotparser`; `5xx`/timeout skips page fetch) with `>= 1.0s` delay per host.
8. Never execute fetched scripts; never store raw HTML bodies or `Set-Cookie`/`Set-Cookie2` values; escape site-derived text in Markdown and HTML.
9. Never commit `scope.json`, `reports/`, or secrets.
10. Share reports only with the site owner.

### Known Gap: DNS Rebinding

DNS resolution (`safety.py`) and the HTTP connection (`httpx`) are separate steps. A malicious DNS server with a short TTL could rebind a hostname between check time and connect time. Before deploying as a multi-user service, connect directly to the validated IP with pinned TLS SNI and `Host` header.

---

## Report Format

Each `check` writes two UTC-timestamped files in `reports/` (`YYYYMMDDTHHMMSSZ`, with `_1`, `_2`, ... suffixes to avoid collisions):

- `<host>_<YYYYMMDDTHHMMSSZ>.json`
- `<host>_<YYYYMMDDTHHMMSSZ>.md`

Every finding includes 8 fields:

`type`, `value`, `host`, `source`, `confidence`, `risk`, `fix`, `seen_at` (`YYYY-MM-DDTHH:MM:SSZ`).

---

## Testing

Run the offline test suite (mocked DNS + `respx` HTTP mocks, no live internet calls):

```powershell
d:\WebProfile\.venv\Scripts\python.exe -m pytest -v
```

---

## Troubleshooting

### PowerShell: `The '<' operator is reserved for future use`

You pasted `<host>` or `<owner>` placeholders literally. Replace them with real values:

```powershell
d:\WebProfile\.venv\Scripts\python.exe main.py scope add example.com --approved-by "Owner Name"
d:\WebProfile\.venv\Scripts\python.exe main.py check example.com
```

### `Error: Host 'example.com' is not in scope.`

Add the host to `scope.json` first with `scope add`, or use the quick-add form on the Web UI error page.

### `ModuleNotFoundError: No module named '_distutils_hack'`

You ran global `python` instead of the project venv. Always run `d:\WebProfile\.venv\Scripts\python.exe`.

### Port `8000` already in use

Pass another port:

```powershell
d:\WebProfile\.venv\Scripts\python.exe main.py serve --host 127.0.0.1 --port 8001
```

## Additional Docs

- [`docs/PRD.md`](docs/PRD.md)
- [`docs/SRS.md`](docs/SRS.md)
- [`docs/TRD.md`](docs/TRD.md)
- [`docs/SYSTEM_DESIGN.md`](docs/SYSTEM_DESIGN.md)
- [`docs/SECURITY_RULES.md`](docs/SECURITY_RULES.md)
- [`docs/TEST_PLAN.md`](docs/TEST_PLAN.md)
- [`docs/WORKFLOW.md`](docs/WORKFLOW.md)
