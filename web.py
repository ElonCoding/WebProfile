"""Stdlib-only local web UI for WebProfile."""

from __future__ import annotations

import hmac
import html
import inspect
import json
import re
import secrets
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

import safety
import scope

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
DEFAULT_SIGNATURES_PATH = Path(__file__).resolve().parent / "signatures.json"
MAX_POST_BYTES = 65536
REPORT_FILENAME_RE = re.compile(r"^[a-zA-Z0-9._-]+\.(json|md)$")

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"
    ),
}


class WebProfileServer(ThreadingHTTPServer):
    """ThreadingHTTPServer holding per-instance config and CSRF state."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        *,
        scope_path: Path,
        reports_dir: Path,
        signatures_path: Path,
        check_runner: Callable[..., dict[str, Any]],
        csrf_token: str,
    ) -> None:
        self.scope_path = scope_path
        self.reports_dir = reports_dir
        self.signatures_path = signatures_path
        self.check_runner = check_runner
        self.csrf_token = csrf_token
        super().__init__(server_address, RequestHandlerClass)


def _escape(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _resolve_report_path(reports_dir: Path, filename: str) -> Path | None:
    if not filename or ".." in filename:
        return None
    if not REPORT_FILENAME_RE.fullmatch(filename):
        return None
    base_dir = Path(reports_dir).resolve()
    candidate = (base_dir / filename).resolve()
    if candidate.parent != base_dir or candidate == base_dir:
        return None
    return candidate


def _list_report_files(reports_dir: Path) -> list[str]:
    if not reports_dir.is_dir():
        return []
    names = [
        entry.name
        for entry in reports_dir.iterdir()
        if entry.is_file() and _resolve_report_path(reports_dir, entry.name) is not None
    ]
    names.sort(reverse=True)
    return names


def _extract_unscoped_host(detail: str, submitted_host: str) -> str | None:
    """Return a validated hostname when a ScopeError indicates a missing scope record."""
    match = re.fullmatch(
        r"(?:Host|Redirect host) '([^']+)' is not in scope\.",
        detail.strip(),
    )
    candidates = [match.group(1)] if match else []
    if "is not in scope" in detail:
        candidates.append(submitted_host)
    for candidate in candidates:
        try:
            return scope.normalize_host(candidate)
        except scope.ScopeError:
            continue
    return None


_BASE_CSS = """
:root{
  --bg:#f8fafc;
  --surface:#ffffff;
  --muted-bg:#f1f5f9;
  --text:#0f172a;
  --muted:#475569;
  --border:#e2e8f0;
  --border-strong:#cbd5e1;
  --primary:#1e3a5f;
  --primary-hover:#162d4a;
  --accent:#059669;
  --accent-bg:#ecfdf5;
  --accent-border:#a7f3d0;
  --danger:#b91c1c;
  --danger-bg:#fef2f2;
  --danger-border:#fecaca;
  --warn:#b45309;
  --warn-bg:#fffbeb;
  --warn-border:#fde68a;
  --info:#1d4ed8;
  --info-bg:#eff6ff;
  --info-border:#bfdbfe;
  --radius:10px;
  --radius-sm:6px;
}
*{box-sizing:border-box}
html{font-size:16px}
body{
  font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  line-height:1.5;
  color:var(--text);
  background:var(--bg);
  margin:0;
  padding:2rem 1rem 3rem;
}
.container{max-width:920px;margin:0 auto}
header{margin-bottom:1.5rem}
h1{font-size:1.5rem;font-weight:700;letter-spacing:-0.02em;margin:0 0 0.25rem}
h2{font-size:1.05rem;font-weight:600;margin:0 0 0.25rem}
h3{font-size:0.9rem;font-weight:600;margin:1rem 0 0.4rem;color:var(--muted)}
p{margin:0 0 0.75rem}
.subtitle{color:var(--muted);font-size:0.95rem;margin:0}
.card{
  background:var(--surface);
  border:1px solid var(--border);
  border-radius:var(--radius);
  padding:1.25rem;
  margin-bottom:1rem;
  box-shadow:0 1px 2px rgba(15,23,42,0.04);
}
.banner,.error{
  border-radius:var(--radius-sm);
  padding:0.75rem 1rem;
  margin-bottom:1rem;
  font-size:0.92rem;
}
.banner{background:var(--accent-bg);border:1px solid var(--accent-border);color:#065f46}
.error{background:var(--danger-bg);border:1px solid var(--danger-border);color:var(--danger)}
.hint{color:var(--muted);font-size:0.875rem;margin:0 0 0.9rem}
.form-row{
  display:flex;
  flex-wrap:wrap;
  gap:0.75rem;
  align-items:flex-end;
}
.field{display:flex;flex-direction:column;gap:0.3rem;flex:1 1 200px;min-width:0}
.field.compact{flex:0 0 120px}
label{font-size:0.85rem;font-weight:500;color:var(--text)}
input[type=text],select{
  width:100%;
  min-height:40px;
  padding:0.5rem 0.7rem;
  font-size:0.95rem;
  color:var(--text);
  background:var(--surface);
  border:1px solid var(--border-strong);
  border-radius:var(--radius-sm);
}
input[type=text]::placeholder{color:#64748b}
button,.btn{
  display:inline-flex;
  align-items:center;
  justify-content:center;
  min-height:40px;
  padding:0.45rem 0.95rem;
  font-size:0.9rem;
  font-weight:600;
  color:#ffffff;
  background:var(--primary);
  border:1px solid var(--primary);
  border-radius:var(--radius-sm);
  cursor:pointer;
  text-decoration:none;
  white-space:nowrap;
  transition:background-color 150ms ease,border-color 150ms ease;
}
button:hover,.btn:hover{background:var(--primary-hover);border-color:var(--primary-hover)}
button.secondary{
  background:var(--surface);
  color:var(--text);
  border-color:var(--border-strong);
}
button.secondary:hover{background:var(--muted-bg);border-color:var(--border-strong)}
button.danger-link{
  background:transparent;
  color:var(--danger);
  border-color:transparent;
  font-weight:500;
  padding:0.45rem 0.6rem;
}
button.danger-link:hover{background:var(--danger-bg);border-color:var(--danger-border)}
button.sm{min-height:34px;padding:0.3rem 0.7rem;font-size:0.84rem}
:focus-visible{outline:2px solid var(--primary);outline-offset:2px}
a{color:var(--primary);text-decoration:none}
a:hover{text-decoration:underline}
code{
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:0.86em;
  background:var(--muted-bg);
  padding:0.1rem 0.35rem;
  border-radius:4px;
}
.table-wrap{overflow-x:auto;margin-top:0.75rem}
table{width:100%;border-collapse:collapse;font-size:0.88rem}
th,td{
  border-bottom:1px solid var(--border);
  padding:0.6rem 0.65rem;
  text-align:left;
  vertical-align:top;
}
th{
  background:var(--muted-bg);
  color:var(--muted);
  font-weight:600;
  font-size:0.78rem;
  text-transform:uppercase;
  letter-spacing:0.03em;
}
tbody tr:last-child td{border-bottom:none}
.actions{display:flex;gap:0.4rem;align-items:center;flex-wrap:wrap}
form.inline{display:inline}
.divider{border:0;border-top:1px solid var(--border);margin:1.1rem 0}
.empty{color:var(--muted);font-size:0.9rem;margin:0.5rem 0 0}
.stats{
  display:grid;
  grid-template-columns:repeat(auto-fit,minmax(140px,1fr));
  gap:0.65rem;
  margin:0.75rem 0 1rem;
}
.stat{
  background:var(--bg);
  border:1px solid var(--border);
  border-radius:var(--radius-sm);
  padding:0.65rem 0.8rem;
}
.stat-label{font-size:0.75rem;color:var(--muted);text-transform:uppercase;letter-spacing:0.03em}
.stat-value{font-size:1.15rem;font-weight:700;margin-top:0.1rem}
.badge{
  display:inline-block;
  font-size:0.76rem;
  font-weight:600;
  padding:0.15rem 0.5rem;
  border-radius:999px;
  border:1px solid var(--border);
  background:var(--muted-bg);
  color:var(--muted);
  text-transform:capitalize;
}
.badge-high{background:var(--danger-bg);border-color:var(--danger-border);color:var(--danger)}
.badge-medium{background:var(--warn-bg);border-color:var(--warn-border);color:var(--warn)}
.badge-low{background:var(--info-bg);border-color:var(--info-border);color:var(--info)}
.badge-info{background:var(--accent-bg);border-color:var(--accent-border);color:#065f46}
.meta-row{
  display:flex;
  flex-wrap:wrap;
  gap:0.5rem 1rem;
  align-items:center;
  justify-content:space-between;
  font-size:0.86rem;
  color:var(--muted);
}
.report-list{list-style:none;padding:0;margin:0.5rem 0 0}
.report-list li{
  display:flex;
  flex-wrap:wrap;
  align-items:center;
  justify-content:space-between;
  gap:0.5rem;
  padding:0.5rem 0;
  border-bottom:1px solid var(--border);
  font-size:0.9rem;
}
.report-list li:last-child{border-bottom:none}
.notes{margin:0.4rem 0 0.9rem;padding-left:1.2rem;font-size:0.88rem;color:var(--muted)}
pre{
  white-space:pre-wrap;
  word-break:break-word;
  background:var(--bg);
  border:1px solid var(--border);
  padding:0.85rem;
  border-radius:var(--radius-sm);
  font-size:0.84rem;
  overflow-x:auto;
}
.help-box{
  margin:1rem 0;
  padding:0.9rem;
  border:1px solid var(--border);
  border-radius:var(--radius-sm);
  background:var(--surface);
}
@media (max-width:600px){
  body{padding:1rem 0.75rem 2rem}
  .card{padding:1rem}
  .field.compact{flex:1 1 120px}
}
@media (prefers-reduced-motion:reduce){
  *{transition:none!important}
}
"""


def _risk_badge(risk: Any) -> str:
    raw = str(risk or "none").strip().lower()
    cls = raw if raw in {"high", "medium", "low", "info"} else "none"
    return f"<span class=\"badge badge-{cls}\">{_escape(raw or 'none')}</span>"


def _render_error_page(
    status_code: int,
    title: str,
    detail: str,
    *,
    suggested_host: str | None = None,
    csrf_token: str = "",
) -> str:
    quick_add_html = ""
    if suggested_host and csrf_token:
        escaped_host = _escape(suggested_host)
        escaped_csrf = _escape(csrf_token)
        quick_add_html = (
            "<div class=\"help-box\">"
            "<p><strong>Next step:</strong> Add this host to scope before running a check.</p>"
            "<form method=\"post\" action=\"/scope/add\" class=\"form-row\">"
            f"<input type=\"hidden\" name=\"csrf_token\" value=\"{escaped_csrf}\">"
            f"<input type=\"hidden\" name=\"host\" value=\"{escaped_host}\">"
            "<div class=\"field\">"
            "<label for=\"err-approved-by\">Approved by</label>"
            "<input id=\"err-approved-by\" type=\"text\" name=\"approved_by\" placeholder=\"Owner Name\" required>"
            "</div>"
            f"<button type=\"submit\">Add {escaped_host}</button>"
            "</form>"
            "</div>"
        )

    return (
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>{status_code} {_escape(title)}</title>"
        f"<style>{_BASE_CSS}</style></head><body>"
        "<main class=\"container\">"
        "<div class=\"card\">"
        f"<h1>{_escape(str(status_code))} &mdash; {_escape(title)}</h1>"
        f"<p class=\"error\" role=\"alert\">{_escape(detail)}</p>"
        f"{quick_add_html}"
        "<p><a href=\"/\">&larr; Back to WebProfile</a></p>"
        "</div></main></body></html>"
    )


def _render_report_section(report_path: Path, filename: str) -> str:
    if filename.endswith(".md"):
        content = report_path.read_text(encoding="utf-8", errors="replace")
        return (
            "<section class=\"card\">"
            f"<h2>Report: {_escape(filename)}</h2>"
            f"<p class=\"hint\"><a href=\"/reports/{_escape(filename)}\">Download Markdown</a></p>"
            f"<pre>{_escape(content)}</pre>"
            "</section>"
        )

    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return (
            "<section class=\"card\">"
            f"<h2>Report: {_escape(filename)}</h2>"
            "<p class=\"error\" role=\"alert\">Could not parse JSON report.</p>"
            "</section>"
        )

    summary = data.get("summary", {})
    risk_counts = summary.get("risk_counts", {})
    wayback = summary.get("wayback", {})
    notes = data.get("notes", [])
    findings = data.get("findings", [])

    high_count = int(risk_counts.get("high", 0) or 0)
    medium_count = int(risk_counts.get("medium", 0) or 0)
    low_count = int(risk_counts.get("low", 0) or 0)
    info_count = int(risk_counts.get("info", 0) or 0)

    notes_html = ""
    if notes:
        items = "".join(f"<li>{_escape(note)}</li>" for note in notes)
        notes_html = f"<h3>Notes</h3><ul class=\"notes\">{items}</ul>"

    rows_html = []
    for item in findings:
        fix_val = item.get("fix", "") or "-"
        rows_html.append(
            "<tr>"
            f"<td>{_escape(item.get('type', ''))}</td>"
            f"<td>{_escape(item.get('value', ''))}</td>"
            f"<td>{_risk_badge(item.get('risk', 'none'))}</td>"
            f"<td>{_escape(fix_val)}</td>"
            f"<td>{_escape(item.get('source', ''))}</td>"
            "</tr>"
        )

    findings_table = (
        "<p class=\"empty\">No findings recorded.</p>"
        if not rows_html
        else (
            "<div class=\"table-wrap\"><table><thead><tr>"
            "<th>Type</th><th>Value</th><th>Risk</th><th>Fix</th><th>Source</th>"
            "</tr></thead><tbody>"
            + "".join(rows_html)
            + "</tbody></table></div>"
        )
    )

    wb_error = (
        f" &middot; Error: {_escape(wayback.get('error'))}" if wayback.get("error") else ""
    )
    md_filename = f"{filename[:-5]}.md" if filename.endswith(".json") else ""
    md_link = ""
    if md_filename and (report_path.parent / md_filename).is_file():
        md_link = f" &middot; <a href=\"/reports/{_escape(md_filename)}\">Markdown</a>"

    return (
        "<section class=\"card\" id=\"report\">"
        "<div class=\"meta-row\">"
        f"<h2>Result: {_escape(data.get('host', ''))}</h2>"
        f"<span><a href=\"/reports/{_escape(filename)}\">Raw JSON</a>{md_link}</span>"
        "</div>"
        f"<p class=\"hint\">Checked {_escape(data.get('checked_at', ''))} &middot; "
        f"Wayback: {_escape(wayback.get('first_date') or 'none')} to "
        f"{_escape(wayback.get('last_date') or 'none')}{wb_error}</p>"
        "<div class=\"stats\">"
        f"<div class=\"stat\"><div class=\"stat-label\">Findings</div><div class=\"stat-value\">{_escape(summary.get('total_findings', 0))}</div></div>"
        f"<div class=\"stat\"><div class=\"stat-label\">High / Med</div><div class=\"stat-value\">{high_count} / {medium_count}</div></div>"
        f"<div class=\"stat\"><div class=\"stat-label\">Low / Info</div><div class=\"stat-value\">{low_count} / {info_count}</div></div>"
        f"<div class=\"stat\"><div class=\"stat-label\">Wayback</div><div class=\"stat-value\">{_escape(wayback.get('sample_count', 0))}</div></div>"
        "</div>"
        f"{notes_html}"
        f"{findings_table}"
        "</section>"
    )


def _render_dashboard(
    *,
    scope_records: list[dict[str, str]],
    scope_error: str | None,
    report_files: list[str],
    selected_report_html: str,
    banner_msg: str,
    prefill_host: str,
    csrf_token: str,
) -> str:
    escaped_csrf = _escape(csrf_token)
    escaped_prefill = _escape(prefill_host)
    banner_html = (
        f"<div class=\"banner\" role=\"status\">{_escape(banner_msg)}</div>"
        if banner_msg
        else ""
    )
    scope_err_html = (
        f"<div class=\"error\" role=\"alert\">{_escape(scope_error)}</div>"
        if scope_error
        else ""
    )

    if scope_records:
        scope_rows = []
        for rec in scope_records:
            host_val = _escape(rec.get("host", ""))
            scope_rows.append(
                "<tr>"
                f"<td><strong>{host_val}</strong></td>"
                f"<td>{_escape(rec.get('approved_by', ''))}</td>"
                "<td><div class=\"actions\">"
                "<form method=\"post\" action=\"/check\" class=\"inline\">"
                f"<input type=\"hidden\" name=\"csrf_token\" value=\"{escaped_csrf}\">"
                f"<input type=\"hidden\" name=\"host\" value=\"{host_val}\">"
                "<input type=\"hidden\" name=\"scheme\" value=\"https\">"
                "<button type=\"submit\" class=\"sm\">Check</button>"
                "</form>"
                "<form method=\"post\" action=\"/scope/remove\" class=\"inline\">"
                f"<input type=\"hidden\" name=\"csrf_token\" value=\"{escaped_csrf}\">"
                f"<input type=\"hidden\" name=\"host\" value=\"{host_val}\">"
                "<button type=\"submit\" class=\"sm danger-link\">Remove</button>"
                "</form>"
                "</div></td>"
                "</tr>"
            )
        scope_table = (
            "<div class=\"table-wrap\"><table><thead>"
            "<tr><th>Host</th><th>Approved By</th><th>Action</th></tr>"
            f"</thead><tbody>{''.join(scope_rows)}</tbody></table></div>"
        )
    else:
        scope_table = "<p class=\"empty\">No hosts added yet. Add a domain below to start.</p>"

    datalist_options = "".join(
        f"<option value=\"{_escape(rec.get('host', ''))}\"></option>"
        for rec in scope_records
    )

    check_card_html = (
        "<section class=\"card\">"
        "<h2>Run Check</h2>"
        "<p class=\"hint\">Pick an authorized host or type a plain hostname (no <code>https://</code> or path).</p>"
        "<form method=\"post\" action=\"/check\" class=\"form-row\">"
        f"<input type=\"hidden\" name=\"csrf_token\" value=\"{escaped_csrf}\">"
        "<div class=\"field\">"
        "<label for=\"check-host\">Host</label>"
        f"<input id=\"check-host\" type=\"text\" name=\"host\" list=\"scoped-hosts\" value=\"{escaped_prefill}\" placeholder=\"example.com\" required>"
        f"<datalist id=\"scoped-hosts\">{datalist_options}</datalist>"
        "</div>"
        "<div class=\"field compact\">"
        "<label for=\"check-scheme\">Scheme</label>"
        "<select id=\"check-scheme\" name=\"scheme\"><option value=\"https\">https</option><option value=\"http\">http</option></select>"
        "</div>"
        "<button type=\"submit\">Run Check</button>"
        "</form>"
        "</section>"
    )

    if report_files:
        report_items = "".join(
            "<li>"
            f"<a href=\"/?report={_escape(name)}\">{_escape(name)}</a>"
            f"<a href=\"/reports/{_escape(name)}\">raw</a>"
            "</li>"
            for name in report_files
        )
        reports_html = f"<ul class=\"report-list\">{report_items}</ul>"
    else:
        reports_html = "<p class=\"empty\">No reports saved yet.</p>"

    return (
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>WebProfile</title>"
        f"<style>{_BASE_CSS}</style></head><body>"
        "<main class=\"container\">"
        "<header>"
        "<h1>WebProfile</h1>"
        "<p class=\"subtitle\">Simple passive checks for websites you own or have permission to inspect.</p>"
        "</header>"
        f"{banner_html}"
        f"{scope_err_html}"
        f"{check_card_html}"
        f"{selected_report_html}"
        "<section class=\"card\">"
        "<h2>Authorized Hosts</h2>"
        f"{scope_table}"
        "<hr class=\"divider\">"
        "<h3>Add Host</h3>"
        "<form method=\"post\" action=\"/scope/add\" class=\"form-row\">"
        f"<input type=\"hidden\" name=\"csrf_token\" value=\"{escaped_csrf}\">"
        "<div class=\"field\">"
        "<label for=\"scope-host\">Hostname</label>"
        "<input id=\"scope-host\" type=\"text\" name=\"host\" placeholder=\"example.com\" required>"
        "</div>"
        "<div class=\"field\">"
        "<label for=\"scope-owner\">Approved by</label>"
        "<input id=\"scope-owner\" type=\"text\" name=\"approved_by\" placeholder=\"Owner Name\" required>"
        "</div>"
        "<button type=\"submit\" class=\"secondary\">Add Host</button>"
        "</form>"
        "</section>"
        "<section class=\"card\">"
        "<h2>Saved Reports</h2>"
        f"{reports_html}"
        "</section>"
        "</main>"
        "</body></html>"
    )


def _call_check_runner(
    check_runner: Callable[..., dict[str, Any]],
    *,
    host: str,
    scope_path: Path,
    reports_dir: Path,
    signatures_path: Path,
    scheme: str,
) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "scope_path": scope_path,
        "reports_dir": reports_dir,
        "signatures_path": signatures_path,
    }
    try:
        sig = inspect.signature(check_runner)
        has_var_kw = any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        )
        if has_var_kw or "scheme" in sig.parameters:
            kwargs["scheme"] = scheme
    except (TypeError, ValueError):
        pass
    return check_runner(host, **kwargs)


class WebProfileHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the local WebProfile dashboard."""

    server: WebProfileServer

    def _send_security_headers(self) -> None:
        for header_name, header_val in _SECURITY_HEADERS.items():
            self.send_header(header_name, header_val)

    def _send_html(self, status_code: int, body: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(encoded)

    def _send_json(self, status_code: int, payload: Any) -> None:
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(encoded)

    def _send_text(self, status_code: int, content_type: str, data: bytes) -> None:
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(data)

    def _send_redirect(self, location: str) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self._send_security_headers()
        self.end_headers()

    def _send_error_html(
        self,
        status_code: int,
        title: str,
        detail: str,
        *,
        suggested_host: str | None = None,
    ) -> None:
        self._send_html(
            status_code,
            _render_error_page(
                status_code,
                title,
                detail,
                suggested_host=suggested_host,
                csrf_token=self.server.csrf_token,
            ),
        )

    def _read_post_form(self) -> dict[str, list[str]] | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self._send_error_html(400, "Bad Request", "Missing Content-Length header.")
            return None
        raw_len_stripped = raw_len.strip()
        if not re.fullmatch(r"[0-9]+", raw_len_stripped):
            self._send_error_html(400, "Bad Request", "Invalid Content-Length header.")
            return None
        content_length = int(raw_len_stripped)
        if content_length > MAX_POST_BYTES:
            self._send_error_html(
                413, "Payload Too Large", "Request body exceeds 64 KB limit."
            )
            return None

        raw_body = self.rfile.read(content_length)
        if len(raw_body) > MAX_POST_BYTES:
            self._send_error_html(
                413, "Payload Too Large", "Request body exceeds 64 KB limit."
            )
            return None

        form = urllib.parse.parse_qs(
            raw_body.decode("utf-8", errors="replace"),
            keep_blank_values=True,
        )
        submitted_token = form.get("csrf_token", [""])[0]
        if not hmac.compare_digest(submitted_token, self.server.csrf_token):
            self._send_error_html(403, "Forbidden", "Invalid or missing CSRF token.")
            return None
        return form

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/health":
            self._send_json(
                200,
                {"status": "ok", "service": "webprofile", "version": "0.1"},
            )
            return

        if path.startswith("/reports/"):
            filename = path[len("/reports/") :]
            candidate = _resolve_report_path(self.server.reports_dir, filename)
            if candidate is None:
                self._send_error_html(400, "Bad Request", "Invalid report filename.")
                return
            if not candidate.is_file():
                self._send_error_html(404, "Not Found", "Report file not found.")
                return
            data = candidate.read_bytes()
            content_type = (
                "application/json; charset=utf-8"
                if candidate.suffix == ".json"
                else "text/plain; charset=utf-8"
            )
            self._send_text(200, content_type, data)
            return

        if path == "/":
            query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            banner_msg = query.get("msg", [""])[0]
            host_param = query.get("host", [""])[0]
            try:
                prefill_host = scope.normalize_host(host_param) if host_param else ""
            except scope.ScopeError:
                prefill_host = ""
            report_param = query.get("report", [""])[0]
            selected_report_html = ""

            if report_param:
                candidate = _resolve_report_path(self.server.reports_dir, report_param)
                if candidate is None:
                    self._send_error_html(
                        400, "Bad Request", "Invalid report query parameter."
                    )
                    return
                if candidate.is_file():
                    selected_report_html = _render_report_section(candidate, report_param)
                else:
                    selected_report_html = (
                        "<section class=\"card\"><p class=\"error\">"
                        f"Report {_escape(report_param)} was not found."
                        "</p></section>"
                    )

            scope_error: str | None = None
            try:
                scope_records = scope.load_scope(self.server.scope_path)
            except scope.ScopeError as exc:
                scope_records = []
                scope_error = str(exc)

            report_files = _list_report_files(self.server.reports_dir)
            body = _render_dashboard(
                scope_records=scope_records,
                scope_error=scope_error,
                report_files=report_files,
                selected_report_html=selected_report_html,
                banner_msg=banner_msg,
                prefill_host=prefill_host,
                csrf_token=self.server.csrf_token,
            )
            self._send_html(200, body)
            return

        self._send_error_html(404, "Not Found", "Endpoint not found.")

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path not in {"/scope/add", "/scope/remove", "/check"}:
            self._send_error_html(404, "Not Found", "Endpoint not found.")
            return

        form = self._read_post_form()
        if form is None:
            return

        if path == "/scope/add":
            host = form.get("host", [""])[0]
            approved_by = form.get("approved_by", [""])[0]
            try:
                rec = scope.add_scope(host, approved_by, path=self.server.scope_path)
            except scope.ScopeError as exc:
                self._send_error_html(400, "Invalid Scope Record", str(exc))
                return
            msg = urllib.parse.quote(f"Added {rec['host']} to scope.")
            host_q = urllib.parse.quote(rec["host"])
            self._send_redirect(f"/?msg={msg}&host={host_q}")
            return

        if path == "/scope/remove":
            host = form.get("host", [""])[0]
            try:
                removed = scope.remove_scope(host, path=self.server.scope_path)
            except scope.ScopeError as exc:
                self._send_error_html(400, "Invalid Host", str(exc))
                return
            text = (
                f"Removed {host.strip().lower()} from scope."
                if removed
                else f"Host {host.strip().lower()} was not in scope."
            )
            self._send_redirect(f"/?msg={urllib.parse.quote(text)}")
            return

        if path == "/check":
            host = form.get("host", [""])[0]
            scheme_raw = form.get("scheme", ["https"])[0].strip().lower()
            scheme = scheme_raw if scheme_raw in {"https", "http"} else "https"
            try:
                result = _call_check_runner(
                    self.server.check_runner,
                    host=host,
                    scope_path=self.server.scope_path,
                    reports_dir=self.server.reports_dir,
                    signatures_path=self.server.signatures_path,
                    scheme=scheme,
                )
            except scope.ScopeError as exc:
                detail = str(exc)
                suggested_host = _extract_unscoped_host(detail, host)
                self._send_error_html(
                    403,
                    "Scope Error",
                    detail,
                    suggested_host=suggested_host,
                )
                return
            except safety.SafetyError as exc:
                self._send_error_html(400, "Safety Error", str(exc))
                return
            except Exception:
                self._send_error_html(
                    500,
                    "Internal Server Error",
                    "An unexpected error occurred while running the check.",
                )
                return

            json_name = Path(result["json_path"]).name
            self._send_redirect(f"/?report={urllib.parse.quote(json_name)}")
            return


def create_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    scope_path: str | Path = "scope.json",
    reports_dir: str | Path = "reports",
    signatures_path: str | Path = DEFAULT_SIGNATURES_PATH,
    check_runner: Callable[..., dict[str, Any]] | None = None,
) -> ThreadingHTTPServer:
    """Create a configured WebProfile ThreadingHTTPServer (supports port=0)."""
    if check_runner is None:
        import main

        runner = main.run_check
    else:
        runner = check_runner

    return WebProfileServer(
        (host, port),
        WebProfileHandler,
        scope_path=Path(scope_path),
        reports_dir=Path(reports_dir),
        signatures_path=Path(signatures_path),
        check_runner=runner,
        csrf_token=secrets.token_urlsafe(32),
    )


def serve(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    scope_path: str | Path = "scope.json",
    reports_dir: str | Path = "reports",
    signatures_path: str | Path = DEFAULT_SIGNATURES_PATH,
    check_runner: Callable[..., dict[str, Any]] | None = None,
) -> int:
    """Start the local WebProfile HTTP server and handle port-bind errors cleanly."""
    try:
        server = create_server(
            host=host,
            port=port,
            scope_path=scope_path,
            reports_dir=reports_dir,
            signatures_path=signatures_path,
            check_runner=check_runner,
        )
    except OSError as exc:
        print(
            f"Error: Could not bind WebProfile UI to {host}:{port} ({exc}). "
            "If the port is already in use, retry with --port <other_port>.",
            file=sys.stderr,
        )
        return 1

    bound_host, bound_port = server.server_address[:2]
    print(f"WebProfile UI listening on http://{bound_host}:{bound_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
