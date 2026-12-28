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
            "<p><strong>Why this stopped:</strong> WebProfile requires an explicit scope record "
            "before making any DNS or HTTP request.</p>"
            "<form method=\"post\" action=\"/scope/add\">"
            f"<input type=\"hidden\" name=\"csrf_token\" value=\"{escaped_csrf}\">"
            f"<input type=\"hidden\" name=\"host\" value=\"{escaped_host}\">"
            "<label>Approved by "
            "<input type=\"text\" name=\"approved_by\" placeholder=\"Owner Name\" required>"
            "</label> "
            f"<button type=\"submit\">Add {escaped_host} to Scope</button>"
            "</form>"
            "</div>"
        )

    return (
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{status_code} {_escape(title)}</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;color:#111}"
        ".card{border:1px solid #d0d7de;border-radius:8px;padding:1rem;background:#fff8f8}"
        ".help-box{margin:1rem 0;padding:0.85rem;border:1px solid #d0d7de;border-radius:6px;background:#fff}"
        "input[type=text]{padding:0.35rem 0.5rem;border:1px solid #d0d7de;border-radius:4px}"
        "button{padding:0.4rem 0.8rem;border:1px solid #1f2328;border-radius:4px;background:#24292f;color:#fff;cursor:pointer}"
        "a{color:#0969da}</style></head><body>"
        f"<div class=\"card\"><h1>{_escape(str(status_code))} - {_escape(title)}</h1>"
        f"<p>{_escape(detail)}</p>"
        f"{quick_add_html}"
        "<p><a href=\"/\">Back to WebProfile dashboard</a></p></div></body></html>"
    )


def _render_report_section(report_path: Path, filename: str) -> str:
    if filename.endswith(".md"):
        content = report_path.read_text(encoding="utf-8", errors="replace")
        return (
            "<section class=\"card\">"
            f"<h2>Report: {_escape(filename)}</h2>"
            f"<p><a href=\"/reports/{_escape(filename)}\">Download raw Markdown</a></p>"
            f"<pre>{_escape(content)}</pre>"
            "</section>"
        )

    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return (
            "<section class=\"card\">"
            f"<h2>Report: {_escape(filename)}</h2>"
            "<p class=\"error\">Could not parse JSON report.</p>"
            "</section>"
        )

    summary = data.get("summary", {})
    risk_counts = summary.get("risk_counts", {})
    wayback = summary.get("wayback", {})
    notes = data.get("notes", [])
    findings = data.get("findings", [])

    notes_html = ""
    if notes:
        items = "".join(f"<li>{_escape(note)}</li>" for note in notes)
        notes_html = f"<h3>Notes</h3><ul>{items}</ul>"

    rows_html = []
    for item in findings:
        rows_html.append(
            "<tr>"
            f"<td>{_escape(item.get('type', ''))}</td>"
            f"<td>{_escape(item.get('value', ''))}</td>"
            f"<td>{_escape(item.get('source', ''))}</td>"
            f"<td>{_escape(item.get('confidence', ''))}</td>"
            f"<td>{_escape(item.get('risk', ''))}</td>"
            f"<td>{_escape(item.get('fix', ''))}</td>"
            f"<td>{_escape(item.get('seen_at', ''))}</td>"
            "</tr>"
        )

    findings_table = (
        "<p>No findings recorded.</p>"
        if not rows_html
        else (
            "<table><thead><tr>"
            "<th>Type</th><th>Value</th><th>Source</th>"
            "<th>Confidence</th><th>Risk</th><th>Fix</th><th>Seen At</th>"
            "</tr></thead><tbody>"
            + "".join(rows_html)
            + "</tbody></table>"
        )
    )

    wb_error = (
        f" | Error: {_escape(wayback.get('error'))}" if wayback.get("error") else ""
    )

    return (
        "<section class=\"card\">"
        f"<h2>Latest Check Result: {_escape(data.get('host', ''))}</h2>"
        f"<p><strong>Checked at:</strong> {_escape(data.get('checked_at', ''))} | "
        f"<strong>Total findings:</strong> {_escape(summary.get('total_findings', 0))} | "
        f"<a href=\"/reports/{_escape(filename)}\">Raw JSON</a></p>"
        "<p><strong>Risk counts:</strong> "
        f"high={_escape(risk_counts.get('high', 0))}, "
        f"medium={_escape(risk_counts.get('medium', 0))}, "
        f"low={_escape(risk_counts.get('low', 0))}, "
        f"info={_escape(risk_counts.get('info', 0))}, "
        f"none={_escape(risk_counts.get('none', 0))}</p>"
        "<p><strong>Wayback:</strong> "
        f"samples={_escape(wayback.get('sample_count', 0))}, "
        f"first={_escape(wayback.get('first_date') or 'none')}, "
        f"last={_escape(wayback.get('last_date') or 'none')}{wb_error}</p>"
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
        f"<div class=\"banner\">{_escape(banner_msg)}</div>" if banner_msg else ""
    )
    scope_err_html = (
        f"<div class=\"error\">{_escape(scope_error)}</div>" if scope_error else ""
    )

    if scope_records:
        scope_rows = []
        for rec in scope_records:
            host_val = _escape(rec.get("host", ""))
            scope_rows.append(
                "<tr>"
                f"<td>{host_val}</td>"
                f"<td>{_escape(rec.get('approved_by', ''))}</td>"
                f"<td>{_escape(rec.get('added_at', ''))}</td>"
                "<td>"
                "<form method=\"post\" action=\"/check\" class=\"inline\">"
                f"<input type=\"hidden\" name=\"csrf_token\" value=\"{escaped_csrf}\">"
                f"<input type=\"hidden\" name=\"host\" value=\"{host_val}\">"
                "<input type=\"hidden\" name=\"scheme\" value=\"https\">"
                "<button type=\"submit\">Check</button>"
                "</form> "
                "<form method=\"post\" action=\"/scope/remove\" class=\"inline\">"
                f"<input type=\"hidden\" name=\"csrf_token\" value=\"{escaped_csrf}\">"
                f"<input type=\"hidden\" name=\"host\" value=\"{host_val}\">"
                "<button type=\"submit\">Remove</button>"
                "</form>"
                "</td>"
                "</tr>"
            )
        scope_table = (
            "<table><thead><tr><th>Host</th><th>Approved By</th><th>Added At</th><th>Action</th></tr></thead>"
            f"<tbody>{''.join(scope_rows)}</tbody></table>"
        )
        check_hint = "<p class=\"hint\">Enter a plain hostname from Section 1 (no <code>https://</code> or path).</p>"
    else:
        scope_table = "<p>No hosts currently in scope.</p>"
        check_hint = (
            "<p class=\"hint\">Add a plain hostname in Section 1 first (e.g. "
            "<code>example.com</code>) before running a check.</p>"
        )

    datalist_options = "".join(
        f"<option value=\"{_escape(rec.get('host', ''))}\"></option>"
        for rec in scope_records
    )

    if report_files:
        report_items = "".join(
            "<li>"
            f"<a href=\"/?report={_escape(name)}\">{_escape(name)}</a> "
            f"(<a href=\"/reports/{_escape(name)}\">raw</a>)"
            "</li>"
            for name in report_files
        )
        reports_html = f"<ul>{report_items}</ul>"
    else:
        reports_html = "<p>No reports saved yet.</p>"

    return (
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<title>WebProfile Local UI</title>"
        "<style>"
        "body{font-family:system-ui,sans-serif;max-width:1040px;margin:1.5rem auto;padding:0 1rem;background:#f6f8fa;color:#1f2328}"
        "h1,h2,h3{margin-top:0.2rem}"
        ".card{background:#fff;border:1px solid #d0d7de;border-radius:8px;padding:1rem;margin-bottom:1rem}"
        ".banner{background:#dafbe1;border:1px solid #4ac26b;border-radius:6px;padding:0.75rem;margin-bottom:1rem}"
        ".error{background:#ffebe9;border:1px solid #cf222e;border-radius:6px;padding:0.75rem;margin-bottom:1rem}"
        "table{width:100%;border-collapse:collapse;margin-top:0.5rem}"
        "th,td{border:1px solid #d0d7de;padding:0.45rem 0.6rem;text-align:left;font-size:0.9rem;vertical-align:top}"
        "th{background:#f6f8fa}"
        "label{display:inline-block;margin-right:0.75rem;margin-bottom:0.4rem}"
        "input[type=text],select{padding:0.35rem 0.5rem;border:1px solid #d0d7de;border-radius:4px}"
        "button{padding:0.4rem 0.8rem;border:1px solid #1f2328;border-radius:4px;background:#24292f;color:#fff;cursor:pointer}"
        "form.inline{display:inline}"
        ".hint{color:#57606a;font-size:0.9rem;margin-top:0}"
        "pre{white-space:pre-wrap;background:#f6f8fa;padding:0.75rem;border-radius:4px;overflow-x:auto}"
        "</style></head><body>"
        "<h1>WebProfile</h1>"
        "<p>Authorized passive web profiling. Check only sites you own or have written permission to inspect.</p>"
        f"{banner_html}"
        f"{scope_err_html}"
        "<section class=\"card\">"
        "<h2>1. Authorized Scope</h2>"
        f"{scope_table}"
        "<h3>Add Scope Record</h3>"
        "<p class=\"hint\">Plain hostname only (e.g. <code>example.com</code>, without <code>https://</code> or trailing <code>/</code>).</p>"
        "<form method=\"post\" action=\"/scope/add\">"
        f"<input type=\"hidden\" name=\"csrf_token\" value=\"{escaped_csrf}\">"
        "<label>Host <input type=\"text\" name=\"host\" placeholder=\"example.com\" required></label>"
        "<label>Approved by <input type=\"text\" name=\"approved_by\" placeholder=\"Owner Name\" required></label>"
        "<button type=\"submit\">Add Scope</button>"
        "</form>"
        "</section>"
        "<section class=\"card\">"
        "<h2>2. Run Passive Check</h2>"
        f"{check_hint}"
        "<form method=\"post\" action=\"/check\">"
        f"<input type=\"hidden\" name=\"csrf_token\" value=\"{escaped_csrf}\">"
        f"<label>Host <input type=\"text\" name=\"host\" list=\"scoped-hosts\" value=\"{escaped_prefill}\" placeholder=\"example.com\" required></label>"
        f"<datalist id=\"scoped-hosts\">{datalist_options}</datalist>"
        "<label>Scheme <select name=\"scheme\"><option value=\"https\">https</option><option value=\"http\">http</option></select></label>"
        "<button type=\"submit\">Run Check</button>"
        "</form>"
        "</section>"
        f"{selected_report_html}"
        "<section class=\"card\">"
        "<h2>3. Saved Reports</h2>"
        f"{reports_html}"
        "</section>"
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
