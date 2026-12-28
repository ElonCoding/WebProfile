from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

from report import (
    build_report_data,
    escape_markdown,
    render_markdown,
    sanitize_findings,
    write_reports,
)


REQUIRED_KEYS = {"type", "value", "host", "source", "confidence", "risk", "fix", "seen_at"}


def test_escape_markdown_neutralizes_html_and_markdown_controls() -> None:
    raw = '<script>alert("xss")</script>\n| `code` [link](x)'
    escaped = escape_markdown(raw)
    assert "<script>" not in escaped
    assert "&lt;script&gt;" in escaped
    assert "\n" not in escaped
    assert "\\|" in escaped or "&#" in escaped
    assert "\\`" in escaped
    assert "\\[" in escaped


def test_t12_sanitize_findings_redacts_cookies_and_html_and_is_immutable() -> None:
    original = [
        {
            "type": "header",
            "value": "Set-Cookie: session=secret123; HttpOnly",
            "host": "example.com",
            "source": "http_response",
            "confidence": "high",
            "risk": "info",
            "fix": "",
            "seen_at": "2026-12-28T19:30:00Z",
        },
        {
            "type": "header",
            "value": "Set-Cookie2: legacy=secret456",
            "host": "example.com",
            "source": "http_response",
            "confidence": "high",
            "risk": "info",
            "fix": "",
            "seen_at": "2026-12-28T19:30:00Z",
        },
        {
            "type": "note",
            "value": "<html><script>alert(1)</script></html>",
            "host": "example.com",
            "source": "",
            "confidence": "low",
            "risk": "none",
            "fix": "<script>bad</script>",
            "seen_at": "",
        },
        {
            "type": "status",
            "value": "HTTP 200",
            "host": "example.com",
            "source": "http_response",
            "confidence": "high",
            "risk": "none",
            "fix": "",
            "seen_at": "2026-12-28T19:30:00Z",
        },
    ]
    snapshot = json.dumps(original)

    sanitized = sanitize_findings(
        original, default_host="example.com", default_seen_at="2026-12-28T19:35:00Z"
    )

    # Immutability check
    assert json.dumps(original) == snapshot

    serialized = json.dumps(sanitized)
    assert "secret123" not in serialized
    assert "secret456" not in serialized
    assert "<script>" not in serialized
    assert "<html>" not in serialized.lower()

    # Cookie header findings dropped; note finding redacted and populated
    assert len(sanitized) == 2
    for f in sanitized:
        assert set(f.keys()) == REQUIRED_KEYS
        assert f["source"] != ""
        assert f["seen_at"].endswith("Z")
        datetime.fromisoformat(f["seen_at"].replace("Z", "+00:00"))

    note_finding = [f for f in sanitized if f["type"] == "note"][0]
    assert note_finding["value"] == "[REDACTED]"
    assert note_finding["fix"] == "[REDACTED]"
    assert note_finding["source"] == "unknown"
    assert note_finding["seen_at"] == "2026-12-28T19:35:00Z"


def test_t07_t12_write_reports_creates_windows_safe_json_and_md_without_secrets(
    tmp_path: Path,
) -> None:
    reports_dir = tmp_path / "reports"
    findings = [
        {
            "type": "status",
            "value": "HTTP 200",
            "host": "example.com",
            "source": "http_response",
            "confidence": "high",
            "risk": "none",
            "fix": "",
            "seen_at": "2026-12-28T19:30:00Z",
        },
        {
            "type": "security_header",
            "value": "Strict-Transport-Security: missing",
            "host": "example.com",
            "source": "security_headers",
            "confidence": "high",
            "risk": "medium",
            "fix": "Add Strict-Transport-Security: max-age=31536000; includeSubDomains",
            "seen_at": "2026-12-28T19:30:00Z",
        },
        {
            "type": "header",
            "value": "Server: nginx <script>alert(1)</script>",
            "host": "example.com",
            "source": "http_response",
            "confidence": "high",
            "risk": "info",
            "fix": "",
            "seen_at": "2026-12-28T19:30:00Z",
        },
        {
            "type": "header",
            "value": "Set-Cookie: session=secret123",
            "host": "example.com",
            "source": "http_response",
            "confidence": "high",
            "risk": "info",
            "fix": "",
            "seen_at": "2026-12-28T19:30:00Z",
        },
    ]

    report_data = build_report_data(
        host="example.com",
        findings=findings,
        wayback_summary={
            "host": "example.com",
            "sample_count": 2,
            "first_date": "2021-01-01",
            "last_date": "2023-01-01",
            "error": None,
        },
        notes=["Checked `<script>note</script>`"],
        checked_at="2026-12-28T19:30:00Z",
    )

    json_path, md_path = write_reports(report_data, reports_dir=reports_dir)
    assert json_path.exists()
    assert md_path.exists()
    assert json_path.parent == reports_dir
    assert md_path.parent == reports_dir
    assert ":" not in json_path.name
    assert ":" not in md_path.name
    assert re.match(r"^example\.com_\d{8}T\d{6}Z\.json$", json_path.name)
    assert json_path.stem == md_path.stem

    json_text = json_path.read_text(encoding="utf-8")
    md_text = md_path.read_text(encoding="utf-8")

    assert "secret123" not in json_text
    assert "secret123" not in md_text
    assert "<script>" not in json_text
    assert "<script>" not in md_text
    assert "[REDACTED]" in json_text
    assert "\\[REDACTED\\]" in md_text

    parsed = json.loads(json_text)
    assert parsed["host"] == "example.com"
    assert len(parsed["findings"]) == 3
    for item in parsed["findings"]:
        assert item["source"]
        assert item["seen_at"].endswith("Z")

    # Collision safety on same timestamp
    json_path_2, md_path_2 = write_reports(report_data, reports_dir=reports_dir)
    assert json_path_2 != json_path
    assert md_path_2 != md_path
    assert json_path_2.stem == md_path_2.stem
    assert json_path_2.stem.endswith("_1")


def test_render_markdown_escapes_all_dynamic_fields() -> None:
    report_data = build_report_data(
        host="example.com",
        findings=[
            {
                "type": "header",
                "value": "X-Custom: `bad` | <img src=x onerror=alert(1)>",
                "host": "example.com",
                "source": "http_response",
                "confidence": "high",
                "risk": "info",
                "fix": "",
                "seen_at": "2026-12-28T19:30:00Z",
            }
        ],
        notes=["Note with <img src=x onerror=alert(1)>"],
        checked_at="2026-12-28T19:30:00Z",
    )
    md = render_markdown(report_data)
    assert "<img" not in md
    assert "&lt;img" in md
