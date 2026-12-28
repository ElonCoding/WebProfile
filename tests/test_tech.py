from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest

from tech import detect_tech


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SIGNATURES_FILE = PROJECT_ROOT / "signatures.json"
REQUIRED_FINDING_KEYS = {"type", "value", "host", "source", "confidence", "risk", "fix", "seen_at"}


def _assert_valid_findings(findings: list[dict[str, str]]) -> None:
    for item in findings:
        assert set(item.keys()) == REQUIRED_FINDING_KEYS
        assert item["source"]
        assert item["seen_at"].endswith("Z")
        datetime.fromisoformat(item["seen_at"].replace("Z", "+00:00"))


def test_signatures_json_has_at_least_15_valid_entries() -> None:
    data = json.loads(SIGNATURES_FILE.read_text(encoding="utf-8"))
    assert isinstance(data, list)
    assert len(data) >= 15
    for entry in data:
        assert isinstance(entry, dict)
        assert entry.get("name")
        assert isinstance(entry.get("headers", {}), dict)
        assert isinstance(entry.get("body_patterns", []), list)
        assert entry.get("confidence") in {"high", "medium", "low"}
        assert entry.get("risk") in {"none", "info", "low", "medium", "high"}
        assert "fix" in entry


def test_t04_no_matching_markers_emits_single_unknown_finding() -> None:
    findings = detect_tech(
        host="example.com",
        headers={"Content-Type": "text/plain"},
        body_text="<html><body>Plain static page</body></html>",
        seen_at="2026-12-28T19:30:00Z",
    )
    _assert_valid_findings(findings)
    assert len(findings) == 1
    assert findings[0]["type"] == "tech"
    assert findings[0]["value"] == "unknown"
    assert findings[0]["source"] == "tech_signatures"
    assert findings[0]["confidence"] == "low"
    assert findings[0]["risk"] == "none"


def test_detects_server_and_body_markers_without_leaking_raw_html_or_cookies() -> None:
    findings = detect_tech(
        host="example.com",
        headers={
            "Server": "nginx/1.24.0",
            "Set-Cookie": "wp-settings=secret123; wordpress_test_cookie=WP",
        },
        body_text='<html><head><link href="/wp-content/themes/demo/style.css"></head><script>alert(1)</script></html>',
        seen_at="2026-12-28T19:30:00Z",
    )
    _assert_valid_findings(findings)
    values = " | ".join(f["value"] for f in findings)
    assert "Nginx" in values or "nginx" in values.lower()
    assert "WordPress" in values or "wordpress" in values.lower()
    assert "secret123" not in values
    assert "<script>alert(1)</script>" not in values
    assert "set-cookie" not in values.lower()


def test_ignores_set_cookie_when_matching_headers(tmp_path: Path) -> None:
    custom_sigs = tmp_path / "sigs.json"
    custom_sigs.write_text(
        json.dumps(
            [
                {
                    "name": "CookieTrap",
                    "category": "test",
                    "headers": {"set-cookie": "secret_token"},
                    "body_patterns": [],
                    "confidence": "high",
                    "risk": "info",
                    "fix": "",
                }
            ]
        ),
        encoding="utf-8",
    )
    findings = detect_tech(
        host="example.com",
        headers={"Set-Cookie": "session=secret_token"},
        body_text="",
        signatures_path=custom_sigs,
        seen_at="2026-12-28T19:30:00Z",
    )
    assert len(findings) == 1
    assert findings[0]["value"] == "unknown"


def test_n05_default_signatures_path_works_from_different_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    findings = detect_tech(
        host="example.com",
        headers={"Server": "nginx"},
        body_text="",
        seen_at="2026-12-28T19:30:00Z",
    )
    _assert_valid_findings(findings)
    assert any("nginx" in f["value"].lower() for f in findings)
