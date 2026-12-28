from __future__ import annotations

from datetime import datetime

from headers import analyze_headers


REQUIRED_KEYS = {"type", "value", "host", "source", "confidence", "risk", "fix", "seen_at"}


def _assert_valid_findings(findings: list[dict[str, str]]) -> None:
    for item in findings:
        assert set(item.keys()) == REQUIRED_KEYS
        assert item["source"]
        assert item["seen_at"].endswith("Z")
        datetime.fromisoformat(item["seen_at"].replace("Z", "+00:00"))


def test_t03_records_status_and_non_cookie_headers() -> None:
    findings = analyze_headers(
        host="example.com",
        status_code=200,
        headers={"Server": "nginx/1.24.0", "Content-Type": "text/html"},
        seen_at="2026-12-28T19:30:00Z",
    )
    _assert_valid_findings(findings)

    status_findings = [f for f in findings if f["type"] == "status"]
    assert len(status_findings) == 1
    assert status_findings[0]["value"] == "HTTP 200"
    assert status_findings[0]["source"] == "http_response"

    header_findings = [f for f in findings if f["type"] == "header"]
    assert len(header_findings) == 2
    assert any("nginx/1.24.0" in f["value"] for f in header_findings)


def test_t05_missing_all_five_security_headers() -> None:
    findings = analyze_headers(
        host="example.com",
        status_code=200,
        headers={"Server": "nginx"},
        seen_at="2026-12-28T19:30:00Z",
    )
    _assert_valid_findings(findings)

    sec = [f for f in findings if f["type"] == "security_header"]
    assert len(sec) == 5
    for f in sec:
        assert "missing" in f["value"].lower()
        assert f["risk"] in {"low", "medium", "high"}
        assert f["fix"].strip() != ""
        assert f["source"] == "security_headers"


def test_t05_whitespace_only_and_invalid_xcto_treated_as_missing() -> None:
    findings = analyze_headers(
        host="example.com",
        status_code=200,
        headers={
            "Strict-Transport-Security": "   ",
            "Content-Security-Policy": "\t ",
            "X-Content-Type-Options": "sniff",
            "X-Frame-Options": "  ",
            "Referrer-Policy": "",
        },
        seen_at="2026-12-28T19:30:00Z",
    )
    sec = [f for f in findings if f["type"] == "security_header"]
    assert len(sec) == 5
    assert all("missing" in f["value"].lower() for f in sec)
    assert all(f["fix"].strip() != "" for f in sec)


def test_t05_csp_frame_ancestors_satisfies_frame_protection() -> None:
    findings = analyze_headers(
        host="example.com",
        status_code=200,
        headers={
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        },
        seen_at="2026-12-28T19:30:00Z",
    )
    sec = [f for f in findings if f["type"] == "security_header"]
    assert len(sec) == 5
    for f in sec:
        assert "present" in f["value"].lower()
        assert f["risk"] == "none"
        assert f["fix"] == ""


def test_t12_excludes_set_cookie_and_set_cookie2() -> None:
    findings = analyze_headers(
        host="example.com",
        status_code=200,
        headers={
            "Set-Cookie": "session=secret123; HttpOnly",
            "set-cookie2": "legacy=secret456",
            "Server": "Apache",
        },
        seen_at="2026-12-28T19:30:00Z",
    )
    serialized = str(findings)
    assert "secret123" not in serialized
    assert "secret456" not in serialized
    assert "set-cookie" not in serialized.lower()
