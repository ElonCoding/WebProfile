from __future__ import annotations

from datetime import datetime

import httpx
import pytest
import respx

import wayback


REQUIRED_KEYS = {"type", "value", "host", "source", "confidence", "risk", "fix", "seen_at"}


def _assert_valid_findings(findings: list[dict[str, str]]) -> None:
    for item in findings:
        assert set(item.keys()) == REQUIRED_KEYS
        assert item["source"]
        assert item["seen_at"].endswith("Z")
        datetime.fromisoformat(item["seen_at"].replace("Z", "+00:00"))


def test_t06_saved_cdx_response_parses_dates_and_count() -> None:
    cdx_payload = [
        ["timestamp"],
        ["20210501000000"],
        ["20200115120000"],
        ["20230704183000"],
    ]

    with respx.mock(assert_all_called=False) as router:
        route = router.get(wayback.WAYBACK_CDX_URL).mock(
            return_value=httpx.Response(200, json=cdx_payload)
        )
        summary, findings, notes = wayback.fetch_wayback_summary(
            "example.com", seen_at="2026-12-28T19:30:00Z"
        )

    assert route.call_count == 1
    req = route.calls[0].request
    assert req.url.params.get("url") == "example.com"
    assert req.url.params.get("output") == "json"
    assert "WebProfile" in req.headers.get("user-agent", "")

    assert summary["host"] == "example.com"
    assert summary["sample_count"] == 3
    assert summary["first_date"] == "2020-01-15"
    assert summary["last_date"] == "2023-07-04"
    assert summary["error"] is None
    assert notes == []

    _assert_valid_findings(findings)
    assert len(findings) == 1
    assert findings[0]["type"] == "wayback"
    assert findings[0]["source"] == "wayback_cdx"
    assert "samples=3" in findings[0]["value"]
    assert "2020-01-15" in findings[0]["value"]
    assert "2023-07-04" in findings[0]["value"]


def test_t06_zero_samples_cdx_response() -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(wayback.WAYBACK_CDX_URL).mock(
            return_value=httpx.Response(200, json=[["timestamp"]])
        )
        summary, findings, notes = wayback.fetch_wayback_summary(
            "example.com", seen_at="2026-12-28T19:30:00Z"
        )

    assert summary["sample_count"] == 0
    assert summary["first_date"] is None
    assert summary["last_date"] is None
    assert summary["error"] is None
    assert notes == []
    _assert_valid_findings(findings)
    assert findings[0]["type"] == "wayback"
    assert "samples=0" in findings[0]["value"]


def test_t10_wayback_timeout_fails_gracefully_with_note() -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.get(wayback.WAYBACK_CDX_URL).mock(
            side_effect=httpx.ReadTimeout("cdx timeout")
        )
        summary, findings, notes = wayback.fetch_wayback_summary(
            "example.com", seen_at="2026-12-28T19:30:00Z"
        )

    assert route.call_count == 3  # 1 initial + 2 retries
    assert summary["sample_count"] == 0
    assert summary["first_date"] is None
    assert summary["last_date"] is None
    assert summary["error"]
    assert len(notes) == 1
    assert "wayback" in notes[0].lower()

    _assert_valid_findings(findings)
    assert len(findings) == 1
    assert findings[0]["type"] == "note"
    assert findings[0]["source"] == "wayback_cdx"


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(503, text="Service Unavailable"),
        httpx.Response(200, text="not-valid-json"),
    ],
)
def test_t10_wayback_http_error_or_bad_json_fails_gracefully(response: httpx.Response) -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(wayback.WAYBACK_CDX_URL).mock(return_value=response)
        summary, findings, notes = wayback.fetch_wayback_summary(
            "example.com", seen_at="2026-12-28T19:30:00Z"
        )

    assert summary["sample_count"] == 0
    assert summary["error"]
    assert len(notes) == 1
    _assert_valid_findings(findings)
    assert findings[0]["type"] == "note"
