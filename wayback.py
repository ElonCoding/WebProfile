"""Wayback Machine CDX API client for WebProfile."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

WAYBACK_CDX_URL = "https://web.archive.org/cdx/search/cdx"
USER_AGENT = "WebProfile/0.1 (+https://example.org/webprofile; contact=security@example.org)"
TIMEOUT_SECONDS = 10.0
MAX_RETRIES = 2


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_host(host: str) -> str:
    return str(host).strip().rstrip(".").lower()


def _parse_cdx_timestamps(payload: Any) -> list[str]:
    if not isinstance(payload, list):
        raise ValueError("CDX response JSON is not a list")

    timestamps: list[str] = []
    for index, row in enumerate(payload):
        if isinstance(row, (list, tuple)):
            if not row:
                continue
            cell = str(row[0]).strip()
        elif isinstance(row, str):
            cell = row.strip()
        else:
            continue

        if index == 0 and cell.lower() == "timestamp":
            continue
        if cell.lower() == "timestamp":
            continue

        if len(cell) >= 8 and cell[:8].isdigit():
            try:
                datetime.strptime(cell[:8], "%Y%m%d")
            except ValueError:
                continue
            timestamps.append(cell)

    timestamps.sort()
    return timestamps


def _format_cdx_date(timestamp: str) -> str:
    return f"{timestamp[0:4]}-{timestamp[4:6]}-{timestamp[6:8]}"


def _failure_result(
    host: str,
    reason: str,
    seen_at: str,
) -> tuple[dict[str, Any], list[dict[str, str]], list[str]]:
    note_msg = f"Wayback lookup failed: {reason}"
    summary: dict[str, Any] = {
        "host": host,
        "sample_count": 0,
        "first_date": None,
        "last_date": None,
        "error": reason,
    }
    finding: dict[str, str] = {
        "type": "note",
        "value": note_msg,
        "host": host,
        "source": "wayback_cdx",
        "confidence": "low",
        "risk": "none",
        "fix": "",
        "seen_at": seen_at,
    }
    return summary, [finding], [note_msg]


def fetch_wayback_summary(
    host: str,
    client: httpx.Client | None = None,
    seen_at: str | None = None,
) -> tuple[dict[str, Any], list[dict[str, str]], list[str]]:
    """Query Wayback CDX API for timestamp summary without raising on source failures."""
    norm_host = _normalize_host(host)
    ts = seen_at or _utc_now_iso()
    params = {
        "url": norm_host,
        "output": "json",
        "fl": "timestamp",
        "limit": "5000",
    }

    def _query(active_client: httpx.Client) -> httpx.Response:
        last_exc: Exception | None = None
        for _ in range(MAX_RETRIES + 1):
            try:
                return active_client.get(
                    WAYBACK_CDX_URL,
                    params=params,
                    headers={"User-Agent": USER_AGENT},
                    timeout=TIMEOUT_SECONDS,
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_exc = exc
        assert last_exc is not None
        raise last_exc

    try:
        if client is None:
            with httpx.Client(
                timeout=TIMEOUT_SECONDS,
                follow_redirects=False,
                headers={"User-Agent": USER_AGENT},
            ) as local_client:
                response = _query(local_client)
        else:
            response = _query(client)
    except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPError) as exc:
        return _failure_result(norm_host, str(exc) or exc.__class__.__name__, ts)
    except Exception as exc:  # pragma: no cover - defensive guard
        return _failure_result(norm_host, str(exc) or exc.__class__.__name__, ts)

    if response.status_code >= 400:
        return _failure_result(norm_host, f"HTTP {response.status_code}", ts)

    try:
        payload = response.json()
        timestamps = _parse_cdx_timestamps(payload)
    except (ValueError, TypeError) as exc:
        return _failure_result(norm_host, f"Invalid CDX JSON ({exc})", ts)

    count = len(timestamps)
    if count > 0:
        first_date = _format_cdx_date(timestamps[0])
        last_date = _format_cdx_date(timestamps[-1])
        summary: dict[str, Any] = {
            "host": norm_host,
            "sample_count": count,
            "first_date": first_date,
            "last_date": last_date,
            "error": None,
        }
        finding: dict[str, str] = {
            "type": "wayback",
            "value": f"samples={count}, first={first_date}, last={last_date}",
            "host": norm_host,
            "source": "wayback_cdx",
            "confidence": "high",
            "risk": "info",
            "fix": "",
            "seen_at": ts,
        }
        return summary, [finding], []

    summary = {
        "host": norm_host,
        "sample_count": 0,
        "first_date": None,
        "last_date": None,
        "error": None,
    }
    finding = {
        "type": "wayback",
        "value": "samples=0, first=none, last=none",
        "host": norm_host,
        "source": "wayback_cdx",
        "confidence": "high",
        "risk": "none",
        "fix": "",
        "seen_at": ts,
    }
    return summary, [finding], []
