"""HTTP response status and security header analysis for WebProfile."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import re

_COOKIE_HEADERS = frozenset({"set-cookie", "set-cookie2"})
_FRAME_ANCESTORS_RE = re.compile(r"(?:^|;)\s*frame-ancestors(?:\s|;|$)", re.IGNORECASE)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _make_finding(
    finding_type: str,
    value: str,
    host: str,
    source: str,
    confidence: str,
    risk: str,
    fix: str,
    seen_at: str,
) -> dict[str, str]:
    return {
        "type": finding_type,
        "value": value,
        "host": host,
        "source": source,
        "confidence": confidence,
        "risk": risk,
        "fix": fix,
        "seen_at": seen_at,
    }


def analyze_headers(
    host: str,
    status_code: int | None,
    headers: Mapping[str, str],
    seen_at: str | None = None,
) -> list[dict[str, str]]:
    """Analyze HTTP status and headers, returning standardized finding dicts."""
    ts = seen_at or _utc_now_iso()
    norm_host = host.strip().rstrip(".").lower()
    findings: list[dict[str, str]] = []

    if status_code is not None:
        findings.append(
            _make_finding(
                finding_type="status",
                value=f"HTTP {status_code}",
                host=norm_host,
                source="http_response",
                confidence="high",
                risk="none",
                fix="",
                seen_at=ts,
            )
        )

    lower_headers: dict[str, str] = {}
    for raw_key, raw_val in headers.items():
        key = str(raw_key).strip()
        key_lower = key.lower()
        if not key or key_lower in _COOKIE_HEADERS:
            continue
        val = str(raw_val).strip()
        if not val:
            continue

        if key_lower in lower_headers:
            lower_headers[key_lower] = f"{lower_headers[key_lower]}, {val}"
        else:
            lower_headers[key_lower] = val

        findings.append(
            _make_finding(
                finding_type="header",
                value=f"{key}: {val}",
                host=norm_host,
                source="http_response",
                confidence="high",
                risk="info",
                fix="",
                seen_at=ts,
            )
        )

    # 1. Strict-Transport-Security
    hsts = lower_headers.get("strict-transport-security")
    if hsts:
        findings.append(
            _make_finding(
                finding_type="security_header",
                value=f"Strict-Transport-Security: present ({hsts})",
                host=norm_host,
                source="security_headers",
                confidence="high",
                risk="none",
                fix="",
                seen_at=ts,
            )
        )
    else:
        findings.append(
            _make_finding(
                finding_type="security_header",
                value="Strict-Transport-Security: missing",
                host=norm_host,
                source="security_headers",
                confidence="high",
                risk="medium",
                fix="Add Strict-Transport-Security: max-age=31536000; includeSubDomains",
                seen_at=ts,
            )
        )

    # 2. Content-Security-Policy
    csp = lower_headers.get("content-security-policy")
    if csp:
        findings.append(
            _make_finding(
                finding_type="security_header",
                value=f"Content-Security-Policy: present ({csp})",
                host=norm_host,
                source="security_headers",
                confidence="high",
                risk="none",
                fix="",
                seen_at=ts,
            )
        )
    else:
        findings.append(
            _make_finding(
                finding_type="security_header",
                value="Content-Security-Policy: missing",
                host=norm_host,
                source="security_headers",
                confidence="high",
                risk="medium",
                fix="Add a Content-Security-Policy header restricting script, style, and object sources.",
                seen_at=ts,
            )
        )

    # 3. X-Content-Type-Options (requires nosniff)
    xcto = lower_headers.get("x-content-type-options")
    if xcto and "nosniff" in xcto.lower():
        findings.append(
            _make_finding(
                finding_type="security_header",
                value=f"X-Content-Type-Options: present ({xcto})",
                host=norm_host,
                source="security_headers",
                confidence="high",
                risk="none",
                fix="",
                seen_at=ts,
            )
        )
    else:
        findings.append(
            _make_finding(
                finding_type="security_header",
                value="X-Content-Type-Options: missing",
                host=norm_host,
                source="security_headers",
                confidence="high",
                risk="low",
                fix="Add X-Content-Type-Options: nosniff",
                seen_at=ts,
            )
        )

    # 4. Frame-Protection (X-Frame-Options or CSP frame-ancestors)
    xfo = lower_headers.get("x-frame-options")
    has_frame_ancestors = bool(csp and _FRAME_ANCESTORS_RE.search(csp))
    if xfo or has_frame_ancestors:
        if xfo and has_frame_ancestors:
            details = f"X-Frame-Options={xfo}; CSP frame-ancestors"
        elif xfo:
            details = f"X-Frame-Options={xfo}"
        else:
            details = "CSP frame-ancestors"
        findings.append(
            _make_finding(
                finding_type="security_header",
                value=f"Frame-Protection: present ({details})",
                host=norm_host,
                source="security_headers",
                confidence="high",
                risk="none",
                fix="",
                seen_at=ts,
            )
        )
    else:
        findings.append(
            _make_finding(
                finding_type="security_header",
                value="Frame-Protection: missing (no X-Frame-Options or CSP frame-ancestors)",
                host=norm_host,
                source="security_headers",
                confidence="high",
                risk="medium",
                fix="Add X-Frame-Options: DENY (or SAMEORIGIN) or CSP frame-ancestors 'self'.",
                seen_at=ts,
            )
        )

    # 5. Referrer-Policy
    referrer_policy = lower_headers.get("referrer-policy")
    if referrer_policy:
        findings.append(
            _make_finding(
                finding_type="security_header",
                value=f"Referrer-Policy: present ({referrer_policy})",
                host=norm_host,
                source="security_headers",
                confidence="high",
                risk="none",
                fix="",
                seen_at=ts,
            )
        )
    else:
        findings.append(
            _make_finding(
                finding_type="security_header",
                value="Referrer-Policy: missing",
                host=norm_host,
                source="security_headers",
                confidence="high",
                risk="low",
                fix="Add Referrer-Policy: strict-origin-when-cross-origin",
                seen_at=ts,
            )
        )

    return findings
