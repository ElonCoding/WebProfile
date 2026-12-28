"""Technology signature detection from non-cookie headers and in-memory HTML body."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

DEFAULT_SIGNATURES_PATH = Path(__file__).resolve().parent / "signatures.json"
_COOKIE_HEADERS = frozenset({"set-cookie", "set-cookie2"})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_signatures(signatures_path: str | Path) -> list[dict[str, Any]]:
    path = Path(signatures_path)
    if not path.is_file():
        return []
    raw = path.read_text(encoding="utf-8")
    if not raw.strip():
        return []
    data = json.loads(raw)
    if not isinstance(data, list):
        raise ValueError("signatures.json must contain a JSON array")
    return [item for item in data if isinstance(item, dict)]


def detect_tech(
    host: str,
    headers: Mapping[str, str],
    body_text: str,
    signatures_path: str | Path = DEFAULT_SIGNATURES_PATH,
    seen_at: str | None = None,
) -> list[dict[str, str]]:
    """Detect technologies using signatures.json without exposing raw HTML or cookies."""
    ts = seen_at or _utc_now_iso()
    norm_host = host.strip().rstrip(".").lower()

    safe_headers: dict[str, str] = {}
    for raw_key, raw_val in headers.items():
        key_lower = str(raw_key).strip().lower()
        if not key_lower or key_lower in _COOKIE_HEADERS:
            continue
        val = str(raw_val).strip().lower()
        if not val:
            continue
        if key_lower in safe_headers:
            safe_headers[key_lower] = f"{safe_headers[key_lower]}, {val}"
        else:
            safe_headers[key_lower] = val

    body_lower = (body_text or "").lower()
    signatures = _load_signatures(signatures_path)
    findings: list[dict[str, str]] = []

    for sig in signatures:
        name = str(sig.get("name", "")).strip()
        if not name:
            continue

        evidence_labels: list[str] = []

        header_rules = sig.get("headers") or {}
        if isinstance(header_rules, Mapping):
            for hdr_name, hdr_pattern in header_rules.items():
                hdr_lower = str(hdr_name).strip().lower()
                if not hdr_lower or hdr_lower in _COOKIE_HEADERS:
                    continue
                hdr_val = safe_headers.get(hdr_lower)
                if hdr_val is None:
                    continue
                patterns = (
                    list(hdr_pattern)
                    if isinstance(hdr_pattern, list)
                    else [hdr_pattern]
                )
                for pat in patterns:
                    pat_lower = str(pat).strip().lower()
                    if pat_lower in hdr_val:
                        label = f"header:{hdr_lower}"
                        if label not in evidence_labels:
                            evidence_labels.append(label)
                        break

        body_patterns = sig.get("body_patterns") or []
        if isinstance(body_patterns, list):
            for pattern in body_patterns:
                static_pattern = str(pattern)
                if not static_pattern:
                    continue
                if static_pattern.lower() in body_lower:
                    label = f"body:{static_pattern}"
                    if label not in evidence_labels:
                        evidence_labels.append(label)

        if evidence_labels:
            confidence = str(sig.get("confidence") or "medium").strip().lower()
            if confidence not in {"high", "medium", "low"}:
                confidence = "medium"
            risk = str(sig.get("risk") or "info").strip().lower()
            if risk not in {"none", "info", "low", "medium", "high"}:
                risk = "info"
            fix = str(sig.get("fix") or "")
            findings.append(
                {
                    "type": "tech",
                    "value": f"{name} ({', '.join(evidence_labels)})",
                    "host": norm_host,
                    "source": "tech_signatures",
                    "confidence": confidence,
                    "risk": risk,
                    "fix": fix,
                    "seen_at": ts,
                }
            )

    if not findings:
        findings.append(
            {
                "type": "tech",
                "value": "unknown",
                "host": norm_host,
                "source": "tech_signatures",
                "confidence": "low",
                "risk": "none",
                "fix": "",
                "seen_at": ts,
            }
        )

    return findings
