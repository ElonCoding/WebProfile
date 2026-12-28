"""JSON and Markdown report generation with strict output sanitization."""

from __future__ import annotations

import html
import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REQUIRED_FINDING_KEYS = (
    "type",
    "value",
    "host",
    "source",
    "confidence",
    "risk",
    "fix",
    "seen_at",
)

_REDACT_MARKERS = ("set-cookie", "set-cookie2", "<html", "<!doctype", "<script")
_WRITE_LOCK = threading.Lock()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _contains_sensitive_marker(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in _REDACT_MARKERS)


def _sanitize_note(text: str) -> str:
    note = "" if text is None else str(text)
    if _contains_sensitive_marker(note):
        return "[REDACTED]"
    return note


def escape_markdown(text: str) -> str:
    """Neutralize Markdown control characters and escape HTML characters."""
    raw = "" if text is None else str(text)
    normalized = raw.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    # Escape Markdown control characters before html.escape so HTML entity characters stay intact.
    escaped_md = (
        normalized.replace("\\", "\\\\")
        .replace("`", "\\`")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("|", "\\|")
    )
    return html.escape(escaped_md, quote=True)


def sanitize_findings(
    findings: list[dict[str, str]],
    default_host: str,
    default_seen_at: str,
) -> list[dict[str, str]]:
    """Return an immutable sanitized copy of findings enforcing F-07 and N-04."""
    sanitized: list[dict[str, str]] = []
    norm_default_host = str(default_host).strip().rstrip(".").lower()
    fallback_seen_at = str(default_seen_at).strip() or _utc_now_iso()

    for raw in findings:
        coerced: dict[str, str] = {}
        for key in REQUIRED_FINDING_KEYS:
            val = raw.get(key, "") if isinstance(raw, dict) else ""
            coerced[key] = "" if val is None else str(val)

        if not coerced["source"].strip():
            coerced["source"] = "unknown"
        if not coerced["seen_at"].strip():
            coerced["seen_at"] = fallback_seen_at
        if not coerced["host"].strip():
            coerced["host"] = norm_default_host
        else:
            coerced["host"] = coerced["host"].strip().rstrip(".").lower()

        if coerced["type"] == "header" and coerced["value"].lower().lstrip().startswith(
            ("set-cookie:", "set-cookie2:")
        ):
            continue

        if _contains_sensitive_marker(coerced["value"]):
            coerced["value"] = "[REDACTED]"
        if _contains_sensitive_marker(coerced["fix"]):
            coerced["fix"] = "[REDACTED]"

        sanitized.append(coerced)

    return sanitized


def build_report_data(
    host: str,
    findings: list[dict[str, str]],
    wayback_summary: dict[str, Any] | None = None,
    notes: list[str] | None = None,
    checked_at: str | None = None,
) -> dict[str, Any]:
    """Build a JSON-serializable report dictionary."""
    norm_host = str(host).strip().rstrip(".").lower()
    ts = checked_at or _utc_now_iso()
    clean_findings = sanitize_findings(
        findings,
        default_host=norm_host,
        default_seen_at=ts,
    )

    risk_counts: dict[str, int] = {
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
        "none": 0,
    }
    for item in clean_findings:
        risk_key = item["risk"].strip().lower() or "none"
        risk_counts[risk_key] = risk_counts.get(risk_key, 0) + 1

    if wayback_summary is not None:
        wb_copy: dict[str, Any] = dict(wayback_summary)
    else:
        wb_copy = {
            "host": norm_host,
            "sample_count": 0,
            "first_date": None,
            "last_date": None,
            "error": None,
        }

    clean_notes = [_sanitize_note(note) for note in (notes or [])]

    return {
        "host": norm_host,
        "checked_at": ts,
        "summary": {
            "total_findings": len(clean_findings),
            "risk_counts": risk_counts,
            "wayback": wb_copy,
        },
        "notes": clean_notes,
        "findings": clean_findings,
    }


def render_markdown(report_data: dict[str, Any]) -> str:
    """Render report_data as escaped Markdown."""
    host = escape_markdown(str(report_data.get("host", "")))
    checked_at = escape_markdown(str(report_data.get("checked_at", "")))
    summary = report_data.get("summary", {})
    total_findings = summary.get("total_findings", 0)
    risk_counts = summary.get("risk_counts", {})
    wayback = summary.get("wayback", {})
    notes = report_data.get("notes", [])
    findings = report_data.get("findings", [])

    lines: list[str] = [
        f"# WebProfile Report: {host}",
        "",
        f"- **Host**: {host}",
        f"- **Checked at**: {checked_at}",
        "",
        "## Summary",
        "",
        f"- **Total findings**: {escape_markdown(str(total_findings))}",
        (
            "- **Risk counts**: "
            f"high={escape_markdown(str(risk_counts.get('high', 0)))}, "
            f"medium={escape_markdown(str(risk_counts.get('medium', 0)))}, "
            f"low={escape_markdown(str(risk_counts.get('low', 0)))}, "
            f"info={escape_markdown(str(risk_counts.get('info', 0)))}, "
            f"none={escape_markdown(str(risk_counts.get('none', 0)))}"
        ),
        "",
        "## Wayback Summary",
        "",
        f"- **Samples**: {escape_markdown(str(wayback.get('sample_count', 0)))}",
        f"- **First date**: {escape_markdown(str(wayback.get('first_date') or 'none'))}",
        f"- **Last date**: {escape_markdown(str(wayback.get('last_date') or 'none'))}",
    ]

    if wayback.get("error"):
        lines.append(f"- **Wayback error**: {escape_markdown(str(wayback.get('error')))}")

    if notes:
        lines.extend(["", "## Notes", ""])
        for note in notes:
            lines.append(f"- {escape_markdown(str(note))}")

    lines.extend(["", "## Findings", ""])
    if not findings:
        lines.append("No findings recorded.")
    else:
        lines.extend(
            [
                "| Type | Value | Source | Confidence | Risk | Fix | Seen At |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for item in findings:
            row = " | ".join(
                [
                    escape_markdown(str(item.get("type", ""))),
                    escape_markdown(str(item.get("value", ""))),
                    escape_markdown(str(item.get("source", ""))),
                    escape_markdown(str(item.get("confidence", ""))),
                    escape_markdown(str(item.get("risk", ""))),
                    escape_markdown(str(item.get("fix", ""))),
                    escape_markdown(str(item.get("seen_at", ""))),
                ]
            )
            lines.append(f"| {row} |")

    lines.append("")
    return "\n".join(lines)


def _format_filename_timestamp(checked_at: str | None) -> str:
    if checked_at:
        try:
            normalized = checked_at.replace("Z", "+00:00")
            dt = datetime.fromisoformat(normalized)
            return dt.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        except ValueError:
            pass
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def write_reports(
    report_data: dict[str, Any],
    reports_dir: str | Path = "reports",
) -> tuple[Path, Path]:
    """Write JSON and Markdown reports atomically with Windows-safe filenames."""
    out_dir = Path(reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    raw_host = str(report_data.get("host", "unknown")).strip().lower()
    safe_host = re.sub(r"[^a-z0-9.-]", "_", raw_host).strip("._") or "unknown"
    ts_compact = _format_filename_timestamp(report_data.get("checked_at"))
    base_stem = f"{safe_host}_{ts_compact}"

    json_payload = json.dumps(report_data, indent=2) + "\n"
    md_payload = render_markdown(report_data)

    with _WRITE_LOCK:
        counter = 0
        while True:
            stem = base_stem if counter == 0 else f"{base_stem}_{counter}"
            json_path = out_dir / f"{stem}.json"
            md_path = out_dir / f"{stem}.md"

            if md_path.exists():
                counter += 1
                continue

            try:
                with open(json_path, "x", encoding="utf-8") as jf:
                    jf.write(json_payload)
            except FileExistsError:
                counter += 1
                continue

            try:
                with open(md_path, "x", encoding="utf-8") as mf:
                    mf.write(md_payload)
            except FileExistsError:
                json_path.unlink(missing_ok=True)
                counter += 1
                continue
            except Exception:
                json_path.unlink(missing_ok=True)
                raise

            return json_path, md_path
