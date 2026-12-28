"""Scope management for WebProfile.

Enforces explicit authorization records stored in ``scope.json`` before any
DNS lookup or HTTP request is allowed to run.
"""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
import threading

_SCOPE_LOCK = threading.Lock()

_FORBIDDEN_HOST_TOKENS = ("://", "/", "\\", "?", "#", "@", ":")
_RFC1123_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_NUMERIC_OR_HEX_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$")
_REQUIRED_RECORD_KEYS = ("host", "approved_by", "added_at")


class ScopeError(Exception):
    """Raised when a host is invalid or missing an authorization scope record."""


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as ISO-8601 ending in ``Z``."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_host(host: str) -> str:
    """Validate and normalize a target hostname.

    Rejects empty strings, URLs, paths, ports, userinfo, whitespace, IP literals,
    and non-standard numeric/octal/hex IPv4 forms.
    """
    if not isinstance(host, str):
        raise ScopeError("Host must be a string.")

    cleaned = host.strip()
    if not cleaned:
        raise ScopeError("Host must not be empty.")

    if any(ch.isspace() for ch in cleaned):
        raise ScopeError("Host must not contain internal whitespace.")

    if any(token in cleaned for token in _FORBIDDEN_HOST_TOKENS):
        raise ScopeError("Host must be a plain hostname without scheme, port, path, or userinfo.")

    if cleaned.endswith("."):
        cleaned = cleaned[:-1]

    cleaned = cleaned.lower()
    if not cleaned or len(cleaned) > 253:
        raise ScopeError("Host length is invalid.")

    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    else:
        raise ScopeError("IP address literals are not allowed as scope hosts.")

    if not _RFC1123_HOST_RE.match(cleaned):
        raise ScopeError(f"Invalid hostname syntax: '{host}'.")

    labels = cleaned.split(".")
    if labels[-1].isdigit() or all(_NUMERIC_OR_HEX_LABEL_RE.match(label) for label in labels):
        raise ScopeError(f"Numeric or non-standard IP-like hostnames are not allowed: '{host}'.")

    return cleaned


def _validate_record(item: object) -> dict[str, str]:
    if not isinstance(item, dict):
        raise ScopeError("Invalid scope file: each entry must be a JSON object.")

    for key in _REQUIRED_RECORD_KEYS:
        if key not in item or not isinstance(item[key], str):
            raise ScopeError(f"Invalid scope file: record missing string field '{key}'.")

    return {
        "host": item["host"],
        "approved_by": item["approved_by"],
        "added_at": item["added_at"],
    }


def _load_scope_unlocked(path: str | Path = "scope.json") -> list[dict[str, str]]:
    scope_path = Path(path)
    if not scope_path.exists():
        return []

    try:
        raw = scope_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ScopeError(f"Unable to read scope file '{scope_path}': {exc}") from exc

    if not raw.strip():
        return []

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ScopeError(f"Invalid JSON in scope file '{scope_path}': {exc}") from exc

    if not isinstance(data, list):
        raise ScopeError("Invalid scope file: top-level JSON value must be a list.")

    return [_validate_record(item) for item in data]


def _save_scope_unlocked(records: list[dict[str, str]], path: str | Path = "scope.json") -> None:
    scope_path = Path(path)
    parent = scope_path.parent
    if str(parent):
        parent.mkdir(parents=True, exist_ok=True)
    target_dir = parent if str(parent) else Path(".")

    validated = [_validate_record(rec) for rec in records]
    payload = json.dumps(validated, indent=2) + "\n"

    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target_dir,
            prefix=f".{scope_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, scope_path)
    except OSError as exc:
        if tmp_path is not None:
            Path(tmp_path).unlink(missing_ok=True)
        raise ScopeError(f"Unable to write scope file '{scope_path}': {exc}") from exc


def load_scope(path: str | Path = "scope.json") -> list[dict[str, str]]:
    """Load and validate scope records from ``path``."""
    with _SCOPE_LOCK:
        return _load_scope_unlocked(path)


def save_scope(records: list[dict[str, str]], path: str | Path = "scope.json") -> None:
    """Atomically persist scope records to ``path``."""
    with _SCOPE_LOCK:
        _save_scope_unlocked(records, path)


def _record_matches_host(record: dict[str, str], norm_host: str) -> bool:
    rec_host = record["host"].strip().lower()
    if rec_host.endswith("."):
        rec_host = rec_host[:-1]
    return rec_host == norm_host


def add_scope(host: str, approved_by: str, path: str | Path = "scope.json") -> dict[str, str]:
    """Normalize ``host``, validate ``approved_by``, and upsert the scope record."""
    norm_host = normalize_host(host)
    if not isinstance(approved_by, str) or not approved_by.strip():
        raise ScopeError("approved_by must be a non-empty string.")
    approver = approved_by.strip()

    new_record = {
        "host": norm_host,
        "approved_by": approver,
        "added_at": utc_now_iso(),
    }

    with _SCOPE_LOCK:
        records = _load_scope_unlocked(path)
        updated: list[dict[str, str]] = []
        replaced = False
        for record in records:
            if _record_matches_host(record, norm_host):
                if not replaced:
                    updated.append(dict(new_record))
                    replaced = True
            else:
                updated.append(dict(record))
        if not replaced:
            updated.append(dict(new_record))
        _save_scope_unlocked(updated, path)

    return dict(new_record)


def remove_scope(host: str, path: str | Path = "scope.json") -> bool:
    """Remove ``host`` from ``path`` if present; return True if removed."""
    norm_host = normalize_host(host)

    with _SCOPE_LOCK:
        records = _load_scope_unlocked(path)
        remaining = [dict(rec) for rec in records if not _record_matches_host(rec, norm_host)]
        if len(remaining) == len(records):
            return False
        _save_scope_unlocked(remaining, path)
        return True


def is_in_scope(host: str, path: str | Path = "scope.json") -> bool:
    """Return True if ``host`` normalizes cleanly and has a scope record."""
    try:
        norm_host = normalize_host(host)
    except ScopeError:
        return False

    records = load_scope(path)
    return any(_record_matches_host(rec, norm_host) for rec in records)


def require_scope(host: str, path: str | Path = "scope.json") -> dict[str, str]:
    """Return the matching scope record for ``host`` or raise ``ScopeError``."""
    norm_host = normalize_host(host)
    records = load_scope(path)
    for rec in records:
        if _record_matches_host(rec, norm_host):
            return dict(rec)
    raise ScopeError(f"Host '{norm_host}' is not in scope.")
