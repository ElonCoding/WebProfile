"""Polite, scope- and safety-enforced HTTP fetching for WebProfile."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
import threading
import time
import urllib.parse
import urllib.robotparser

import httpx

import safety
import scope

USER_AGENT = (
    "WebProfile/0.1 (+https://example.org/webprofile; contact=security@example.org)"
)
TIMEOUT_SECONDS = 10.0
MAX_RETRIES = 2
MAX_REDIRECTS = 3
MAX_BODY_BYTES = 2 * 1024 * 1024
MIN_HOST_INTERVAL = 1.0

_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
_COOKIE_HEADERS = frozenset({"set-cookie", "set-cookie2"})

_rate_lock = threading.Lock()
_last_host_call: dict[str, float] = {}


@dataclass
class FetchResult:
    """Result of fetching a target site's home page."""

    host: str
    initial_host: str
    final_url: str | None
    page_fetched: bool
    status_code: int | None
    headers: dict[str, str]
    body_text: str
    robots_allowed: bool
    notes: list[str]
    error: str | None = None


def reset_rate_limiter() -> None:
    """Clear per-host rate limiter timestamps (primarily for tests)."""
    with _rate_lock:
        _last_host_call.clear()


def _wait_for_rate_limit(host: str) -> None:
    """Enforce at least MIN_HOST_INTERVAL seconds between requests to a host."""
    norm_host = host.strip().rstrip(".").lower()
    with _rate_lock:
        now = time.monotonic()
        expired = [
            h
            for h, ts in _last_host_call.items()
            if h != norm_host and (now - ts) >= MIN_HOST_INTERVAL
        ]
        for h in expired:
            _last_host_call.pop(h, None)

        last = _last_host_call.get(norm_host)
        wait = 0.0 if last is None else (last + MIN_HOST_INTERVAL) - now
        if wait > 0.0:
            _last_host_call[norm_host] = now + wait
        else:
            _last_host_call[norm_host] = now

    if wait > 0.0:
        time.sleep(wait)


def _record_host_completion(host: str) -> None:
    """Record completion timestamp without clobbering future reservations."""
    norm_host = host.strip().rstrip(".").lower()
    with _rate_lock:
        now = time.monotonic()
        current = _last_host_call.get(norm_host, 0.0)
        if now > current:
            _last_host_call[norm_host] = now


def _strip_cookie_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of headers with Set-Cookie and Set-Cookie2 removed."""
    return {
        k: v
        for k, v in headers.items()
        if k.lower() not in _COOKIE_HEADERS
    }


def _get_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    """Case-insensitive header lookup."""
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return None


def _origin_from_split(parsed: urllib.parse.SplitResult) -> tuple[str, str, int]:
    """Return canonical (scheme, host, port) origin tuple."""
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    return (scheme, host, port)


def _stream_get_with_retries(
    client: httpx.Client,
    url: str,
    host: str,
) -> tuple[int, dict[str, str], str, bool]:
    """Execute a rate-limited streaming GET up to MAX_RETRIES+1 total attempts."""
    last_exc: Exception | None = None
    for attempt in range(MAX_RETRIES + 1):
        _wait_for_rate_limit(host)
        client.cookies.clear()
        try:
            with client.stream(
                "GET",
                url,
                headers={"User-Agent": USER_AGENT},
                follow_redirects=False,
                timeout=TIMEOUT_SECONDS,
            ) as response:
                status_code = response.status_code
                raw_headers = dict(response.headers.items())
                chunks: list[bytes] = []
                total = 0
                truncated = False
                for chunk in response.iter_bytes():
                    if not chunk:
                        continue
                    remaining = MAX_BODY_BYTES - total
                    if remaining <= 0:
                        truncated = True
                        break
                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        total += remaining
                        truncated = True
                        break
                    chunks.append(chunk)
                    total += len(chunk)

                encoding = response.encoding or "utf-8"
                body_bytes = b"".join(chunks)
                try:
                    body_text = body_bytes.decode(encoding, errors="replace")
                except LookupError:
                    body_text = body_bytes.decode("utf-8", errors="replace")

                return status_code, raw_headers, body_text, truncated
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            last_exc = exc
            if attempt >= MAX_RETRIES:
                raise
        finally:
            client.cookies.clear()
            _record_host_completion(host)

    assert last_exc is not None
    raise last_exc


def fetch_robots(
    target_url: str,
    client: httpx.Client | None = None,
    scope_path: str | Path = "scope.json",
) -> tuple[bool, str | None, urllib.robotparser.RobotFileParser | None]:
    """Fetch and evaluate robots.txt for target_url.

    Returns (allowed, reason_if_disallowed, parsed_robot_parser_or_none).
    ScopeError and SafetyError on redirect targets propagate immediately.
    """
    parsed = urllib.parse.urlsplit(target_url)
    current_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    current_host = (parsed.hostname or "").strip().rstrip(".").lower()

    def _run_with_client(
        active_client: httpx.Client,
    ) -> tuple[bool, str | None, urllib.robotparser.RobotFileParser | None]:
        nonlocal current_url, current_host
        hops = 0
        while True:
            try:
                status_code, raw_headers, body_text, _ = _stream_get_with_retries(
                    active_client, current_url, current_host
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                return (
                    False,
                    f"robots.txt unavailable ({exc}); page fetch skipped",
                    None,
                )

            location = _get_header_ci(raw_headers, "location")
            if status_code in _REDIRECT_STATUS_CODES and location:
                if hops >= MAX_REDIRECTS:
                    return (
                        False,
                        f"robots.txt exceeded max redirects ({MAX_REDIRECTS}); page fetch skipped",
                        None,
                    )
                next_url = urllib.parse.urljoin(current_url, location)
                next_parsed = safety.validate_url(next_url)
                next_scope = scope.require_scope(next_parsed.hostname or "", scope_path)
                safety.check_url_safety(next_url)
                current_url = next_url
                current_host = next_scope["host"]
                hops += 1
                continue

            if status_code in (404, 410):
                return True, None, None

            if status_code == 200:
                rp = urllib.robotparser.RobotFileParser()
                rp.parse(body_text.splitlines())
                if not rp.can_fetch(USER_AGENT, target_url):
                    return False, "Disallowed by robots.txt", None
                return True, None, rp

            if 500 <= status_code < 600:
                return (
                    False,
                    f"robots.txt unavailable (HTTP {status_code}); page fetch skipped",
                    None,
                )

            return (
                False,
                f"robots.txt returned HTTP {status_code}; page fetch skipped",
                None,
            )

    if client is not None:
        return _run_with_client(client)

    with httpx.Client(
        timeout=TIMEOUT_SECONDS,
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT},
    ) as local_client:
        return _run_with_client(local_client)


def fetch_site(
    host: str,
    scope_path: str | Path = "scope.json",
    client: httpx.Client | None = None,
    scheme: str = "https",
) -> FetchResult:
    """Fetch a scoped, public host's home page obeying robots.txt and redirect rules."""
    scope_rec = scope.require_scope(host, scope_path)
    norm_host = scope_rec["host"]
    target_url = f"{scheme}://{norm_host}/"
    safety.check_url_safety(target_url)

    def _run_with_client(active_client: httpx.Client) -> FetchResult:
        allowed, reason, current_rp = fetch_robots(
            target_url, active_client, scope_path=scope_path
        )
        if not allowed:
            return FetchResult(
                host=norm_host,
                initial_host=norm_host,
                final_url=None,
                page_fetched=False,
                status_code=None,
                headers={},
                body_text="",
                robots_allowed=False,
                notes=[reason or "Disallowed by robots.txt"],
                error=None,
            )

        current_url = target_url
        current_host = norm_host
        robots_origin = _origin_from_split(urllib.parse.urlsplit(target_url))
        notes: list[str] = []
        hops = 0

        while True:
            try:
                status_code, raw_headers, body_text, truncated = (
                    _stream_get_with_retries(active_client, current_url, current_host)
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                notes.append(f"Page fetch failed: {exc}")
                return FetchResult(
                    host=current_host,
                    initial_host=norm_host,
                    final_url=current_url,
                    page_fetched=False,
                    status_code=None,
                    headers={},
                    body_text="",
                    robots_allowed=True,
                    notes=notes,
                    error=str(exc),
                )

            location = _get_header_ci(raw_headers, "location")
            if status_code in _REDIRECT_STATUS_CODES and location:
                if hops >= MAX_REDIRECTS:
                    msg = f"Max redirects ({MAX_REDIRECTS}) exceeded"
                    notes.append(msg)
                    return FetchResult(
                        host=current_host,
                        initial_host=norm_host,
                        final_url=current_url,
                        page_fetched=False,
                        status_code=status_code,
                        headers=_strip_cookie_headers(raw_headers),
                        body_text="",
                        robots_allowed=True,
                        notes=notes,
                        error=msg,
                    )

                next_url = urllib.parse.urljoin(current_url, location)
                next_parsed = safety.validate_url(next_url)
                next_scope = scope.require_scope(next_parsed.hostname or "", scope_path)
                next_host = next_scope["host"]
                safety.check_url_safety(next_url)

                next_origin = _origin_from_split(next_parsed)
                if next_origin != robots_origin:
                    next_allowed, next_reason, next_rp = fetch_robots(
                        next_url, active_client, scope_path=scope_path
                    )
                    if not next_allowed:
                        notes.append(next_reason or "Disallowed by robots.txt")
                        return FetchResult(
                            host=next_host,
                            initial_host=norm_host,
                            final_url=next_url,
                            page_fetched=False,
                            status_code=None,
                            headers={},
                            body_text="",
                            robots_allowed=False,
                            notes=notes,
                            error=None,
                        )
                    robots_origin = next_origin
                    current_rp = next_rp
                elif current_rp is not None and not current_rp.can_fetch(
                    USER_AGENT, next_url
                ):
                    notes.append("Disallowed by robots.txt")
                    return FetchResult(
                        host=next_host,
                        initial_host=norm_host,
                        final_url=next_url,
                        page_fetched=False,
                        status_code=None,
                        headers={},
                        body_text="",
                        robots_allowed=False,
                        notes=notes,
                        error=None,
                    )

                current_url = next_url
                current_host = next_host
                hops += 1
                continue

            if truncated:
                notes.append("Response body truncated at 2 MB cap")

            return FetchResult(
                host=current_host,
                initial_host=norm_host,
                final_url=current_url,
                page_fetched=True,
                status_code=status_code,
                headers=_strip_cookie_headers(raw_headers),
                body_text=body_text,
                robots_allowed=True,
                notes=notes,
                error=None,
            )

    if client is not None:
        return _run_with_client(client)

    with httpx.Client(
        timeout=TIMEOUT_SECONDS,
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT},
    ) as local_client:
        return _run_with_client(local_client)
