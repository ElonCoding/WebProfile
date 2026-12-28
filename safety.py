"""URL and network address safety checks for WebProfile.

Validates URL schemes/structure, blocks IP literals and userinfo, and verifies
that every resolved DNS address is a public routable IP address before HTTP
requests are sent.

Known Gap (DNS Rebinding):
    DNS resolution in ``resolve_and_check_host`` and the subsequent HTTP
    connection made by ``httpx`` are separate steps in standard ``httpx``
    (which preserves ``httpx`` + ``respx`` mockability). If WebProfile is ever
    deployed as a public multi-user service, connect directly to the validated
    IP address with pinned SNI and ``Host`` header to prevent TOCTOU/DNS
    rebinding attacks.
"""

from __future__ import annotations

import ipaddress
import socket
import urllib.parse

import scope

_ALLOWED_SCHEMES = {"http", "https"}


class SafetyError(Exception):
    """Raised when a URL or resolved network address violates safety rules."""


def validate_url(url: str) -> urllib.parse.SplitResult:
    """Validate an HTTP/HTTPS URL and reject userinfo or IP-literal hosts."""
    if not isinstance(url, str) or not url.strip():
        raise SafetyError("URL must be a non-empty string.")

    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise SafetyError(f"Disallowed URL scheme '{parsed.scheme}'; only http and https are allowed.")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SafetyError("URLs containing userinfo (@) are not allowed.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SafetyError(f"Invalid URL port: {exc}") from exc

    if port is not None and (port <= 0 or port > 65535):
        raise SafetyError(f"Invalid URL port: {port}; port must be between 1 and 65535.")

    hostname = parsed.hostname
    if not hostname or "[" in parsed.netloc or "]" in parsed.netloc:
        raise SafetyError("URL must contain a valid domain hostname (IP literals are disallowed).")

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise SafetyError(f"IP address literals are disallowed in URLs: '{hostname}'.")

    try:
        scope.normalize_host(hostname)
    except scope.ScopeError as exc:
        raise SafetyError(str(exc)) from exc

    return parsed


def _is_public_ip_obj(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_public_ip_obj(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None and not _is_public_ip_obj(ip_obj.sixtofour):
            return False
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            if not _is_public_ip_obj(server_ip) or not _is_public_ip_obj(client_ip):
                return False

    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or getattr(ip_obj, "is_site_local", False)
    ):
        return False

    return True


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ``ip_str`` is a globally routable public IP address."""
    if not isinstance(ip_str, str):
        return False

    candidate = ip_str.strip().split("%", 1)[0]
    if not candidate:
        return False

    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return False

    return _is_public_ip_obj(ip_obj)


def resolve_and_check_host(host: str, port: int | None = None) -> list[str]:
    """Resolve ``host`` via DNS and ensure every returned address is public."""
    try:
        norm_host = scope.normalize_host(host)
    except scope.ScopeError as exc:
        raise SafetyError(str(exc)) from exc

    try:
        addr_info = socket.getaddrinfo(norm_host, port)
    except socket.gaierror as exc:
        raise SafetyError(f"DNS resolution failed for '{norm_host}': {exc}") from exc

    if not addr_info:
        raise SafetyError(f"DNS resolution returned no addresses for '{norm_host}'.")

    verified_ips: list[str] = []
    seen: set[str] = set()
    for entry in addr_info:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        if not is_public_ip(ip_str):
            raise SafetyError(f"Blocked non-public address {ip_str} for {norm_host}")
        if ip_str not in seen:
            seen.add(ip_str)
            verified_ips.append(ip_str)

    if not verified_ips:
        raise SafetyError(f"DNS resolution returned no usable addresses for '{norm_host}'.")

    return verified_ips


def check_url_safety(url: str) -> tuple[str, list[str]]:
    """Validate ``url``, resolve its hostname, and verify all resolved IPs are public."""
    parsed = validate_url(url)
    assert parsed.hostname is not None
    try:
        norm_host = scope.normalize_host(parsed.hostname)
    except scope.ScopeError as exc:
        raise SafetyError(str(exc)) from exc

    port = parsed.port if parsed.port is not None else (443 if parsed.scheme.lower() == "https" else 80)
    ips = resolve_and_check_host(norm_host, port)
    return (norm_host, ips)
