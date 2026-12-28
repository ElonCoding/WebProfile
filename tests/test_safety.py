from __future__ import annotations

import socket

import pytest

from safety import (
    SafetyError,
    check_url_safety,
    is_public_ip,
    resolve_and_check_host,
    validate_url,
)


class TestValidateUrl:
    @pytest.mark.parametrize(
        "url,expected_host",
        [
            ("https://example.com/", "example.com"),
            ("HTTP://Sub.Example.ORG/path?a=1", "sub.example.org"),
            ("https://example.com:8443/check", "example.com"),
        ],
    )
    def test_valid_urls(self, url: str, expected_host: str) -> None:
        parsed = validate_url(url)
        assert parsed.hostname is not None
        assert parsed.hostname.lower() == expected_host

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   ",
            "file:///etc/passwd",
            "ftp://example.com/resource",
            "javascript:alert(1)",
            "gopher://example.com:70/",
            "http://user:pass@example.com/",
            "https://user@example.com/",
            "https://@example.com/",
            "http://127.0.0.1/",
            "https://10.0.0.1:8080/",
            "http://[::1]/",
            "https://[2606:2800:220:1:248:1893:25c8:1946]/",
            # Non-standard IPv4 numeric/octal/hex literals
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://0x7f.0.0.1/",
            "http://127.1/",
            "https:///no-host",
        ],
    )
    def test_t08_blocked_urls(self, bad_url: str) -> None:
        with pytest.raises(SafetyError):
            validate_url(bad_url)


class TestIsPublicIp:
    @pytest.mark.parametrize(
        "ip",
        [
            "93.184.216.34",
            "8.8.8.8",
            "1.1.1.1",
            "2606:2800:220:1:248:1893:25c8:1946",
            "2001:4860:4860::8888",
        ],
    )
    def test_public_ips_allowed(self, ip: str) -> None:
        assert is_public_ip(ip) is True

    @pytest.mark.parametrize(
        "ip",
        [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "fe80::1%eth0",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.1",
            "::ffff:100.64.0.1",
            "",
            "not-an-ip",
        ],
    )
    def test_t08_non_public_ips_blocked(self, ip: str) -> None:
        assert is_public_ip(ip) is False


class TestResolveAndCheckHost:
    def test_resolves_and_deduplicates_public_ips(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fake_getaddrinfo(host, port, *args, **kwargs):
            assert host == "example.com"
            assert port == 443
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 443, 0, 0)),
            ]

        monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
        ips = resolve_and_check_host("Example.COM.", 443)
        assert ips == ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]

    @pytest.mark.parametrize(
        "bad_ip",
        [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.0.10",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "::ffff:127.0.0.1",
        ],
    )
    def test_t08_blocks_non_public_dns_resolution(
        self, monkeypatch: pytest.MonkeyPatch, bad_ip: str
    ) -> None:
        def fake_getaddrinfo(host, port, *args, **kwargs):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", (bad_ip, port or 443)),
            ]

        monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
        with pytest.raises(SafetyError):
            check_url_safety("https://example.com/")

    def test_mixed_public_and_private_dns_is_blocked(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fake_getaddrinfo(host, port, *args, **kwargs):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 443)),
            ]

        monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
        with pytest.raises(SafetyError):
            check_url_safety("https://example.com/")

    def test_gaierror_raises_safety_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fake_getaddrinfo(host, port, *args, **kwargs):
            raise socket.gaierror("DNS failure")

        monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
        with pytest.raises(SafetyError):
            resolve_and_check_host("nonexistent.example", 443)

    def test_ip_literal_rejected_without_dns_call(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fail_dns(*args, **kwargs):
            raise AssertionError("DNS should not be called for IP literal")

        monkeypatch.setattr(socket, "getaddrinfo", fail_dns)
        with pytest.raises(SafetyError):
            resolve_and_check_host("127.0.0.1", 80)
