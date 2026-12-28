from __future__ import annotations

import socket
import time
from pathlib import Path

import httpx
import pytest
import respx

import fetch
from safety import SafetyError
from scope import ScopeError, add_scope


@pytest.fixture(autouse=True)
def _isolate_rate_limiter(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    fetch.reset_rate_limiter()
    clock = {"t": 1000.0}
    sleeps: list[float] = []

    def fake_monotonic() -> float:
        return clock["t"]

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock["t"] += max(0.0, float(seconds))

    monkeypatch.setattr(time, "monotonic", fake_monotonic)
    monkeypatch.setattr(time, "sleep", fake_sleep)
    yield sleeps
    fetch.reset_rate_limiter()


def _mock_public_dns(monkeypatch: pytest.MonkeyPatch, mapping: dict[str, str] | None = None) -> list[str]:
    resolved_hosts: list[str] = []
    host_ips = mapping or {"example.com": "93.184.216.34", "other.example": "93.184.216.35"}

    def fake_getaddrinfo(host, port, *args, **kwargs):
        resolved_hosts.append(host)
        ip = host_ips.get(host, "93.184.216.34")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    return resolved_hosts


class TestScopeAndSafetyGates:
    def test_t01_unscoped_host_refused_with_zero_dns_and_zero_http(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("other.example", "Owner", scope_file)

        dns_calls: list[str] = []

        def fail_dns(host, port, *args, **kwargs):
            dns_calls.append(host)
            raise AssertionError("getaddrinfo must not be called")

        monkeypatch.setattr(socket, "getaddrinfo", fail_dns)

        with respx.mock(assert_all_called=False) as router:
            any_route = router.route().mock(return_value=httpx.Response(200))
            with pytest.raises(ScopeError):
                fetch.fetch_site("unscoped.example", scope_path=scope_file)
            assert any_route.call_count == 0

        assert dns_calls == []

    def test_private_dns_aborts_before_any_http_call(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        _mock_public_dns(monkeypatch, {"example.com": "127.0.0.1"})

        with respx.mock(assert_all_called=False) as router:
            any_route = router.route().mock(return_value=httpx.Response(200))
            with pytest.raises(SafetyError):
                fetch.fetch_site("example.com", scope_path=scope_file)
            assert any_route.call_count == 0


class TestRobotsTxtHandling:
    def test_t02_robots_disallow_prevents_page_request(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        _mock_public_dns(monkeypatch)

        with respx.mock(assert_all_called=False) as router:
            robots_route = router.get("https://example.com/robots.txt").mock(
                return_value=httpx.Response(200, text="User-agent: *\nDisallow: /\n")
            )
            page_route = router.get("https://example.com/").mock(
                return_value=httpx.Response(200, text="<html>hello</html>")
            )

            result = fetch.fetch_site("example.com", scope_path=scope_file)

        assert robots_route.call_count == 1
        assert page_route.call_count == 0
        assert result.page_fetched is False
        assert result.robots_allowed is False
        assert result.notes

    def test_t02_robots_404_allows_page(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        _mock_public_dns(monkeypatch)

        with respx.mock(assert_all_called=False) as router:
            robots_route = router.get("https://example.com/robots.txt").mock(
                return_value=httpx.Response(404)
            )
            page_route = router.get("https://example.com/").mock(
                return_value=httpx.Response(200, text="ok")
            )

            result = fetch.fetch_site("example.com", scope_path=scope_file)

        assert robots_route.call_count == 1
        assert page_route.call_count == 1
        assert result.page_fetched is True
        assert result.robots_allowed is True
        assert result.status_code == 200

    @pytest.mark.parametrize("status_code", [500, 503, 403])
    def test_t02_robots_5xx_or_403_skips_page(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status_code: int
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        _mock_public_dns(monkeypatch)

        with respx.mock(assert_all_called=False) as router:
            router.get("https://example.com/robots.txt").mock(
                return_value=httpx.Response(status_code)
            )
            page_route = router.get("https://example.com/").mock(
                return_value=httpx.Response(200, text="should not fetch")
            )

            result = fetch.fetch_site("example.com", scope_path=scope_file)

        assert page_route.call_count == 0
        assert result.page_fetched is False
        assert result.robots_allowed is False

    def test_t02_robots_timeout_skips_page_after_retries(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        _mock_public_dns(monkeypatch)

        with respx.mock(assert_all_called=False) as router:
            robots_route = router.get("https://example.com/robots.txt").mock(
                side_effect=httpx.ReadTimeout("timed out")
            )
            page_route = router.get("https://example.com/").mock(
                return_value=httpx.Response(200, text="should not fetch")
            )

            result = fetch.fetch_site("example.com", scope_path=scope_file)

        assert robots_route.call_count == 3  # 1 initial + 2 retries
        assert page_route.call_count == 0
        assert result.page_fetched is False
        assert result.robots_allowed is False

    def test_t02_same_host_redirect_to_disallowed_path_blocked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        _mock_public_dns(monkeypatch)

        with respx.mock(assert_all_called=False) as router:
            router.get("https://example.com/robots.txt").mock(
                return_value=httpx.Response(
                    200, text="User-agent: *\nDisallow: /private\nAllow: /\n"
                )
            )
            router.get("https://example.com/").mock(
                return_value=httpx.Response(302, headers={"Location": "/private/secret"})
            )
            private_route = router.get("https://example.com/private/secret").mock(
                return_value=httpx.Response(200, text="secret")
            )

            result = fetch.fetch_site("example.com", scope_path=scope_file)

        assert private_route.call_count == 0
        assert result.page_fetched is False
        assert result.robots_allowed is False

    def test_t02_robots_exceeding_max_redirects_skips_page(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        _mock_public_dns(monkeypatch)

        with respx.mock(assert_all_called=False) as router:
            router.get("https://example.com/robots.txt").mock(
                return_value=httpx.Response(302, headers={"Location": "/r1.txt"})
            )
            router.get("https://example.com/r1.txt").mock(
                return_value=httpx.Response(302, headers={"Location": "/r2.txt"})
            )
            router.get("https://example.com/r2.txt").mock(
                return_value=httpx.Response(302, headers={"Location": "/r3.txt"})
            )
            router.get("https://example.com/r3.txt").mock(
                return_value=httpx.Response(302, headers={"Location": "/r4.txt"})
            )
            page_route = router.get("https://example.com/").mock(
                return_value=httpx.Response(200, text="should not fetch")
            )

            result = fetch.fetch_site("example.com", scope_path=scope_file)

        assert page_route.call_count == 0
        assert result.page_fetched is False
        assert result.robots_allowed is False


class TestNormalFetchPolitenessAndSafety:
    def test_t03_t11_normal_page_requests_politeness_and_user_agent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, _isolate_rate_limiter: list[float]
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        _mock_public_dns(monkeypatch)

        with respx.mock(assert_all_called=False) as router:
            robots_route = router.get("https://example.com/robots.txt").mock(
                return_value=httpx.Response(200, text="User-agent: *\nAllow: /\n")
            )
            page_route = router.get("https://example.com/").mock(
                return_value=httpx.Response(
                    200,
                    headers={"Server": "nginx/1.24", "X-Frame-Options": "DENY"},
                    text="<html><body>ok</body></html>",
                )
            )

            result = fetch.fetch_site("example.com", scope_path=scope_file)

        assert robots_route.call_count == 1
        assert page_route.call_count == 1
        assert result.page_fetched is True
        assert result.status_code == 200
        lowered_headers = {k.lower(): v for k, v in result.headers.items()}
        assert lowered_headers["server"] == "nginx/1.24"

        # T-11: >= 1.0s delay between the two requests to the same host
        assert len(_isolate_rate_limiter) >= 1
        assert any(wait >= 1.0 for wait in _isolate_rate_limiter)

        # T-11: Polite User-Agent sent on both requests
        for call in (robots_route.calls[0], page_route.calls[0]):
            ua = call.request.headers.get("user-agent", "")
            assert "WebProfile" in ua
            assert "@" in ua or "http" in ua

    def test_t12_cookies_stripped_and_not_forwarded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        _mock_public_dns(monkeypatch)

        with respx.mock(assert_all_called=False) as router:
            router.get("https://example.com/robots.txt").mock(
                return_value=httpx.Response(
                    200,
                    headers={"Set-Cookie": "robot_cookie=abc123; Path=/"},
                    text="User-agent: *\nAllow: /\n",
                )
            )
            page_route = router.get("https://example.com/").mock(
                return_value=httpx.Response(
                    200,
                    headers={
                        "Set-Cookie": "session=secret123; HttpOnly",
                        "Set-Cookie2": "legacy=secret456",
                        "Server": "nginx",
                    },
                    text="<script>alert(1)</script>",
                )
            )

            result = fetch.fetch_site("example.com", scope_path=scope_file)

        # Cookie from robots.txt was not sent to page request
        assert "cookie" not in {k.lower(): v for k, v in page_route.calls[0].request.headers.items()}

        lowered_keys = {k.lower() for k in result.headers}
        assert "set-cookie" not in lowered_keys
        assert "set-cookie2" not in lowered_keys
        assert "secret123" not in str(result.headers)
        assert "secret456" not in str(result.headers)


class TestRedirectsRetriesAndSizeCap:
    def test_t09_redirect_to_private_ip_blocked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        add_scope("internal.example", "Owner", scope_file)
        _mock_public_dns(
            monkeypatch,
            {"example.com": "93.184.216.34", "internal.example": "10.0.0.5"},
        )

        with respx.mock(assert_all_called=False) as router:
            router.get("https://example.com/robots.txt").mock(return_value=httpx.Response(404))
            router.get("https://example.com/").mock(
                return_value=httpx.Response(302, headers={"Location": "https://internal.example/"})
            )
            target_route = router.get("https://internal.example/").mock(
                return_value=httpx.Response(200, text="internal secret")
            )

            with pytest.raises(SafetyError):
                fetch.fetch_site("example.com", scope_path=scope_file)

        assert target_route.call_count == 0

    def test_t09_redirect_to_out_of_scope_host_blocked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        _mock_public_dns(monkeypatch)

        with respx.mock(assert_all_called=False) as router:
            router.get("https://example.com/robots.txt").mock(return_value=httpx.Response(404))
            router.get("https://example.com/").mock(
                return_value=httpx.Response(302, headers={"Location": "https://unscoped.example/"})
            )
            target_route = router.get("https://unscoped.example/").mock(
                return_value=httpx.Response(200, text="nope")
            )

            with pytest.raises(ScopeError):
                fetch.fetch_site("example.com", scope_path=scope_file)

        assert target_route.call_count == 0

    def test_t09_more_than_three_redirects_stopped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        _mock_public_dns(monkeypatch)

        with respx.mock(assert_all_called=False) as router:
            router.get("https://example.com/robots.txt").mock(return_value=httpx.Response(404))
            router.get("https://example.com/").mock(
                return_value=httpx.Response(302, headers={"Location": "/step1"})
            )
            router.get("https://example.com/step1").mock(
                return_value=httpx.Response(302, headers={"Location": "/step2"})
            )
            router.get("https://example.com/step2").mock(
                return_value=httpx.Response(302, headers={"Location": "/step3"})
            )
            router.get("https://example.com/step3").mock(
                return_value=httpx.Response(302, headers={"Location": "/step4"})
            )
            step4 = router.get("https://example.com/step4").mock(
                return_value=httpx.Response(200, text="too far")
            )

            result = fetch.fetch_site("example.com", scope_path=scope_file)

        assert step4.call_count == 0
        assert result.page_fetched is False
        assert result.error is not None

    def test_three_redirects_succeeds_and_cross_host_checks_robots(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        add_scope("other.example", "Owner", scope_file)
        _mock_public_dns(monkeypatch)

        with respx.mock(assert_all_called=False) as router:
            router.get("https://example.com/robots.txt").mock(return_value=httpx.Response(404))
            router.get("https://example.com/").mock(
                return_value=httpx.Response(302, headers={"Location": "/a"})
            )
            router.get("https://example.com/a").mock(
                return_value=httpx.Response(302, headers={"Location": "/b"})
            )
            router.get("https://example.com/b").mock(
                return_value=httpx.Response(302, headers={"Location": "https://other.example/final"})
            )
            other_robots = router.get("https://other.example/robots.txt").mock(
                return_value=httpx.Response(200, text="User-agent: *\nAllow: /\n")
            )
            other_final = router.get("https://other.example/final").mock(
                return_value=httpx.Response(200, text="landed")
            )

            result = fetch.fetch_site("example.com", scope_path=scope_file)

        assert other_robots.call_count == 1
        assert other_final.call_count == 1
        assert result.page_fetched is True
        assert result.final_url == "https://other.example/final"

    def test_transient_timeout_retries_and_succeeds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        _mock_public_dns(monkeypatch)

        attempts = {"n": 0}

        def page_side_effect(request: httpx.Request) -> httpx.Response:
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise httpx.ReadTimeout("transient")
            return httpx.Response(200, text="recovered")

        with respx.mock(assert_all_called=False) as router:
            router.get("https://example.com/robots.txt").mock(return_value=httpx.Response(404))
            router.get("https://example.com/").mock(side_effect=page_side_effect)

            result = fetch.fetch_site("example.com", scope_path=scope_file)

        assert attempts["n"] == 3
        assert result.page_fetched is True
        assert result.status_code == 200

    def test_body_download_capped_at_2mb(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("example.com", "Owner", scope_file)
        _mock_public_dns(monkeypatch)

        oversized = b"A" * (2 * 1024 * 1024 + 4096)

        with respx.mock(assert_all_called=False) as router:
            router.get("https://example.com/robots.txt").mock(return_value=httpx.Response(404))
            router.get("https://example.com/").mock(
                return_value=httpx.Response(200, content=oversized)
            )

            result = fetch.fetch_site("example.com", scope_path=scope_file)

        assert result.page_fetched is True
        assert len(result.body_text.encode("utf-8")) <= fetch.MAX_BODY_BYTES
        assert any("2 MB" in note or "truncat" in note.lower() for note in result.notes)
