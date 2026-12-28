from __future__ import annotations

import http.client
import json
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path

import httpx
import pytest
import respx

import fetch
import main
import scope
import wayback
import web


PROJECT_ROOT = Path(__file__).resolve().parent.parent


class _CsrfParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tokens: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "input":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if attr_map.get("name") == "csrf_token" and attr_map.get("value"):
            self.tokens.append(attr_map["value"])


def _extract_csrf_token(html_text: str) -> str:
    parser = _CsrfParser()
    parser.feed(html_text)
    assert parser.tokens, "Expected hidden csrf_token input in HTML response"
    return parser.tokens[0]


def _mock_dns_and_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    fetch.reset_rate_limiter()
    clock = {"t": 1000.0}
    real_getaddrinfo = socket.getaddrinfo

    def fake_monotonic() -> float:
        return clock["t"]

    def fake_sleep(seconds: float) -> None:
        clock["t"] += max(0.0, float(seconds))

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host in {"127.0.0.1", "localhost", "::1"}:
            return real_getaddrinfo(host, port, *args, **kwargs)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 443))]

    monkeypatch.setattr(time, "monotonic", fake_monotonic)
    monkeypatch.setattr(time, "sleep", fake_sleep)
    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)


class TestRunCheckAndCliE2E:
    def test_t07_t12_run_check_full_pipeline_from_other_cwd(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        reports_dir = tmp_path / "reports"
        scope.add_scope("example.com", "Owner", scope_file)
        _mock_dns_and_sleep(monkeypatch)
        monkeypatch.chdir(tmp_path)

        with respx.mock(assert_all_called=False) as router:
            router.get("https://example.com/robots.txt").mock(
                return_value=httpx.Response(200, text="User-agent: *\nAllow: /\n")
            )
            router.get("https://example.com/").mock(
                return_value=httpx.Response(
                    200,
                    headers={
                        "Server": "nginx/1.24.0",
                        "Set-Cookie": "session=secret123; HttpOnly",
                    },
                    text="<html><body><script>alert(1)</script></body></html>",
                )
            )
            router.get(wayback.WAYBACK_CDX_URL).mock(
                return_value=httpx.Response(
                    200,
                    json=[["timestamp"], ["20200101000000"], ["20240202000000"]],
                )
            )

            result = main.run_check(
                "example.com", scope_path=scope_file, reports_dir=reports_dir
            )

        json_path = Path(result["json_path"])
        md_path = Path(result["md_path"])
        assert json_path.exists()
        assert md_path.exists()
        assert json_path.parent == reports_dir
        assert md_path.parent == reports_dir

        json_text = json_path.read_text(encoding="utf-8")
        md_text = md_path.read_text(encoding="utf-8")
        assert "secret123" not in json_text
        assert "secret123" not in md_text
        assert "<script>alert(1)</script>" not in json_text
        assert "<script>alert(1)</script>" not in md_text

        data = json.loads(json_text)
        assert data["summary"]["wayback"]["sample_count"] == 2
        assert data["summary"]["wayback"]["first_date"] == "2020-01-01"
        assert data["summary"]["wayback"]["last_date"] == "2024-02-02"
        for f in data["findings"]:
            assert f["source"]
            assert f["seen_at"].endswith("Z")
            datetime.fromisoformat(f["seen_at"].replace("Z", "+00:00"))

    def test_t10_run_check_wayback_timeout_still_writes_reports_with_note(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        reports_dir = tmp_path / "reports"
        scope.add_scope("example.com", "Owner", scope_file)
        _mock_dns_and_sleep(monkeypatch)

        with respx.mock(assert_all_called=False) as router:
            router.get("https://example.com/robots.txt").mock(return_value=httpx.Response(404))
            router.get("https://example.com/").mock(
                return_value=httpx.Response(200, headers={"Server": "nginx"}, text="ok")
            )
            router.get(wayback.WAYBACK_CDX_URL).mock(
                side_effect=httpx.ReadTimeout("wayback down")
            )

            result = main.run_check(
                "example.com", scope_path=scope_file, reports_dir=reports_dir
            )

        json_path = Path(result["json_path"])
        md_path = Path(result["md_path"])
        assert json_path.exists()
        assert md_path.exists()

        data = json.loads(json_path.read_text(encoding="utf-8"))
        assert any("wayback" in n.lower() for n in data["notes"])
        assert any(
            f["type"] == "note" and "wayback" in f["value"].lower() for f in data["findings"]
        )

    def test_e2e_cli_scope_commands_and_check_entrypoint(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        scope_file = tmp_path / "scope.json"
        reports_dir = tmp_path / "reports"

        rc = main.main(
            ["scope", "add", "Example.COM", "--approved-by", "Alice", "--scope-file", str(scope_file)]
        )
        assert rc == 0

        rc = main.main(["scope", "list", "--scope-file", str(scope_file)])
        assert rc == 0
        out = capsys.readouterr().out
        assert "example.com" in out

        # Unscoped host check exits 1 with zero DNS/HTTP
        def fail_dns(*args, **kwargs):
            raise AssertionError("DNS should not be called for unscoped host")

        monkeypatch.setattr(socket, "getaddrinfo", fail_dns)
        rc_unscoped = main.main(
            [
                "check",
                "unscoped.example",
                "--scope-file",
                str(scope_file),
                "--reports-dir",
                str(reports_dir),
            ]
        )
        assert rc_unscoped == 1

        # Scoped host check with mocked DNS + HTTP exits 0 and writes reports
        _mock_dns_and_sleep(monkeypatch)
        with respx.mock(assert_all_called=False) as router:
            router.get("https://example.com/robots.txt").mock(return_value=httpx.Response(404))
            router.get("https://example.com/").mock(
                return_value=httpx.Response(200, headers={"Server": "nginx"}, text="ok")
            )
            router.get(wayback.WAYBACK_CDX_URL).mock(
                return_value=httpx.Response(200, json=[["timestamp"]])
            )

            rc_check = main.main(
                [
                    "check",
                    "example.com",
                    "--scope-file",
                    str(scope_file),
                    "--reports-dir",
                    str(reports_dir),
                ]
            )
        assert rc_check == 0
        assert any(p.suffix == ".json" for p in reports_dir.iterdir())
        assert any(p.suffix == ".md" for p in reports_dir.iterdir())

        rc_rm = main.main(["scope", "remove", "example.com", "--scope-file", str(scope_file)])
        assert rc_rm == 0
        assert scope.load_scope(scope_file) == []

    def test_e2e_cli_subprocess_unscoped_exits_nonzero_from_other_cwd(
        self, tmp_path: Path
    ) -> None:
        empty_scope = tmp_path / "scope.json"
        reports_dir = tmp_path / "reports"
        proc = subprocess.run(
            [
                sys.executable,
                str(PROJECT_ROOT / "main.py"),
                "check",
                "unscoped.example",
                "--scope-file",
                str(empty_scope),
                "--reports-dir",
                str(reports_dir),
            ],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 1


class TestWebInterfaceE2E:
    def test_e2e_web_full_lifecycle_and_security_controls(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        reports_dir = tmp_path / "reports"
        signatures_file = PROJECT_ROOT / "signatures.json"

        def mocked_check_runner(
            host: str,
            scope_path: Path = scope_file,
            reports_dir: Path = reports_dir,
            signatures_path: Path = signatures_file,
            **kwargs,
        ) -> dict:
            with monkeypatch.context() as mp:
                _mock_dns_and_sleep(mp)
                with respx.mock(assert_all_called=False) as router:
                    router.get(f"https://{host}/robots.txt").mock(return_value=httpx.Response(404))
                    router.get(f"https://{host}/").mock(
                        return_value=httpx.Response(
                            200,
                            headers={
                                "Server": "nginx",
                                "Set-Cookie": "session=secret123",
                            },
                            text="<html><body><script>alert(1)</script></body></html>",
                        )
                    )
                    router.get(wayback.WAYBACK_CDX_URL).mock(
                        return_value=httpx.Response(
                            200, json=[["timestamp"], ["20220101000000"]]
                        )
                    )
                    return main.run_check(
                        host,
                        scope_path=scope_path,
                        reports_dir=reports_dir,
                        signatures_path=signatures_path,
                    )

        server = web.create_server(
            host="127.0.0.1",
            port=0,
            scope_path=scope_file,
            reports_dir=reports_dir,
            signatures_path=signatures_file,
            check_runner=mocked_check_runner,
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with httpx.Client(
                base_url=f"http://127.0.0.1:{port}",
                follow_redirects=False,
                trust_env=False,
            ) as client:
                # 1. GET /health
                health_resp = client.get("/health")
                assert health_resp.status_code == 200
                assert health_resp.json()["status"] == "ok"
                assert health_resp.headers.get("x-content-type-options") == "nosniff"
                assert health_resp.headers.get("x-frame-options") == "DENY"
                assert health_resp.headers.get("referrer-policy") == "no-referrer"
                assert "default-src 'none'" in health_resp.headers.get("content-security-policy", "")

                # 2. GET / and extract CSRF token
                home_resp = client.get("/")
                assert home_resp.status_code == 200
                assert home_resp.headers.get("x-content-type-options") == "nosniff"
                assert home_resp.headers.get("x-frame-options") == "DENY"
                csrf_token = _extract_csrf_token(home_resp.text)

                # 3. Missing / invalid CSRF rejected with 403
                bad_csrf_1 = client.post(
                    "/scope/add", data={"host": "example.com", "approved_by": "Alice"}
                )
                assert bad_csrf_1.status_code == 403

                bad_csrf_2 = client.post(
                    "/scope/add",
                    data={"host": "example.com", "approved_by": "Alice", "csrf_token": "wrong"},
                )
                assert bad_csrf_2.status_code == 403

                # 4. Invalid host rejected with 400
                invalid_host_resp = client.post(
                    "/scope/add",
                    data={"host": "127.0.0.1", "approved_by": "Alice", "csrf_token": csrf_token},
                )
                assert invalid_host_resp.status_code == 400

                # 5. Valid POST /scope/add -> 303 redirect and persisted in scope_file
                add_resp = client.post(
                    "/scope/add",
                    data={
                        "host": "example.com",
                        "approved_by": "Alice <script>alert(1)</script>",
                        "csrf_token": csrf_token,
                    },
                )
                assert add_resp.status_code == 303
                assert scope.is_in_scope("example.com", scope_file)

                # Verify XSS escaping in /?msg=... and stored approved_by
                xss_page = client.get("/?msg=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
                assert xss_page.status_code == 200
                assert "<script>alert(1)</script>" not in xss_page.text
                assert "&lt;script&gt;alert(1)&lt;/script&gt;" in xss_page.text

                # 6. POST /check on unscoped host -> 403/400 error without traceback
                unscoped_check = client.post(
                    "/check",
                    data={"host": "unscoped.example", "csrf_token": csrf_token},
                )
                assert unscoped_check.status_code in {400, 403}
                assert "Traceback" not in unscoped_check.text

                # 7. POST /check on scoped host -> 303 redirect to /?report=<filename>
                check_resp = client.post(
                    "/check",
                    data={"host": "example.com", "csrf_token": csrf_token},
                )
                assert check_resp.status_code == 303
                location = check_resp.headers["location"]
                parsed_loc = urllib.parse.urlsplit(location)
                report_name = urllib.parse.parse_qs(parsed_loc.query)["report"][0]
                assert report_name.endswith(".json")

                # 8. GET /?report=<filename>
                view_resp = client.get(location)
                assert view_resp.status_code == 200
                assert "example.com" in view_resp.text
                assert "secret123" not in view_resp.text
                assert "<script>alert(1)</script>" not in view_resp.text

                # 9. GET /reports/<json_file> and /reports/<md_file>
                dl_json = client.get(f"/reports/{report_name}")
                assert dl_json.status_code == 200
                assert dl_json.json()["host"] == "example.com"

                md_name = report_name[:-5] + ".md"
                dl_md = client.get(f"/reports/{md_name}")
                assert dl_md.status_code == 200
                assert "example.com" in dl_md.text

                # 10. Path traversal & invalid report filenames blocked (via raw HTTPConnection to preserve ../)
                for bad_path in (
                    "/reports/../scope.json",
                    "/reports/..%2Fscope.json",
                    "/reports/not_allowed.txt",
                    "/reports/missing_123.json",
                ):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request("GET", bad_path)
                    raw_resp = conn.getresponse()
                    raw_body = raw_resp.read().decode("utf-8", errors="replace")
                    conn.close()
                    assert raw_resp.status in {400, 404}
                    assert "Alice" not in raw_body

                # 11. Oversized POST body (>65536 bytes) rejected with 413
                big_payload = "csrf_token=" + csrf_token + "&host=" + ("a" * 70000)
                big_resp = client.post(
                    "/scope/add",
                    content=big_payload.encode("utf-8"),
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                assert big_resp.status_code == 413

                # 12. POST /scope/remove removes host
                rm_resp = client.post(
                    "/scope/remove",
                    data={"host": "example.com", "csrf_token": csrf_token},
                )
                assert rm_resp.status_code == 303
                assert not scope.is_in_scope("example.com", scope_file)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
