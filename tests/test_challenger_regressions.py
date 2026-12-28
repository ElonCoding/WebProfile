from __future__ import annotations

import http.client
import re
import threading
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import report
import scope
import web


def _extract_csrf_from_html(html_text: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    assert match is not None, "CSRF token not found in dashboard HTML"
    return match.group(1)


def test_concurrent_write_reports_same_second_produces_unique_files(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports"
    report_data = report.build_report_data(
        host="example.com",
        findings=[],
        checked_at="2026-12-28T19:30:00Z",
    )
    barrier = threading.Barrier(10)

    def worker(_index: int) -> tuple[Path, Path]:
        barrier.wait(timeout=5)
        return report.write_reports(report_data, reports_dir=reports_dir)

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(worker, range(10)))

    json_paths = [pair[0] for pair in results]
    md_paths = [pair[1] for pair in results]
    assert len(set(json_paths)) == 10
    assert len(set(md_paths)) == 10
    assert all(p.is_file() for p in json_paths)
    assert all(p.is_file() for p in md_paths)


def test_concurrent_web_post_check_same_second_preserves_all_reports(tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.json"
    reports_dir = tmp_path / "reports"
    signatures_file = Path(__file__).resolve().parent.parent / "signatures.json"
    scope.add_scope("example.com", "Owner", scope_file)

    fixed_ts = "2026-12-28T20:00:00Z"

    def fast_check_runner(
        host: str,
        scope_path: Path,
        reports_dir: Path,
        signatures_path: Path,
        scheme: str = "https",
    ) -> dict:
        rec = scope.require_scope(host, scope_path)
        data = report.build_report_data(
            rec["host"],
            findings=[
                {
                    "type": "status",
                    "value": "HTTP 200",
                    "host": rec["host"],
                    "source": "http_response",
                    "confidence": "high",
                    "risk": "none",
                    "fix": "",
                    "seen_at": fixed_ts,
                }
            ],
            checked_at=fixed_ts,
        )
        json_path, md_path = report.write_reports(data, reports_dir=reports_dir)
        return {
            "report": data,
            "json_path": json_path,
            "md_path": md_path,
            "markdown": report.render_markdown(data),
        }

    server = web.create_server(
        host="127.0.0.1",
        port=0,
        scope_path=scope_file,
        reports_dir=reports_dir,
        signatures_path=signatures_file,
        check_runner=fast_check_runner,
    )
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/")
        home_resp = conn.getresponse()
        home_body = home_resp.read().decode("utf-8")
        conn.close()
        assert home_resp.status == 200
        csrf_token = _extract_csrf_from_html(home_body)

        barrier = threading.Barrier(10)

        def post_check(_index: int) -> tuple[int, str]:
            payload = urllib.parse.urlencode({"host": "example.com", "csrf_token": csrf_token})
            client = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            barrier.wait(timeout=5)
            client.request(
                "POST",
                "/check",
                body=payload,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Content-Length": str(len(payload)),
                },
            )
            resp = client.getresponse()
            location = resp.getheader("Location") or ""
            resp.read()
            client.close()
            return resp.status, location

        with ThreadPoolExecutor(max_workers=10) as pool:
            outcomes = list(pool.map(post_check, range(10)))

        assert all(status == 303 for status, _ in outcomes)
        redirect_targets = [loc for _, loc in outcomes]
        assert len(set(redirect_targets)) == 10
        assert len([p for p in reports_dir.iterdir() if p.suffix == ".json"]) == 10
        assert len([p for p in reports_dir.iterdir() if p.suffix == ".md"]) == 10
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
