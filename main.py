"""CLI entrypoint and check orchestration pipeline for WebProfile."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

import fetch
import headers
import report
import safety
import scope
import tech
import wayback

DEFAULT_SIGNATURES_PATH = Path(__file__).resolve().parent / "signatures.json"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_check(
    host: str,
    scope_path: str | Path = "scope.json",
    reports_dir: str | Path = "reports",
    signatures_path: str | Path = DEFAULT_SIGNATURES_PATH,
    scheme: str = "https",
    http_client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Run the authorized WebProfile pipeline and write JSON/Markdown reports."""
    checked_at = _utc_now_iso()
    fetch_result = fetch.fetch_site(
        host,
        scope_path=scope_path,
        client=http_client,
        scheme=scheme,
    )

    initial_host = fetch_result.initial_host
    active_host = fetch_result.host or initial_host
    findings: list[dict[str, str]] = []

    for note in fetch_result.notes:
        findings.append(
            {
                "type": "note",
                "value": str(note),
                "host": initial_host,
                "source": "fetch",
                "confidence": "high",
                "risk": "none",
                "fix": "",
                "seen_at": checked_at,
            }
        )

    if fetch_result.page_fetched:
        findings.extend(
            headers.analyze_headers(
                active_host,
                fetch_result.status_code,
                fetch_result.headers,
                seen_at=checked_at,
            )
        )
        findings.extend(
            tech.detect_tech(
                active_host,
                fetch_result.headers,
                fetch_result.body_text,
                signatures_path=signatures_path,
                seen_at=checked_at,
            )
        )
    else:
        reason = (
            fetch_result.error
            or ("; ".join(fetch_result.notes) if fetch_result.notes else "Page not fetched")
        )
        findings.append(
            {
                "type": "note",
                "value": f"Page fetch and header/tech analysis skipped: {reason}",
                "host": initial_host,
                "source": "fetch",
                "confidence": "high",
                "risk": "none",
                "fix": "",
                "seen_at": checked_at,
            }
        )

    wayback_summary, wayback_findings, wayback_notes = wayback.fetch_wayback_summary(
        initial_host,
        client=http_client,
        seen_at=checked_at,
    )
    findings.extend(wayback_findings)

    all_notes = list(fetch_result.notes) + list(wayback_notes)
    report_data = report.build_report_data(
        initial_host,
        findings,
        wayback_summary=wayback_summary,
        notes=all_notes,
        checked_at=checked_at,
    )
    json_path, md_path = report.write_reports(report_data, reports_dir=reports_dir)
    md_text = report.render_markdown(report_data)

    return {
        "report": report_data,
        "json_path": json_path,
        "md_path": md_path,
        "markdown": md_text,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webprofile",
        description="WebProfile: authorized passive website profiler.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scope_parser = subparsers.add_parser("scope", help="Manage authorized target scope")
    scope_sub = scope_parser.add_subparsers(dest="scope_command", required=True)

    scope_add = scope_sub.add_parser("add", help="Add or update a host in scope")
    scope_add.add_argument("host", help="Target hostname (no scheme, port, or IP literal)")
    scope_add.add_argument(
        "--approved-by",
        required=True,
        help="Name or identifier of the person authorizing the check",
    )
    scope_add.add_argument("--scope-file", default="scope.json", help="Path to scope.json")

    scope_list = scope_sub.add_parser("list", help="List hosts currently in scope")
    scope_list.add_argument("--scope-file", default="scope.json", help="Path to scope.json")

    scope_remove = scope_sub.add_parser("remove", help="Remove a host from scope")
    scope_remove.add_argument("host", help="Target hostname to remove")
    scope_remove.add_argument("--scope-file", default="scope.json", help="Path to scope.json")

    check_parser = subparsers.add_parser("check", help="Run a passive check on an in-scope host")
    check_parser.add_argument("host", help="Authorized target hostname")
    check_parser.add_argument("--scope-file", default="scope.json", help="Path to scope.json")
    check_parser.add_argument("--reports-dir", default="reports", help="Directory for reports")
    check_parser.add_argument(
        "--signatures",
        default=str(DEFAULT_SIGNATURES_PATH),
        help="Path to signatures.json",
    )
    check_parser.add_argument(
        "--scheme",
        choices=("https", "http"),
        default="https",
        help="URL scheme for the initial request",
    )

    serve_parser = subparsers.add_parser("serve", help="Start the local WebProfile web UI")
    serve_parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    serve_parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    serve_parser.add_argument("--scope-file", default="scope.json", help="Path to scope.json")
    serve_parser.add_argument("--reports-dir", default="reports", help="Directory for reports")
    serve_parser.add_argument(
        "--signatures",
        default=str(DEFAULT_SIGNATURES_PATH),
        help="Path to signatures.json",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "scope":
            if args.scope_command == "add":
                record = scope.add_scope(
                    args.host,
                    args.approved_by,
                    path=args.scope_file,
                )
                print(
                    f"Added {record['host']} (approved_by={record['approved_by']}, "
                    f"added_at={record['added_at']})"
                )
                return 0

            if args.scope_command == "list":
                records = scope.load_scope(args.scope_file)
                if not records:
                    print("No hosts in scope.")
                    return 0
                for rec in records:
                    print(f"{rec['host']}\t{rec['approved_by']}\t{rec['added_at']}")
                return 0

            if args.scope_command == "remove":
                removed = scope.remove_scope(args.host, path=args.scope_file)
                if removed:
                    print(f"Removed {args.host} from scope.")
                else:
                    print(f"Host {args.host} was not in scope.")
                return 0

        if args.command == "check":
            result = run_check(
                args.host,
                scope_path=args.scope_file,
                reports_dir=args.reports_dir,
                signatures_path=args.signatures,
                scheme=args.scheme,
            )
            print(f"JSON report: {result['json_path']}")
            print(f"Markdown report: {result['md_path']}")
            return 0

        if args.command == "serve":
            import web

            return web.serve(
                host=args.host,
                port=args.port,
                scope_path=args.scope_file,
                reports_dir=args.reports_dir,
                signatures_path=args.signatures,
            )

    except (scope.ScopeError, safety.SafetyError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
