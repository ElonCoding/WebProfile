from __future__ import annotations

import json
import socket
import threading
from datetime import datetime
from pathlib import Path

import pytest

from scope import (
    ScopeError,
    add_scope,
    is_in_scope,
    load_scope,
    normalize_host,
    remove_scope,
    require_scope,
    save_scope,
)


def _assert_utc_iso_z(value: str) -> None:
    assert isinstance(value, str)
    assert value.endswith("Z"), f"Expected UTC timestamp ending in Z, got {value!r}"
    datetime.fromisoformat(value.replace("Z", "+00:00"))


class TestNormalizeHost:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("example.com", "example.com"),
            ("  Example.COM  ", "example.com"),
            ("sub.Example.COM.", "sub.example.com"),
            ("a-b.c1.example.org", "a-b.c1.example.org"),
            ("localhost", "localhost"),
        ],
    )
    def test_valid_hosts_normalized(self, raw: str, expected: str) -> None:
        assert normalize_host(raw) == expected

    @pytest.mark.parametrize(
        "bad_host",
        [
            "",
            "   ",
            ".",
            "..",
            "https://example.com",
            "http://example.com/path",
            "example.com/path",
            "example.com\\path",
            "example.com?a=1",
            "example.com#frag",
            "user@example.com",
            "example.com:8080",
            "exa mple.com",
            "-bad.example.com",
            "bad-.example.com",
            "bad..example.com",
            "bad_host.example.com",
            "a" * 254,
            # IPv4 and IPv6 literals
            "127.0.0.1",
            "10.0.0.1",
            "8.8.8.8",
            "::1",
            "2001:db8::1",
            "[::1]",
            # Non-standard numeric / octal / hex IPv4 literals
            "2130706433",
            "0177.0.0.1",
            "0x7f.0.0.1",
            "127.1",
            "0x7f000001",
        ],
    )
    def test_invalid_hosts_raise_scope_error(self, bad_host: str) -> None:
        with pytest.raises(ScopeError):
            normalize_host(bad_host)


class TestScopePersistenceAndCrud:
    def test_load_missing_or_empty_returns_empty_list(self, tmp_path: Path) -> None:
        missing = tmp_path / "missing_scope.json"
        assert load_scope(missing) == []

        empty = tmp_path / "empty_scope.json"
        empty.write_text("   \n", encoding="utf-8")
        assert load_scope(empty) == []

    @pytest.mark.parametrize(
        "content",
        [
            "{not valid json",
            '{"host": "example.com"}',
            '[{"host": "example.com"}]',
            "[123]",
        ],
    )
    def test_load_malformed_raises_scope_error(self, tmp_path: Path, content: str) -> None:
        bad_file = tmp_path / "scope.json"
        bad_file.write_text(content, encoding="utf-8")
        with pytest.raises(ScopeError):
            load_scope(bad_file)

    def test_save_and_load_roundtrip(self, tmp_path: Path) -> None:
        nested = tmp_path / "nested" / "scope.json"
        records = [
            {
                "host": "example.com",
                "approved_by": "Owner",
                "added_at": "2026-12-28T19:30:00Z",
            }
        ]
        save_scope(records, nested)
        assert nested.exists()
        assert load_scope(nested) == records

    def test_add_upsert_remove_and_require(self, tmp_path: Path) -> None:
        scope_file = tmp_path / "scope.json"

        rec1 = add_scope("Example.COM.", "Alice", scope_file)
        assert rec1["host"] == "example.com"
        assert rec1["approved_by"] == "Alice"
        _assert_utc_iso_z(rec1["added_at"])

        assert is_in_scope("example.com", scope_file) is True
        assert is_in_scope("EXAMPLE.COM", scope_file) is True
        assert require_scope("example.com", scope_file)["approved_by"] == "Alice"

        # Upsert updates existing record without duplicating
        rec2 = add_scope("example.com", "Bob", scope_file)
        assert rec2["approved_by"] == "Bob"
        all_records = load_scope(scope_file)
        assert len(all_records) == 1
        assert all_records[0]["approved_by"] == "Bob"

        # Invalid host in is_in_scope returns False cleanly
        assert is_in_scope("127.0.0.1", scope_file) is False

        # Empty approved_by rejected
        with pytest.raises(ScopeError):
            add_scope("other.example", "   ", scope_file)

        # Remove existing and absent hosts
        assert remove_scope("Example.COM", scope_file) is True
        assert remove_scope("Example.COM", scope_file) is False
        assert is_in_scope("example.com", scope_file) is False

    def test_t01_require_scope_refuses_unscoped_host_with_zero_network_calls(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_file = tmp_path / "scope.json"
        add_scope("allowed.example", "Owner", scope_file)

        dns_calls: list[tuple] = []

        def fail_dns(*args, **kwargs):
            dns_calls.append((args, kwargs))
            raise AssertionError("DNS resolution must not be called for unscoped host")

        monkeypatch.setattr(socket, "getaddrinfo", fail_dns)

        with pytest.raises(ScopeError):
            require_scope("unscoped.example", scope_file)

        assert dns_calls == []

    def test_concurrent_add_scope_preserves_all_records(self, tmp_path: Path) -> None:
        scope_file = tmp_path / "scope.json"
        errors: list[Exception] = []
        hosts = [f"host{i}.example" for i in range(15)]

        def worker(h: str) -> None:
            try:
                add_scope(h, "Tester", scope_file)
            except Exception as exc:  # pragma: no cover - failure capture
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(h,)) for h in hosts]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert errors == []
        loaded = load_scope(scope_file)
        assert {r["host"] for r in loaded} == set(hosts)
        assert json.loads(scope_file.read_text(encoding="utf-8")) == loaded
