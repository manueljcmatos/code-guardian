"""Tests for the Scanner class."""
import os
import tempfile
import textwrap
from pathlib import Path

import pytest

from codeguardian.scanner import Scanner, ScanResult


@pytest.fixture
def scanner():
    """Create a default Scanner instance."""
    return Scanner()


@pytest.fixture
def vulnerable_file(tmp_path):
    """Create a temporary Python file with known vulnerabilities."""
    code = textwrap.dedent("""\
        import hashlib
        import subprocess
        import sqlite3

        PASSWORD = "super_secret_password_123"

        def get_user(user_id):
            conn = sqlite3.connect("db.sqlite")
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users WHERE id=" + user_id)
            return cursor.fetchone()

        def run_command(cmd):
            subprocess.call(cmd, shell=True)

        def hash_password(pw):
            return hashlib.md5(pw.encode()).hexdigest()

        def dangerous(code_str):
            return eval(code_str)

        def process(items=[]):
            items.append("x")
            return items

        def broken():
            return 42
            print("unreachable")
    """)
    filepath = tmp_path / "vulnerable.py"
    filepath.write_text(code, encoding="utf-8")
    return filepath


@pytest.fixture
def clean_file(tmp_path):
    """Create a temporary Python file with no issues."""
    code = textwrap.dedent("""\
        import os
        from typing import Optional

        def get_env(key: str, default: Optional[str] = None) -> str:
            value = os.environ.get(key, default)
            if value is None:
                raise ValueError(f"Missing env var: {key}")
            return value
    """)
    filepath = tmp_path / "clean.py"
    filepath.write_text(code, encoding="utf-8")
    return filepath


class TestScanner:
    """Tests for Scanner.scan()."""

    def test_scan_vulnerable_file_finds_issues(self, scanner, vulnerable_file):
        results = scanner.scan(str(vulnerable_file))
        assert len(results) > 0
        rule_ids = {r.rule_id for r in results}
        # Should detect at minimum: SQL injection, shell injection, weak crypto, eval, mutable default
        assert "CG-S001" in rule_ids, "Should detect SQL injection"
        assert "CG-S004" in rule_ids, "Should detect shell injection"
        assert "CG-S005" in rule_ids, "Should detect weak crypto"
        assert "CG-S002" in rule_ids, "Should detect eval usage"
        assert "CG-Q003" in rule_ids, "Should detect mutable default arg"

    def test_scan_clean_file_no_critical(self, scanner, clean_file):
        results = scanner.scan(str(clean_file), min_severity="high")
        assert len(results) == 0, "Clean file should have no high/critical issues"

    def test_scan_directory(self, scanner, vulnerable_file, clean_file):
        results = scanner.scan(str(vulnerable_file.parent))
        assert len(results) > 0

    def test_scan_nonexistent_file(self, scanner, tmp_path):
        results = scanner.scan(str(tmp_path / "nonexistent.py"))
        assert results == []

    def test_scan_severity_filter(self, scanner, vulnerable_file):
        all_results = scanner.scan(str(vulnerable_file), min_severity="low")
        critical_only = scanner.scan(str(vulnerable_file), min_severity="critical")
        assert len(all_results) >= len(critical_only)
        for r in critical_only:
            assert r.severity == "critical"

    def test_scan_results_sorted_by_severity(self, scanner, vulnerable_file):
        results = scanner.scan(str(vulnerable_file))
        severity_order = {"critical": 3, "high": 2, "medium": 1, "low": 0}
        for i in range(len(results) - 1):
            current = severity_order.get(results[i].severity, 0)
            nxt = severity_order.get(results[i + 1].severity, 0)
            assert current >= nxt, "Results should be sorted by severity descending"

    def test_scan_result_has_code_snippet(self, scanner, vulnerable_file):
        results = scanner.scan(str(vulnerable_file))
        for r in results:
            if r.line > 0:
                assert isinstance(r.code_snippet, str)

    def test_scan_result_to_dict(self, scanner, vulnerable_file):
        results = scanner.scan(str(vulnerable_file))
        assert len(results) > 0
        d = results[0].to_dict()
        assert "file" in d
        assert "rule_id" in d
        assert "severity" in d
        assert "message" in d

    def test_scan_skips_venv(self, scanner, tmp_path):
        venv_dir = tmp_path / "venv" / "lib"
        venv_dir.mkdir(parents=True)
        bad_file = venv_dir / "bad.py"
        bad_file.write_text("eval(input())\n", encoding="utf-8")
        results = scanner.scan(str(tmp_path))
        # venv files should be skipped
        assert all("venv" not in r.file for r in results)


class TestScannerStats:
    """Tests for Scanner.get_stats()."""

    def test_stats_basic(self, scanner, clean_file):
        stats = scanner.get_stats(str(clean_file))
        assert stats["files"] == 1
        assert stats["lines"] > 0
        assert stats["functions"] >= 1

    def test_stats_directory(self, scanner, vulnerable_file, clean_file):
        stats = scanner.get_stats(str(vulnerable_file.parent))
        assert stats["files"] >= 2

    def test_stats_type_coverage(self, scanner, clean_file):
        stats = scanner.get_stats(str(clean_file))
        # clean_file has type hints on all args
        assert stats["type_coverage"] > 0

    def test_stats_complexity(self, scanner, clean_file):
        stats = scanner.get_stats(str(clean_file))
        assert stats["avg_complexity"] >= 1.0

    def test_stats_empty_dir(self, scanner, tmp_path):
        stats = scanner.get_stats(str(tmp_path))
        assert stats["files"] == 0
        assert stats["lines"] == 0
        assert stats["type_coverage"] == 0.0
        assert stats["avg_complexity"] == 0.0
