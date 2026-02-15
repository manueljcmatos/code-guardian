"""Main scanner module that orchestrates security and quality checks."""
import ast
import os
import re
from pathlib import Path
from typing import List, Optional, Dict, Any
from dataclasses import dataclass, field
from .rules import RuleEngine, Finding


@dataclass
class ScanResult:
    """Represents a single finding from the scanner."""
    file: str
    line: int
    column: int
    rule_id: str
    rule_name: str
    severity: str
    category: str
    message: str
    code_snippet: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "category": self.category,
            "message": self.message,
            "code_snippet": self.code_snippet,
        }


SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

SKIP_DIRS = frozenset({
    "venv", ".venv", "env", ".env", "node_modules", "__pycache__",
    ".git", "dist", "build", ".tox", ".mypy_cache", ".pytest_cache",
    ".eggs", "*.egg-info",
})


class Scanner:
    """Main code scanner that orchestrates security and quality checks.

    The scanner discovers Python files, parses them into ASTs, and delegates
    analysis to the RuleEngine. Results are collected, filtered by severity,
    and returned in ranked order.
    """

    def __init__(self, config_path: Optional[str] = None):
        self.engine = RuleEngine(config_path)

    def scan(self, path: str, min_severity: str = "low") -> List[ScanResult]:
        """Scan files at the given path and return findings.

        Args:
            path: File or directory to scan.
            min_severity: Minimum severity level to include in results.

        Returns:
            List of ScanResult objects sorted by severity (highest first).
        """
        min_level = SEVERITY_ORDER.get(min_severity, 0)
        results: List[ScanResult] = []
        target = Path(path)

        if target.is_file():
            results.extend(self._scan_file(target))
        elif target.is_dir():
            for py_file in target.rglob("*.py"):
                if self._should_skip(py_file):
                    continue
                results.extend(self._scan_file(py_file))

        # Filter by minimum severity
        results = [r for r in results if SEVERITY_ORDER.get(r.severity, 0) >= min_level]

        # Sort by severity descending, then by file and line
        return sorted(results, key=lambda r: (-SEVERITY_ORDER.get(r.severity, 0), r.file, r.line))

    def _should_skip(self, path: Path) -> bool:
        """Check if a file should be skipped based on its path."""
        return any(part in SKIP_DIRS for part in path.parts)

    def _scan_file(self, filepath: Path) -> List[ScanResult]:
        """Scan a single Python file using both AST and regex analysis."""
        results: List[ScanResult] = []

        try:
            source = filepath.read_text(encoding="utf-8", errors="ignore")
            lines = source.splitlines()
        except (OSError, IOError):
            return results

        # AST-based analysis
        try:
            tree = ast.parse(source, filename=str(filepath))
            findings = self.engine.analyze_ast(tree, source, str(filepath))
            for f in findings:
                snippet = lines[f.line - 1].strip() if 0 < f.line <= len(lines) else ""
                results.append(ScanResult(
                    file=str(filepath),
                    line=f.line,
                    column=f.column,
                    rule_id=f.rule_id,
                    rule_name=f.rule_name,
                    severity=f.severity,
                    category=f.category,
                    message=f.message,
                    code_snippet=snippet,
                ))
        except SyntaxError:
            pass  # Skip files with syntax errors

        # Regex-based analysis (catches patterns not easily expressed in AST)
        regex_findings = self.engine.analyze_regex(source, str(filepath))
        for f in regex_findings:
            snippet = lines[f.line - 1].strip() if 0 < f.line <= len(lines) else ""
            results.append(ScanResult(
                file=str(filepath),
                line=f.line,
                column=f.column,
                rule_id=f.rule_id,
                rule_name=f.rule_name,
                severity=f.severity,
                category=f.category,
                message=f.message,
                code_snippet=snippet,
            ))

        return results

    def get_stats(self, path: str) -> Dict[str, Any]:
        """Gather code quality statistics for the given path.

        Returns a dictionary with keys: files, lines, functions, classes,
        type_coverage (percentage), avg_complexity.
        """
        target = Path(path)
        stats: Dict[str, Any] = {
            "files": 0,
            "lines": 0,
            "functions": 0,
            "classes": 0,
            "typed_args": 0,
            "total_args": 0,
            "complexities": [],
        }

        if target.is_file():
            files = [target]
        else:
            files = [f for f in target.rglob("*.py") if not self._should_skip(f)]

        for filepath in files:
            try:
                source = filepath.read_text(encoding="utf-8", errors="ignore")
                tree = ast.parse(source)
            except Exception:
                continue

            stats["files"] += 1
            stats["lines"] += len(source.splitlines())

            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    stats["functions"] += 1
                    complexity = self._calc_complexity(node)
                    stats["complexities"].append(complexity)

                    # Count type hint coverage for arguments
                    for arg in node.args.args:
                        stats["total_args"] += 1
                        if arg.annotation is not None:
                            stats["typed_args"] += 1
                    # Also count *args and **kwargs
                    if node.args.vararg:
                        stats["total_args"] += 1
                        if node.args.vararg.annotation is not None:
                            stats["typed_args"] += 1
                    if node.args.kwarg:
                        stats["total_args"] += 1
                        if node.args.kwarg.annotation is not None:
                            stats["typed_args"] += 1

                elif isinstance(node, ast.ClassDef):
                    stats["classes"] += 1

        # Calculate derived metrics
        type_coverage = (
            (stats["typed_args"] / stats["total_args"] * 100)
            if stats["total_args"] > 0
            else 0.0
        )
        avg_complexity = (
            sum(stats["complexities"]) / len(stats["complexities"])
            if stats["complexities"]
            else 0.0
        )

        return {
            "files": stats["files"],
            "lines": stats["lines"],
            "functions": stats["functions"],
            "classes": stats["classes"],
            "type_coverage": type_coverage,
            "avg_complexity": avg_complexity,
        }

    @staticmethod
    def _calc_complexity(node: ast.AST) -> int:
        """Calculate cyclomatic complexity for a function node.

        Starts at 1 and increments for each branching construct:
        if, elif, for, while, except, and, or, assert, with.
        """
        complexity = 1
        for child in ast.walk(node):
            if isinstance(child, (ast.If, ast.While, ast.For)):
                complexity += 1
            elif isinstance(child, ast.ExceptHandler):
                complexity += 1
            elif isinstance(child, ast.BoolOp):
                # Each 'and'/'or' adds branches
                complexity += len(child.values) - 1
            elif isinstance(child, ast.Assert):
                complexity += 1
        return complexity
