"""Report generation in multiple formats: text, JSON, and SARIF."""
import json
from enum import Enum
from typing import List, Any, Dict
from datetime import datetime, timezone


class ReportFormat(Enum):
    """Supported output formats."""
    text = "text"
    json = "json"
    sarif = "sarif"


class Reporter:
    """Generates reports from scan results in various formats."""

    def __init__(self, fmt: ReportFormat = ReportFormat.text):
        self.format = fmt

    def generate(self, results: list, target_path: str = ".") -> str:
        """Generate a report string from a list of ScanResult objects."""
        if self.format == ReportFormat.json:
            return self._generate_json(results, target_path)
        elif self.format == ReportFormat.sarif:
            return self._generate_sarif(results, target_path)
        else:
            return self._generate_text(results, target_path)

    # ------------------------------------------------------------------
    # Text format
    # ------------------------------------------------------------------
    def _generate_text(self, results: list, target_path: str) -> str:
        lines: List[str] = []
        lines.append("")
        lines.append("=" * 60)
        lines.append("  CodeGuardian Security Report")
        lines.append("=" * 60)
        lines.append(f"  Target:  {target_path}")
        lines.append(f"  Date:    {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"  Issues:  {len(results)}")
        lines.append("=" * 60)
        lines.append("")

        if not results:
            lines.append("  No issues found. Your code looks clean!")
            lines.append("")
            return "\n".join(lines)

        severity_tag = {
            "critical": "CRITICAL",
            "high": "HIGH",
            "medium": "MEDIUM",
            "low": "LOW",
        }

        for r in results:
            tag = severity_tag.get(r.severity, "INFO")
            lines.append(f"  [{tag}] {r.rule_id} - {r.rule_name}")
            lines.append(f"    File: {r.file}:{r.line}:{r.column}")
            if r.code_snippet:
                lines.append(f"    Code: {r.code_snippet}")
            lines.append(f"    {r.message}")
            lines.append("")

        # Summary
        counts: Dict[str, int] = {}
        for r in results:
            counts[r.severity] = counts.get(r.severity, 0) + 1

        summary_parts = []
        for sev in ["critical", "high", "medium", "low"]:
            if sev in counts:
                summary_parts.append(f"{counts[sev]} {sev}")

        lines.append("-" * 60)
        lines.append(f"  Summary: {', '.join(summary_parts)}")
        lines.append("-" * 60)
        lines.append("")

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # JSON format
    # ------------------------------------------------------------------
    def _generate_json(self, results: list, target_path: str) -> str:
        report = {
            "tool": "CodeGuardian",
            "version": "1.0.0",
            "target": target_path,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total": len(results),
                "critical": sum(1 for r in results if r.severity == "critical"),
                "high": sum(1 for r in results if r.severity == "high"),
                "medium": sum(1 for r in results if r.severity == "medium"),
                "low": sum(1 for r in results if r.severity == "low"),
            },
            "findings": [r.to_dict() for r in results],
        }
        return json.dumps(report, indent=2, ensure_ascii=False)

    # ------------------------------------------------------------------
    # SARIF format (Static Analysis Results Interchange Format)
    # ------------------------------------------------------------------
    def _generate_sarif(self, results: list, target_path: str) -> str:
        """Generate SARIF v2.1.0 compatible output.

        SARIF is the standard format consumed by GitHub Code Scanning,
        Azure DevOps, and other security tools.
        """
        sarif_severity = {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
        }

        # Collect unique rules
        seen_rules: Dict[str, Dict[str, Any]] = {}
        for r in results:
            if r.rule_id not in seen_rules:
                seen_rules[r.rule_id] = {
                    "id": r.rule_id,
                    "name": r.rule_name,
                    "shortDescription": {"text": r.rule_name},
                    "defaultConfiguration": {
                        "level": sarif_severity.get(r.severity, "note"),
                    },
                    "properties": {
                        "tags": [r.category],
                    },
                }

        # Build results
        sarif_results = []
        for r in results:
            sarif_results.append({
                "ruleId": r.rule_id,
                "level": sarif_severity.get(r.severity, "note"),
                "message": {"text": r.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": r.file},
                            "region": {
                                "startLine": r.line,
                                "startColumn": r.column + 1,
                            },
                        }
                    }
                ],
            })

        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "CodeGuardian",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/yourusername/code-guardian",
                            "rules": list(seen_rules.values()),
                        }
                    },
                    "results": sarif_results,
                }
            ],
        }

        return json.dumps(sarif, indent=2, ensure_ascii=False)
