"""Command-line interface for CodeGuardian."""
import click
import json
import sys
import os
from pathlib import Path
from .scanner import Scanner
from .reporter import Reporter, ReportFormat
from .rules import RuleEngine


@click.group()
@click.version_option(version="1.0.0")
def main():
    """CodeGuardian - Intelligent code review and security scanner."""
    pass


@main.command()
@click.argument("path", default=".")
@click.option("--format", "-f", "fmt", type=click.Choice(["text", "json", "sarif"]), default="text",
              help="Output format for the report.")
@click.option("--severity", "-s", type=click.Choice(["low", "medium", "high", "critical"]), default="low",
              help="Minimum severity level to report.")
@click.option("--output", "-o", type=click.Path(), default=None,
              help="Write report to a file instead of stdout.")
@click.option("--config", "-c", type=click.Path(exists=True), default=None,
              help="Path to a .codeguardian.json config file.")
@click.option("--fix", is_flag=True, help="Auto-fix issues where possible.")
def scan(path, fmt, severity, output, config, fix):
    """Scan a file or directory for security issues and code smells."""
    target = Path(path)
    if not target.exists():
        click.echo(f"Error: path '{path}' does not exist.", err=True)
        sys.exit(1)

    scanner = Scanner(config_path=config)
    results = scanner.scan(path, min_severity=severity)

    reporter = Reporter(ReportFormat(fmt))
    report = reporter.generate(results, target_path=path)

    if output:
        Path(output).write_text(report, encoding="utf-8")
        click.echo(f"Report saved to {output}")
    else:
        click.echo(report)

    # Exit code based on findings
    critical = sum(1 for r in results if r.severity == "critical")
    high = sum(1 for r in results if r.severity == "high")
    if critical > 0:
        sys.exit(2)
    elif high > 0:
        sys.exit(1)


@main.command()
@click.argument("path", default=".")
def stats(path):
    """Show code quality statistics."""
    target = Path(path)
    if not target.exists():
        click.echo(f"Error: path '{path}' does not exist.", err=True)
        sys.exit(1)

    scanner = Scanner()
    statistics = scanner.get_stats(path)
    click.echo(f"\nCode Statistics for: {path}")
    click.echo(f"   Files scanned:      {statistics['files']}")
    click.echo(f"   Lines of code:      {statistics['lines']:,}")
    click.echo(f"   Functions:          {statistics['functions']}")
    click.echo(f"   Classes:            {statistics['classes']}")
    click.echo(f"   Type hint coverage: {statistics['type_coverage']:.1f}%")
    click.echo(f"   Avg complexity:     {statistics['avg_complexity']:.1f}")
    click.echo()


@main.command()
def rules():
    """List all available security rules."""
    engine = RuleEngine()
    click.echo("\nAvailable Rules:\n")
    for rule in engine.get_rules():
        severity_markers = {
            "critical": "[CRIT]",
            "high": "[HIGH]",
            "medium": "[MED ]",
            "low": "[LOW ]",
        }
        marker = severity_markers.get(rule.severity, "[    ]")
        click.echo(f"  {marker} [{rule.id}] {rule.name}")
        click.echo(f"        Severity: {rule.severity} | Category: {rule.category}")
        click.echo(f"        {rule.description}")
        click.echo()
