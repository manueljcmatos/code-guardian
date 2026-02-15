```
   ____          _       ____                     _ _
  / ___|___   __| | ___ / ___|_   _  __ _ _ __ __| (_) __ _ _ __
 | |   / _ \ / _` |/ _ \ |  _| | | |/ _` | '__/ _` | |/ _` | '_ \
 | |__| (_) | (_| |  __/ |_| | |_| | (_| | | | (_| | | (_| | | | |
  \____\___/ \__,_|\___|\____|\__,_|\__,_|_|  \__,_|_|\__,_|_| |_|
```

<p align="center">
  <strong>AI-Powered Code Review & Security Analysis Tool</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square&logo=python&logoColor=white" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/security-analysis-critical?style=flat-square&logo=shield&logoColor=white" alt="Security Analysis">
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="License MIT">
  <img src="https://img.shields.io/badge/code%20style-black-000000?style=flat-square" alt="Code Style">
  <img src="https://img.shields.io/badge/type%20checked-mypy-blue?style=flat-square" alt="Type Checked">
</p>

---

An intelligent code review and security analysis tool that scans your codebase for vulnerabilities, code smells, and anti-patterns. Uses AST analysis and pattern matching to find issues before they reach production.

## Features

| Feature | Description |
|---|---|
| **SQL Injection Detection** | Finds unsafe string formatting in database queries |
| **XSS Detection** | Identifies potential cross-site scripting vulnerabilities |
| **Hardcoded Secrets** | Detects passwords, API keys, and tokens in source code |
| **Insecure Dependencies** | Checks for usage of dangerous functions like `eval()` and `exec()` |
| **Code Complexity Analysis** | Calculates cyclomatic complexity per function |
| **Dead Code Detection** | Identifies unreachable code after return/raise statements |
| **Type Hint Coverage** | Reports percentage of function arguments with type annotations |
| **Custom Rule Engine** | Extensible rule system -- add your own security checks |
| **CI/CD Integration** | Exit codes and SARIF output for pipeline integration |
| **JSON/SARIF Reports** | Machine-readable output for integration with other tools |

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/code-guardian.git
cd code-guardian

# Install in development mode
pip install -e ".[dev]"

# Or install directly
pip install .
```

## Quick Start

```bash
# Scan current directory
codeguardian scan .

# Scan a specific file with JSON output
codeguardian scan myapp.py --format json

# Only show high and critical severity issues
codeguardian scan . --severity high

# Save report to a file
codeguardian scan . --format sarif --output report.sarif

# View code statistics
codeguardian stats .

# List all available rules
codeguardian rules
```

## Usage

### Scanning for Vulnerabilities

```bash
$ codeguardian scan ./myproject

CodeGuardian Security Report
============================
Target: ./myproject
Files scanned: 42
Issues found: 7

[CRITICAL] CG-S001 - SQL Injection Risk
  File: myproject/db.py:23
  Code: cursor.execute("SELECT * FROM users WHERE id=" + user_id)
  Fix:  Use parameterized queries instead of string concatenation

[HIGH] CG-S003 - Hardcoded Secret
  File: myproject/config.py:8
  Code: API_KEY = "sk-1234567890abcdef"
  Fix:  Use environment variables or a secrets manager

Summary: 2 critical, 3 high, 1 medium, 1 low
```

### Code Statistics

```bash
$ codeguardian stats ./myproject

Code Statistics for: ./myproject
   Files scanned:    42
   Lines of code:    3,847
   Functions:        156
   Classes:          23
   Type hint coverage: 67.3%
   Avg complexity:   4.2
```

### Available Rules

```bash
$ codeguardian rules

Available Rules:

  [CG-S001] SQL Injection Detection
     Severity: critical | Category: security
     Detects string concatenation or formatting in SQL execute() calls

  [CG-S002] Insecure Eval/Exec
     Severity: critical | Category: security
     Detects usage of eval() or exec() with dynamic input

  ...
```

## Configuration

Create a `.codeguardian.json` file in your project root:

```json
{
  "exclude_rules": ["CG-Q003"],
  "exclude_paths": ["tests/", "migrations/"],
  "min_severity": "medium",
  "custom_patterns": [
    {
      "id": "CUSTOM-001",
      "name": "Internal API Usage",
      "pattern": "requests\\.get\\([\"']http://internal",
      "severity": "high",
      "message": "Do not hardcode internal API URLs"
    }
  ]
}
```

## CI/CD Integration

### GitHub Actions

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  codeguardian:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install code-guardian
      - run: codeguardian scan . --format sarif --output results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

### GitLab CI

```yaml
security-scan:
  image: python:3.11
  script:
    - pip install code-guardian
    - codeguardian scan . --format json --output gl-code-quality-report.json
  artifacts:
    reports:
      codequality: gl-code-quality-report.json
```

### Pre-commit Hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/yourusername/code-guardian
    rev: v1.0.0
    hooks:
      - id: codeguardian
        args: ["--severity", "high"]
```

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | No high or critical issues found |
| `1` | High severity issues found |
| `2` | Critical severity issues found |

## Architecture

```
codeguardian/
  __init__.py      # Package metadata
  __main__.py      # Entry point for python -m codeguardian
  cli.py           # Click-based CLI interface
  scanner.py       # File discovery and orchestration
  rules.py         # Rule engine with AST visitors and regex patterns
  reporter.py      # Output formatting (text, JSON, SARIF)
```

The scanner reads Python source files, parses them into ASTs, and runs each registered rule against the tree. Rules can be AST-based (using `ast.NodeVisitor`) or regex-based (for patterns that are simpler to express as text matches). Results are aggregated, deduplicated, and passed to the reporter for output formatting.

## Contributing

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/new-rule`)
3. Write tests for your changes
4. Run the test suite (`pytest`)
5. Commit your changes (`git commit -am 'Add new rule: detect XYZ'`)
6. Push to the branch (`git push origin feature/new-rule`)
7. Open a Pull Request

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
