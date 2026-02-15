"""Security rule engine with AST visitors and regex-based pattern matching.

This module defines the core rule system for CodeGuardian. Rules can be:
- AST-based: implemented as ast.NodeVisitor subclasses for structural analysis
- Regex-based: pattern matching against source code text

The RuleEngine orchestrates both analysis modes and collects findings.
"""
import ast
import re
import json
from pathlib import Path
from typing import List, Optional, Callable, Dict, Any, Set
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class Rule:
    """Definition of a single analysis rule."""
    id: str
    name: str
    description: str
    severity: str       # "critical", "high", "medium", "low"
    category: str       # "security", "quality", "style"
    enabled: bool = True


@dataclass
class Finding:
    """A single issue found by the scanner."""
    rule_id: str
    rule_name: str
    severity: str
    category: str
    message: str
    line: int
    column: int = 0


# ---------------------------------------------------------------------------
# AST-based checkers
# ---------------------------------------------------------------------------

class SQLInjectionChecker(ast.NodeVisitor):
    """CG-S001: Detect SQL injection via string formatting in execute() calls."""

    RULE = Rule(
        id="CG-S001",
        name="SQL Injection Risk",
        severity="critical",
        category="security",
        description=(
            "Detects string concatenation or f-string formatting inside "
            "database execute() calls, which can lead to SQL injection."
        ),
    )

    def __init__(self) -> None:
        self.findings: List[Finding] = []

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        # Match: cursor.execute(...) or conn.execute(...)
        if self._is_execute_call(node) and node.args:
            first_arg = node.args[0]
            if self._is_dynamic_string(first_arg):
                self.findings.append(Finding(
                    rule_id=self.RULE.id,
                    rule_name=self.RULE.name,
                    severity=self.RULE.severity,
                    category=self.RULE.category,
                    message="Possible SQL injection: use parameterized queries instead of string formatting.",
                    line=node.lineno,
                    column=node.col_offset,
                ))
        self.generic_visit(node)

    @staticmethod
    def _is_execute_call(node: ast.Call) -> bool:
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("execute", "executemany"):
            return True
        if isinstance(node.func, ast.Name) and node.func.id in ("execute", "executemany"):
            return True
        return False

    @staticmethod
    def _is_dynamic_string(node: ast.AST) -> bool:
        """Check if a node represents a dynamically constructed string."""
        # f-string
        if isinstance(node, ast.JoinedStr):
            return True
        # "..." % (...)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            return True
        # "..." + variable
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return True
        # "...".format(...)
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "format"):
            return True
        return False


class EvalExecChecker(ast.NodeVisitor):
    """CG-S002: Detect usage of eval() and exec()."""

    RULE = Rule(
        id="CG-S002",
        name="Insecure eval/exec Usage",
        severity="critical",
        category="security",
        description="Detects usage of eval() or exec() which can execute arbitrary code.",
    )

    def __init__(self) -> None:
        self.findings: List[Finding] = []

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
            self.findings.append(Finding(
                rule_id=self.RULE.id,
                rule_name=self.RULE.name,
                severity=self.RULE.severity,
                category=self.RULE.category,
                message=f"Use of {node.func.id}() is dangerous and can lead to arbitrary code execution.",
                line=node.lineno,
                column=node.col_offset,
            ))
        self.generic_visit(node)


class ShellInjectionChecker(ast.NodeVisitor):
    """CG-S004: Detect subprocess calls with shell=True."""

    RULE = Rule(
        id="CG-S004",
        name="Shell Injection Risk",
        severity="high",
        category="security",
        description="Detects subprocess calls with shell=True which can lead to shell injection.",
    )

    SUBPROCESS_FUNCS = {"call", "check_call", "check_output", "run", "Popen"}

    def __init__(self) -> None:
        self.findings: List[Finding] = []

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        func_name = self._get_func_name(node)
        if func_name in self.SUBPROCESS_FUNCS:
            for kw in node.keywords:
                if kw.arg == "shell" and self._is_truthy(kw.value):
                    self.findings.append(Finding(
                        rule_id=self.RULE.id,
                        rule_name=self.RULE.name,
                        severity=self.RULE.severity,
                        category=self.RULE.category,
                        message=f"subprocess.{func_name}() called with shell=True; risk of shell injection.",
                        line=node.lineno,
                        column=node.col_offset,
                    ))
        self.generic_visit(node)

    @staticmethod
    def _get_func_name(node: ast.Call) -> str:
        if isinstance(node.func, ast.Attribute):
            return node.func.attr
        if isinstance(node.func, ast.Name):
            return node.func.id
        return ""

    @staticmethod
    def _is_truthy(node: ast.AST) -> bool:
        if isinstance(node, ast.Constant):
            return bool(node.value)
        # If it's not a constant, assume it could be truthy
        if isinstance(node, ast.Name) and node.id == "True":
            return True
        return isinstance(node, ast.NameConstant) if hasattr(ast, "NameConstant") else False


class WeakCryptoChecker(ast.NodeVisitor):
    """CG-S005: Detect usage of weak cryptographic hash functions."""

    RULE = Rule(
        id="CG-S005",
        name="Weak Cryptographic Hash",
        severity="high",
        category="security",
        description="Detects usage of MD5 or SHA1 for hashing, which are cryptographically weak.",
    )

    WEAK_HASHES = {"md5", "sha1"}

    def __init__(self) -> None:
        self.findings: List[Finding] = []

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        # hashlib.md5() / hashlib.sha1()
        if isinstance(node.func, ast.Attribute) and node.func.attr in self.WEAK_HASHES:
            self.findings.append(Finding(
                rule_id=self.RULE.id,
                rule_name=self.RULE.name,
                severity=self.RULE.severity,
                category=self.RULE.category,
                message=f"Use of {node.func.attr}() is cryptographically weak. Consider SHA-256 or better.",
                line=node.lineno,
                column=node.col_offset,
            ))
        # hashlib.new("md5")
        if (isinstance(node.func, ast.Attribute) and node.func.attr == "new"
                and node.args and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and node.args[0].value.lower() in self.WEAK_HASHES):
            self.findings.append(Finding(
                rule_id=self.RULE.id,
                rule_name=self.RULE.name,
                severity=self.RULE.severity,
                category=self.RULE.category,
                message=f"hashlib.new('{node.args[0].value}') is cryptographically weak.",
                line=node.lineno,
                column=node.col_offset,
            ))
        self.generic_visit(node)


class BareExceptChecker(ast.NodeVisitor):
    """CG-Q001: Detect bare except clauses."""

    RULE = Rule(
        id="CG-Q001",
        name="Bare Except Clause",
        severity="medium",
        category="quality",
        description="Bare except clauses catch all exceptions including SystemExit and KeyboardInterrupt.",
    )

    def __init__(self) -> None:
        self.findings: List[Finding] = []

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:  # noqa: N802
        if node.type is None:
            self.findings.append(Finding(
                rule_id=self.RULE.id,
                rule_name=self.RULE.name,
                severity=self.RULE.severity,
                category=self.RULE.category,
                message="Bare 'except:' catches all exceptions. Specify the exception type.",
                line=node.lineno,
                column=node.col_offset,
            ))
        self.generic_visit(node)


class AssertInProductionChecker(ast.NodeVisitor):
    """CG-Q002: Detect assert statements which are stripped with -O flag."""

    RULE = Rule(
        id="CG-Q002",
        name="Assert in Production Code",
        severity="low",
        category="quality",
        description="Assert statements are removed when Python runs with -O. Do not use for validation.",
    )

    def __init__(self) -> None:
        self.findings: List[Finding] = []

    def visit_Assert(self, node: ast.Assert) -> None:  # noqa: N802
        self.findings.append(Finding(
            rule_id=self.RULE.id,
            rule_name=self.RULE.name,
            severity=self.RULE.severity,
            category=self.RULE.category,
            message="Assert statements are removed with python -O. Use proper validation instead.",
            line=node.lineno,
            column=node.col_offset,
        ))
        self.generic_visit(node)


class MutableDefaultArgChecker(ast.NodeVisitor):
    """CG-Q003: Detect mutable default arguments in function definitions."""

    RULE = Rule(
        id="CG-Q003",
        name="Mutable Default Argument",
        severity="medium",
        category="quality",
        description="Mutable default arguments (list, dict, set) are shared across calls.",
    )

    def __init__(self) -> None:
        self.findings: List[Finding] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        self._check_defaults(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:  # noqa: N802
        self._check_defaults(node)
        self.generic_visit(node)

    def _check_defaults(self, node: ast.AST) -> None:
        for default in node.args.defaults + node.args.kw_defaults:
            if default is None:
                continue
            if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                self.findings.append(Finding(
                    rule_id=self.RULE.id,
                    rule_name=self.RULE.name,
                    severity=self.RULE.severity,
                    category=self.RULE.category,
                    message="Mutable default argument detected. Use None and create inside the function.",
                    line=default.lineno,
                    column=default.col_offset,
                ))
            elif isinstance(default, ast.Call):
                # e.g., dict(), list(), set()
                if isinstance(default.func, ast.Name) and default.func.id in ("list", "dict", "set"):
                    self.findings.append(Finding(
                        rule_id=self.RULE.id,
                        rule_name=self.RULE.name,
                        severity=self.RULE.severity,
                        category=self.RULE.category,
                        message=f"Mutable default argument {default.func.id}(). Use None and create inside the function.",
                        line=default.lineno,
                        column=default.col_offset,
                    ))


class DebugCodeChecker(ast.NodeVisitor):
    """CG-Q004: Detect debug statements left in code."""

    RULE = Rule(
        id="CG-Q004",
        name="Debug Code Left In",
        severity="low",
        category="quality",
        description="Detects print(), breakpoint(), and pdb calls that should not be in production.",
    )

    DEBUG_FUNCS = {"print", "breakpoint", "pprint"}

    def __init__(self) -> None:
        self.findings: List[Finding] = []

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        name = ""
        if isinstance(node.func, ast.Name):
            name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            # pdb.set_trace()
            if (isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "pdb"
                    and node.func.attr == "set_trace"):
                name = "pdb.set_trace"

        if name in self.DEBUG_FUNCS or name == "pdb.set_trace":
            self.findings.append(Finding(
                rule_id=self.RULE.id,
                rule_name=self.RULE.name,
                severity=self.RULE.severity,
                category=self.RULE.category,
                message=f"Debug statement '{name}()' found. Remove before deploying to production.",
                line=node.lineno,
                column=node.col_offset,
            ))
        self.generic_visit(node)


class DeadCodeChecker(ast.NodeVisitor):
    """CG-Q005: Detect unreachable code after return/raise/break/continue."""

    RULE = Rule(
        id="CG-Q005",
        name="Dead Code Detected",
        severity="low",
        category="quality",
        description="Detects unreachable code placed after return, raise, break, or continue.",
    )

    TERMINAL = (ast.Return, ast.Raise, ast.Break, ast.Continue)

    def __init__(self) -> None:
        self.findings: List[Finding] = []

    def _check_body(self, stmts: List[ast.stmt]) -> None:
        for i, stmt in enumerate(stmts):
            if isinstance(stmt, self.TERMINAL) and i < len(stmts) - 1:
                next_stmt = stmts[i + 1]
                self.findings.append(Finding(
                    rule_id=self.RULE.id,
                    rule_name=self.RULE.name,
                    severity=self.RULE.severity,
                    category=self.RULE.category,
                    message="Unreachable code detected after return/raise/break/continue.",
                    line=next_stmt.lineno,
                    column=next_stmt.col_offset,
                ))
                break

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        self._check_body(node.body)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:  # noqa: N802
        self._check_body(node.body)
        self.generic_visit(node)

    def visit_If(self, node: ast.If) -> None:  # noqa: N802
        self._check_body(node.body)
        self._check_body(node.orelse)
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:  # noqa: N802
        self._check_body(node.body)
        self.generic_visit(node)

    def visit_While(self, node: ast.While) -> None:  # noqa: N802
        self._check_body(node.body)
        self.generic_visit(node)


# ---------------------------------------------------------------------------
# Regex-based patterns
# ---------------------------------------------------------------------------

@dataclass
class RegexRule:
    """A regex-based detection rule."""
    rule: Rule
    pattern: re.Pattern
    message: str


# Compiled regex patterns
_REGEX_RULES: List[RegexRule] = [
    RegexRule(
        rule=Rule(
            id="CG-S003",
            name="Hardcoded Secret",
            severity="high",
            category="security",
            description="Detects hardcoded passwords, API keys, tokens, and secrets in source code.",
        ),
        pattern=re.compile(
            r"""(?i)(?:password|passwd|pwd|secret|api_key|apikey|api_secret|token|access_token|auth_token|private_key)"""
            r"""\s*=\s*["\'][^"\']{8,}["\']""",
        ),
        message="Hardcoded secret detected. Use environment variables or a secrets manager.",
    ),
    RegexRule(
        rule=Rule(
            id="CG-S006",
            name="Hardcoded IP Address",
            severity="medium",
            category="security",
            description="Detects hardcoded IP addresses which may indicate environment-specific config.",
        ),
        pattern=re.compile(
            r"""["\'](?:\d{1,3}\.){3}\d{1,3}["\']""",
        ),
        message="Hardcoded IP address detected. Use configuration or environment variables.",
    ),
    RegexRule(
        rule=Rule(
            id="CG-S007",
            name="Potential XSS via Template",
            severity="high",
            category="security",
            description="Detects potential XSS in string formatting that includes HTML markup.",
        ),
        pattern=re.compile(
            r"""(?:"|')(?:<\w+[^>]*>).*?(?:\{.*?\}|%s|%\().*?(?:"|')""",
        ),
        message="Potential XSS: user input may be interpolated into HTML. Use proper escaping.",
    ),
]


# ---------------------------------------------------------------------------
# Rule Engine
# ---------------------------------------------------------------------------

# All AST checker classes
AST_CHECKERS = [
    SQLInjectionChecker,
    EvalExecChecker,
    ShellInjectionChecker,
    WeakCryptoChecker,
    BareExceptChecker,
    AssertInProductionChecker,
    MutableDefaultArgChecker,
    DebugCodeChecker,
    DeadCodeChecker,
]


class RuleEngine:
    """Orchestrates all analysis rules and produces findings.

    Supports loading configuration from a .codeguardian.json file to
    exclude rules, adjust severity, or add custom regex patterns.
    """

    def __init__(self, config_path: Optional[str] = None):
        self.excluded_rules: Set[str] = set()
        self.custom_regex_rules: List[RegexRule] = []
        self._load_config(config_path)

    def _load_config(self, config_path: Optional[str]) -> None:
        """Load configuration from JSON file."""
        path = Path(config_path) if config_path else Path(".codeguardian.json")
        if not path.is_file():
            return

        try:
            with open(path, encoding="utf-8") as f:
                config = json.load(f)
        except (json.JSONDecodeError, OSError):
            return

        self.excluded_rules = set(config.get("exclude_rules", []))

        for cp in config.get("custom_patterns", []):
            try:
                self.custom_regex_rules.append(RegexRule(
                    rule=Rule(
                        id=cp["id"],
                        name=cp["name"],
                        severity=cp.get("severity", "medium"),
                        category=cp.get("category", "custom"),
                        description=cp.get("description", cp.get("message", "")),
                    ),
                    pattern=re.compile(cp["pattern"]),
                    message=cp.get("message", "Custom rule violation."),
                ))
            except (KeyError, re.error):
                continue

    def get_rules(self) -> List[Rule]:
        """Return all registered rules."""
        rules: List[Rule] = []
        for checker_cls in AST_CHECKERS:
            rules.append(checker_cls.RULE)
        for rr in _REGEX_RULES:
            rules.append(rr.rule)
        for rr in self.custom_regex_rules:
            rules.append(rr.rule)
        return [r for r in rules if r.id not in self.excluded_rules]

    def analyze_ast(self, tree: ast.AST, source: str, filepath: str) -> List[Finding]:
        """Run all AST-based checkers on the given syntax tree."""
        findings: List[Finding] = []
        for checker_cls in AST_CHECKERS:
            if checker_cls.RULE.id in self.excluded_rules:
                continue
            checker = checker_cls()
            checker.visit(tree)
            findings.extend(checker.findings)
        return findings

    def analyze_regex(self, source: str, filepath: str) -> List[Finding]:
        """Run all regex-based rules against the source code."""
        findings: List[Finding] = []
        all_regex = _REGEX_RULES + self.custom_regex_rules

        lines = source.splitlines()
        for i, line in enumerate(lines, start=1):
            # Skip comments
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            for rr in all_regex:
                if rr.rule.id in self.excluded_rules:
                    continue
                if rr.pattern.search(line):
                    findings.append(Finding(
                        rule_id=rr.rule.id,
                        rule_name=rr.rule.name,
                        severity=rr.rule.severity,
                        category=rr.rule.category,
                        message=rr.message,
                        line=i,
                        column=0,
                    ))

        return findings
