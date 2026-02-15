"""Tests for individual security and quality rules."""
import ast
import textwrap
from typing import List

import pytest

from codeguardian.rules import (
    Finding,
    RuleEngine,
    SQLInjectionChecker,
    EvalExecChecker,
    ShellInjectionChecker,
    WeakCryptoChecker,
    BareExceptChecker,
    AssertInProductionChecker,
    MutableDefaultArgChecker,
    DebugCodeChecker,
    DeadCodeChecker,
)


def _run_ast_checker(checker_cls, code: str) -> List[Finding]:
    """Helper to run an AST checker on a code string."""
    tree = ast.parse(textwrap.dedent(code))
    checker = checker_cls()
    checker.visit(tree)
    return checker.findings


def _run_regex_engine(code: str) -> List[Finding]:
    """Helper to run all regex rules on a code string."""
    engine = RuleEngine()
    return engine.analyze_regex(textwrap.dedent(code), "test.py")


# ===================================================================
# SQL Injection (CG-S001)
# ===================================================================

class TestSQLInjection:

    def test_string_concat_in_execute(self):
        code = '''
        cursor.execute("SELECT * FROM users WHERE id=" + user_id)
        '''
        findings = _run_ast_checker(SQLInjectionChecker, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "CG-S001"

    def test_fstring_in_execute(self):
        code = '''
        cursor.execute(f"SELECT * FROM users WHERE id={user_id}")
        '''
        findings = _run_ast_checker(SQLInjectionChecker, code)
        assert len(findings) == 1

    def test_format_in_execute(self):
        code = '''
        cursor.execute("SELECT * FROM users WHERE id={}".format(user_id))
        '''
        findings = _run_ast_checker(SQLInjectionChecker, code)
        assert len(findings) == 1

    def test_percent_format_in_execute(self):
        code = '''
        cursor.execute("SELECT * FROM users WHERE id=%s" % user_id)
        '''
        findings = _run_ast_checker(SQLInjectionChecker, code)
        assert len(findings) == 1

    def test_parameterized_query_is_safe(self):
        code = '''
        cursor.execute("SELECT * FROM users WHERE id=?", (user_id,))
        '''
        findings = _run_ast_checker(SQLInjectionChecker, code)
        assert len(findings) == 0

    def test_static_string_is_safe(self):
        code = '''
        cursor.execute("SELECT * FROM users")
        '''
        findings = _run_ast_checker(SQLInjectionChecker, code)
        assert len(findings) == 0


# ===================================================================
# Eval/Exec (CG-S002)
# ===================================================================

class TestEvalExec:

    def test_eval_detected(self):
        findings = _run_ast_checker(EvalExecChecker, 'eval("1 + 1")')
        assert len(findings) == 1
        assert findings[0].rule_id == "CG-S002"

    def test_exec_detected(self):
        findings = _run_ast_checker(EvalExecChecker, 'exec("import os")')
        assert len(findings) == 1

    def test_no_false_positive_on_similar_name(self):
        code = '''
        def eval_model(model):
            return model.evaluate()
        '''
        findings = _run_ast_checker(EvalExecChecker, code)
        assert len(findings) == 0


# ===================================================================
# Shell Injection (CG-S004)
# ===================================================================

class TestShellInjection:

    def test_subprocess_call_shell_true(self):
        code = '''
        import subprocess
        subprocess.call("ls -la", shell=True)
        '''
        findings = _run_ast_checker(ShellInjectionChecker, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "CG-S004"

    def test_subprocess_run_shell_true(self):
        code = '''
        import subprocess
        subprocess.run(cmd, shell=True)
        '''
        findings = _run_ast_checker(ShellInjectionChecker, code)
        assert len(findings) == 1

    def test_subprocess_without_shell_is_safe(self):
        code = '''
        import subprocess
        subprocess.run(["ls", "-la"])
        '''
        findings = _run_ast_checker(ShellInjectionChecker, code)
        assert len(findings) == 0

    def test_popen_shell_true(self):
        code = '''
        import subprocess
        subprocess.Popen(cmd, shell=True)
        '''
        findings = _run_ast_checker(ShellInjectionChecker, code)
        assert len(findings) == 1


# ===================================================================
# Weak Crypto (CG-S005)
# ===================================================================

class TestWeakCrypto:

    def test_md5_detected(self):
        code = '''
        import hashlib
        hashlib.md5(b"data")
        '''
        findings = _run_ast_checker(WeakCryptoChecker, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "CG-S005"

    def test_sha1_detected(self):
        code = '''
        import hashlib
        hashlib.sha1(b"data")
        '''
        findings = _run_ast_checker(WeakCryptoChecker, code)
        assert len(findings) == 1

    def test_hashlib_new_md5(self):
        code = '''
        import hashlib
        hashlib.new("md5")
        '''
        findings = _run_ast_checker(WeakCryptoChecker, code)
        assert len(findings) == 1

    def test_sha256_is_safe(self):
        code = '''
        import hashlib
        hashlib.sha256(b"data")
        '''
        findings = _run_ast_checker(WeakCryptoChecker, code)
        assert len(findings) == 0


# ===================================================================
# Bare Except (CG-Q001)
# ===================================================================

class TestBareExcept:

    def test_bare_except_detected(self):
        code = '''
        try:
            pass
        except:
            pass
        '''
        findings = _run_ast_checker(BareExceptChecker, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "CG-Q001"

    def test_specific_except_is_fine(self):
        code = '''
        try:
            pass
        except ValueError:
            pass
        '''
        findings = _run_ast_checker(BareExceptChecker, code)
        assert len(findings) == 0

    def test_except_exception_is_fine(self):
        code = '''
        try:
            pass
        except Exception:
            pass
        '''
        findings = _run_ast_checker(BareExceptChecker, code)
        assert len(findings) == 0


# ===================================================================
# Assert in Production (CG-Q002)
# ===================================================================

class TestAssertInProduction:

    def test_assert_detected(self):
        code = '''
        def validate(x):
            assert x > 0
        '''
        findings = _run_ast_checker(AssertInProductionChecker, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "CG-Q002"

    def test_no_assert_clean(self):
        code = '''
        def validate(x):
            if x <= 0:
                raise ValueError("x must be positive")
        '''
        findings = _run_ast_checker(AssertInProductionChecker, code)
        assert len(findings) == 0


# ===================================================================
# Mutable Default Arguments (CG-Q003)
# ===================================================================

class TestMutableDefault:

    def test_list_default(self):
        code = '''
        def func(items=[]):
            pass
        '''
        findings = _run_ast_checker(MutableDefaultArgChecker, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "CG-Q003"

    def test_dict_default(self):
        code = '''
        def func(data={}):
            pass
        '''
        findings = _run_ast_checker(MutableDefaultArgChecker, code)
        assert len(findings) == 1

    def test_set_default(self):
        code = '''
        def func(items={1, 2, 3}):
            pass
        '''
        findings = _run_ast_checker(MutableDefaultArgChecker, code)
        assert len(findings) == 1

    def test_list_call_default(self):
        code = '''
        def func(items=list()):
            pass
        '''
        findings = _run_ast_checker(MutableDefaultArgChecker, code)
        assert len(findings) == 1

    def test_none_default_is_safe(self):
        code = '''
        def func(items=None):
            if items is None:
                items = []
        '''
        findings = _run_ast_checker(MutableDefaultArgChecker, code)
        assert len(findings) == 0

    def test_immutable_default_is_safe(self):
        code = '''
        def func(count=0, name="default", flag=True):
            pass
        '''
        findings = _run_ast_checker(MutableDefaultArgChecker, code)
        assert len(findings) == 0


# ===================================================================
# Debug Code (CG-Q004)
# ===================================================================

class TestDebugCode:

    def test_print_detected(self):
        code = '''
        def func():
            print("debug")
        '''
        findings = _run_ast_checker(DebugCodeChecker, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "CG-Q004"

    def test_breakpoint_detected(self):
        code = '''
        def func():
            breakpoint()
        '''
        findings = _run_ast_checker(DebugCodeChecker, code)
        assert len(findings) == 1

    def test_pdb_set_trace_detected(self):
        code = '''
        import pdb
        def func():
            pdb.set_trace()
        '''
        findings = _run_ast_checker(DebugCodeChecker, code)
        assert len(findings) == 1


# ===================================================================
# Dead Code (CG-Q005)
# ===================================================================

class TestDeadCode:

    def test_code_after_return(self):
        code = '''
        def func():
            return 42
            print("unreachable")
        '''
        findings = _run_ast_checker(DeadCodeChecker, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "CG-Q005"

    def test_code_after_raise(self):
        code = '''
        def func():
            raise ValueError("oops")
            x = 1
        '''
        findings = _run_ast_checker(DeadCodeChecker, code)
        assert len(findings) == 1

    def test_no_dead_code(self):
        code = '''
        def func():
            x = 1
            return x
        '''
        findings = _run_ast_checker(DeadCodeChecker, code)
        assert len(findings) == 0


# ===================================================================
# Regex Rules: Hardcoded Secrets (CG-S003)
# ===================================================================

class TestHardcodedSecrets:

    def test_password_string(self):
        code = '''
        PASSWORD = "my_super_secret_password"
        '''
        findings = _run_regex_engine(code)
        secret_findings = [f for f in findings if f.rule_id == "CG-S003"]
        assert len(secret_findings) == 1

    def test_api_key_string(self):
        code = '''
        api_key = "sk-1234567890abcdefghij"
        '''
        findings = _run_regex_engine(code)
        secret_findings = [f for f in findings if f.rule_id == "CG-S003"]
        assert len(secret_findings) == 1

    def test_token_string(self):
        code = '''
        token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        '''
        findings = _run_regex_engine(code)
        secret_findings = [f for f in findings if f.rule_id == "CG-S003"]
        assert len(secret_findings) == 1

    def test_env_var_is_safe(self):
        code = '''
        password = os.environ["PASSWORD"]
        '''
        findings = _run_regex_engine(code)
        secret_findings = [f for f in findings if f.rule_id == "CG-S003"]
        assert len(secret_findings) == 0

    def test_short_value_not_flagged(self):
        code = '''
        password = "short"
        '''
        findings = _run_regex_engine(code)
        secret_findings = [f for f in findings if f.rule_id == "CG-S003"]
        assert len(secret_findings) == 0


# ===================================================================
# Regex Rules: Hardcoded IP (CG-S006)
# ===================================================================

class TestHardcodedIP:

    def test_ip_address_detected(self):
        code = '''
        HOST = "192.168.1.100"
        '''
        findings = _run_regex_engine(code)
        ip_findings = [f for f in findings if f.rule_id == "CG-S006"]
        assert len(ip_findings) == 1

    def test_no_ip(self):
        code = '''
        HOST = "localhost"
        '''
        findings = _run_regex_engine(code)
        ip_findings = [f for f in findings if f.rule_id == "CG-S006"]
        assert len(ip_findings) == 0


# ===================================================================
# Rule Engine
# ===================================================================

class TestRuleEngine:

    def test_get_rules_returns_all(self):
        engine = RuleEngine()
        rules = engine.get_rules()
        rule_ids = {r.id for r in rules}
        expected = {"CG-S001", "CG-S002", "CG-S004", "CG-S005",
                    "CG-Q001", "CG-Q002", "CG-Q003", "CG-Q004", "CG-Q005",
                    "CG-S003", "CG-S006", "CG-S007"}
        assert expected.issubset(rule_ids)

    def test_exclude_rules_via_config(self, tmp_path):
        config = tmp_path / ".codeguardian.json"
        config.write_text('{"exclude_rules": ["CG-Q002"]}', encoding="utf-8")
        engine = RuleEngine(config_path=str(config))
        rule_ids = {r.id for r in engine.get_rules()}
        assert "CG-Q002" not in rule_ids

    def test_custom_regex_rule(self, tmp_path):
        config = tmp_path / ".codeguardian.json"
        config.write_text('''{
            "custom_patterns": [{
                "id": "CUSTOM-001",
                "name": "Test Rule",
                "pattern": "FIXME",
                "severity": "low",
                "message": "Found FIXME"
            }]
        }''', encoding="utf-8")
        engine = RuleEngine(config_path=str(config))
        findings = engine.analyze_regex("# FIXME: broken\nx = 1\n", "test.py")
        # Comment lines are skipped, so the FIXME in a comment should not be found
        assert len([f for f in findings if f.rule_id == "CUSTOM-001"]) == 0

        # But if it's on a non-comment line:
        findings2 = engine.analyze_regex('x = "FIXME"\n', "test.py")
        assert len([f for f in findings2 if f.rule_id == "CUSTOM-001"]) == 1

    def test_analyze_ast_full_pipeline(self):
        code = textwrap.dedent("""\
            import hashlib
            def bad():
                eval("1+1")
                hashlib.md5(b"x")
        """)
        engine = RuleEngine()
        tree = ast.parse(code)
        findings = engine.analyze_ast(tree, code, "test.py")
        rule_ids = {f.rule_id for f in findings}
        assert "CG-S002" in rule_ids
        assert "CG-S005" in rule_ids
