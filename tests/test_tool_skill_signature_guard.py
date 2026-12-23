"""Skill contract guard (F19) — two drift classes that broke tools/ late.

Background: verify_findings crashed on 11 programs because
email_sender_surface.audit() changed in F18. Two lessons:
  1. RETURN SHAPE: every skill returns a (rows, meta) tuple —
     a skill that returns a bare list makes a caller doing
     `rows, _ = mod.audit(...)` blow up. Locked in as a contract.
  2. ARITY: mod.audit(...) calls in tools/ are checked against the
     audit() signature of the skill module via inspect.signature.bind()
     (dummy None — bind only checks arity/names, not types).

Static via AST — zero execution of tools code, zero network.
"""
from __future__ import annotations

import ast
import importlib
import inspect
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills"))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "core"))


def _iter_skill_modules():
    for p in sorted((ROOT / "skills").glob("*.py")):
        try:
            yield p.name, importlib.import_module(p.stem)
        except Exception:
            continue


def _audit_fn_nodes(tree: ast.Module):
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "audit":
            yield node


def _collect_audit_calls(source: str):
    """Yield (module_name_of_the_alias, func_name, call_node) for every
    <alias>.<func>(...) call in one Python file."""
    tree = ast.parse(source)
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)):
            mod = aliases.get(node.func.value.id, node.func.value.id)
            yield mod, node.func.attr, node


class AuditReturnShapeContractTest(unittest.TestCase):
    """Contract: a skill's audit() always returns (rows, meta) — a 2-tuple."""

    def test_every_skill_audit_returns_rows_meta_tuple(self):
        bad = []
        for fname, mod in _iter_skill_modules():
            fn = getattr(mod, "audit", None)
            if fn is None:
                continue
            src = pathlib.Path(ROOT / "skills" / fname).read_text(
                encoding="utf-8-sig")  # tolerate a BOM
            tree = ast.parse(src)
            for node in _audit_fn_nodes(tree):
                rets = [n for n in ast.walk(node)
                        if isinstance(n, ast.Return)]
                if not rets:
                    bad.append(f"{fname}: audit() without a return")
                    continue
                for r in rets:
                    ok = (isinstance(r.value, ast.Tuple)
                          and len(r.value.elts) == 2)
                    if not ok:
                        bad.append(
                            f"{fname}:{r.lineno}: audit() return is not a "
                            "(rows, meta) 2-tuple")
        self.assertEqual(bad, [],
                         "audit() return contract violated:\n"
                         + "\n".join(bad))


class ToolSkillSignatureGuardTest(unittest.TestCase):
    def test_every_tool_audit_call_matches_skill_signature(self):
        errors = []
        for tool_path in sorted((ROOT / "tools").glob("*.py")):
            src = tool_path.read_text(encoding="utf-8")
            for mod_name, func_name, call in _collect_audit_calls(src):
                if func_name != "audit":
                    continue
                try:
                    skill = importlib.import_module(mod_name)
                except Exception:
                    continue  # not a skills module (stdlib/tools module)
                if not hasattr(skill, "audit"):
                    continue
                sig = inspect.signature(skill.audit)
                args = [ast.literal_eval(a) if isinstance(a, ast.Constant)
                        else None for a in call.args]
                kwargs = {kw.arg: None for kw in call.keywords
                          if kw.arg and kw.arg != "kwargs"}
                try:
                    sig.bind(*args, **kwargs)
                except TypeError as exc:
                    errors.append(
                        f"{tool_path.name}:{call.lineno} {mod_name}.audit() "
                        f"— {exc}")
        self.assertEqual(errors, [],
                         "skill callers in tools/ do not match the "
                         "current audit() signature:\n" + "\n".join(errors))

    def test_guard_catches_wrong_arity_call(self):
        # proof that the guard works: a call without the required argument must
        # be detected as a TypeError by bind()
        src = ("import rdap_whois as rd\n"
               "rd.audit()\n")
        caught = False
        for mod_name, func_name, call in _collect_audit_calls(src):
            skill = importlib.import_module(mod_name)
            sig = inspect.signature(getattr(skill, func_name))
            try:
                sig.bind(*[None] * len(call.args),
                         **{kw.arg: None for kw in call.keywords if kw.arg})
            except TypeError:
                caught = True
        self.assertTrue(caught, "a wrong arity must be caught by bind()")


if __name__ == "__main__":
    unittest.main(verbosity=1)
