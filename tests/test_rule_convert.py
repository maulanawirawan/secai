"""rule_convert — Sigma to four query languages, and rules run on events."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import rule_convert as m  # noqa: E402

RULE = """
title: Encoded shell
logsource: {category: process_creation, product: windows}
detection:
  img:
    - Image|endswith: '\\powershell.exe'
    - OriginalFileName: 'PowerShell.EXE'
  cli:
    CommandLine|contains|all: [' -enc', 'hidden']
  ok:
    User: 'svc'
  condition: img and cli and not ok
level: high
"""


def _rule(det):
    return m.parse("title: t\ndetection:\n" + det)


def _hit(det, **event):
    return m.evaluate(_rule(det), event)


def test_evaluation():
    r = m.parse(RULE)
    ev = {"Image": r"C:\Windows\PowerShell.exe", "CommandLine": "powershell -ENC x -w Hidden", "User": "a"}
    assert m.evaluate(r, ev)
    assert not m.evaluate(r, {**ev, "User": "SVC"})
    assert not m.evaluate(r, {**ev, "CommandLine": "powershell -enc"})
    assert not m.evaluate(r, {"CommandLine": ev["CommandLine"]})


@pytest.mark.parametrize("det,event,want", [
    ("  s: {a: 'x*z'}\n  condition: s", {"a": "xyz"}, True), ("  s: {a: 'x*z'}\n  condition: s", {"a": "xyy"}, False),
    ("  s: {a: 'x\\*z'}\n  condition: s", {"a": "x*z"}, True), ("  s: {a: 'x\\*z'}\n  condition: s", {"a": "xyz"}, False),
    ("  s: {a: null}\n  condition: s", {}, True), ("  s: {a: ''}\n  condition: s", {"a": ""}, True),
    ("  s: {a|re: '^x.z$'}\n  condition: s", {"a": "xyz"}, True), ("  s: {a|re: '^x.z$'}\n  condition: s", {"a": "XYZ"}, False),
    ("  s: {a|cidr: 10.0.0.0/8}\n  condition: s", {"a": "10.9.9.9"}, True), ("  s: {a|cidr: 10.0.0.0/8}\n  condition: s", {"a": "x"}, False),
    ("  s: {a|gte: 5}\n  condition: s", {"a": "7"}, True), ("  s: {a|exists: false}\n  condition: s", {"b": 1}, True),
    ("  s: {a|windash|contains: ' -f'}\n  condition: s", {"a": "x /f"}, True), ("  s: {a|cased: Ab}\n  condition: s", {"a": "ab"}, False),
    ("  s1: {a: 1}\n  s2: {b: 2}\n  condition: 1 of s*", {"b": 2}, True), ("  s1: {a: 1}\n  s2: {b: 2}\n  condition: all of them", {"b": 2}, False),
    ("  k: [foo, bar]\n  condition: k", {"x": "a BAR b"}, True), ("  s: {a: [1, 2]}\n  f: {b: x}\n  condition: s and (not f or f)", {"a": 2}, True)])
def test_semantics(det, event, want):
    assert _hit(det, **event) is want


def test_field_reference():
    det = "  s: {A|fieldref: B}\n  condition: s"
    assert _hit(det, A="x", B="X") and not _hit(det, A="x", B="y") and not _hit(det, A="x")
    assert _hit("  s: {A|fieldref|contains: B}\n  condition: s", A="axb", B="x")
    assert "A =~ B" in m.convert(_rule(det), "kql")
    with pytest.raises(m.RuleError):
        m.convert(_rule(det), "spl")


def test_queries():
    r = m.parse(RULE)
    kql, spl, eql, lucene = (m.convert(r, t) for t in ("kql", "spl", "eql", "lucene"))
    assert 'Image endswith @"\\powershell.exe"' in kql and "not (" in kql and 'CommandLine contains @" -enc"' in kql
    assert 'Image="*\\\\powershell.exe"' in spl and "NOT (" in spl
    assert eql.startswith("any where ") and 'Image : "*\\\\powershell.exe"' in eql
    assert r"Image:*\\powershell.exe" in lucene and r"CommandLine:*\ \-enc*" in lucene


def test_quotes_and_specials_are_escaped():
    r = _rule("  s: {a|contains: 'say \"hi\" (x)'}\n  condition: s")
    assert '""hi""' in m.convert(r, "kql") and '\\"hi\\"' in m.convert(r, "spl")
    assert '\\"hi\\"\\ \\(x\\)' in m.convert(r, "lucene")


@pytest.mark.parametrize("det", ["  s: {a|nosuch: 1}\n  condition: s", "  s: {a: 1}\n  condition: s | count() > 5",
                                 "  s: {a: 1}\n  condition: missing", "  s: {a: 1}\n  condition: (s", "  s: {a: 1}",
                                 "  s: {a|re: '('}\n  condition: s"])
def test_unsupported_rules_fail_loudly(det):
    with pytest.raises(m.RuleError):
        m.compile_rule(_rule(det))


def test_cli(tmp_path, capsys):
    p, e = tmp_path / "r.yml", tmp_path / "e.jsonl"
    p.write_text(RULE, encoding="utf-8")
    e.write_text(json.dumps({"Image": "x\\powershell.exe", "CommandLine": " -enc hidden"}) + "\n" + json.dumps({"Image": "y"}) + "\n",
                 encoding="utf-8")
    assert m.main(["--rule", str(p), "--to", "kql"]) == 0
    assert "DeviceProcessEvents" not in capsys.readouterr().out  # no table is guessed
    assert m.main(["--rule", str(p), "--events", str(e), "--expect", "1"]) == 0
    assert m.main(["--rule", str(p), "--events", str(e), "--expect", "0"]) == 1
    p.write_text("title: x\n", encoding="utf-8")
    assert m.main(["--rule", str(p), "--to", "spl"]) == 2
