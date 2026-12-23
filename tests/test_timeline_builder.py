"""timeline_builder — one sorted timeline from mixed sources."""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import timeline_builder as m  # noqa: E402


def _w(p, text):
    p.write_text(text, encoding="utf-8")
    return str(p)


def _run(tmp_path, *argv):
    o = tmp_path / "o.json"
    o.unlink(missing_ok=True)
    code = m.main([*argv, "--out", str(o)])
    return code, json.loads(o.read_text(encoding="utf-8")) if o.exists() else None


def test_mixed_sources_are_merged_and_sorted(tmp_path):
    a = _w(tmp_path / "f.json", json.dumps({"schema": "secai.x/1", "findings": [
        {"check": "c", "severity": "high", "message": "late", "time": "2026-12-01T10:00:00+07:00"},
        {"check": "d", "severity": "low", "message": "no time"}]}))
    b = _w(tmp_path / "l.jsonl", '{"timestamp": 1796100000, "event": "epoch"}\n{"ts": "2026-12-01T02:59:59.1234567Z", "message": "early"}\n')
    c = _w(tmp_path / "b.body", "0|/etc/passwd|1|r/rrw-r--r--|0|0|10|1796100001|1796100002|1796100002|0\n")
    code, d = _run(tmp_path, "--input", a, "--input", b, "--input", c)
    ev = d["events"]
    assert code == 0 and [e["time"] for e in ev] == sorted(e["time"] for e in ev)
    texts = [e["text"] for e in ev]
    assert texts.index("early") < texts.index("late")
    assert {(e["macb"], e["text"]) for e in ev if e["macb"]} == {(".A..", "/etc/passwd"), ("M.C.", "/etc/passwd")}
    assert [u["text"] for u in d["undated"]] == ["no time"] and all(e["source"] for e in ev)


def test_directory_scan_window_and_exports(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "x.txt").write_text("x")
    c, b = tmp_path / "t.csv", tmp_path / "t.body"
    code, d = _run(tmp_path, "--dir", str(ev), "--csv", str(c), "--bodyfile", str(b))
    assert code == 0 and any(e["text"].endswith("x.txt") and "M" in e["macb"] for e in d["events"])
    assert next(csv.DictReader(c.open(encoding="utf-8")))["source"] == "filesystem"
    assert b.read_text(encoding="utf-8").count("|") == 10
    _, d = _run(tmp_path, "--dir", str(ev), "--until", "2000-01-01")
    assert d["events"] == [] and d["stats"]["outside_window"] >= 1


def test_spreadsheet_formulas_are_neutralised(tmp_path):
    a = _w(tmp_path / "l.jsonl", '{"ts": "2026-01-01T00:00:00Z", "message": "=cmd|calc"}\n')
    c = tmp_path / "t.csv"
    _run(tmp_path, "--input", a, "--csv", str(c))
    assert ",=cmd" not in c.read_text(encoding="utf-8")


def test_input_errors(tmp_path):
    assert _run(tmp_path)[0] == 2
    assert _run(tmp_path, "--input", _w(tmp_path / "e.json", "nope"))[0] == 2
