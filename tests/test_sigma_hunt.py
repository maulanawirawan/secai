"""EVTX reader, and sigma_hunt: Sigma rules run directly on event logs."""
from __future__ import annotations

import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from evtx_builder import Builder

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import _evtx  # noqa: E402
import _triage  # noqa: E402
import sigma_hunt as m  # noqa: E402

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def _evtx_file(tmp_path, *events, name="log.evtx"):
    b = Builder()
    for e in events:
        b.add(**e)
    p = tmp_path / name
    p.write_bytes(b.build())
    return p


def test_reader_renders_what_was_written(tmp_path):
    p = _evtx_file(tmp_path, dict(eid=4624, channel="Security", IpAddress="10.0.0.1", Note="a <b> & \"c\"", Empty=None, Many=["x", "y"]),
                   dict(eid=1, channel=SYSMON, Image="ü.exe"))
    rows = [x for _, x in _evtx.records(p.read_bytes())]
    ev = ET.fromstring(rows[0])
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    data = [(d.get("Name"), d.text) for d in ev.iter(ns + "Data")]
    assert data == [("IpAddress", "10.0.0.1"), ("Note", 'a <b> & "c"'), ("Empty", None), ("Many", "x"), ("Many", "y")]
    assert ev.find(f"{ns}System/{ns}TimeCreated").get("SystemTime") == "2026-12-23T10:00:00.0000000Z"
    assert ev.find(f"{ns}System/{ns}Security").attrib == {}  # null optional attribute is left out
    assert len(rows) == 2 and "ü.exe" in rows[1]


def test_reader_reports_damage_and_goes_on(tmp_path):
    p = _evtx_file(tmp_path, dict(eid=1, channel="Security", A="1"), dict(eid=2, channel="Security", B="2"), dict(eid=3, channel="Security", C="3"))
    raw = bytearray(p.read_bytes())
    second = raw.index(b"\x2a\x2a\0\0", raw.index(b"\x2a\x2a\0\0") + 4)
    raw[second + 24 + 4] = 0x10  # an unknown token inside the second record
    errors = []
    assert len(list(_evtx.records(bytes(raw), errors))) == 2 and len(errors) == 1
    with pytest.raises(_evtx.EvtxError):
        list(_evtx.records(b"nope" * 10))
    for cut in range(0x1000, 0x1000 + 900, 37):  # never crashes, never hangs
        list(_evtx.records(bytes(raw[:cut]), []))


def test_every_windows_tool_accepts_evtx(tmp_path):
    p = _evtx_file(tmp_path, dict(eid=4662, channel="Security", SubjectUserName="mallory", AccessMask="0x100",
                                  Properties="{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}", ObjectType="{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"))
    assert _triage.load_win_events(p)[0]["eid"] == 4662
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "dcsync_triage.py"), "--log", str(p)], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=60)
    assert r.returncode == 1 and "dcsync-replication" in r.stdout


def _rules(tmp_path, *texts):
    d = tmp_path / "rules"
    d.mkdir(exist_ok=True)
    for i, t in enumerate(texts):
        (d / f"r{i}.yml").write_text(t, encoding="utf-8")
    return d


def _rule(title="t", level="high", logsource="{product: windows, category: process_creation}", det="Image|endswith: '\\evil.exe'", rid="1"):
    return f"title: {title}\nid: '{rid}'\nlevel: {level}\nlogsource: {logsource}\ndetection:\n  s:\n    {det}\n  condition: s\n"


def _run(tmp_path, log, rules, *extra):
    o = tmp_path / "o.json"
    o.unlink(missing_ok=True)
    code = m.main(["--log", str(log), "--rules", str(rules), "--out", str(o), *extra])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": [], "stats": {}, "notes": []}
    return code, {f["check"] for f in d["findings"]}, d


def test_hits_are_grouped_per_rule_with_times(tmp_path):
    log = _evtx_file(tmp_path, dict(eid=1, channel=SYSMON, time="2026-12-23T10:00:00Z", Image="C:\\evil.exe"),
                     dict(eid=1, channel=SYSMON, time="2026-12-23T11:00:00Z", Image="C:\\EVIL.exe"), dict(eid=1, channel=SYSMON, Image="C:\\ok.exe"))
    code, checks, d = _run(tmp_path, log, _rules(tmp_path, _rule("Evil")))
    f = d["findings"][0]
    assert code == 1 and len(d["findings"]) == 1 and f["severity"] == "high" and f["events"] == 2
    assert f["first"].startswith("2026-12-23T10:00") and f["last"].startswith("2026-12-23T11:00") and f["sample"]["Image"] == "C:\\evil.exe"


def test_log_source_is_respected(tmp_path):
    log = _evtx_file(tmp_path, dict(eid=11, channel=SYSMON, Image="C:\\evil.exe"), dict(eid=1, channel="Application", Image="C:\\evil.exe"))
    assert _run(tmp_path, log, _rules(tmp_path, _rule()))[:2] == (0, set())
    assert len(_run(tmp_path, log, _rules(tmp_path, _rule(logsource="{product: windows, category: file_event}")))[2]["findings"]) == 1


def test_security_4688_counts_as_process_creation(tmp_path):
    log = _evtx_file(tmp_path, dict(eid=4688, channel="Security", NewProcessName="C:\\evil.exe", ParentProcessName="C:\\p.exe"))
    assert len(_run(tmp_path, log, _rules(tmp_path, _rule()))[2]["findings"]) == 1
    r = _rule(det="ParentImage|endswith: '\\p.exe'")
    assert len(_run(tmp_path, log, _rules(tmp_path, r))[2]["findings"]) == 1


def test_field_names_with_spaces(tmp_path):
    log = _evtx_file(tmp_path, dict(eid=5007, channel="Microsoft-Windows-Windows Defender/Operational", **{"New Value": "x\\Exclusions\\y"}))
    r = _rule(logsource="{product: windows, service: windefend}", det="NewValue|contains: '\\Exclusions'")
    assert len(_run(tmp_path, log, _rules(tmp_path, r))[2]["findings"]) == 1


def test_rule_without_category_runs_on_every_log(tmp_path):
    log = _evtx_file(tmp_path, dict(eid=7, channel="Application", Text="x needle::here"))
    r = "title: k\nid: k\nlevel: high\nlogsource: {product: windows}\ndetection:\n  keywords: ['needle::']\n  condition: keywords\n"
    assert _run(tmp_path, log, _rules(tmp_path, r))[1] == {"k"}


def test_user_data_and_unnamed_values_are_readable(tmp_path):
    head = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>5858</EventID>'
            '<Channel>Application</Channel></System>')
    p = tmp_path / "u.xml"
    p.write_text(head + '<UserData><Op xmlns="urn:x"><Operation>clear</Operation><Empty/></Op></UserData></Event>'
                 + head + "<EventData><Data>one</Data><Data>two</Data></EventData></Event>", encoding="utf-8")
    a, b = _triage.load_win_events(p)
    assert a["data"]["Operation"] == "clear" and b["data"]["Data"] == "one\ntwo"


def test_what_was_not_evaluated_is_said(tmp_path):
    log = _evtx_file(tmp_path, dict(eid=1, channel=SYSMON, Image="C:\\ok.exe"))
    rules = _rules(tmp_path, _rule(), _rule(rid="2", logsource="{product: linux}"), _rule(rid="3", logsource="{product: windows, service: nosuch}"),
                   _rule(rid="4", det="Image|nosuch: x"), _rule(rid="5", logsource="{product: windows, service: security}"))
    code, _, d = _run(tmp_path, log, rules)
    s = d["stats"]
    assert code == 0 and s["rules_run"] == 1 and s["rules_other_product"] == 1 and s["rules_unknown_source"] == 1
    assert s["rules_unsupported"] == 1 and s["rules_without_events"] == 1
    assert any("Security" in n or "without events" in n for n in d["notes"])


def test_level_filter_and_errors(tmp_path):
    log = _evtx_file(tmp_path, dict(eid=1, channel=SYSMON, Image="C:\\evil.exe"))
    rules = _rules(tmp_path, _rule(level="low"))
    assert _run(tmp_path, log, rules, "--min-level", "medium")[1] == set()
    assert _run(tmp_path, log, tmp_path / "none")[0] == 2
    assert _run(tmp_path, tmp_path / "none.evtx", rules)[0] == 2


def test_same_answer_as_the_plain_evaluator():
    import rule_convert as rc
    rule = rc.parse("title: t\ndetection:\n  a: {A|contains: x, B: [1, 2]}\n  k: [needle]\n  n: {C: null}\n  condition: (a or k) and not n\n")
    tree = rc.compile_rule(rule)
    fn = rc.matcher(tree)
    for ev in ({"A": "axb", "B": 2, "C": 1}, {"A": "axb", "B": 3, "C": 1}, {"Z": "a NEEDLE", "C": 0}, {"Z": "needle"}, {}):
        assert fn(rc.Fields(ev)) is rc.evaluate(rule, ev)
