"""canary_kit — create own canaries and find them again in own logs."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import canary_kit as m  # noqa: E402


def _create(tmp_path, *kinds):
    s = tmp_path / "store.json"
    for k in kinds:
        assert m.main(["create", "--store", str(s), "--kind", k, "--label", f"in-{k}", "--base", "canary.own.test", "--out-dir", str(tmp_path / "out")]) == 0
    return s, json.loads(s.read_text(encoding="utf-8"))["canaries"]


def _check(tmp_path, s, text):
    log, o = tmp_path / "a.log", tmp_path / "o.json"
    log.write_text(text, encoding="utf-8")
    code = m.main(["check", "--store", str(s), "--log", str(log), "--out", str(o)])
    return code, json.loads(o.read_text(encoding="utf-8"))


def test_each_kind_is_found_again(tmp_path):
    s, c = _create(tmp_path, "url", "dns", "credential", "document")
    assert len({x["token"] for x in c}) == 4
    for x in c:
        code, d = _check(tmp_path, s, f"10.0.0.1 - GET /\n203.0.113.9 [23/Dec/2026] touched {x['token'].upper() if x['kind'] == 'dns' else x['token']} ok\n")
        assert code == 1 and d["findings"][0]["label"] == x["label"] and "203.0.113.9" in d["findings"][0]["message"], x


def test_quiet_logs_are_quiet_and_empty_logs_are_an_error(tmp_path):
    s, _ = _create(tmp_path, "url")
    code, d = _check(tmp_path, s, "10.0.0.1 - GET /index.html\n")
    assert code == 0 and d["findings"] == [] and d["stats"]["lines"] == 1
    (tmp_path / "a.log").write_text("")
    assert m.main(["check", "--store", str(s), "--log", str(tmp_path / "a.log")]) == 2


def test_document_canary_calls_only_the_own_host(tmp_path):
    _, c = _create(tmp_path, "document")
    f = next((tmp_path / "out").glob("*.html")).read_text(encoding="utf-8")
    assert c[0]["token"] in f and f.count("https://") == 1 and "https://canary.own.test/" in f


def test_store_is_never_overwritten(tmp_path):
    s, _ = _create(tmp_path, "url", "url")
    assert len(json.loads(s.read_text(encoding="utf-8"))["canaries"]) == 2
    s.write_text("broken", encoding="utf-8")
    assert m.main(["create", "--store", str(s), "--kind", "url", "--label", "x", "--base", "c.own.test"]) == 2
    assert s.read_text(encoding="utf-8") == "broken"
    assert m.main(["create", "--store", str(tmp_path / "n.json"), "--kind", "url", "--label", "x", "--base", "http://bad host"]) == 2
