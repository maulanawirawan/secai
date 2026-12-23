"""check_engine — own declarative checks, each with its own proof and control."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from active_helpers import ROOT, proven, run_skill, serve

import check_engine as m

GIT = {"id": "git-config", "name": "Git config", "severity": "medium", "cwe": "CWE-538",
       "description": "d", "recommendation": "r", "request": {"path": "/.git/config"},
       "match": {"all": [{"status": [200]}, {"body_regex": r"^\[core\]"}, {"not": {"body_contains": "<html"}}]},
       "extract": {"remote": r"url = (\S+)"},
       "tests": {"match": [{"status": 200, "body": "[core]\nurl = https://x/y"}],
                 "no_match": [{"status": 200, "body": "<html>[core]"}, {"status": 404, "body": "[core]"}]}}


def _dir(tmp_path, *checks):
    d = tmp_path / "checks"
    d.mkdir(exist_ok=True)
    for i, c in enumerate(checks):
        (d / f"{i}.json").write_text(json.dumps(c), encoding="utf-8")
    return str(d)


def _run(tmp_path, app, *checks, extra=()):
    with serve(app) as (base, log):
        code, rows, meta, err = run_skill(m, ["--url", base, "--checks", _dir(tmp_path, *checks), *extra],
                                          tmp_path / "o.json", lab=False)
    return code, rows, meta, err, log


def test_match_is_repeated_and_controlled(tmp_path):
    def app(r):
        return (200, [], "[core]\nurl = https://own.test/r") if r.path == "/.git/config" else (404, [], "no")
    code, rows, meta, _, log = _run(tmp_path, app, GIT)
    p = proven(rows)
    assert code == 0 and len(p) == 1 and p[0]["cwe"] == "CWE-538"
    assert "own.test/r" in p[0]["description"]
    assert [r.path for r in log].count("/.git/config") == 2


def test_catch_all_server_yields_nothing(tmp_path):
    _, rows, meta, _, _ = _run(tmp_path, lambda r: (200, [], "[core]\nurl = x"), GIT)
    assert not proven(rows) and meta["discarded_by_control"] == ["git-config"]


def test_hardened_and_flaky_targets(tmp_path):
    _, rows, _, _, _ = _run(tmp_path, lambda r: (404, [], "no"), GIT)
    assert not proven(rows) and rows[0]["verdict"] == 0
    seen = []

    def flaky(r):
        seen.append(r.path)
        return (200, [], "[core]") if seen.count("/.git/config") == 1 and r.path == "/.git/config" else (404, [], "")
    _, rows, meta, _, _ = _run(tmp_path, flaky, GIT)
    assert not proven(rows) and rows[0]["verdict"] == 1


def test_unreachable_is_not_clean(tmp_path):
    code, rows, meta, _ = run_skill(m, ["--url", "http://127.0.0.1:1", "--checks", _dir(tmp_path, GIT)],
                                    tmp_path / "o.json", lab=False)
    assert code == 0 and meta["reachable"] is False and "unknown" in rows[0]["description"]


@pytest.mark.parametrize("change", [
    {"tests": {"match": [], "no_match": []}}, {"tests": {"match": [{"status": 404, "body": ""}], "no_match": [{"status": 1}]}},
    {"typo": 1}, {"severity": "huge"}, {"match": {"body_regx": "x"}}, {"match": {"body_regex": "("}},
    {"request": {"path": "http://other.test/"}}, {"request": {"path": "/x", "method": "DELETE"}}, {"id": "Bad Id"}])
def test_invalid_checks_are_refused_before_any_request(tmp_path, change):
    code, _, _, err, log = _run(tmp_path, lambda r: (200, [], ""), {**GIT, **change})
    assert code == 2 and "git-config" in err or "Bad Id" in err
    assert not log


def test_matchers():
    r = {"status": 200, "headers": {"content-type": "application/json", "server": "x"}, "body": '{"a":{"b":[1,"z"]}}'}
    yes = [{"status": [200, 201]}, {"header": {"name": "Content-Type", "regex": "json"}}, {"body_contains": ["a", "z"]},
           {"json": {"path": "a.b.1", "equals": "z"}}, {"json": {"path": "a.b", "type": "array"}},
           {"any": [{"status": [500]}, {"body_contains": "z"}]}]
    no = [{"header": {"name": "X", "regex": ""}}, {"json": {"path": "a.c", "type": "string"}}, {"not": {"status": [200]}}]
    assert all(m.matches(x, r) for x in yes) and not any(m.matches(x, r) for x in no)


def test_shipped_checks_are_valid_unique_and_self_testing():
    checks = m.load_checks(ROOT / "assets" / "checks")
    assert len(checks) >= 40
    assert all(Path(c["_file"]).stem == c["id"] for c in checks)
    # a check must not match a plain page, a login redirect or an API error
    for c in checks:
        for body in ("<!doctype html><html><head><title>Home</title></head><body>hello</body></html>", "{}",
                     '{"error":"not found"}', ""):
            assert not m.matches(c["match"], {"status": 200, "headers": {"content-type": "text/html"}, "body": body}), c["id"]


def test_filter_by_id_and_self_test_mode(tmp_path, capsys):
    assert m.main(["--checks", _dir(tmp_path, GIT), "--self-test"]) == 0
    _, _, meta, _, log = _run(tmp_path, lambda r: (404, [], ""), GIT, {**GIT, "id": "other"}, extra=("--only", "other"))
    assert meta["checks"] == 1


def test_checks_on_the_same_path_do_not_answer_for_each_other():
    checks = m.load_checks(ROOT / "assets" / "checks")
    for a in checks:
        for b in checks:
            if a is not b and a["request"]["path"] == b["request"]["path"]:
                assert not any(m.matches(a["match"], s) for s in b["tests"]["match"]), (a["id"], b["id"])
