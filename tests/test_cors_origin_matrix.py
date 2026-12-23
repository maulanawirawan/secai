"""cors_origin_matrix — servers with different origin rules."""
from __future__ import annotations

import re

from active_helpers import run_skill, serve

import cors_origin_matrix as m

HOST = "api.own.test"


def _app(rule, creds=True):
    def app(r):
        o = r.headers.get("origin", "")
        h = [("Access-Control-Allow-Origin", o)] if o and rule(o) else []
        return 200, h + ([("Access-Control-Allow-Credentials", "true")] if creds and h else []), "{}"
    return app


def _run(tmp_path, app):
    with serve(app) as (base, log):
        code, rows, meta, _ = run_skill(m, ["--url", base + "/me", "--as-host", "https://" + HOST], tmp_path / "o.json", lab=False)
    assert code == 0 and len(log) <= m.BUDGET
    return rows, meta


def test_exact_allowlist_is_silent(tmp_path):
    rows, meta = _run(tmp_path, _app(lambda o: o in ("https://" + HOST, "https://www.own.test")))
    assert meta["accepted"] == [] and all(r["verdict"] == 0 for r in rows)


def test_any_origin_is_one_finding(tmp_path):
    rows, meta = _run(tmp_path, _app(lambda o: True))
    assert meta["accepted"] == ["any"] and len(rows) == 1 and rows[0]["severity"] == "high" and rows[0]["verdict"] == 2


def test_each_weak_rule_is_named(tmp_path):
    esc = re.escape(HOST)
    for want, rule in {
        "null": lambda o: o == "null",
        "prefix": lambda o: o.startswith("https://" + HOST),
        "suffix": lambda o: o.endswith(HOST),
        "dot-as-wildcard": lambda o: re.fullmatch(r"https://" + HOST, o),
        "subdomain": lambda o: re.fullmatch(r"https://([\w-]+\.)*" + esc, o),
        "http": lambda o: re.fullmatch(r"https?://" + esc, o),
    }.items():
        _, meta = _run(tmp_path, _app(rule))
        assert want in meta["accepted"], want
        assert "any" not in meta["accepted"]


def test_without_credentials_it_is_only_a_low_lead(tmp_path):
    rows, _ = _run(tmp_path, _app(lambda o: o == "null", creds=False))
    assert rows[0]["severity"] == "low" and rows[0]["verdict"] == 1


def test_wildcard_and_dead_host(tmp_path):
    rows, meta = _run(tmp_path, lambda r: (200, [("Access-Control-Allow-Origin", "*")], ""))
    assert meta["accepted"] == [] and rows[0]["verdict"] == 0
    _, rows, meta, _ = run_skill(m, ["--url", "http://127.0.0.1:1/"], tmp_path / "x.json", lab=False)
    assert "unknown" in rows[0]["description"]
