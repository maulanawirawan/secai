"""rate_limit_matrix — login endpoints with limits that hold or can be avoided."""
from __future__ import annotations

from collections import Counter

from active_helpers import proven, run_skill, serve

import rate_limit_matrix as m


def _app(key, limit=5):
    seen = Counter()

    def app(r):
        if not r.path.lower().rstrip("/").endswith("/login"):
            return 404, [], "no"
        k = key(r)
        seen[k] += 1
        return (429, [], "too many attempts") if seen[k] > limit else (401, [], "wrong password")
    return app


def _run(tmp_path, app, lab=True):
    with serve(app) as (base, log):
        f = tmp_path / "r.txt"
        f.write_text(f"POST /login HTTP/1.1\nHost: {base.split('//')[1]}\nContent-Type: application/x-www-form-urlencoded\n\n"
                     "email=canary%40own.test&password=wrong", encoding="utf-8")
        res = run_skill(m, ["--request", str(f), "--scheme", "http", "--account-field", "email"], tmp_path / "o.json", lab=lab)
    return (*res, log)


def test_limit_by_spoofable_header_is_proven(tmp_path):
    _, rows, meta, _, log = _run(tmp_path, _app(lambda r: r.headers.get("x-forwarded-for", "direct")))
    assert proven(rows) and "header:X-Forwarded-For" in meta["bypasses"] and meta["limited_after"] == 6
    assert proven(rows)[0]["cwe"] == "CWE-307" and len(log) <= m.BUDGET


def test_limit_by_raw_path_or_raw_account(tmp_path):
    _, _, meta, _, _ = _run(tmp_path, _app(lambda r: r.path))
    assert any(b.startswith("path:") for b in meta["bypasses"])
    _, _, meta, _, _ = _run(tmp_path, _app(lambda r: r.form.get("email")))
    assert "account:case" in meta["bypasses"]


def test_limit_bound_to_the_normalised_account_holds(tmp_path):
    _, rows, meta, _, _ = _run(tmp_path, _app(lambda r: "one"))
    assert meta["bypasses"] == [] and not proven(rows)


def test_no_limit_at_all_is_a_lead(tmp_path):
    _, rows, meta, _, log = _run(tmp_path, _app(lambda r: "x", limit=10**6))
    assert meta["limited_after"] is None and not proven(rows) and rows[0]["verdict"] == 1 and len(log) == m.ATTEMPTS


def test_limit_that_ended_meanwhile_is_no_bypass(tmp_path):
    n = [0]

    def app(r):
        n[0] += 1
        return (429, [], "wait") if 5 < n[0] < 9 else (401, [], "wrong password")
    _, rows, meta, _, _ = _run(tmp_path, app)
    assert meta["bypasses"] == [] and "ended" in rows[0]["description"]


def test_gate(tmp_path):
    code, _, _, _, log = _run(tmp_path, _app(lambda r: 1), lab=False)
    assert code == 2 and not log
