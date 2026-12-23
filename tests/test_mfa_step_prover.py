"""mfa_step_prover — can the half-finished login already use the account?"""
from __future__ import annotations

from active_helpers import proven, run_skill, serve

import mfa_step_prover as m


def _app(accept, codes=None):
    state = {"n": 0}

    def app(r):
        if r.path == "/me":
            return (200, [], "account of alice, balance 7") if accept(r.cookies.get("sid")) \
                else (302, [("Location", "/login")], "")
        state["n"] += 1
        if codes == "limited" and state["n"] > 4:
            return 429, [], "too many attempts"
        return 401, [], "wrong code"
    return app


def _files(tmp_path, base):
    host = base.split("//")[1]
    out = {}
    for k in ("full", "half"):
        p = tmp_path / f"{k}.txt"
        p.write_text(f"GET /me HTTP/1.1\nHost: {host}\nCookie: sid={k}\n\n", encoding="utf-8")
        out[k] = str(p)
    p = tmp_path / "code.txt"
    p.write_text(f"POST /mfa HTTP/1.1\nHost: {host}\nCookie: sid=half\n"
                 "Content-Type: application/x-www-form-urlencoded\n\ncode=111111", encoding="utf-8")
    out["code"] = str(p)
    return out


def _run(tmp_path, app, *extra, code=False):
    with serve(app) as (base, log):
        f = _files(tmp_path, base)
        argv = ["--full", f["full"], "--half", f["half"], "--scheme", "http", *extra]
        if code:
            argv += ["--code-request", f["code"], "--code-field", "code"]
        res = run_skill(m, argv, tmp_path / "o.json")
    return (*res, log)


def test_half_login_reaching_the_account_is_proven(tmp_path):
    code, rows, meta, _, _ = _run(tmp_path, _app(lambda s: s in ("full", "half")))
    p = proven(rows)
    assert code == 0 and p and p[0]["cwe"] == "CWE-287" and meta["step_skipped"]


def test_correct_flow_stays_silent(tmp_path):
    _, rows, meta, _, _ = _run(tmp_path, _app(lambda s: s == "full"))
    assert not proven(rows) and meta["step_skipped"] is False


def test_public_page_is_no_claim(tmp_path):
    _, rows, _, _, _ = _run(tmp_path, _app(lambda s: True))
    assert not proven(rows) and "without any session" in rows[0]["description"]


def test_wrong_codes_without_a_limit_are_a_lead(tmp_path):
    _, rows, meta, _, log = _run(tmp_path, _app(lambda s: s == "full"), code=True)
    r = [x for x in rows if x["cwe"] == "CWE-307"]
    assert r and r[0]["verdict"] == 2 and meta["wrong_codes_sent"] == m.WRONG_CODES
    assert all(b"111111" not in q.body for q in log if q.path == "/mfa")
    _, rows, meta, _, _ = _run(tmp_path, _app(lambda s: s == "full", codes="limited"), code=True)
    assert not [x for x in rows if x["cwe"] == "CWE-307"] and meta["limited_after"] == 5


def test_same_session_in_both_files_is_refused(tmp_path):
    with serve(_app(lambda s: True)) as (base, log):
        f = _files(tmp_path, base)
        code, _, _, err = run_skill(m, ["--full", f["full"], "--half", f["full"], "--scheme", "http"],
                                    tmp_path / "o.json")
    assert code == 2 and "same session" in err and not log
