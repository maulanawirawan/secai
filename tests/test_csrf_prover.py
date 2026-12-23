"""csrf_prover — a captured state-changing request replayed the way a
foreign site could send it."""
from __future__ import annotations

from active_helpers import proven, run_skill, serve

import csrf_prover as m

RAW = ("POST /email HTTP/1.1\nHost: {host}\nCookie: sid=alice\n"
       "Content-Type: application/x-www-form-urlencoded\nOrigin: http://{host}\n\n"
       "email=a%40own.test&csrf_token=T-alice")


def _app(check, session=True):
    def app(r):
        if session and r.cookies.get("sid") != "alice":
            return 302, [("Location", "/login")], ""
        return (200, [], "email updated") if check(r) else (403, [], "invalid token")
    return app


def _run(tmp_path, app, *extra, raw=RAW, confirm=True):
    with serve(app) as (base, log):
        f = tmp_path / "r.txt"
        f.write_text(raw.replace("{host}", base.split("//")[1]), encoding="utf-8")
        argv = ["--request", str(f), "--scheme", "http", *extra]
        if confirm:
            argv.append("--confirm-state-change")
        res = run_skill(m, argv, tmp_path / "o.json")
    return (*res, log)


def test_token_not_checked_is_proven_when_the_cookie_travels(tmp_path):
    code, rows, meta, _, _ = _run(tmp_path, _app(lambda r: True), "--samesite", "none")
    assert code == 0
    p = proven(rows)
    assert p and p[0]["cwe"] == "CWE-352" and "<form" in p[0]["poc"]
    assert "T-alice" not in p[0]["poc"]
    assert "no-token" in meta["accepted"]


def test_correct_endpoint_stays_silent(tmp_path):
    ok = lambda r: r.form.get("csrf_token") == "T-alice" and r.method == "POST"  # noqa: E731
    _, rows, meta, _, log = _run(tmp_path, _app(ok), "--samesite", "none")
    assert meta["accepted"] == [] and all(r["verdict"] == 0 for r in rows)
    assert len(log) <= m.BUDGET


def test_origin_check_alone_is_enough(tmp_path):
    ok = lambda r: r.headers.get("origin", "").startswith("http://127.0.0.1")  # noqa: E731
    _, rows, _, _, _ = _run(tmp_path, _app(ok), "--samesite", "none")
    assert not proven(rows)


def test_samesite_lax_or_unknown_limits_the_claim(tmp_path):
    for value in ("lax", "unknown"):
        _, rows, _, _, _ = _run(tmp_path, _app(lambda r: r.method == "POST"), "--samesite", value)
        assert not proven(rows), value
        assert rows[0]["verdict"] in (1, 2)


def test_get_accepted_beats_samesite_lax(tmp_path):
    _, rows, meta, _, _ = _run(tmp_path, _app(lambda r: True), "--samesite", "lax")
    assert "method-get" in meta["accepted"] and proven(rows)


def test_foreign_token_accepted(tmp_path):
    ok = lambda r: r.form.get("csrf_token", "") in ("T-alice", "T-bob")  # noqa: E731
    _, rows, meta, _, _ = _run(tmp_path, _app(ok), "--samesite", "none", "--other-token", "T-bob")
    assert meta["accepted"] == ["other-token"] and proven(rows)


def test_json_endpoint_that_accepts_text_plain(tmp_path):
    raw = ("POST /api HTTP/1.1\nHost: {host}\nCookie: sid=alice\n"
           "Content-Type: application/json\n\n{\"email\":\"a@own.test\"}")
    _, rows, meta, _, _ = _run(tmp_path, _app(lambda r: b"email" in r.body), "--samesite", "none", raw=raw)
    assert "json-as-text-plain" in meta["accepted"] and proven(rows)
    strict = _app(lambda r: r.headers.get("content-type") == "application/json")
    _, rows, _, _, _ = _run(tmp_path, strict, "--samesite", "none", raw=raw)
    assert not proven(rows)


def test_public_endpoint_is_no_claim(tmp_path):
    _, rows, _, _, _ = _run(tmp_path, _app(lambda r: True, session=False), "--samesite", "none")
    assert not proven(rows) and "without the session" in rows[0]["description"]


def test_needs_confirmation_and_a_working_baseline(tmp_path):
    code, _, _, err, log = _run(tmp_path, _app(lambda r: True), confirm=False)
    assert code == 2 and "--confirm-state-change" in err and not log
    code, rows, _, _, _ = _run(tmp_path, _app(lambda r: False), "--samesite", "none")
    assert code == 0 and rows[0]["verdict"] == 0 and "baseline" in rows[0]["description"].lower()
