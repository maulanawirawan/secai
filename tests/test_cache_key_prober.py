"""cache_key_prober — a tiny cache with configurable key and origin."""
from __future__ import annotations

import re

from active_helpers import proven, run_skill, serve

import cache_key_prober as m

STATIC = re.compile(r"\.(css|js|png)$")


def _cached(origin, key, cacheable=lambda r: True):
    store = {}

    def app(r):
        k = key(r)
        if r.method == "GET" and k in store and cacheable(r):
            s, h, b = store[k]
            return s, [*h, ("X-Cache", "HIT")], b
        s, h, b = origin(r)
        if r.method == "GET" and cacheable(r):
            store[k] = (s, h, b)
        return s, [*h, ("X-Cache", "MISS")], b
    return app


def _page(r):
    host = r.headers.get("x-forwarded-host", "own.test")
    utm = r.args.get("utm_content", "")
    return 200, [], f"<html><script src='https://{host}/a.js'></script>{utm}<p>{'text ' * 40}</p></html>"


def _run(tmp_path, app, *extra):
    with serve(app) as (base, log):
        code, rows, meta, err = run_skill(m, ["--url", base + "/home", *extra], tmp_path / "o.json")
    return code, rows, meta, err, log


def test_unkeyed_header_and_parameter_are_proven(tmp_path):
    key = lambda r: (r.path, re.sub(r"&?utm_content=[^&]*", "", r.query))  # noqa: E731
    _, rows, meta, _, log = _run(tmp_path, _cached(_page, key))
    assert {"header:X-Forwarded-Host", "query:utm_content"} <= set(meta["poisoned"])
    assert proven(rows)[0]["cwe"] == "CWE-349"
    assert all(m.KEY in r.query for r in log), "every request must stay on its own cache key"
    assert len(log) <= m.BUDGET


def test_cache_that_keys_every_input_is_silent(tmp_path):
    key = lambda r: (r.path, r.query, tuple(sorted(r.headers.items())))  # noqa: E731
    _, rows, meta, _, _ = _run(tmp_path, _cached(_page, key))
    assert meta["cached"] is True and meta["poisoned"] == [] and not proven(rows)


def test_reflection_without_a_cache_is_no_claim(tmp_path):
    _, rows, meta, _, _ = _run(tmp_path, _page)
    assert meta["cached"] is False and not proven(rows)
    assert "not cached" in rows[0]["description"]


def test_unkeyed_header_that_breaks_the_page(tmp_path):
    def origin(r):
        if r.headers.get("x-forwarded-scheme") == "http":
            return 301, [("Location", "https://own.test/home")], ""
        return 200, [], "fine " * 50
    _, rows, meta, _, _ = _run(tmp_path, _cached(origin, lambda r: (r.path, r.query)))
    assert meta["poisoned"] == ["header:X-Forwarded-Scheme"] and proven(rows)


def _private(tmp_path, app, marker="alice@own.test"):
    with serve(app) as (base, log):
        f = tmp_path / "p.txt"
        f.write_text(f"GET /account HTTP/1.1\nHost: {base.split('//')[1]}\nCookie: sid=a\n\n", encoding="utf-8")
        res = run_skill(m, ["--url", base + "/home", "--private-request", str(f), "--private-marker", marker,
                            "--scheme", "http"], tmp_path / "o.json")
    return res, log


def test_cache_deception(tmp_path):
    def origin(r):
        if r.path.startswith("/account"):
            return (200, [], "mail alice@own.test") if r.cookies.get("sid") == "a" else (302, [("Location", "/login")], "")
        return 200, [], "home " * 50
    app = _cached(origin, lambda r: (r.path, r.query), lambda r: bool(STATIC.search(r.path)) or r.path == "/home")
    (_, rows, meta, _), log = _private(tmp_path, app)
    assert meta["deception"] and any(r["cwe"] == "CWE-524" for r in proven(rows))

    def strict(r):
        return origin(r) if r.path in ("/account", "/home") else (404, [], "not found")
    (_, rows, meta, _), _ = _private(tmp_path, _cached(strict, lambda r: (r.path, r.query), lambda r: r.path != "/account"))
    assert meta["deception"] == [] and not proven(rows)


def test_private_marker_visible_to_everyone_is_refused(tmp_path):
    (code, rows, meta, err), _ = _private(tmp_path, lambda r: (200, [], "home alice@own.test " * 9))
    assert not proven(rows) and meta["deception"] == []


def test_gate(tmp_path):
    with serve(_page) as (base, log):
        code, _, _, _ = run_skill(m, ["--url", base], tmp_path / "o.json", lab=False)
    assert code == 2 and not log
