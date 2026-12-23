"""ssrf_filter_matrix — loopback fetchers with weak and strict filters."""
from __future__ import annotations

import socket
import urllib.request
from urllib.parse import urlsplit

from active_helpers import proven, run_skill, serve

import ssrf_filter_matrix as m


def _fetch(url: str) -> str:
    """A fetcher that understands the old numeric host forms, like libcurl."""
    p = urlsplit(url)
    ip = socket.inet_ntoa(socket.inet_aton(p.hostname))
    with urllib.request.urlopen(f"http://{ip}:{p.port}{p.path}", timeout=3) as r:
        return r.read().decode()


def _app(allow):
    def app(r):
        url = r.args.get("url", "")
        if not allow(url):
            return 400, [], "blocked"
        try:
            return 200, [], _fetch(url)
        except Exception:
            return 502, [], "fetch failed"
    return app


def test_denylist_on_the_literal_address_is_bypassed(tmp_path):
    with serve(_app(lambda u: "127.0.0.1" not in u and "localhost" not in u)) as (base, _):
        code, rows, meta, _ = run_skill(m, ["--url", base + "/fetch", "--param", "url", "--wait", "0.04"], tmp_path / "o.json")
    assert code == 0
    p = proven(rows)
    assert p and p[0]["cwe"] == "CWE-918"
    assert meta["direct_reached"] is False
    assert {"decimal", "short", "hex-dotted", "octal-dotted"} <= set(meta["bypasses"])
    assert "content returned" in p[0]["description"]


def test_no_filter_is_reported_as_open_and_stops_early(tmp_path):
    with serve(_app(lambda u: True)) as (base, log):
        _, rows, meta, _ = run_skill(m, ["--url", base + "/fetch", "--param", "url", "--wait", "0.04"], tmp_path / "o.json")
    assert meta["direct_reached"] is True and proven(rows)
    assert len(log) <= 4


def test_strict_allowlist_stays_silent(tmp_path):
    with serve(_app(lambda u: urlsplit(u).hostname == "cdn.example")) as (base, log):
        code, rows, meta, _ = run_skill(m, ["--url", base + "/fetch", "--param", "url", "--wait", "0.04",
                                            "--allowed-host", "cdn.example"], tmp_path / "o.json")
    assert code == 0 and not proven(rows) and meta["bypasses"] == []
    assert all(r["verdict"] <= 0 for r in rows)
    assert len(log) <= m.BUDGET


def test_echoing_endpoint_is_not_ssrf(tmp_path):
    with serve(lambda r: (200, [], "you sent " + r.args.get("url", ""))) as (base, _):
        _, rows, _, _ = run_skill(m, ["--url", base + "/x", "--param", "url", "--wait", "0.04"], tmp_path / "o.json")
    assert not proven(rows)
    assert "never seen" in rows[0]["description"]


def test_marker_mode_for_an_internal_page(tmp_path):
    def app(r):
        u = r.args.get("url", "")
        return (200, [], "INTERNAL-CANARY-77") if "2886729729" in u else (400, [], "blocked " + u)
    with serve(app) as (base, _):
        _, rows, meta, _ = run_skill(m, ["--url", base + "/f", "--param", "url", "--internal-url",
                                         "http://172.16.0.1/health", "--marker", "INTERNAL-CANARY-77"],
                                     tmp_path / "o.json")
    assert "decimal" in meta["bypasses"] and proven(rows)


def test_marker_inside_the_url_is_refused(tmp_path):
    code, _, _, err = run_skill(m, ["--url", "http://127.0.0.1:1/", "--param", "u", "--internal-url",
                                    "http://10.0.0.1/abc", "--marker", "abc"], tmp_path / "o.json")
    assert code == 2 and "marker" in err


def test_json_body_and_gate(tmp_path):
    import json

    def app(r):
        u = json.loads(r.body or b"{}").get("hook", "")
        if "127.0.0.1" in u:
            return 400, [], "blocked"
        try:
            _fetch(u)
        except Exception:
            pass
        return 202, [], "queued"
    with serve(app) as (base, log):
        a = ["--url", base + "/hooks", "--param", "hook", "--as", "json", "--wait", "0.04"]
        code, _, _, err = run_skill(m, a, tmp_path / "a.json", lab=False)
        assert code == 2 and "REFUSED" in err and not log
        _, rows, _, _ = run_skill(m, a, tmp_path / "b.json")
    p = proven(rows)
    assert p and "blind" in p[0]["description"]


def test_variants_are_unique_and_cover_the_parser_tricks():
    v = m.variants("http://127.0.0.1:8080/t", "ok.example")
    urls = [u for _, u in v]
    assert len(set(urls)) == len(urls) and all("\n" not in u for u in urls)
    names = {n for n, _ in v}
    assert {"userinfo", "fragment", "backslash", "ipv4-mapped", "zero", "encoded-host",
            "double-encoded-host", "enclosed-digits", "trailing-dot", "ipv6-zone"} <= names
