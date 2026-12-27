"""Skills that look at the tags and words of a stored page: what must hit, and
the lookalikes that must stay silent. No network.

Four of them had no test. third_party_script_risk, sri_checker,
mixed_content_detector and password_autocomplete_checker read the page with a
pattern for one way to write a tag and called the others clean: single quotes,
no quotes, "//host".
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in ("core", "skills"):
    sys.path.insert(0, str(ROOT / p))

import analytics_tracker_surface as tracker  # noqa: E402
import evidence  # noqa: E402
import mixed_content_detector as mixed  # noqa: E402
import open_graph_leak_checker as graph  # noqa: E402
import password_autocomplete_checker as password  # noqa: E402
import sri_checker as sri  # noqa: E402
import swagger_ui_surface as swagger  # noqa: E402
import third_party_script_risk as third_party  # noqa: E402
from findings import validate_finding  # noqa: E402

URL = "https://lab.test/start/"
CDN = "https://cdn.other/x.js"

EXTERNAL = [
    (True, f'<script src="{CDN}"></script>'),
    (True, f"<script src='{CDN}'></script>"),
    (True, f"<script async src={CDN}></script>"),
    (True, '<SCRIPT\n  SRC="//cdn.other/x.js"></SCRIPT>'),
    (True, '<script src="http://lab.test:8080/x.js"></script>'),
    (True, f"<script>document.write('<script src=\"{CDN}\"><\\/script>')</script>"),
    (True, f'<script src="{CDN}" integrity=""></script>'),
    (False, f'<script src="{CDN}" integrity="sha384-a"></script>'),
    (False, f"<script integrity='sha384-a' src='{CDN}'></script>"),
    (False, '<script src="https://LAB.test/app.js"></script>'),
    (False, '<script src="/app.js"></script><script src="app.js"></script>'),
    (False, "<script>var src = 1</script>"),
    (False, f'<!-- <script src="{CDN}"></script> -->'),
    (False, f'<a href="{CDN}">script src</a>'),
    (False, ""),
]
CASES = [(third_party, *c) for c in EXTERNAL] + [(sri, *c) for c in EXTERNAL] + [
    (sri, True, "<link rel='stylesheet' href='//cdn.other/x.css'>"),
    (sri, False, '<link rel="stylesheet" href="//cdn.other/x.css" integrity="sha384-a">'),
    (sri, False, '<link rel="canonical" href="https://www.other/">'),
    (mixed, True, '<img src="http://x.other/a.png">'),
    (mixed, True, "<img src='http://x.other/a.png'>"),
    (mixed, True, "<iframe src = http://x.other/></iframe>"),
    (mixed, True, '<script>new Image().src = "http://x.other/a.png"</script>'),
    (mixed, False, '<img src="https://x.other/a.png"><a href="http://x.other/">link</a>'),
    (password, True, '<input type="password" name="p">'),
    (password, True, "<input name=p type='PASSWORD' autocomplete='on'>"),
    (password, False, "<input type='password' autocomplete='new-password'>"),
    (password, False, "<input autocomplete=current-password type=password>"),
    (password, False, '<input type="password" autocomplete="current-password webauthn">'),
    (password, False, '<input type="text" name="password">'),
    (graph, True, '<meta property="og:title" content="x">'),
    (graph, True, "<meta content='x' property='og:title'>"),
    (graph, False, '<meta name="description" content="og:title">'),
    (graph, False, '<meta name="twitter:card" content="x">'),
    (tracker, True, '<script src="https://www.googletagmanager.com/gtm.js?id=G-1"></script>'),
    (tracker, True, "<script>gtag('config', 'G-1')</script>"),
    (tracker, True, "<script>var _gaq = [];</script>"),
    (tracker, False, "<p>We do not use Google Analytics or a tag manager.</p>"),
    (tracker, False, '<script src="/statistics.js"></script>'),
    (swagger, True, '<link href="/docs/swagger-ui.css">'),
    (swagger, True, '<a href="/v1/swagger.json">API</a>'),
    (swagger, True, '<a href="/openapi.yaml">API</a>'),
    (swagger, False, "<p>He walked with swagger. Our API is open to partners.</p>"),
]


@pytest.mark.parametrize("skill, hit, html", CASES, ids=[f"{m.__name__}-{'hit' if h else 'silent'}-{i}" for i, (m, h, _) in enumerate(CASES)])
def test_hits_and_lookalikes(skill, hit, html):
    rows, meta = skill.audit(URL, html)
    assert [(r["verdict"], r["category"]) for r in rows] == [(1, "MISC") if hit else (0, "CLEAR")]
    assert meta["requests"] == 0 and validate_finding(rows[0]) == []


def test_the_evidence_names_what_was_found():
    page = f'<meta property="og:title" content="x"><script src="{CDN}"></script>'
    for skill, text in ((third_party, CDN), (sri, CDN), (graph, "og:title")):
        assert text in skill.audit(URL, page)[0][0]["response"], skill.__name__


@pytest.mark.parametrize("skill", [tracker, graph, swagger, third_party])
def test_from_a_stored_page_to_the_output_file(skill, tmp_path, monkeypatch, capsys):
    page, out = tmp_path / "page.html", tmp_path / "out.json"
    page.write_text(f'<meta property="og:title"><script src="{CDN}"></script>gtag( swagger-ui', encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["x", "--url", URL, "--from-raw", str(page), "--out", str(out)])
    assert skill.main() == 0 and "1 findings (0 CLEAR)" in capsys.readouterr().out
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["ok"] and doc["requests"] == 0 and doc["findings"][0]["verdict"] == 1


def test_tags_reads_what_a_browser_reads():
    html = "<IMG SRC=a.png><img alt='>' src='b.png' /><!-- <img src=c.png> --><img src>"
    assert [a["src"] for _, a in evidence.tags(html, "img")] == ["a.png", "b.png", ""]
    assert evidence.tags("<p <<script", "script") == [] and evidence.tags(None, "img") == []


def test_tags_survives_a_hostile_page():
    written = "<script>document.write('<script src=\"a\"><\\/script><script src=\"b\"><\\/script>')</script><script src=c>"
    assert [a.get("src") for _, a in evidence.tags(written, "script")] == [None, "a", "b", "c"]
    assert len(evidence.tags("<script>" * 30_000, "script")) == 30_000  # one parser per level would be too deep


@pytest.mark.parametrize("end", ["", "<", "</", "</scr", "</script"])
def test_tags_reads_a_page_cut_off_inside_a_script(end):
    page = "<script>document.write('<script src=\"a\"><\\/script>')" + end
    assert [a.get("src") for _, a in evidence.tags(page, "script")] == [None, "a"]


@pytest.mark.parametrize("link, other", [
    ("https://cdn.other/x", True), ("//cdn.other/x", True), (" https://cdn.other/x", True), ("https://lab.test/x", False),
    ("/x", False), ("", False), ("data:text/javascript,1", False), ("javascript:void 0", False)])
def test_other_host(link, other):
    assert evidence.other_host(URL, link) is other
