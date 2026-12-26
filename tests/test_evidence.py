"""core/evidence.py: read stored evidence, or refuse. No network."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in ("core", "skills", "tools"):
    sys.path.insert(0, str(ROOT / p))

import banner_posture as bp  # noqa: E402
import cookie_flags_aggregate as flags  # noqa: E402
import cookie_scope as scope  # noqa: E402
import evidence  # noqa: E402
import report_pdf  # noqa: E402
from findings import validate_finding  # noqa: E402

URL = "https://lab.test/"
PAGE = {"status": 200, "headers": {"server": "nginx"}, "set_cookies": [], "body": "<title>x</title>"}


# --- read_page / read_headers

@pytest.mark.parametrize("content", [None, "", " \n\t", "\ufeff", evidence.FETCH_ERROR + " URLError: refused"])
def test_a_page_that_is_no_evidence_is_refused(tmp_path, capsys, content):
    page = tmp_path / "page.html"
    if content is not None:
        page.write_text(content, encoding="utf-8")
    assert evidence.read_page("t", page) is None
    assert "no claim" in capsys.readouterr().err


def test_a_folder_is_not_a_page(tmp_path):
    assert evidence.read_page("t", tmp_path) is None


def test_a_page_is_read_without_its_byte_order_mark(tmp_path):
    (tmp_path / "p.html").write_text("\ufeff<p>x</p>", encoding="utf-8")
    assert evidence.read_page("t", tmp_path / "p.html") == "<p>x</p>"


@pytest.mark.parametrize("content", [None, "", "{", "[1]", '"text"'])
def test_headers_that_are_no_evidence_are_refused(tmp_path, capsys, content):
    if content is not None:
        (tmp_path / "p.html.headers").write_text(content, encoding="utf-8")
    assert evidence.read_headers("t", tmp_path / "p.html") is None
    assert "no claim" in capsys.readouterr().err


def test_headers_of_a_failed_request_are_refused(tmp_path):
    # what banner_posture --save-raw stored up to v0.5.1
    (tmp_path / "p.html").write_text(evidence.FETCH_ERROR + " HTTPError: 403", encoding="utf-8")
    (tmp_path / "p.html.headers").write_text("{}", encoding="utf-8")
    assert evidence.read_headers("t", tmp_path / "p.html") is None


def test_headers_from_either_file_and_an_empty_object_is_evidence(tmp_path):
    (tmp_path / "p.html.headers").write_text('{"Server": "x"}', encoding="utf-8")
    (tmp_path / "other.json").write_text("{}", encoding="utf-8")
    assert evidence.read_headers("t", tmp_path / "p.html") == {"server": "x"}
    assert evidence.read_headers("t", tmp_path / "p.html", tmp_path / "other.json") == {}
    assert evidence.read_headers("t", None) is None


def test_a_check_without_an_answer_is_neither_clean_nor_a_finding():
    row = evidence.not_assessed("t", "Fetch failed on x", "x", "No answer.", "1-request")
    assert validate_finding(row) == []
    assert report_pdf.plain_status(row) == "unassessed"


# --- what banner_posture stores is what the next skill judges

def _banner(monkeypatch, tmp_path, *argv, result=None):
    if result is not None:
        monkeypatch.setattr(bp, "fetch_once", lambda url: json.loads(json.dumps(result)))
    out = tmp_path / "out.json"
    monkeypatch.setattr(sys, "argv", ["banner_posture.py", "--url", URL, "--out", str(out), *argv])
    code = bp.main()
    return code, json.loads(out.read_text(encoding="utf-8"))["findings"] if out.exists() else None


def test_a_failed_request_is_recorded_but_not_stored_as_evidence(monkeypatch, tmp_path, capsys):
    failed = {"status": None, "headers": {}, "set_cookies": [], "body": evidence.FETCH_ERROR + " HTTPError: 403"}
    page = tmp_path / "page.html"
    code, rows = _banner(monkeypatch, tmp_path, "--save-raw", str(page), result=failed)
    assert code == 2 and not page.exists() and not Path(f"{page}.headers").exists()
    assert [r["status"] for r in rows] == ["unconfirmed"]
    assert "HTTPError: 403" in capsys.readouterr().err
    # without --save-raw nobody asked for evidence: the row is the answer
    assert _banner(monkeypatch, tmp_path, result=failed)[0] == 0


def test_cookies_survive_saving_and_reading_back(monkeypatch, tmp_path):
    page = tmp_path / "page.html"
    live = {**PAGE, "set_cookies": ["sid=1; Domain=.lab.test; Path=/", "ok=2; Secure; HttpOnly; SameSite=Lax"]}
    code, before = _banner(monkeypatch, tmp_path, "--save-raw", str(page), result=live)
    assert code == 0
    code, after = _banner(monkeypatch, tmp_path, "--from-raw", str(page))
    assert code == 0 and [r["title"] for r in after] == [r["title"] for r in before]
    stored = evidence.read_headers("t", page)
    assert evidence.set_cookies(stored) == live["set_cookies"]
    assert flags.audit(URL, stored)[0][0]["missing"] == ["secure", "httponly", "samesite"]
    assert scope.audit(URL, stored)[1] == {"url": URL, "requests": 0, "cookies": 2, "matched": True}


def test_a_page_without_headers_makes_no_header_claim(monkeypatch, tmp_path):
    page = tmp_path / "page.html"
    page.write_text("<title>Zimbra</title>", encoding="utf-8")
    code, rows = _banner(monkeypatch, tmp_path, "--from-raw", str(page))
    titles = [r["title"] for r in rows]
    assert code == 0 and f"Security headers not checked on {URL}" in titles
    assert any("Product banner" in t for t in titles)  # the body is still judged
    assert not any("absent" in t or "No HSTS" in t for t in titles)


# --- cookies are judged one by one

def test_one_protected_cookie_does_not_hide_an_open_one():
    safe, open_ = "a=1; Secure; HttpOnly; SameSite=Lax", "b=2; Path=/"
    for value in ([safe, open_], f"{safe}, {open_}"):
        row = flags.audit(URL, {"set-cookie": value})[0][0]
        assert row["verdict"] == 1 and "(cookie: b)" in row["description"]
    assert flags.audit(URL, {"set-cookie": [safe, safe]})[0][0]["category"] == "CLEAR"


def test_the_comma_in_expires_does_not_cut_a_cookie():
    line = "__Host-a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; Secure; HttpOnly; SameSite=Lax"
    assert evidence.set_cookies({"Set-Cookie": f"{line}, b=2; Path=/"}) == [line, "b=2; Path=/"]
    assert [r["category"] for r in flags.audit(URL, {"set-cookie": line})[0]] == ["CLEAR"]
    # Domain stands after Expires: it used to be cut off, and the cookie passed as host-only
    wide = "a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Domain=.lab.test; Path=/app"
    assert scope.audit(URL, {"set-cookie": wide})[1]["matched"] is True
