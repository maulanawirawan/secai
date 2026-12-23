"""Shared helpers: core/http_probe.py (bounded client) and tools/_triage.py
(offline tool frame). Loopback server only, no external network."""
from __future__ import annotations

import gzip
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in ("core", "tools"):
    sys.path.insert(0, str(ROOT / p))

import http_probe  # noqa: E402
import _triage  # noqa: E402


class _App(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _go(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        self.server.seen.append((self.command, self.path, dict(self.headers), body))
        if self.path.startswith("/redir"):
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            self.send_header("Set-Cookie", "a=1")
            self.send_header("Set-Cookie", "b=2")
            self.end_headers()
            return
        code = 403 if self.path.startswith("/no") else 200
        self.send_response(code)
        self.end_headers()
        self.wfile.write(b"x" * 50)

    do_GET = do_POST = do_PUT = _go


@pytest.fixture()
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    srv.seen = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.base = f"http://127.0.0.1:{srv.server_port}"
    yield srv
    srv.shutdown()
    srv.server_close()


def test_redirect_is_reported_not_followed(app):
    r = http_probe.Probe(5).send(app.base + "/redir")
    assert r["status"] == 302
    assert r["headers"]["location"] == "/elsewhere"
    assert r["set_cookie"] == ["a=1", "b=2"]
    assert len(app.seen) == 1


def test_error_status_keeps_the_body(app):
    r = http_probe.Probe(5).send(app.base + "/no")
    assert (r["status"], len(r["body"])) == (403, 50)


def test_budget_stops_before_the_request(app):
    p = http_probe.Probe(1)
    p.send(app.base + "/")
    with pytest.raises(http_probe.BudgetExceeded):
        p.send(app.base + "/")
    assert (p.sent, len(app.seen)) == (1, 1)


def test_connection_failure_has_no_status():
    r = http_probe.Probe(1, timeout=2).send("http://127.0.0.1:1/")
    assert r["status"] is None and r["error"]


def test_credentials_are_masked_in_evidence(app):
    r = http_probe.Probe(1).send(app.base + "/", headers={
        "Cookie": "sid=TOPSECRET", "Authorization": "Bearer TOPSECRET", "X-A": "ok"})
    assert "TOPSECRET" not in r["request"] and "X-A: ok" in r["request"]
    assert app.seen[0][2]["Cookie"] == "sid=TOPSECRET"


def test_raw_request_parsing_lf_and_crlf():
    raw = "POST /a?b=1 HTTP/1.1\nHost: x.test:8443\nCookie: s=1\nContent-Length: 3\n\na=b"
    for text in (raw, raw.replace("\n", "\r\n"), raw.replace("\n", "\r\r\n")):
        q = http_probe.parse_raw_request(text)
        assert q["method"] == "POST" and q["url"] == "https://x.test:8443/a?b=1"
        assert q["headers"] == {"Cookie": "s=1"} and q["body"] == b"a=b"
    with pytest.raises(ValueError):
        http_probe.parse_raw_request("not a request")


def test_same_page():
    a = {"status": 200, "body": "hello world " * 20}
    assert http_probe.same_page(a, {"status": 200, "body": "hello world " * 20 + "1"})
    assert not http_probe.same_page(a, {"status": 403, "body": a["body"]})
    assert not http_probe.same_page(a, {"status": 200, "body": "denied"})
    to = [{"status": 302, "body": "", "headers": {"location": u}} for u in ("/me?x=1", "/me", "/login")]
    assert http_probe.same_page(to[0], to[1]) and not http_probe.same_page(to[0], to[2])
    assert not http_probe.same_page({"status": None, "body": ""}, {"status": None, "body": ""})


def test_load_records_shapes(tmp_path):
    rows = [{"a": 1}, {"a": 2}]
    cases = {
        "list.json": json.dumps(rows), "wrap.json": json.dumps({"value": rows}),
        "lines.jsonl": "\n".join(map(json.dumps, rows)),
        "bom.json": "\ufeff" + json.dumps({"Records": rows})}
    for name, text in cases.items():
        p = tmp_path / name
        p.write_text(text, encoding="utf-8")
        assert _triage.load_records(p)[0] == rows, name
    g = tmp_path / "x.json.gz"
    g.write_bytes(gzip.compress(json.dumps(rows).encode()))
    assert _triage.load_records(g)[0] == rows
    c = tmp_path / "x.csv"
    c.write_text("a,b\n1,2\n", encoding="utf-8")
    assert _triage.load_records(c)[0] == [{"a": "1", "b": "2"}]


def test_load_records_counts_broken_lines_and_refuses_garbage(tmp_path):
    p = tmp_path / "x.jsonl"
    p.write_text('{"a":1}\n{broken\n{"a":2}\n', encoding="utf-8")
    assert _triage.load_records(p) == ([{"a": 1}, {"a": 2}], 1)
    for name, data in (("e.json", b""), ("b.json", b"\x00\x01\x02"), ("t.txt", b"hello")):
        q = tmp_path / name
        q.write_bytes(data)
        with pytest.raises(_triage.InputError):
            _triage.load_records(q)


EV = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
      "<Provider Name='P'/><EventID>4624</EventID><TimeCreated SystemTime='2026-01-02T03:04:05Z'/>"
      "<Channel>Security</Channel><Computer>dc1</Computer></System><EventData>"
      "<Data Name='IpAddress'>10.0.0.1</Data></EventData></Event>")


def test_load_win_events_with_and_without_root(tmp_path):
    for name, text in (("a.xml", f"<Events>{EV}{EV}</Events>"), ("b.xml", EV + "\n" + EV)):
        p = tmp_path / name
        p.write_text(text, encoding="utf-8")
        ev = _triage.load_win_events(p)
        assert len(ev) == 2
        assert ev[0]["eid"] == 4624 and ev[0]["host"] == "dc1"
        assert ev[0]["data"]["IpAddress"] == "10.0.0.1"
    bad = tmp_path / "c.xml"
    bad.write_text("<!-- " + "x" * 9000 + " --><!DOCTYPE x [<!ENTITY a 'b'>]><Events>&a;</Events>", encoding="utf-8")
    with pytest.raises(_triage.InputError):
        _triage.load_win_events(bad)


def _frame(findings):
    return lambda argv: _triage.run(
        argv, doc="demo", schema="s/1", configure=lambda ap: ap.add_argument("--x"),
        collect=lambda a: (findings, {"n": 1}, ["note"]))


def test_run_exit_codes_and_report(tmp_path, capsys):
    hi = _triage.finding("c", "high", "m", z=1)
    out = tmp_path / "o.json"
    assert _frame([hi])(["--out", str(out)]) == 1
    d = json.loads(out.read_text(encoding="utf-8"))
    assert d["findings"] == [hi] and d["verdict"] == "lead" and d["stats"] == {"n": 1}
    assert _frame([])([]) == 0
    assert _frame([_triage.finding("c", "low", "m")])([]) == 0
    assert _frame([_triage.finding("c", "low", "m")])(["--fail-on", "low"]) == 1
    capsys.readouterr()

    def boom(a):
        raise _triage.InputError("no file")
    assert _triage.run([], doc="d", schema="s/1", configure=lambda ap: None, collect=boom) == 2
    assert "no file" in capsys.readouterr().err
