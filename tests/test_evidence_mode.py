"""`secai scan --evidence` sends the target nothing, and every skill in the
registry can run in some scan. Only a server on this computer is used."""
from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import _core_exe  # noqa: E402
import mcp_server  # noqa: E402

SKILLS = json.loads((ROOT / "skills" / "registry.json").read_text(encoding="utf-8"))["skills"]
CORE = _core_exe.core_exe()
needs_core = pytest.mark.skipif(not CORE.is_file(), reason="native core not built")


def _reads_evidence(skill: dict) -> bool:
    return "@EVIDENCE@" in skill["cmd"]


def test_a_skill_requires_evidence_exactly_when_it_reads_it():
    # marked but not read: a normal scan leaves it out, and nobody notices
    assert [s["name"] for s in SKILLS if bool(s.get("requires_evidence")) != _reads_evidence(s)] == []


def test_a_skill_that_reads_evidence_is_read_only():
    # any other class never runs: not without evidence, and not with it
    assert [s["name"] for s in SKILLS if _reads_evidence(s) and s["safety_class"] != "read-only"] == []


def test_a_read_only_skill_gets_the_target_only_together_with_evidence():
    # with the target alone it can only fetch, and that is not read-only
    assert [s["name"] for s in SKILLS if s["safety_class"] == "read-only"
            and "@TARGET@" in s["cmd"] and not _reads_evidence(s)] == []


@pytest.mark.parametrize("skill", SKILLS, ids=lambda s: s["name"])
def test_mcp_runs_only_read_only_skills_with_evidence(skill):
    try:
        mcp_server.gate_skill(skill, "https://x.test", "x.test", "page.html")
        allowed = True
    except ValueError:
        allowed = False
    assert allowed == (skill["safety_class"] == "read-only")


def test_cached_sensitive_files_gets_its_turn_under_a_low_limit():
    # A limit cuts off the end of the registry. This one was there, and on a
    # WordPress site, the only kind it is for, 64 requests were spent before it.
    needed = 0
    for s in SKILLS:
        if s["safety_class"] in mcp_server.TIER0_CLASSES and not s.get("lab_only") and not _reads_evidence(s):
            needed += s.get("est_requests", {"read-only": 0, "1-request": 1, "bounded-requests": 5}[s["safety_class"]])
        if s["name"] == "cached-sensitive-files":
            break
    assert needed <= 64


LEAK = "/wp-content/cache/all/wp-activate.php/index.html"
PAGES = {
    "/": b'<html><meta name="generator" content="WordPress 6.4"><script src=/wp-content/plugins/a/a.js></script></html>',
    "/wp-login.php": b'<form id="loginform"></form>',
    "/wp-json/wp/v2/users": b'[{"id": 1, "slug": "demo"}]',
    LEAK: b'<div id="signup-welcome"><p>Username: demo-user</p><p>Password: demo-pass-1</p></div>',
}


@pytest.fixture
def site():
    """A WordPress-like site on this computer, and the requests it got."""
    got: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            got.append(self.path)
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            body = PAGES.get(self.path, b"")
            self.send_response(200 if body else 404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        do_HEAD = do_POST = do_OPTIONS = do_GET

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", got
    server.shutdown()
    server.server_close()


def _run(*argv) -> subprocess.CompletedProcess:
    p = subprocess.run([str(a) for a in argv], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=300, env={**os.environ, "PYTHON": sys.executable})
    assert p.returncode == 0, p.stderr[-2000:]
    return p


@needs_core
def test_an_evidence_scan_sends_the_target_nothing(site, tmp_path):
    url, got = site
    page = tmp_path / "page.html"
    _run(sys.executable, "skills/banner_posture.py", "--url", url, "--save-raw", page, "--out", tmp_path / "b.json")
    assert got == ["/"]
    got.clear()
    p = _run(CORE, "scan", "--target", url, "--evidence", page, "--out", tmp_path / "scan")
    doc = json.loads((tmp_path / "scan" / "findings.json").read_text(encoding="utf-8"))
    assert got == [] and doc["requests"] == 0
    assert {s["skill"] for s in doc["data"]["sources"]} == {s["name"] for s in SKILLS if _reads_evidence(s)}
    assert "that send requests are left out" in p.stderr


@needs_core
@pytest.mark.parametrize("limit", [None, 64])
def test_a_scan_finds_the_leaked_cache_file_and_counts_right(site, tmp_path, limit):
    url, got = site
    _run(CORE, "scan", "--target", url, "--out", tmp_path / "scan", *(["--max-requests", limit] if limit else []))
    doc = json.loads((tmp_path / "scan" / "findings.json").read_text(encoding="utf-8"))
    assert [f["verdict"] for f in doc["findings"] if f["tool"] == "cached-sensitive-files"] == [3]
    assert LEAK in got and len(got) == doc["requests"] <= doc["data"]["budget"]["max_requests"]
    assert bool(doc["data"]["budget"]["skipped"]) == bool(limit)  # the default has room for every skill
