"""A request nobody answered is neither clean nor a finding.

With no network at all, 39 of the 70 skills that fetch for themselves used to
report something as confirmed ("No SPF record", "No redirects", "File exposure
posture: CLEAR"), and the PDF report listed 37 such rows as CLEAN. The judge
here is the report itself: every row has to land in "cannot be assessed".

No network: secai's own net guard refuses every connection of the child
processes, or, for the control, everything except a server on this computer.
The guard also counts the connections, so the same runs show whether a skill
reports as many requests as it sent. The scan limit is built on that number.
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import os
import socketserver
import subprocess
import sys
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in ("core", "skills", "tools"):
    sys.path.insert(0, str(ROOT / p))

import api_version_surface  # noqa: E402
import cached_sensitive_files  # noqa: E402
import check_engine  # noqa: E402
import console_exposure_checker  # noqa: E402
import csrf_prover  # noqa: E402
import dns_axfr_check  # noqa: E402
import email_sender_surface as mail  # noqa: E402
import file_exposure_checker  # noqa: E402
import mfa_step_prover  # noqa: E402
import rate_limit_matrix  # noqa: E402
import rate_limit_validator  # noqa: E402
import redirect_chain  # noqa: E402
import security_txt  # noqa: E402
import takeover_cname_hygiene  # noqa: E402
import upload_validation_matrix  # noqa: E402
import wp_posture  # noqa: E402
import xss_reflect_check  # noqa: E402
from report_pdf import plain_status  # noqa: E402

URL = "https://lab.test/"
# The first reads which User-Agent and proxy this computer uses: true without a
# network. The second starts another program, which the guard cannot hold back.
LEFT_OUT = {"egress-fingerprint-check", "nuclei-templates-scan"}
# These two pause between requests; that is not what is tested here.
EXTRA = {"ssrf-filter-matrix": ["--wait", "0"], "rate-limit-validator": ["--attempts", "1"]}
SKILLS = [s for s in json.loads((ROOT / "skills" / "registry.json").read_text(encoding="utf-8"))["skills"]
          if s["cmd"][1].startswith("skills/") and "@EVIDENCE@" not in s["cmd"] and s["name"] not in LEFT_OUT
          and any(c in ("@TARGET@", "@DOMAIN@") for c in s["cmd"])]


def _run_all(tmp: Path, target: str, allow_loopback: bool) -> dict[str, tuple]:
    """{skill: (exit code, output, rows)}. The net guard refuses every other host."""
    guard = {"SECAI_NET_GUARD": "1", "LAB": "1", "PYTHONIOENCODING": "utf-8",
             "PYTHONPATH": os.pathsep.join((str(ROOT), str(ROOT / "tools" / "net_guard")))}
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    if allow_loopback:
        (tmp / "scope.json").write_text('{"ips": ["127.0.0.1"]}', encoding="utf-8")
        guard["SECAI_NET_SCOPE_FILE"] = str(tmp / "scope.json")

    def one(s: dict):
        out, audit = tmp / f"{s['name']}.json", tmp / f"{s['name']}.audit"
        budget = tmp / f"{s['name']}.budget"
        if allow_loopback:  # no budget file = no connection at all
            budget.write_text('{"limit": 200, "used": 0}', encoding="utf-8")
        sub = {"python": sys.executable, "@TARGET@": target, "@DOMAIN@": "lab.test", "@OUT@": str(out)}
        p = subprocess.run([sub.get(c, c) for c in s["cmd"]] + EXTRA.get(s["name"], []), cwd=ROOT,
                           capture_output=True, timeout=120, stdin=subprocess.DEVNULL,
                           env={**env, **guard, "SECAI_NET_AUDIT": str(audit), "SECAI_NET_BUDGET_FILE": str(budget)})
        text = (p.stdout + p.stderr).decode("utf-8", "replace")
        assert "guard-install" in audit.read_text(encoding="utf-8"), f"{s['name']} ran without the guard"
        return s["name"], (p.returncode, text, json.loads(out.read_text(encoding="utf-8"))["findings"] if out.exists() else [])
    with cf.ThreadPoolExecutor(8) as ex:
        return dict(ex.map(one, SKILLS))


def _miscounted(tmp: Path) -> list[str]:
    """Skills whose report does not name as many requests as they sent. Only
    those for a target: the guard refuses the hosts that the others ask."""
    wrong = []
    for name in (s["name"] for s in SKILLS if s["needs"] == "target"):
        sent = json.loads((tmp / f"{name}.budget").read_text(encoding="utf-8"))["used"]
        said = json.loads((tmp / f"{name}.json").read_text(encoding="utf-8"))["requests"]
        if sent != said:
            wrong.append(f"{name}: sent {sent}, reported {said}")
    return wrong


def test_no_skill_judges_a_target_it_could_not_reach(tmp_path):
    assert len(SKILLS) > 70
    wrong = []
    for name, (code, text, rows) in _run_all(tmp_path, "http://127.0.0.1:9/?q=1&url=x", False).items():
        assert "Traceback (most recent call last)" not in text, f"{name}: {text[-800:]}"
        wrong += [f"{name}: {r['title']} -> {plain_status(r)}" for r in rows if plain_status(r) != "unassessed"]
        if not rows and code == 0:
            wrong.append(f"{name}: says nothing at all")
    assert wrong == []


class _NotFound(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_POST = do_HEAD = do_OPTIONS = do_GET


def test_the_same_skills_do_judge_a_server_that_answers(tmp_path):
    # control: the test above must not pass because everything is always "cannot be assessed"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _NotFound)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        done = _run_all(tmp_path, f"http://127.0.0.1:{srv.server_port}/?q=1&url=x", True)
    finally:
        srv.shutdown()
        srv.server_close()
    clean = [n for n, (_, _, rows) in done.items() if any(plain_status(r) == "clean" for r in rows)]
    assert len(clean) > 35, sorted(clean)
    assert _miscounted(tmp_path) == []


class _HangsUp(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.recv(65536)  # reads the request and closes without an answer


def test_a_request_without_an_answer_is_still_counted(tmp_path):
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _HangsUp)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        _run_all(tmp_path, f"http://127.0.0.1:{srv.server_address[1]}/?q=1&url=x", True)
    finally:
        srv.shutdown()
        srv.server_close()
    assert _miscounted(tmp_path) == []


@pytest.mark.parametrize("servers, addresses, sent", [
    (None, [], 1), ([], [], 1), (["ns1.x"], [], 2), (["ns1.x"], ["192.0.2.1"], 3), (["a", "b", "c"], ["192.0.2.1"], 5)])
def test_dns_axfr_check_counts_every_query(monkeypatch, servers, addresses, sent):
    asked = []
    for name, answer in (("ns_lookup", servers), ("a_lookup", addresses), ("axfr", None)):
        monkeypatch.setattr(dns_axfr_check.dns_light, name, lambda *a, _n=name, _r=answer: asked.append(_n) or _r)
    assert dns_axfr_check.probe("x.test")["requests"] == len(asked) == sent


# --- some requests were answered, some were not

def _status(rows, needle=""):
    return [plain_status(r) for r in rows if needle in r["title"]]


@pytest.mark.parametrize("skill, hit", [
    (file_exposure_checker, ("/.git/config", "[core]")),
    (console_exposure_checker, ("/actuator", "_links")),
])
def test_one_silent_path_is_not_called_clean(skill, hit):
    answers = {p: {"status": 404, "body": ""} for p, *_ in skill.CANDIDATES}
    assert _status(skill.audit(URL, answers)[0]) == ["clean"]
    silent = {**answers, "/.env": {"status": None, "error": "TimeoutError"}}
    rows = skill.audit(URL, silent)[0]
    assert _status(rows) == ["unassessed"] and "/.env" in rows[0]["description"]
    # what was found stays a finding
    found = {**silent, hit[0]: {"status": 200, "body": hit[1]}}
    assert _status(skill.audit(URL, found)[0]) == ["check", "check"]


def test_silent_api_paths_are_named():
    rows = api_version_surface.audit(URL, {"/api/": {"status": 404}, "/api/v1/": {"status": None}})[0]
    assert _status(rows) == ["unassessed"] and "/api/v1/" in rows[0]["description"]


def test_a_chain_that_breaks_off_is_not_too_long():
    hops = [{"hop": 0, "url": "https://a.test/", "status": 302, "location": "http://b.test/"},
            {"hop": 1, "url": "http://b.test/", "status": None, "error": "URLError: refused"}]
    rows = redirect_chain.audit("https://a.test/", {"hops": hops, "final": "http://b.test/", "loop": False, "truncated": True})[0]
    assert _status(rows, "no answer at hop 1") == ["unassessed"]
    assert not any("truncated" in r["title"] or "No redirects" in r["title"] for r in rows)
    assert _status(rows, "downgrade") == ["check"]  # seen before it broke off


@pytest.mark.parametrize("error, expected", [
    (urllib.error.HTTPError("u", 404, "", {}, None), "check"),   # answered: there is none
    (urllib.error.HTTPError("u", 403, "", {}, None), "unassessed"),
    (urllib.error.URLError("refused"), "unassessed")])
def test_security_txt_is_missing_only_when_the_server_says_so(monkeypatch, error, expected):
    def urlopen(*a, **k):
        raise error
    monkeypatch.setattr(security_txt.urllib.request, "urlopen", urlopen)
    rows, meta = security_txt.audit("lab.test")
    assert _status(rows) == [expected] and meta["requests"] == 2 and not meta["found"]


@pytest.mark.parametrize("status, expected", [(0, "clean"), (3, "clean"), (2, "unassessed"), (-1, "unassessed")])
def test_only_an_answer_of_the_resolver_says_something_about_a_cname(status, expected):
    assert _status(takeover_cname_hygiene.audit("lab.test", {"Status": status})[0]) == [expected]


def test_wordpress_is_not_clean_when_a_check_got_no_answer(monkeypatch):
    def get(silent):
        return lambda base, path: (None, "TimeoutError", {}) if path == silent else \
            (200, "<link href='/wp-content/x'>", {}) if path == "/" else (404, "", {})
    for silent, expected in (("-", "clean"), ("/debug.log", "unassessed"), ("/xmlrpc.php", "unassessed"), ("/", "unassessed")):
        monkeypatch.setattr(wp_posture, "_get", get(silent))
        assert _status(wp_posture.audit(URL)[0]) == [expected], silent


def test_a_failed_dns_lookup_is_not_a_missing_record(monkeypatch):
    monkeypatch.setattr(mail, "doh_doc", lambda *a, **k: None)
    monkeypatch.setattr(mail, "doh", lambda name, rtype="TXT", timeout=20.0: [(0, "__doh_error__ URLError")])
    rows, _ = mail.audit("mail.example.go.id", mta_sts=False)
    assert set(_status(rows)) == {"unassessed"} and len(rows) == 4  # SPF, DMARC, DNSSEC, CAA
    # the own record is missing, the one of the organisation is unknown: it may cover the subdomain
    monkeypatch.setattr(mail, "doh", lambda name, rtype="TXT", timeout=20.0:
                        [(0, "__doh_error__ URLError")] if name == "_dmarc.example.go.id" else [])
    rows, _ = mail.audit("mail.example.go.id", mta_sts=False)
    assert _status(rows, "DMARC") == ["unassessed"] and _status(rows, "No SPF record") == ["check"]


def test_a_resolver_error_is_a_failed_lookup(monkeypatch):
    class Answer:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n):
            return b'{"Status": 2, "Comment": "SERVFAIL"}'
    monkeypatch.setattr(mail.urllib.request, "urlopen", lambda *a, **k: Answer())
    assert mail.txt_records("lab.test") is None


def test_cache_paths_without_an_answer_are_reported(monkeypatch, tmp_path):
    out = tmp_path / "o.json"
    monkeypatch.setattr(sys, "argv", ["x", "--url", URL, "--out", str(out)])
    for status, expected in ((404, []), (None, ["unassessed"])):
        monkeypatch.setattr(cached_sensitive_files, "fetch_once", lambda url: {"status": status, "body": ""})
        assert cached_sensitive_files.main() == 0
        assert _status(json.loads(out.read_text(encoding="utf-8"))["findings"]) == expected


# --- lab skills: "nothing can be compared" is not clean either

def test_lab_skills_without_a_baseline():
    csrf = {"accepted": [], "token_found": False, "tried": 0, "control_ok": False}
    assert _status(csrf_prover.audit(URL, "lax", {**csrf, "baseline_ok": False})[0]) == ["unassessed"]
    assert _status(csrf_prover.audit(URL, "lax", {**csrf, "baseline_ok": True})[0]) == ["clean"]
    mfa = {"public": False, "skipped": False, "evidence": None}
    assert _status(mfa_step_prover.audit(URL, {**mfa, "full_ok": False})[0]) == ["unassessed"]
    assert _status(mfa_step_prover.audit(URL, {**mfa, "full_ok": True})[0]) == ["clean"]
    upload = {"accepted": [], "executed": [], "active": [], "traversal": [], "left": [], "tried": 3}
    assert _status(upload_validation_matrix.audit(URL, {**upload, "baseline_ok": False})[0]) == ["unassessed"]
    assert _status(upload_validation_matrix.audit(URL, {**upload, "baseline_ok": True})[0]) == ["clean"]
    limit = {"limited_after": 5, "hits": [], "tried": 9}
    for reached, ended, expected in ((False, False, "unassessed"), (True, True, "unassessed"), (True, False, "clean")):
        assert _status(rate_limit_matrix.audit(URL, {**limit, "reached": reached, "ended": ended})[0]) == [expected]


def test_a_dead_login_has_no_missing_rate_limit():
    ok, dead = {"status": 401, "elapsed_s": 0.1}, {"status": None, "elapsed_s": 0.1}
    assert _status(rate_limit_validator.audit(URL, [], [ok] * 10)[0]) == ["check"]
    for attempts in ([], [dead], [ok, ok, dead]):
        assert _status(rate_limit_validator.audit(URL, [], attempts)[0]) == ["unassessed"]
    throttled = {"status": 429, "elapsed_s": 0.1}
    assert _status(rate_limit_validator.audit(URL, [], [ok, throttled, dead])[0]) == ["clean"]


def test_a_parameter_without_an_answer_is_not_clean():
    ok, dead = {"status": 200, "content_type": "text/html", "body": ""}, {"status": None, "error": "x"}
    assert _status(xss_reflect_check.audit(URL, {"q": ok}, "m")[0], "posture") == ["clean"]
    assert _status(xss_reflect_check.audit(URL, {"q": ok, "r": dead}, "m")[0], "posture") == ["unassessed"]


def test_checks_against_a_dead_host_are_unknown():
    for reached, expected in ((True, "clean"), (False, "unassessed")):
        assert _status(check_engine.audit(URL, [], {"_reachable": reached})[0]) == [expected]
