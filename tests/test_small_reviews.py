"""Seven small offline tools of wave-19, each with an input that must stay silent."""
from __future__ import annotations

import base64
import gzip
import json
import os
import pickle
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import asset_inventory_diff as inv  # noqa: E402
import can_log_triage as can  # noqa: E402
import deser_blob_triage as deser  # noqa: E402
import password_hash_audit as pw  # noqa: E402
import shadow_saas_scan as saas  # noqa: E402
import wsdl_surface_audit as wsdl  # noqa: E402
import xsleak_header_audit as xs  # noqa: E402


def _w(tmp_path, name, text):
    p = tmp_path / name
    p.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
    return str(p)


def _run(mod, tmp_path, *argv):
    o = tmp_path / "o.json"
    o.unlink(missing_ok=True)
    code = mod.main([*argv, "--out", str(o)])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": [], "notes": [], "stats": {}}
    return code, {f["check"] for f in d["findings"]}, d


# --- deser_blob_triage

JAVA = b"\xac\xed\x00\x05sr\x00\x11java.util.HashMap\x05\x07\xda\xc1\xc3\x16`\xd1"
GADGET = b"\xac\xed\x00\x05sr\x00\x32sun.reflect.annotation.AnnotationInvocationHandler" + b"\0" * 9


@pytest.mark.parametrize("name,blob,check", [
    ("java", base64.b64encode(JAVA), "serialized-object"), ("java gzip", base64.b64encode(gzip.compress(JAVA)), "serialized-object"),
    ("java hex", JAVA.hex().encode(), "serialized-object"), ("gadget", base64.b64encode(GADGET), "serialized-gadget-class"),
    ("php", b'O:7:"Invoice":1:{s:2:"id";i:4;}', "serialized-object"),
    ("php encoded", b"O%3A7%3A%22Invoice%22%3A1%3A%7Bs%3A2%3A%22id%22%3Bi%3A4%3B%7D", "serialized-object"),
    ("dotnet", b"AAEAAAD/////AQAAAAAAAAAMAgAAAElTeXN0ZW0", "serialized-object"), ("ruby", base64.b64encode(b"\x04\x08o:\x0bInvoice\x06:\x08@idi\x09"), "serialized-object"),
    ("pickle", base64.b64encode(pickle.dumps({"a": [1, 2, 3], "b": "text"}, 4)), "serialized-object"),
    ("type hint", b'{"$type":"System.Windows.Data.ObjectDataProvider, PresentationFramework"}', "type-chosen-by-input")])
def test_blobs_are_recognised(tmp_path, name, blob, check):
    p = _w(tmp_path, "c.txt", b"POST /x HTTP/1.1\nCookie: s=" + blob + b"; a=b\n\n")
    assert _run(deser, tmp_path, "--capture", p)[1] == {check}, name


def test_random_and_ordinary_values_are_silent(tmp_path):
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0." + "x" * 43
    text = f"Cookie: a={base64.b64encode(os.urandom(48)).decode()}; j={jwt}; h={os.urandom(32).hex()}\n{{\"type\":\"user\",\"n\":1}}\niVBORw0KGgoAAAANSUhEUg\n"
    assert _run(deser, tmp_path, "--capture", _w(tmp_path, "c.txt", text))[:2] == (0, set())


# --- xsleak_header_audit

GOOD = ("HTTP/1.1 200 OK\nContent-Type: text/html\nCross-Origin-Opener-Policy: same-origin\nCross-Origin-Resource-Policy: same-origin\n"
        "Content-Security-Policy: frame-ancestors 'none'\nCache-Control: no-store\nVary: Sec-Fetch-Site\nSet-Cookie: s=1; SameSite=Lax; Secure\n\n")


def test_isolation_headers(tmp_path):
    assert _run(xs, tmp_path, "--response", _w(tmp_path, "r.txt", GOOD))[:2] == (0, set())
    for line, want in (("Cross-Origin-Opener-Policy: same-origin\n", "window-reference-open"), ("Cross-Origin-Resource-Policy: same-origin\n", "resource-embeddable"),
                       ("Content-Security-Policy: frame-ancestors 'none'\n", "frameable"), ("Cache-Control: no-store\n", "cache-probing-possible")):
        assert _run(xs, tmp_path, "--response", _w(tmp_path, "r.txt", GOOD.replace(line, "")))[1] == {want}
    assert _run(xs, tmp_path, "--response", _w(tmp_path, "r.txt", GOOD.replace("SameSite=Lax", "SameSite=None")))[1] == {"cookie-sent-cross-site"}
    assert _run(xs, tmp_path, "--response", _w(tmp_path, "r.txt", "nothing"))[0] == 2


# --- wsdl_surface_audit

WSDL = ('<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:wsp="http://www.w3.org/ns/ws-policy">'
        '<wsp:Policy/><portType name="P"><operation name="getRate"/><operation name="listRates"/></portType><service name="S"><port name="A">'
        '<soap:address location="https://own.test/ws"/></port></service></definitions>')


def test_wsdl(tmp_path):
    code, checks, d = _run(wsdl, tmp_path, "--document", _w(tmp_path, "a.wsdl", WSDL))
    assert (code, checks) == (0, set()) and d["stats"]["operations"] == ["getRate", "listRates"]
    bad = WSDL.replace("https://", "http://").replace("<wsp:Policy/>", "").replace("listRates", "deleteUser")
    assert _run(wsdl, tmp_path, "--document", _w(tmp_path, "a.wsdl", bad))[1] == {"endpoint-without-tls", "no-security-policy", "sensitive-operation"}
    wadl = '<application xmlns="http://wadl.dev.java.net/2009/02"><resources base="https://own.test/"><resource path="users"><method name="DELETE"/></resource></resources></application>'
    assert "sensitive-operation" in _run(wsdl, tmp_path, "--document", _w(tmp_path, "a.wadl", wadl))[1]
    assert _run(wsdl, tmp_path, "--document", _w(tmp_path, "a.wsdl", '<!DOCTYPE x []>' + WSDL))[0] == 2
    assert _run(wsdl, tmp_path, "--document", _w(tmp_path, "a.wsdl", "<a/>"))[0] == 2


# --- shadow_saas_scan

def test_shadow_services(tmp_path):
    log = "time,user,host,bytes_out\n1,ann,www.own.test,10\n2,ann,chatgpt.com,900000\n3,bo,api.openai.com,50\n4,bo,notchatgpt.com.evil.test,5\n"
    ok = _w(tmp_path, "ok.txt", "chatgpt.com\nopenai.com\n")
    p = _w(tmp_path, "p.csv", log)
    _, checks, d = _run(saas, tmp_path, "--log", p)
    assert checks == {"unapproved-ai-service"} and len(d["findings"]) == 2 and any("ann" in f["users"] for f in d["findings"])
    assert _run(saas, tmp_path, "--log", p, "--approved", ok)[:2] == (0, set())
    assert "unapproved-file-sharing" in _run(saas, tmp_path, "--log", _w(tmp_path, "d.log", "Dec 1 dnsmasq: query[A] wetransfer.com from 10.0.0.3\n"))[1]
    assert _run(saas, tmp_path, "--log", _w(tmp_path, "e.log", "no names here\n"))[0] == 2


# --- asset_inventory_diff

def test_inventories(tmp_path):
    a = _w(tmp_path, "a.csv", "hostname,ip,os\npc1,10.0.0.1,W11\npc2,10.0.0.2,W11\n")
    b = _w(tmp_path, "b.csv", "IP,Hostname,OS\n10.0.0.2,PC2,W11\n10.0.0.1,pc1,W11\n")
    assert _run(inv, tmp_path, "--known", a, "--seen", b)[:2] == (0, set())
    b = _w(tmp_path, "b.csv", "IP,Hostname,OS\n10.0.0.1,pc1,W10\n10.0.0.9,pc9,Linux\n")
    assert _run(inv, tmp_path, "--known", a, "--seen", b)[1] == {"unknown-asset", "missing-asset", "changed-asset"}
    assert _run(inv, tmp_path, "--known", a, "--seen", _w(tmp_path, "c.csv", "x,y\n1,2\n"))[0] == 2


# --- password_hash_audit

def test_password_hashes(tmp_path):
    good = "ann:$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA\nbo:$2b$12$" + "a" * 53 + "\ncy:$6$rounds=656000$salt$" + "b" * 86 + "\n"
    assert _run(pw, tmp_path, "--hashes", _w(tmp_path, "h.txt", good))[:2] == (0, set())
    for want, line in {"fast-hash": "x:5f4dcc3b5aa765d61d8327deb882cf99", "low-cost": "x:$2b$05$" + "a" * 53, "outdated-algorithm": "x:$1$salt$" + "a" * 22,
                       "no-password": "x::", "clear-text-password": "x:Summer2026!"}.items():
        assert want in _run(pw, tmp_path, "--hashes", _w(tmp_path, "h.txt", good + line + "\n"))[1], want
    two = "a:5f4dcc3b5aa765d61d8327deb882cf99\nb:5f4dcc3b5aa765d61d8327deb882cf99\n"
    _, checks, d = _run(pw, tmp_path, "--hashes", _w(tmp_path, "h.txt", two))
    assert "shared-password" in checks and "5f4dcc3b" not in json.dumps(d)
    assert "Summer2026" not in json.dumps(_run(pw, tmp_path, "--hashes", _w(tmp_path, "h.txt", "x:Summer2026!\n"))[2])


# --- can_log_triage

def _can(ids, start=0.0, period=0.1, n=50):
    rows = sorted((start + i * period, x) for i in range(n) for x in ids)
    return "".join(f"({t:.6f}) can0 {x}#1122334455667788\n" for t, x in rows)


def test_vehicle_log(tmp_path):
    base = _w(tmp_path, "b.log", _can(["100", "200"]))
    assert _run(can, tmp_path, "--log", _w(tmp_path, "l.log", _can(["100", "200"], 100)), "--baseline", base)[:2] == (0, set())
    assert "unknown-identifier" in _run(can, tmp_path, "--log", _w(tmp_path, "l.log", _can(["100", "200", "3AB"])), "--baseline", base)[1]
    fast = _can(["100"], period=0.02, n=250) + _can(["200"])
    assert "sent-too-often" in _run(can, tmp_path, "--log", _w(tmp_path, "l.log", fast), "--baseline", base)[1]
    diag = _can(["100", "200"]) + "(6.0) can0 7E0#0227010000000000\n(6.1) can0 7E0#0234000000000000\n"
    assert "diagnostic-security-request" in _run(can, tmp_path, "--log", _w(tmp_path, "l.log", diag), "--baseline", base)[1]
    _, _, d = _run(can, tmp_path, "--log", base)
    assert any("baseline" in n for n in d["notes"])
    assert _run(can, tmp_path, "--log", _w(tmp_path, "x.log", "hello\n"))[0] == 2
