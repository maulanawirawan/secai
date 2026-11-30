"""test_spyware_ioc_triage — pencocokan indikator spyware lintas sumber,
nol jaringan. Fixture sintetis: SQLite Chromium/Firefox, log teks, file
untuk hash, dan set indikator TSV/STIX/MISP/teks (termasuk ter-defang)."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import spyware_ioc_triage as sit  # noqa: E402

SAMPLE = b"not really malware, just a test sample\n"
SAMPLE_SHA = hashlib.sha256(SAMPLE).hexdigest()


def _iocs(tmp: Path) -> Path:
    p = tmp / "iocs.tsv"
    p.write_text(
        "# as-of: 2026-11-01\n"
        "evil-cdn[.]example\tcc\tprimary\ttest-report\n"
        "ads-delivery.example\tdelivery\tprimary\ttest-report\n"
        "203.0.113.7\tcandiru-ip\tprimary\ttest-report\n"
        f"{SAMPLE_SHA}\tsample\tprimary\ttest-report\n"
        "old-infra.example\thistorical\tsecondary\tolder-report\n",
        encoding="utf-8")
    return p


def _chromium(tmp: Path, *urls: str) -> Path:
    p = tmp / "History"
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, "
                "title TEXT)")
    con.executemany("INSERT INTO urls (url, title) VALUES (?, '')",
                    [(u,) for u in urls])
    con.commit()
    con.close()
    return p


def _run(*args: str) -> tuple[int, dict | None, str]:
    proc = subprocess.run(
        [sys.executable, str(TOOLS / "spyware_ioc_triage.py"), *args,
         "--json"], capture_output=True, text=True, timeout=120)
    try:
        data = json.loads(proc.stdout) if proc.stdout.strip() else None
    except json.JSONDecodeError:
        data = None
    return proc.returncode, data, proc.stderr


def test_refang_and_infer():
    assert sit.refang("hxxps://evil[.]example/a") == "https://evil.example/a"
    assert sit.infer_type("203.0.113.7") == "ip"
    assert sit.infer_type("10.0.0.0/8") == "cidr"
    assert sit.infer_type(SAMPLE_SHA) == "sha256"
    assert sit.infer_type("sub.evil.example") == "domain"
    assert sit.looks_like_package("com.spy.agent")
    assert not sit.looks_like_package("cdn.evil.example")


def test_domain_boundary_matching(tmp_path):
    ioc, _ = sit.load_iocs([_iocs(tmp_path)])
    m = sit.Matcher(ioc)
    assert m.domain("evil-cdn.example").tier == "cc"
    assert m.domain("a.b.evil-cdn.example").tier == "cc"
    assert m.domain("notevil-cdn.example") is None
    assert m.domain("evil-cdn.example.attacker.test") is None


def test_chromium_history_hit_is_high(tmp_path):
    db = _chromium(tmp_path, "https://www.news.example/",
                   "https://x1.evil-cdn.example/p?id=1")
    rc, data, err = _run("--no-default-iocs", "--iocs",
                         str(_iocs(tmp_path)), "--artifact", str(db))
    assert rc == 1, err
    hits = [f for f in data["findings"] if f["check"] == "browser-history"]
    assert len(hits) == 1
    assert hits[0]["severity"] == "high"
    assert hits[0]["indicator"] == "evil-cdn.example"
    assert data["verdict"] == "lead"


def test_text_log_ip_and_historical_low(tmp_path):
    log = tmp_path / "dns.log"
    log.write_text("q old-infra.example A\nconn 203.0.113.7:443\n"
                   "conn 203.0.113.70:443\n", encoding="utf-8")
    rc, data, _ = _run("--no-default-iocs", "--iocs", str(_iocs(tmp_path)),
                       "--artifact", str(log))
    sev = {f["indicator"]: f["severity"] for f in data["findings"]}
    assert sev == {"old-infra.example": "low", "203.0.113.7": "medium"}
    assert rc == 1  # medium >= default fail-on medium


def test_hash_root_finds_sample(tmp_path):
    d = tmp_path / "dl"
    d.mkdir()
    (d / "invoice.pdf.exe").write_bytes(SAMPLE)
    (d / "ok.txt").write_text("hello", encoding="utf-8")
    rc, data, _ = _run("--no-default-iocs", "--iocs", str(_iocs(tmp_path)),
                       "--hash-root", str(d))
    assert rc == 1
    assert data["findings"][0]["check"] == "file-hash"
    assert data["stats"]["files_hashed"] == 2


def test_clean_with_missing_source_is_incomplete_not_clean(tmp_path):
    db = _chromium(tmp_path, "https://www.news.example/")
    rc, data, _ = _run("--no-default-iocs", "--iocs", str(_iocs(tmp_path)),
                       "--artifact", str(db),
                       "--artifact", str(tmp_path / "absent.log"))
    assert rc == 3
    assert data["verdict"] == "incomplete"


def test_clean_run_exit_zero(tmp_path):
    db = _chromium(tmp_path, "https://www.news.example/")
    rc, data, _ = _run("--no-default-iocs", "--iocs", str(_iocs(tmp_path)),
                       "--artifact", str(db))
    assert rc == 0
    assert data["verdict"] == "no-known-indicators"
    assert any("bukan jaminan" in n for n in data["notes"])


def test_stix_and_misp_loaders(tmp_path):
    stix = tmp_path / "b.json"
    stix.write_text(json.dumps({"type": "bundle", "objects": [
        {"type": "indicator", "id": "indicator--1", "labels": ["cc"],
         "pattern": "[domain-name:value = 'stix-c2.example']"},
        {"type": "indicator", "id": "indicator--2", "revoked": True,
         "pattern": "[domain-name:value = 'revoked.example']"},
        {"type": "indicator", "id": "indicator--3",
         "pattern": "[file:hashes.'SHA-256' = '" + "a" * 64 + "']"},
    ]}), encoding="utf-8")
    misp = tmp_path / "m.json"
    misp.write_text(json.dumps({"Event": {"info": "ev", "Attribute": [
        {"type": "domain", "value": "misp-delivery.example"},
        {"type": "domain", "value": "noids.example", "to_ids": False},
        {"type": "filename|sha256", "value": "x.apk|" + "b" * 64},
    ]}}), encoding="utf-8")
    ioc, _ = sit.load_iocs([stix, misp])
    d = ioc.by_type["domain"]
    assert "stix-c2.example" in d and d["stix-c2.example"].tier == "cc"
    assert "revoked.example" not in d
    assert "misp-delivery.example" in d and "noids.example" not in d
    assert "a" * 64 in ioc.by_type["sha256"]
    assert "b" * 64 in ioc.by_type["sha256"]


def test_text_iocs_prefix_and_package(tmp_path):
    p = tmp_path / "plain.txt"
    p.write_text("package:com.spy.agent\ncom.other.spyware\n"
                 "hxxp://bad[.]example/x\n10.66.0.0/16\n", encoding="utf-8")
    ioc, _ = sit.load_iocs([p])
    assert "com.spy.agent" in ioc.by_type["package"]
    assert "com.other.spyware" in ioc.by_type["package"]
    assert "bad.example" in ioc.by_type["domain"]
    m = sit.Matcher(ioc)
    assert m.ip("10.66.4.4") is not None
    assert m.ip("10.67.4.4") is None


def test_default_set_loads():
    ioc, notes = sit.load_iocs([sit.DEFAULT_IOCS])
    assert ioc.count() > 300
    assert any("dikurasi" in n for n in notes)


def test_errors_exit_2(tmp_path):
    rc, _, err = _run("--no-default-iocs", "--iocs", str(_iocs(tmp_path)))
    assert rc == 2 and "butuh --artifact" in err
    empty = tmp_path / "empty.txt"
    empty.write_text("# nothing\n", encoding="utf-8")
    rc, _, err = _run("--no-default-iocs", "--iocs", str(empty),
                      "--artifact", str(empty))
    assert rc == 2 and "nol indikator" in err


def test_non_ascii_output_survives_legacy_console(tmp_path):
    """Path/isi non-ASCII tidak boleh membuat stdout cp1252 crash."""
    import os
    log = tmp_path / "лог.log"  # 'лог'
    log.write_text("conn 203.0.113.7\n", encoding="utf-8")
    env = dict(os.environ, PYTHONIOENCODING="cp1252")
    proc = subprocess.run(
        [sys.executable, str(TOOLS / "spyware_ioc_triage.py"),
         "--no-default-iocs", "--iocs", str(_iocs(tmp_path)),
         "--artifact", str(log), "--json"],
        capture_output=True, encoding="cp1252", env=env, timeout=120)
    data = json.loads(proc.stdout)
    assert data["findings"][0]["indicator"] == "203.0.113.7"
    assert "лог" in data["findings"][0]["location"]
