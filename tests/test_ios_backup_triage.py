"""test_ios_backup_triage — triage of synthetic iPhone backups, zero network.
Fixture: Manifest.db + hashed files (Safari History.db, sms.db,
DataUsage.sqlite, configuration profile stub), Info.plist, Manifest.plist."""
from __future__ import annotations

import hashlib
import json
import plistlib
import sqlite3
import subprocess
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools"
PROFILE_DOMAIN = ("SysSharedContainerDomain-systemgroup.com.apple."
                  "configurationprofiles")


def _iocs(tmp: Path) -> Path:
    p = tmp / "iocs.tsv"
    p.write_text("spy-c2.example\tcc\tprimary\ttest\n"
                 "lure.example\tdelivery\tprimary\ttest\n"
                 "process:bh\tsample\tprimary\ttest\n", encoding="utf-8")
    return p


def _fid(domain: str, rel: str) -> str:
    return hashlib.sha1(f"{domain}-{rel}".encode()).hexdigest()


def _db(path: Path, ddl: str, table: str, rows: list[tuple]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.execute(ddl)
    if rows:
        marks = ",".join("?" * len(rows[0]))
        con.executemany(f"INSERT INTO {table} VALUES ({marks})", rows)
    con.commit()
    con.close()


def _backup(tmp: Path, *, spy: bool = True, ios: str = "26.1",
            encrypted: bool = False, profiles: bool = False) -> Path:
    root = tmp / "bk"
    root.mkdir()
    entries = []

    def put(domain: str, rel: str, maker) -> None:
        fid = _fid(domain, rel)
        maker(root / fid[:2] / fid)
        entries.append((fid, domain, rel, 1))

    put("HomeDomain", "Library/Safari/History.db", lambda p: _db(
        p, "CREATE TABLE history_items (id INTEGER, url TEXT)",
        "history_items",
        [(1, "https://www.news.example/")] +
        ([(2, "https://x.spy-c2.example/a")] if spy else [])))
    put("HomeDomain", "Library/SMS/sms.db", lambda p: _db(
        p, "CREATE TABLE message (ROWID INTEGER, text TEXT)", "message",
        [(1, "see you at 5")] +
        ([(2, "your parcel: https://lure.example/t/9")] if spy else [])))
    put("WirelessDomain", "Library/Databases/DataUsage.sqlite", lambda p: _db(
        p, "CREATE TABLE ZPROCESS (Z_PK INTEGER, ZPROCNAME TEXT)",
        "ZPROCESS", [(1, "Safari/com.apple.mobilesafari")] +
        ([(2, "bh")] if spy else [])))
    if profiles:
        def mk(p: Path) -> None:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"stub")
        put(PROFILE_DOMAIN,
            "Library/ConfigurationProfiles/profile-com.proxy.vpn.stub", mk)
    _db(root / "Manifest.db",
        "CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, "
        "flags INTEGER)", "Files", entries)
    (root / "Info.plist").write_bytes(plistlib.dumps(
        {"Product Version": ios, "Device Name": "lab-iphone"}))
    (root / "Manifest.plist").write_bytes(plistlib.dumps(
        {"IsEncrypted": encrypted}))
    return root


def _run(*args: str) -> tuple[int, dict | None, str]:
    proc = subprocess.run(
        [sys.executable, str(TOOLS / "ios_backup_triage.py"), *args,
         "--json"], capture_output=True, text=True, timeout=120)
    data = json.loads(proc.stdout) if proc.stdout.strip() else None
    return proc.returncode, data, proc.stderr


def test_spy_indicators_found(tmp_path):
    bk = _backup(tmp_path, ios="17.5", profiles=True)
    rc, data, err = _run("--dir", str(bk), "--no-default-iocs",
                         "--iocs", str(_iocs(tmp_path)), "--min-ios", "26.1")
    assert rc == 1, err
    checks = {f["check"]: f for f in data["findings"]}
    assert checks["ioc-safari-history"]["severity"] == "high"
    assert checks["ioc-message-link"]["severity"] == "medium"
    assert checks["ioc-process"]["process"] == "bh"
    assert checks["ios-outdated"]["ios_version"] == "17.5"
    assert checks["config-profile"]["severity"] == "medium"
    assert data["verdict"] == "lead"
    assert all(v.startswith("checked") for k, v in data["coverage"].items()
               if k in ("manifest", "safari_history", "sms", "datausage"))


def test_clean_backup_exit_zero(tmp_path):
    bk = _backup(tmp_path, spy=False)
    rc, data, err = _run("--dir", str(bk), "--no-default-iocs",
                         "--iocs", str(_iocs(tmp_path)), "--min-ios", "26.1")
    assert rc == 0, err
    assert data["findings"] == []
    assert data["verdict"] == "no-known-indicators"


def test_encrypted_backup_is_unknown_not_clean(tmp_path):
    bk = _backup(tmp_path, spy=False, encrypted=True)
    rc, data, _ = _run("--dir", str(bk), "--no-default-iocs",
                       "--iocs", str(_iocs(tmp_path)))
    assert rc == 3
    assert data["verdict"] == "incomplete"
    assert data["findings"][0]["check"] == "backup-encrypted"


def test_missing_source_is_incomplete(tmp_path):
    bk = _backup(tmp_path, spy=False)
    con = sqlite3.connect(bk / "Manifest.db")
    con.execute("DELETE FROM Files WHERE domain='WirelessDomain'")
    con.commit()
    con.close()
    rc, data, _ = _run("--dir", str(bk), "--no-default-iocs",
                       "--iocs", str(_iocs(tmp_path)))
    assert rc == 3
    assert data["coverage"]["datausage"].startswith("UNKNOWN")


def test_not_a_backup_exit_2(tmp_path):
    d = tmp_path / "x"
    d.mkdir()
    rc, _, err = _run("--dir", str(d), "--no-default-iocs",
                      "--iocs", str(_iocs(tmp_path)))
    assert rc == 2 and "not a recognised iOS backup folder" in err
