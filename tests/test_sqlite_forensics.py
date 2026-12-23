"""test_sqlite_forensics — offline SQLite file forensics (#0896), zero
network.

Fixture = a REAL SQLite database built at runtime via sqlite3 (not a
downloaded dump): rows are inserted then DELETED so the freelist holds
deleted pages, the WAL is made with journal_mode=WAL without a checkpoint,
the rollback journal is copied while a transaction is open. The tool reads
read-only (mode=ro+immutable) — the fixture source file is never written.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
import struct
import subprocess
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import sqlite_forensics as sfo  # noqa: E402


def _plant_freeleaf_content(db: Path, payload: bytes) -> None:
    """Plant carvable bytes in a freelist LEAF page.

    Freelist leaf pages have no structure (fileformat2: "Leaf pages
    of the freelist contain no information"), so their content is safe to write
    directly without breaking the freelist accounting. SQLite >= 3.46 overwrites
    free page content on commit (3.45 kept it) — this planting makes the
    carving scenario DETERMINISTIC on every SQLite version."""
    raw = bytearray(db.read_bytes())
    pagesize = struct.unpack(">H", raw[16:18])[0]
    if pagesize == 1:
        pagesize = 65536
    trunk = struct.unpack(">I", raw[32:36])[0]
    seen: "set[int]" = set()
    leaf = None
    while trunk and trunk not in seen:
        seen.add(trunk)
        off = (trunk - 1) * pagesize
        nxt = struct.unpack(">I", raw[off:off + 4])[0]
        k = struct.unpack(">I", raw[off + 4:off + 8])[0]
        if k >= 1:
            leaf = struct.unpack(">I", raw[off + 8:off + 12])[0]
            break
        trunk = nxt
    assert leaf is not None, "fixture: no freelist leaf page"
    loff = (leaf - 1) * pagesize
    raw[loff:loff + len(payload)] = payload
    db.write_bytes(bytes(raw))


def _make_db_with_deleted(path: Path, n: int = 120) -> None:
    con = sqlite3.connect(str(path))
    con.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, "
                "body TEXT, refs TEXT)")
    # the order matters: marker + credential block IN THE MIDDLE, survivors at
    # the tail — freed pages stay interior (not truncated)
    # so the freelist always holds pages at every size n
    n_markers = max(n // 2, 44)  # enough pages: 1 becomes the trunk, the rest are leaves
    n_survivors = n - n // 2     # live rows (kept the same as the original design)
    for i in range(n_markers):
        con.execute("INSERT INTO notes (body, refs) VALUES (?, ?)",
                    (f"DELETEDMARKER-{i:04d} " + "x" * 180,
                     f"/share/doc{i}.pdf"))
    con.commit()
    # credential block after the marker
    for i in range(8):
        con.execute("INSERT INTO notes (body, refs) VALUES (?, ?)",
                    (f"CREDBLOCK-{i} AKIA{i:016d} "
                     f"https://attacker.example/drop{i}",
                     "/share/secret"))
    con.commit()
    # survivors at the tail (counted by test_live_inventory_rows: n - n//2)
    for i in range(n_survivors):
        con.execute("INSERT INTO notes (body, refs) VALUES (?, ?)",
                    (f"survivor-{i:04d} " + "y" * 180,
                     f"/share/doc{i}.pdf"))
    con.commit()
    con.execute("DELETE FROM notes WHERE body LIKE 'CREDBLOCK-%' "
                "OR body LIKE 'DELETEDMARKER-%'")
    con.commit()
    con.close()
    # deterministic carving scenario across SQLite versions: plant the content
    # in a freelist leaf page (SQLite 3.46+ overwrites free page content
    # on commit — without planting, no bytes of the deleted rows remain)
    _plant_freeleaf_content(path, (
        b"DELETEDMARKER-7777 AKIA0000000000007777 "
        b"https://attacker.example/drop7777 " + b"P" * 64))


def _make_wal_pair(db: Path, wal: Path, n: int = 40) -> None:
    src = db.parent / "wal-source.db"
    con = sqlite3.connect(str(src))
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, "
                "payload TEXT)")
    for i in range(n):
        con.execute("INSERT INTO events (payload) VALUES (?)",
                    (f"wal-event-{i:04d} " + "z" * 120,))
    con.commit()
    # copy db + -wal WHILE the connection is still open (no checkpoint yet)
    shutil.copyfile(src, db)
    wal_src = src.parent / (src.name + "-wal")
    if wal_src.is_file():
        shutil.copyfile(wal_src, wal)
    con.close()


def _make_pending_journal(db: Path, journal: Path) -> None:
    src = db.parent / "journal-source.db"
    con = sqlite3.connect(str(src))
    con.execute("CREATE TABLE kv (k TEXT, v TEXT)")
    con.execute("INSERT INTO kv VALUES ('a', '1')")
    con.commit()
    con.execute("BEGIN")
    con.execute("INSERT INTO kv VALUES ('pending', 'uncommitted-data')")
    # copy db + -journal while the transaction is open
    shutil.copyfile(src, db)
    jrn = src.parent / (src.name + "-journal")
    if jrn.is_file():
        shutil.copyfile(jrn, journal)
    con.rollback()
    con.close()


def _ids(res: dict) -> "list[str]":
    return [f["id"] for f in res["findings"]]


def test_freelist_and_carve(tmp_path: Path) -> None:
    db = tmp_path / "notes.db"
    _make_db_with_deleted(db)
    out = tmp_path / "out.json"
    rc = sfo.main(["--db", str(db), "--out", str(out)])
    res = json.loads(out.read_text(encoding="utf-8"))
    assert res["schema"] == sfo.SCHEMA
    # the freelist is filled by deleted pages
    assert res["freelist"]["leaf_count"] >= 1
    assert res["freelist"]["header_count"] == \
        res["freelist"]["trunk_count"] + res["freelist"]["leaf_count"]
    assert "freelist-count-mismatch" not in _ids(res)
    # carving finds the marker from the deleted row
    blob = out.read_text(encoding="utf-8")
    assert "DELETEDMARKER" in blob
    assert res["carved"]["totals"]["strings_carved"] >= 1
    # deleted credential -> high finding with redaction
    assert "carved-credential-pattern" in _ids(res)
    cred = [f for f in res["findings"]
            if f["id"] == "carved-credential-pattern"]
    assert any("aws-access-key-id" in f["poc"] for f in cred)
    # the credential value NEVER leaves in any output:
    # findings, carve categories, and deleted record candidates
    assert "AKIA0000000000000000" not in blob
    assert "AKIA0000000000000007" not in blob
    # the dropper URL = IOC evidence, fine to show whole (defanged by ioc_defang
    # when reporting) — only the credential VALUE is redacted
    assert "attacker.example/drop" in blob
    assert "<redacted:" in blob                   # the redaction trace is there
    # live inventory
    names = [t["name"] for t in res["tables"]]
    assert "notes" in names
    rows = {t["name"]: t["rows"] for t in res["tables"]}
    assert isinstance(rows["notes"], int) and rows["notes"] >= 1
    assert rc == 1


def test_wal_frames(tmp_path: Path) -> None:
    db = tmp_path / "wal.db"
    wal = tmp_path / "wal.db-wal"
    _make_wal_pair(db, wal)
    out = tmp_path / "out.json"
    sfo.main(["--db", str(db), "--wal", str(wal), "--out", str(out)])
    res = json.loads(out.read_text(encoding="utf-8"))
    assert res["wal"]["present"] is True
    assert res["wal"]["magic_valid"] is True
    assert res["wal"]["frames"] >= 1
    assert res["db"]["journal_mode"] == "wal"
    assert any("checkpoint" in n for n in res["notes"])
    # WAL page size == db -> no mismatch
    assert "wal-pagesize-mismatch" not in _ids(res)


def test_wal_pagesize_mismatch(tmp_path: Path) -> None:
    db = tmp_path / "m.db"
    con = sqlite3.connect(str(db))
    con.execute("CREATE TABLE t (x TEXT)")
    con.execute("INSERT INTO t VALUES ('hello')")
    con.commit()
    con.close()
    wal = tmp_path / "fake-wal"
    # WAL header with page size 1024 (db 4096)
    wal.write_bytes(struct.pack(">8I", 0x377F0682, 3007000, 1024,
                                0, 1, 2, 3, 4) + b"\x00" * 1048)
    out = tmp_path / "out.json"
    rc = sfo.main(["--db", str(db), "--wal", str(wal), "--out",
                   str(out)])
    res = json.loads(out.read_text(encoding="utf-8"))
    assert "wal-pagesize-mismatch" in _ids(res)
    assert rc == 1


def test_pending_journal(tmp_path: Path) -> None:
    db = tmp_path / "p.db"
    journal = tmp_path / "p.db-journal"
    _make_pending_journal(db, journal)
    out = tmp_path / "out.json"
    sfo.main(["--db", str(db), "--journal", str(journal),
              "--out", str(out)])
    res = json.loads(out.read_text(encoding="utf-8"))
    assert "journal-pending" in _ids(res)
    # journal copied while the transaction is open: magic True (already synced)
    # or None (in-flight, header not written yet) — both are valid
    assert res["journal"]["magic_valid"] in (True, None)


def test_integrity_size_mismatch(tmp_path: Path) -> None:
    db = tmp_path / "trunc.db"
    _make_db_with_deleted(db, n=40)
    raw = db.read_bytes()
    db.write_bytes(raw[:len(raw) // 2])   # cut in half
    out = tmp_path / "out.json"
    rc = sfo.main(["--db", str(db), "--out", str(out)])
    res = json.loads(out.read_text(encoding="utf-8"))
    assert "integrity-size-mismatch" in _ids(res)
    assert rc == 1


def test_live_inventory_rows(tmp_path: Path) -> None:
    db = tmp_path / "live.db"
    _make_db_with_deleted(db, n=20)
    out = tmp_path / "out.json"
    sfo.main(["--db", str(db), "--out", str(out)])
    res = json.loads(out.read_text(encoding="utf-8"))
    rows = {t["name"]: t["rows"] for t in res["tables"]}
    # 20 inserts, 10 deleted (credential row included) -> 10 live
    assert rows["notes"] == 10
    assert rows["notes"] != 0


def test_fail_closed(tmp_path: Path) -> None:
    # missing file -> 2
    assert sfo.main(["--db", str(tmp_path / "nope.db")]) == 2
    # not SQLite -> 2
    notdb = tmp_path / "not.db"
    notdb.write_bytes(b"NOT A SQLITE DATABASE" * 10)
    assert sfo.main(["--db", str(notdb)]) == 2
    # invalid page size (not a power of two) -> 2
    fake = tmp_path / "fake.db"
    hdr = bytearray(b"SQLite format 3\x00")
    hdr += struct.pack(">H", 300)          # page size 300 — invalid
    hdr += b"\x01\x01" + b"\x00" * 80
    fake.write_bytes(bytes(hdr))
    assert sfo.main(["--db", str(fake)]) == 2


def test_cli_subprocess(tmp_path: Path) -> None:
    db = tmp_path / "cli.db"
    _make_db_with_deleted(db, n=30)
    proc = subprocess.run(
        [sys.executable, str(TOOLS / "sqlite_forensics.py"),
         "--db", str(db)],
        capture_output=True, text=True, timeout=120)
    res = json.loads(proc.stdout)
    assert res["schema"] == sfo.SCHEMA
    assert proc.returncode == 1            # there is a deleted credential
    assert res["carved"]["totals"]["strings_carved"] >= 1
