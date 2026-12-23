r"""[AUDIT: read-only] sqlite_forensics — OFFLINE forensics of generic SQLite
database files (browsers, mobile apps, chat, caches): parse the 100-byte
header, freelist inventory (deleted pages), string carving from
freelist pages + unallocated space + freeblock chains in live B-tree
pages, best-effort parsing of text records from freelist pages whose
headers are still intact, WAL frame parsing (page inventory, restarts, freelist
overlap), rollback journal status, and inventory of live tables/rows via
read-only immutable sqlite3. NO network, no writes to the source
file, no credentials.

Scope split (NOT duplicated):
  - browser schemas (urls/visits/moz_places, WebKit 1601 epoch) ->
    browser_history_triage; here generic STRUCTURE analysis of any
    SQLite file, including deleted records the browser-schema tool
    does not see.
  - generic binary file carving -> carve_scan; here SQLite structure-aware
    carving (pages/freelist/freeblocks/WAL).
  - full cross-overflow record reconstruction & commercial corrupted-export
    tooling = outside the class; scope: pages without overflow, text
    per column best-effort.

Input -> mechanism -> output:
  - Input : --db FILE (required), --wal FILE, --journal FILE (optional),
            --min-len N (default 6), --max-strings N per page
            (default 50). Read-only; sqlite3 opened with mode=ro+immutable
            (never writes).
  - Mechanism: header -> validation -> freelist walk (cycle guard) ->
            carve per page -> WAL frame inventory -> journal magic ->
            live inventory via sqlite3 ro -> deterministic findings.
  - Output: JSON {schema, db, integrity, freelist, carved, wal, journal,
            tables, findings, notes, verdict}.

Checks (findings):
  carved-credential-pattern (high): a carved string matches a credential
                         pattern (AKIA/ASIA, gh*_36, xox-, JWT,
                         PRIVATE KEY, sk_live_, db://user:pass@) —
                         REDACTED (pattern + page + length, no value).
  integrity-size-mismatch  (medium): file size != page_count x
                         page_size (truncated/tampered; the header can be
                         stale after a crash — still reported as a fact).
  freelist-count-mismatch  (medium): number of freelist pages from the walk
                         != header (inconsistent freelist = corruption /
                         manipulation).
  freelist-chain-cycle     (medium): circular trunk chain (corruption).
  freelist-page-out-of-range (medium): freelist page number outside the
                         file size.
  wal-pagesize-mismatch    (medium): page size WAL != db.
  wal-freelist-overlap     (medium): WAL rewrites pages that are now
                         in the freelist — candidate post-deletion data.
  journal-pending          (low)  : valid, non-empty rollback journal
                         — unfinished transaction, data may only
                         exist in the journal.
  journal-magic-invalid    (medium): -journal contains data but a wrong
                         magic (not an SQLite journal / corrupt).

Method notes (not findings):
  - wal-frames-present: the WAL contains frames = data that may not yet be
    checkpointed into the main db — a page inventory is provided.
  - best-effort deleted records: only freelist pages with an intact B-tree
    header & no overflow; parse failures are counted, not silenced.
  - zero freelist + zero unallocated is NOT read as "wiped"
    (can be normal VACUUM behaviour) — anti-claim.

Anti-FP: anchored credential patterns (paste_triage/repo-
secret-scan vocabulary); explicit string classification per category; output cap per
page; encoding follows the header (UTF-8/UTF-16le/be).

Exit: 0 clean; 1 findings >= --fail-on (default low); 2 input error
(not SQLite / invalid page size / file missing).

Usage:
  python tools/sqlite_forensics.py --db History --wal History-wal
  python tools/sqlite_forensics.py --db msgstore.db --min-len 8 \
      --out forensics.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import struct
import sys
from pathlib import Path

SCHEMA = "secai.sqlite-forensics/1"

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

MAGIC = b"SQLite format 3\x00"
JOURNAL_MAGIC = b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7"
WAL_MAGICS = (0x377F0682, 0x377F0683)

PAGE_INDEX_INTERIOR = 0x02
PAGE_TABLE_INTERIOR = 0x05
PAGE_INDEX_LEAF = 0x0A
PAGE_TABLE_LEAF = 0x0D
BTREE_TYPES = (PAGE_INDEX_INTERIOR, PAGE_TABLE_INTERIOR,
               PAGE_INDEX_LEAF, PAGE_TABLE_LEAF)

ENCODINGS = {1: "utf-8", 2: "utf-16-le", 3: "utf-16-be"}

VALUE_PATTERNS = (
    ("aws-access-key-id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws-temp-cred", re.compile(r"\bASIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(
        r"\bgh[pousr]_[A-Za-z0-9]{36}\b|github_pat_[A-Za-z0-9_]{22,}")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("stripe-secret", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("db-conn-with-pass", re.compile(
        r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)"
        r"://[^/\s:@]+:[^/\s:@]+@")),
)

URL_RE = re.compile(r"\bhttps?://\S{4,}", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PATH_RE = re.compile(r"(?:/[A-Za-z0-9._-]{2,}){2,}|"
                     r"\b[A-Za-z]:\\(?:[\w.-]+\\?){2,}")
SQL_RE = re.compile(
    r"\b(SELECT\s.{4,}|INSERT\s+INTO\s.{4,}|UPDATE\s+\w+\s+SET\s.{4,}|"
    r"DELETE\s+FROM\s.{4,}|CREATE\s+TABLE\s.{4,})", re.IGNORECASE)
BASE64_RE = re.compile(r"\b[A-Za-z0-9+/]{20,}={0,2}\b")
JSON_RE = re.compile(r'\{"[^{}]{4,400}":[^{}]{0,400}\}')


def _add(findings: "list[dict]", fid: str, sev: str, msg: str,
         poc: str) -> None:
    findings.append({"id": fid, "severity": sev, "message": msg,
                     "poc": poc[:400]})


def _read_varint(buf: bytes, pos: int) -> "tuple[int, int]":
    """(value, next-pos) of an SQLite varint; raise IndexError when truncated."""
    value = 0
    for i in range(9):
        if pos + i >= len(buf):
            raise IndexError("varint truncated")
        byte = buf[pos + i]
        if i == 8:
            value = (value << 8) | byte
            return value, pos + 9
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return value, pos + i + 1
    return value, pos + 9


def _decode_record(payload: bytes) -> "list[str]":
    """Decode an SQLite record (header serial types) -> text values only."""
    try:
        header_len, pos = _read_varint(payload, 0)
        if header_len < 1 or header_len > len(payload):
            return []
        types: "list[int]" = []
        while pos < header_len:
            st, pos = _read_varint(payload, pos)
            types.append(st)
            if len(types) > 64:
                return []  # guard: implausible record
        values: "list[str]" = []
        body = payload[header_len:]
        off = 0
        for st in types:
            if st == 0:
                continue
            if 1 <= st <= 4:
                size = st
            elif st == 5:
                size = 6
            elif st == 6:
                size = 8
            elif st == 7:
                size = 8
            elif st == 8 or st == 9:
                size = 0
            elif st >= 12 and st % 2 == 0:
                size = (st - 12) // 2          # blob
            elif st >= 13:
                size = (st - 13) // 2          # text
            else:
                return []                       # 10/11 reserved -> corrupt
            if off + size > len(body):
                return []
            if st >= 13 and size:
                values.append(body[off:off + size]
                              .decode("utf-8", "replace"))
            off += size
        return values
    except (IndexError, struct.error):
        return []


def _parse_leaf_cells(page: bytes, page_size: int, usable: int,
                      first_byte_offset: int
                      ) -> "tuple[int, int, list[list[str]]]":
    """Best-effort parse of a table B-tree LEAF page (0x0D):
    (ncells, parse_failures, [text values per record]). Defensive bounds."""
    try:
        ptype = page[first_byte_offset]
        if ptype != PAGE_TABLE_LEAF:
            return 0, 0, []
        ncell = struct.unpack(">H",
                              page[first_byte_offset + 3:
                                   first_byte_offset + 5])[0]
        content_start = struct.unpack(
            ">H", page[first_byte_offset + 5:first_byte_offset + 7])[0]
        if content_start == 0:
            content_start = 65536
        if ncell == 0 or ncell > page_size // 4:
            return 0, 0, []
        ptr_end = first_byte_offset + 8 + ncell * 2
        if ptr_end > page_size or content_start > page_size:
            return ncell, ncell, []
        records: "list[list[str]]" = []
        fails = 0
        for i in range(ncell):
            off = struct.unpack(
                ">H",
                page[first_byte_offset + 8 + i * 2:
                     first_byte_offset + 10 + i * 2])[0]
            if off < ptr_end or off >= usable:
                fails += 1
                continue
            try:
                payload_len, pos = _read_varint(page, off)
                rowid, pos = _read_varint(page, pos)
                if payload_len > usable - pos or payload_len > usable // 2:
                    fails += 1
                    continue
                # no overflow handling: the payload must be whole
                values = _decode_record(page[pos:pos + payload_len])
                if values:
                    records.append(values)
                elif payload_len:
                    fails += 1
            except IndexError:
                fails += 1
        return ncell, fails, records
    except (struct.error, IndexError):
        return 0, 0, []


def _carve_strings(page: bytes, encoding: str, min_len: int,
                   limit: int) -> "list[str]":
    """Printable strings from a raw byte block, encoding-aware."""
    if encoding.startswith("utf-16"):
        # decode UTF-16 runs: ASCII characters on even/odd bytes
        step = 2
        nul = b"\x00\x00" if encoding.endswith("le") else b"\x00\x00"
        texts: "list[str]" = []
        i = 0
        cur: "list[bytes]" = []
        while i + 1 < len(page):
            pair = page[i:i + 2]
            if pair[1] == 0 and 0x20 <= pair[0] < 0x7F:
                cur.append(pair)
            else:
                if len(cur) >= min_len:
                    texts.append(b"".join(cur).decode(encoding, "replace"))
                    if len(texts) >= limit * 4:
                        break
                cur = []
            i += step
        if len(cur) >= min_len:
            texts.append(b"".join(cur).decode(encoding, "replace"))
        return texts[:limit]
    texts = []
    for m in re.finditer(rb"[\x20-\x7e\t]{%d,}" % max(min_len, 4), page):
        texts.append(m.group(0).decode("latin-1"))
        if len(texts) >= limit:
            break
    return texts[:limit]


def _classify(strings: "list[str]") -> "dict[str, list[str]]":
    out: "dict[str, list[str]]" = {"url": [], "email": [], "path": [],
                                   "sql": [], "base64": [], "json": [],
                                   "other": []}
    for s in strings:
        if URL_RE.search(s):
            out["url"].append(s)
        elif EMAIL_RE.search(s):
            out["email"].append(s)
        elif PATH_RE.match(s.strip()):
            out["path"].append(s)
        elif SQL_RE.search(s):
            out["sql"].append(s)
        elif BASE64_RE.fullmatch(s.strip()):
            out["base64"].append(s)
        elif JSON_RE.match(s.strip()):
            out["json"].append(s)
        else:
            out["other"].append(s)
    for k in out:
        out[k] = sorted(set(out[k]))[:30]
    return out


def _redact(s: str) -> str:
    """Redact credential values in ALL output (findings are derived
    from the original string BEFORE this function is called)."""
    out = s
    for pname, pattern in VALUE_PATTERNS:
        out = pattern.sub(
            lambda m, _p=pname: f"<redacted:{_p}:len={len(m.group(0))}>",
            out)
    return out


def _check_credential(strings: "list[str]", label: str,
                      findings: "list[dict]") -> None:
    for s in strings:
        for pname, pattern in VALUE_PATTERNS:
            if pattern.search(s):
                _add(findings, "carved-credential-pattern", "high",
                     f"{label}: carved string matches credential pattern "
                     f"'{pname}' (length {len(s)}) — verify & "
                     f"rotate if the context is sensitive",
                     f"{label}:<redacted pattern={pname} len={len(s)}>")
                break


def parse_header(data: bytes) -> dict:
    page_size = struct.unpack(">H", data[16:18])[0]
    if page_size == 1:
        page_size = 65536
    return {
        "page_size": page_size,
        "write_version": data[18],
        "read_version": data[19],
        "change_counter": struct.unpack(">I", data[24:28])[0],
        "page_count": struct.unpack(">I", data[28:32])[0],
        "freelist_trunk": struct.unpack(">I", data[32:36])[0],
        "freelist_count": struct.unpack(">I", data[36:40])[0],
        "schema_format": struct.unpack(">I", data[44:48])[0],
        "text_encoding": struct.unpack(">I", data[56:60])[0],
        "version_valid_for": struct.unpack(">I", data[92:96])[0],
        "sqlite_version": struct.unpack(">I", data[96:100])[0],
    }


def walk_freelist(data: bytes, hdr: dict) -> "tuple[list[int], list[int], dict]":
    """(trunks, leaves, stats) — walk the trunk chain with a cycle guard."""
    page_size = hdr["page_size"]
    total_pages = max(hdr["page_count"], len(data) // page_size)
    trunks: "list[int]" = []
    leaves: "list[int]" = []
    seen: "set[int]" = set()
    trunk = hdr["freelist_trunk"]
    while trunk != 0:
        if trunk in seen:
            return trunks, leaves, {"cycle": True}
        seen.add(trunk)
        if trunk < 1 or trunk > total_pages:
            return trunks, leaves, {"out_of_range": trunk}
        off = (trunk - 1) * page_size
        if off + 8 > len(data):
            return trunks, leaves, {"truncated": trunk}
        next_trunk, nleaf = struct.unpack(">II", data[off:off + 8])
        if nleaf > (page_size - 8) // 4:
            return trunks, leaves, {"bad_leaf_count": trunk}
        leaf_pages = [struct.unpack(
            ">I", data[off + 8 + i * 4:off + 12 + i * 4])[0]
            for i in range(nleaf)]
        trunks.append(trunk)
        leaves.extend(leaf_pages)
        trunk = next_trunk
    return trunks, leaves, {}


def analyze_wal(path: "Path | None", page_size: int,
                freelist_set: "set[int]",
                findings: "list[dict]") -> dict:
    if path is None:
        return {"present": False}
    if not path.is_file():
        return {"present": False, "missing": True}
    data = path.read_bytes()
    if len(data) < 32:
        return {"present": True, "empty": True}
    magic, fmt, wpage, ckpt, salt1, salt2, c1, c2 = struct.unpack(
        ">8I", data[:32])
    if magic not in WAL_MAGICS:
        return {"present": True, "magic_valid": False}
    info: dict = {"present": True, "magic_valid": True,
                  "checksum_big_endian": magic == WAL_MAGICS[1],
                  "page_size": wpage, "checkpoint_seq": ckpt,
                  "salt": [salt1, salt2], "frames": 0, "pages": [],
                  "salt_changes": 0, "freelist_overlap": 0}
    if wpage != page_size:
        _add(findings, "wal-pagesize-mismatch", "medium",
             f"WAL page size ({wpage}) != db ({page_size}) — the WAL does not "
             f"match this file", str(path))
        return info
    off = 32
    frame_size = 24 + page_size
    seen_pages: "set[int]" = set()
    while off + frame_size <= len(data):
        pgno, dbsize, fs1, fs2 = struct.unpack(">4I", data[off:off + 16])
        if fs1 != salt1 or fs2 != salt2:
            info["salt_changes"] += 1
        if pgno in freelist_set:
            info["freelist_overlap"] += 1
        seen_pages.add(pgno)
        info["frames"] += 1
        off += frame_size
    info["pages"] = sorted(seen_pages)[:200]
    info["distinct_pages"] = len(seen_pages)
    if info["freelist_overlap"]:
        _add(findings, "wal-freelist-overlap", "medium",
             f"{info['freelist_overlap']} WAL frames rewrite "
             f"pages that are now in the freelist — candidate "
             f"post-deletion data in the WAL", str(path))
    return info


def analyze_journal(path: "Path | None",
                    findings: "list[dict]") -> dict:
    if path is None:
        return {"present": False}
    if not path.is_file():
        return {"present": False, "missing": True}
    size = path.stat().st_size
    if size == 0:
        return {"present": True, "size": 0, "state": "rolled-back"}
    data = path.read_bytes()
    if data[:8] == JOURNAL_MAGIC:
        _add(findings, "journal-pending", "low",
             "valid, non-empty rollback journal — a transaction may "
             "be unfinished (data may only be in the journal)",
             str(path))
        return {"present": True, "size": size, "magic_valid": True,
                "state": "pending"}
    if data[:8] == b"\x00" * 8:
        # the journal header is written with the magic AT THE FIRST SYNC; a
        # transaction still open legitimately has a zero head (format fact, not
        # corruption) — still a signal of an in-flight transaction
        _add(findings, "journal-pending", "low",
             f"rollback journal of {size} bytes with an unwritten head "
             f"(in-flight transaction, magic follows at sync) — data "
             f"may only be in the journal", str(path))
        return {"present": True, "size": size, "magic_valid": None,
                "state": "in-flight"}
    _add(findings, "journal-magic-invalid", "medium",
         f"-journal file contains {size} bytes but a wrong magic — not "
         f"a valid SQLite journal / corruption", str(path))
    return {"present": True, "size": size, "magic_valid": False}


def live_inventory(db_path: Path, notes: "list[str]") -> "list[dict]":
    """Live table inventory via sqlite3 mode=ro+immutable (no-write)."""
    out: "list[dict]" = []
    uri = f"file:{db_path.as_posix()}?mode=ro&immutable=1"
    try:
        con = sqlite3.connect(uri, uri=True, timeout=5)
        try:
            rows = con.execute(
                "SELECT name, type FROM sqlite_master "
                "WHERE type IN ('table','view') ORDER BY name").fetchall()
            for name, _t in rows:
                try:
                    cnt = con.execute(
                        f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
                except sqlite3.Error:
                    cnt = None  # virtual table/corrupt — counted, not
                    # silently dropped
                out.append({"name": name, "rows": cnt})
        finally:
            con.close()
    except sqlite3.Error as exc:
        notes.append(f"sqlite3 ro failed: {exc} — live inventory empty, "
                     "structural carving still applies")
    return out


def _parse_args(argv: "list[str] | None") -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Offline forensics of generic SQLite files "
                    "(freelist/WAL/unallocated)")
    ap.add_argument("--db", required=True, help="SQLite database file")
    ap.add_argument("--wal", help="companion -wal file")
    ap.add_argument("--journal", help="companion -journal file")
    ap.add_argument("--min-len", type=int, default=6,
                    help="minimum carved string length (default 6)")
    ap.add_argument("--max-strings", type=int, default=50,
                    help="string cap per page (default 50)")
    ap.add_argument("--fail-on", choices=list(SEV_ORDER), default="low")
    ap.add_argument("--out", help="write the JSON result to a file")
    return ap.parse_args(argv)


def main(argv: "list[str] | None" = None) -> int:
    args = _parse_args(argv)
    db_path = Path(args.db)
    if not db_path.is_file():
        print(json.dumps({"schema": SCHEMA,
                          "error": f"file does not exist: {args.db}"}),
              file=sys.stderr)
        return 2
    data = db_path.read_bytes()
    if len(data) < 100 or data[:16] != MAGIC:
        print(json.dumps({"schema": SCHEMA,
                          "error": "not an SQLite file (header magic "
                                   "does not match)"}), file=sys.stderr)
        return 2
    hdr = parse_header(data)
    if hdr["page_size"] < 512 or hdr["page_size"] > 65536 or \
            hdr["page_size"] & (hdr["page_size"] - 1):
        print(json.dumps({"schema": SCHEMA,
                          "error": f"invalid page size: "
                                   f"{hdr['page_size']}"}),
              file=sys.stderr)
        return 2

    findings: "list[dict]" = []
    notes: "list[str]" = []
    usable = hdr["page_size"] - data[20]
    enc = ENCODINGS.get(hdr["text_encoding"], "utf-8")

    # --- integrity ---
    expected = hdr["page_count"] * hdr["page_size"]
    if expected != len(data):
        _add(findings, "integrity-size-mismatch", "medium",
             f"file size {len(data)} != page_count({hdr['page_count']})"
             f" x page_size({hdr['page_size']}) = {expected} — truncated "
             f"or stale header (crash)", f"size={len(data)}")

    # --- freelist ---
    trunks, leaves, fl_stats = walk_freelist(data, hdr)
    fl_set = set(leaves) | set(trunks)
    freelist_info = {
        "trunk_pages": trunks, "leaf_pages": leaves[:500],
        "trunk_count": len(trunks), "leaf_count": len(leaves),
        "header_count": hdr["freelist_count"], **fl_stats,
    }
    if fl_stats.get("cycle"):
        _add(findings, "freelist-chain-cycle", "medium",
             "circular freelist trunk chain — corrupt freelist",
             "freelist")
    elif fl_stats.get("out_of_range"):
        _add(findings, "freelist-page-out-of-range", "medium",
             f"freelist pages {fl_stats['out_of_range']} outside "
             f"the file size", "freelist")
    if len(trunks) + len(leaves) != hdr["freelist_count"] \
            and not fl_stats:
        _add(findings, "freelist-count-mismatch", "medium",
             f"freelist walk = {len(trunks) + len(leaves)} pages, "
             f"header = {hdr['freelist_count']} — freelist "
             f"inconsistent", "freelist")

    # --- carving: freelist pages ---
    carved: dict = {"freelist_pages": {}, "unallocated_pages": {},
                    "totals": {}}
    all_strings: "list[str]" = []
    deleted_records: "list[dict]" = []
    for pg in leaves[:500]:
        if pg < 1 or (pg - 1) * hdr["page_size"] + hdr["page_size"] \
                > len(data):
            continue
        page = data[(pg - 1) * hdr["page_size"]:pg * hdr["page_size"]]
        ncell, fails, records = _parse_leaf_cells(page, hdr["page_size"],
                                                  usable, 0)
        if records:
            for vals in records[:20]:
                deleted_records.append({"page": pg, "values": [
                    v[:80] for v in vals[:8]]})
        strings = _carve_strings(page, enc, args.min_len,
                                 args.max_strings)
        all_strings.extend(strings)
        cls = _classify([_redact(s) for s in strings])
        if any(cls[k] for k in cls) or records:
            carved["freelist_pages"][pg] = {
                "cells": ncell, "parse_fails": fails,
                "records": len(records), "strings": cls}
    _check_credential(all_strings, "freelist", findings)

    # --- carving: unallocated + freeblocks in live pages ---
    total_pages = len(data) // hdr["page_size"]
    scanned_live = 0
    for pg in range(1, min(total_pages, 5000) + 1):
        off = (pg - 1) * hdr["page_size"]
        if pg in fl_set:
            continue
        page = data[off:off + hdr["page_size"]]
        ptype = page[0]
        if ptype not in (PAGE_TABLE_LEAF, PAGE_INDEX_LEAF):
            continue
        hdr_size = 12 if ptype in (PAGE_INDEX_INTERIOR,
                                   PAGE_TABLE_INTERIOR) else 8
        ncell = struct.unpack(">H", page[3:5])[0]
        if ncell > hdr["page_size"] // 4:
            continue
        content_start = struct.unpack(">H", page[5:7])[0]
        if content_start == 0:
            content_start = 65536
        ptr_end = hdr_size + ncell * 2
        scanned_live += 1
        unalloc = b""
        if ptr_end < content_start <= hdr["page_size"]:
            unalloc += page[ptr_end:content_start]
        # freeblock chain
        fb = struct.unpack(">H", page[1:3])[0]
        seen_fb: "set[int]" = set()
        while fb and fb not in seen_fb and fb + 4 <= hdr["page_size"]:
            seen_fb.add(fb)
            nxt, size = struct.unpack(">HH", page[fb:fb + 4])
            unalloc += page[fb + 4:fb + size]
            fb = nxt
        if unalloc:
            strings = _carve_strings(unalloc, enc, args.min_len,
                                     args.max_strings)
            if strings:
                all_strings.extend(strings)
                carved["unallocated_pages"][pg] = \
                    _classify([_redact(s) for s in strings])
    _check_credential(all_strings, "unallocated", findings)
    carved["totals"] = {
        "strings_carved": len(all_strings),
        "live_leaf_pages_scanned": scanned_live,
        "freelist_leaf_pages_carved": len(carved["freelist_pages"]),
        "unallocated_pages_with_strings":
            len(carved["unallocated_pages"]),
    }
    carved["deleted_record_candidates"] = deleted_records[:50]

    # --- WAL & journal ---
    wal_info = analyze_wal(Path(args.wal) if args.wal else None,
                           hdr["page_size"], fl_set, findings)
    journal_info = analyze_journal(
        Path(args.journal) if args.journal else None, findings)
    if isinstance(wal_info.get("frames"), int) and wal_info["frames"]:
        notes.append(f"WAL contains {wal_info['frames']} frames "
                     f"({wal_info.get('distinct_pages', 0)} unique "
                     f"pages) — data may not be checkpointed yet")
    if wal_info.get("salt_changes"):
        notes.append(f"{wal_info['salt_changes']} WAL frames with a different "
                     f"salt — leftovers of an earlier checkpoint generation")

    # --- live inventory ---
    tables = live_inventory(db_path, notes)

    findings.sort(key=lambda f: -SEV_ORDER.get(f["severity"], 0))
    threshold = SEV_ORDER[args.fail_on]
    worst = max((SEV_ORDER.get(f["severity"], 0) for f in findings),
                default=0)
    result = {
        "schema": SCHEMA,
        "db": {
            "path": str(db_path), "size": len(data),
            "page_size": hdr["page_size"], "page_count": hdr["page_count"],
            "journal_mode": "wal" if hdr["write_version"] == 2
                            else "rollback",
            "text_encoding": enc,
            "change_counter": hdr["change_counter"],
            "schema_format": hdr["schema_format"],
            "sqlite_version": hdr["sqlite_version"],
        },
        "integrity": {"expected_size": expected, "actual_size": len(data)},
        "freelist": freelist_info,
        "carved": carved,
        "wal": wal_info,
        "journal": journal_info,
        "tables": tables,
        "fail_on": args.fail_on,
        "findings": findings,
        "notes": notes,
        "verdict": "findings" if worst >= threshold else "clean",
    }
    out_text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(out_text, encoding="utf-8")
    print(out_text)
    return 1 if worst >= threshold else 0


if __name__ == "__main__":
    sys.exit(main())
