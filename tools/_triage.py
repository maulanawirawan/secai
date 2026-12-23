"""Frame shared by the offline tools: input loading, report, exit codes.

Every tool that uses it behaves the same: exit 0 when nothing reaches
--fail-on, 1 when something does, 2 on unreadable or empty input. Broken
input is an error, never a clean result.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import io
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _evtx  # noqa: E402

RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
MAX_BYTES = 512 * 1024 * 1024
WRAPPERS = ("value", "Records", "records", "events", "entries", "items", "logs",
            "data", "results")


class InputError(ValueError):
    """Input is missing, empty or not in a supported format."""


def finding(check: str, severity: str, message: str, **extra) -> dict:
    if severity not in RANK:
        raise ValueError(f"invalid severity: {severity}")
    return {"check": check, "severity": severity, "message": message, **extra}


def read_bytes(path: "Path | str", limit: int = MAX_BYTES) -> bytes:
    p = Path(path)
    if not p.is_file():
        raise InputError(f"file not found: {p}")
    if p.stat().st_size > limit:
        raise InputError(f"file larger than {limit} bytes: {p}")
    data = p.read_bytes()
    if data[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
                data = gz.read(limit + 1)
        except (OSError, EOFError) as exc:
            raise InputError(f"broken gzip file: {p}: {exc}") from exc
        if len(data) > limit:
            raise InputError(f"file larger than {limit} bytes after unpacking: {p}")
    return data


def read_text(path: "Path | str", limit: int = MAX_BYTES) -> str:
    data = read_bytes(path, limit)
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", "replace")
    else:
        if b"\x00" in data[:4096]:
            raise InputError(f"binary file, text expected: {path}")
        text = data.decode("utf-8-sig", "replace")
    if not text.strip():
        raise InputError(f"file is empty: {path}")
    return text


def _evtx_text(data: bytes, path) -> str:
    text, bad = _evtx.to_xml(data)
    if bad:
        print(f"note: {path}: {bad} event record(s) unreadable; their content is unknown", file=sys.stderr)
    if text == "<Events></Events>":
        raise InputError(f"no readable events in {path}")
    return text


def windows_text(path: "Path | str") -> str:
    """Text written by Windows programs. `reg export` and a PowerShell
    redirect write UTF-16, most other programs UTF-8. Never raises on
    content; the caller decides whether the text is usable. A binary event
    log (.evtx) comes back as XML."""
    data = Path(path).read_bytes()
    if data[:8] == _evtx.MAGIC:
        return _evtx_text(data, path)
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace").replace("\r\n", "\n")
    if data[1:2] == b"\0" and data[3:4] == b"\0":  # UTF-16 without a byte order mark
        return data.decode("utf-16-le", "replace").replace("\r\n", "\n")
    return data.decode("utf-8-sig", "replace").replace("\r\n", "\n")


def load_json(path: "Path | str"):
    try:
        return json.loads(read_text(path))
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON: {path}: {exc}") from exc


def _unwrap(doc) -> list[dict]:
    if isinstance(doc, dict):
        for k in WRAPPERS:
            if isinstance(doc.get(k), list):
                doc = doc[k]
                break
        else:
            doc = [doc]
    return [r for r in doc if isinstance(r, dict)] if isinstance(doc, list) else []


def load_records(path: "Path | str") -> tuple[list[dict], int]:
    """JSON array, wrapped JSON, JSON lines or CSV -> (records, unreadable lines)."""
    text = read_text(path)
    s, bad, rows = text.lstrip(), 0, []
    if s[:1] in "[{":
        try:
            rows = _unwrap(json.loads(s))
        except json.JSONDecodeError:
            for ln in text.splitlines():
                if not ln.strip():
                    continue
                try:
                    rows += _unwrap(json.loads(ln))
                except json.JSONDecodeError:
                    bad += 1
    else:
        first = s.splitlines()[0]
        delim = next((d for d in ",\t;" if d in first), None)
        if delim:
            rows = [{k: v for k, v in r.items() if k is not None}
                    for r in csv.DictReader(io.StringIO(s), delimiter=delim)]
    if not rows:
        raise InputError(f"no records in {path} (JSON, JSON lines or CSV expected)")
    return rows, bad


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def event_root(path: "Path | str"):
    """Root of a Windows event XML export: UTF-8 or UTF-16, with a root
    element (Event Viewer) or as bare <Event> elements (wevtutil); or of a
    binary .evtx file."""
    head = read_bytes(path)
    if head[:8] == _evtx.MAGIC:
        return ET.fromstring(_evtx_text(head, path))
    text = read_text(path)
    if "<!DOCTYPE" in text:  # entity tricks need a DTD; event exports never have one
        raise InputError(f"XML with a DTD is refused: {path}")
    body = re.sub(r"^\s*<\?xml[^>]*\?>", "", text)
    try:
        return ET.fromstring(body)
    except ET.ParseError:
        try:
            return ET.fromstring(f"<Events>{body}</Events>")
        except ET.ParseError as exc:
            raise InputError(f"invalid XML: {path}: {exc}") from exc


def load_win_events(path: "Path | str") -> list[dict]:
    """Windows event XML export (with or without a root element), or JSON
    records {EventID, Computer, TimeCreated, EventData}, into one shape:
    {eid, host, time, channel, provider, data}. Also reads .evtx files."""
    evtx = read_bytes(path)[:8] == _evtx.MAGIC
    if not evtx and (text := read_text(path)).lstrip()[:1] in "[{":
        out = []
        for r in load_records(path)[0]:
            eid = r.get("EventID", r.get("Id", r.get("event_id")))
            if str(eid).isdigit():
                d = r.get("EventData") or r.get("data") or {}
                out.append({"eid": int(eid), "host": str(r.get("Computer") or r.get("MachineName") or ""),
                            "time": str(r.get("TimeCreated") or r.get("time") or ""),
                            "channel": str(r.get("Channel") or r.get("LogName") or ""),
                            "provider": str(r.get("Provider") or r.get("ProviderName") or ""),
                            "data": {str(k): str(v) for k, v in d.items()} if isinstance(d, dict) else {}})
        if not out:
            raise InputError(f"no Windows events in {path}")
        return out
    out = []
    for ev in event_root(path).iter():
        if _local(ev.tag) != "Event":
            continue
        e = {"eid": -1, "host": "", "time": "", "channel": "", "provider": "", "data": {}}
        for el in ev.iter():
            t, v = _local(el.tag), (el.text or "").strip()
            if t == "EventID" and v.isdigit():
                e["eid"] = int(v)
            elif t == "Computer":
                e["host"] = v
            elif t == "Channel":
                e["channel"] = v
            elif t == "TimeCreated":
                e["time"] = el.get("SystemTime", "")
            elif t == "Provider":
                e["provider"] = el.get("Name", "")
            elif t == "Data":
                name = el.get("Name") or "Data"
                e["data"][name] = f"{e['data'][name]}\n{v}" if name in e["data"] else v
            elif t == "UserData":
                e["data"].update({_local(x.tag): (x.text or "").strip() for x in el.iter() if not len(x) and x is not el})
        if e["eid"] >= 0:
            out.append(e)
    if not out:
        raise InputError(f"no Windows events in {path}")
    return out


def run(argv: "list[str] | None", *, doc: str, schema: str, configure, collect,
        fail_on: str = "high", clean: str = "nothing-found") -> int:
    """configure(parser) adds arguments; collect(args) -> (findings, stats, notes)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description=doc)
    configure(ap)
    ap.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], default=fail_on,
                    help=f"exit 1 from this severity on (default: {fail_on})")
    ap.add_argument("--out", type=Path, help="write the JSON report to this file")
    ap.add_argument("--json", action="store_true", help="print the JSON report")
    args = ap.parse_args(argv)
    try:
        findings, stats, notes = collect(args)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    findings = sorted(findings, key=lambda f: (-RANK[f["severity"]], f["check"], f["message"]))
    report = {"schema": schema, "stats": stats, "findings": findings,
              "verdict": "lead" if findings else clean, "notes": notes}
    text = json.dumps(report, ensure_ascii=False, indent=2, default=str)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    if args.json:
        print(text)
    else:
        for f in findings:
            print(f"[{f['severity'].upper():8}] {f['check']}: {f['message']}")
        print(f"-- {len(findings)} findings; verdict={report['verdict']}")
        for n in notes:
            print(f"note: {n}")
    return 1 if any(RANK[f["severity"]] >= RANK[args.fail_on] for f in findings) else 0
