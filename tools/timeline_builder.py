"""[SAFETY: read-only] timeline_builder — merges the output of many sources
into one sorted timeline. NO network. This is not a detector: it decides
nothing, it orders.

Inputs (repeatable):
  --input FILE   JSON, JSON lines or CSV with a time in any common field: a
                 findings report of another secai tool, the --timeline file of
                 win_exec_artifacts, log exports; or a bodyfile
                 (hash|name|inode|mode|uid|gid|size|atime|mtime|ctime|crtime)
  --dir DIR      file times of a directory tree (evidence copy)
Outputs:
  --out FILE     JSON report {stats, events, undated}
  --csv FILE     one row per event (cells that a spreadsheet would run as a
                 formula get a leading apostrophe)
  --bodyfile FILE  file times of --dir in bodyfile form
Window: --since / --until, ISO 8601.

Times are converted to UTC. A time without a zone is read as UTC and counted
in the notes, because a wrong assumption shifts the whole story. Records
without any time are listed under `undated`, never dropped.

Exit: 0 timeline written; 2 input error.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, load_records, read_text  # noqa: E402

SCHEMA = "secai.timeline/1"
TIME_KEYS = ("time", "timestamp", "ts", "@timestamp", "datetime", "date", "eventtime", "timecreated", "createddatetime",
             "activitydatetime", "eventtimestamp", "published", "timegenerated", "first_seen", "systemtime")
TEXT_KEYS = ("message", "text", "event", "path", "commandline", "title", "detail", "eventname", "operationname",
             "activitydisplayname", "name", "check")


def to_utc(v) -> "tuple[datetime | None, bool]":
    """(time in UTC, whether the zone was assumed)."""
    if isinstance(v, bool) or v in (None, ""):
        return None, False
    if isinstance(v, (int, float)) or re.fullmatch(r"\d{9,19}(\.\d+)?", str(v)):
        n = float(v)
        for limit, div in ((1e11, 1), (1e14, 1e3), (1e17, 1e6), (1e20, 1e9)):
            if n < limit:
                try:
                    return datetime.fromtimestamp(n / div, timezone.utc), False
                except (OverflowError, OSError, ValueError):
                    return None, False
        return None, False
    s = str(v).strip().replace("Z", "+00:00").replace("/", "-")
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    s = re.sub(r"\.(\d{1,5})(?=\D|$)", lambda m: "." + m.group(1).ljust(6, "0"), s)
    s = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", s) if "T" in s or " " in s else s
    try:
        t = datetime.fromisoformat(s)
    except ValueError:
        return None, False
    return (t.astimezone(timezone.utc), False) if t.tzinfo else (t.replace(tzinfo=timezone.utc), True)


def _iso(t: datetime) -> str:
    return t.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _event(t: "datetime | None", source: str, text: str, macb: str = "", severity: str = "") -> dict:
    return {"time": _iso(t) if t else None, "source": source, "macb": macb, "severity": severity, "text": text}


def _macb(source: str, name: str, times: dict) -> list[dict]:
    """{letter: time} -> one event per distinct time with its MACB flags."""
    by: dict = {}
    for letter, t in times.items():
        if t:
            by.setdefault(t, set()).add(letter)
    return [_event(t, source, name, "".join(c if c in ls else "." for c in "MACB")) for t, ls in by.items()]


def from_file(path: str) -> tuple[list[dict], int]:
    src = Path(path).name
    text = read_text(path)
    first = next((x for x in text.splitlines() if x.strip() and not x.startswith("#")), "")
    if first.count("|") >= 9 and first.lstrip()[:1] not in "[{":
        out = []
        for ln in text.splitlines():
            f = ln.split("|")
            if len(f) < 10 or ln.startswith("#"):
                continue
            f += ["0"] * (11 - len(f))
            t = [to_utc(int(x))[0] if x.isdigit() and int(x) > 0 else None for x in f[7:11]]
            out += _macb(src, f[1], dict(zip("AMCB", t)))
        if not out:
            raise InputError(f"no usable rows in the bodyfile {path}")
        return out, 0
    recs, _ = load_records(path)
    if len(recs) == 1 and isinstance(recs[0].get("findings"), list):
        recs = [r for r in recs[0]["findings"] if isinstance(r, dict)]
    out, assumed = [], 0
    for r in recs:
        low = {str(k).lower(): v for k, v in r.items()}
        t, guess = next(((x, g) for k in TIME_KEYS if k in low for x, g in [to_utc(low[k])] if x), (None, False))
        assumed += guess
        what = next((str(low[k]) for k in TEXT_KEYS if low.get(k)), json.dumps(r, ensure_ascii=False, default=str)[:300])
        out.append(_event(t, str(low.get("source") or src), what, severity=str(low.get("severity") or "")))
    return out, assumed


def from_dir(root: str) -> tuple[list[dict], list[str]]:
    base = Path(root)
    if not base.is_dir():
        raise InputError(f"not a directory: {root}")
    out, body = [], []
    for d, dirs, files in os.walk(base):
        dirs.sort()
        for n in sorted(files):
            p = Path(d) / n
            try:
                s = p.lstat()
            except OSError:
                continue
            born = getattr(s, "st_birthtime", None) or (s.st_ctime if os.name == "nt" else None)
            chg = None if os.name == "nt" else s.st_ctime
            name = p.relative_to(base).as_posix()
            out += _macb("filesystem", name, {k: to_utc(v)[0] if v else None for k, v in
                                              (("M", s.st_mtime), ("A", s.st_atime), ("C", chg), ("B", born))})
            body.append(f"0|{name.replace('|', '_')}|{s.st_ino}|{s.st_mode:o}|{s.st_uid}|{s.st_gid}|{s.st_size}|{int(s.st_atime)}|"
                        f"{int(s.st_mtime)}|{int(chg or 0)}|{int(born or 0)}")
    if not out:
        raise InputError(f"no files in {root}")
    return out, body


def _cell(v) -> str:
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description="Merge logs, reports and file times into one sorted timeline.")
    ap.add_argument("--input", action="append", default=[], help="JSON, JSON lines, CSV or bodyfile (repeatable)")
    ap.add_argument("--dir", action="append", default=[], help="directory whose file times are added (repeatable)")
    ap.add_argument("--since", help="keep events from this time on")
    ap.add_argument("--until", help="keep events up to this time")
    ap.add_argument("--out", type=Path, help="write the JSON report")
    ap.add_argument("--csv", type=Path, help="write a CSV timeline")
    ap.add_argument("--bodyfile", type=Path, help="write the file times of --dir as a bodyfile")
    args = ap.parse_args(argv)
    try:
        if not args.input and not args.dir:
            raise InputError("need --input or --dir")
        window = []
        for v in (args.since, args.until):
            t = to_utc(v)[0]
            if v and not t:
                raise InputError(f"not a time: {v}")
            window.append(_iso(t) if t else None)
        events, assumed, body = [], 0, []
        for p in args.input:
            e, a = from_file(p)
            events += e
            assumed += a
        for d in args.dir:
            e, b = from_dir(d)
            events += e
            body += b
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    undated = [e for e in events if not e["time"]]
    dated = sorted((e for e in events if e["time"]), key=lambda e: (e["time"], e["source"], e["text"]))
    kept = [e for e in dated if (not window[0] or e["time"] >= window[0]) and (not window[1] or e["time"] <= window[1])]
    notes = [f"{assumed} record(s) had a time without a zone; it was read as UTC"] if assumed else []
    stats = {"events": len(kept), "undated": len(undated), "outside_window": len(dated) - len(kept),
             "sources": sorted({e["source"] for e in events})}
    if args.out:
        args.out.write_text(json.dumps({"schema": SCHEMA, "stats": stats, "notes": notes, "events": kept, "undated": undated},
                                       ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.csv:
        with args.csv.open("w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            cols = ["time", "source", "macb", "severity", "text"]
            w.writerow(cols)
            w.writerows([[_cell(e[k]) for k in cols] for e in kept])
    if args.bodyfile:
        args.bodyfile.write_text("\n".join(body) + "\n", encoding="utf-8")
    if not args.out and not args.csv:
        for e in kept:
            print(f"{e['time']}  {e['macb'] or '    '}  {e['source']}: {e['text'][:160]}".encode("ascii", "backslashreplace").decode())
    print(f"timeline: {len(kept)} events, {len(undated)} undated, {stats['outside_window']} outside the window")
    for n in notes:
        print(f"note: {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
