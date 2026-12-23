"""[SAFETY: local-only] canary_kit — own canaries: things nobody has a reason
to touch, so one touch is an alarm. NO network, no outside service.

  create --store FILE --kind KIND --label TEXT --base HOST [--out-dir DIR]
  check  --store FILE --log FILE [--log FILE ...]

Niche vs existing code: canary_alert_triage reads the alarm mails of an
outside service. This tool needs none: you plant the canary, and your own web,
DNS or login logs show the touch.

Kinds:
  url         a link on your own host, for documents, wikis and code comments
  dns         a name below your own domain; every resolver query shows it
  credential  a user name and password to leave in a file or vault; the user
              name must never exist, so any login attempt is the alarm
  document    an HTML file that asks your host for one invisible picture when
              it is opened

`check` searches logs (plain text, gzip or .evtx) for the tokens. The host must
write a log; a request to an unknown path is enough, no special page is needed.

Keep the store file private: it lists what is a trap. Use canaries only in
places that are yours.

Exit: 0 quiet; 1 canary touched; 2 input error.
"""
from __future__ import annotations

import argparse
import gzip
import json
import re
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, run, windows_text  # noqa: E402

SCHEMA = "secai.canary-kit/1"
KINDS = ("url", "dns", "credential", "document")
HOST = re.compile(r"(?=.{4,200}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", re.I)
FIRST = ("anna", "ben", "clara", "david", "eva", "felix", "ida", "jan", "lena", "noah")


def load_store(path: Path, must_exist: bool) -> dict:
    if not path.exists() and not must_exist:
        return {"schema": SCHEMA, "canaries": []}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise InputError(f"cannot read the store {path}: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or not isinstance(doc.get("canaries"), list):
        raise InputError(f"not a canary store: {path}")
    return doc


def create(args) -> int:
    store = load_store(args.store, must_exist=False)
    if not HOST.fullmatch(args.base):
        raise InputError("--base must be a host name of yours, e.g. canary.example.org")
    token = secrets.token_hex(8)
    row = {"token": token, "kind": args.kind, "label": args.label, "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    show = []
    if args.kind == "url":
        row["value"] = f"https://{args.base}/{token}"
    elif args.kind == "dns":
        row["value"] = f"{token}.{args.base}"
    elif args.kind == "credential":
        row["token"] = f"{secrets.choice(FIRST)}.{token[:6]}"
        row["value"] = row["token"]
        show.append(f"password (not stored): {secrets.token_urlsafe(12)}")
    else:
        row["value"] = f"https://{args.base}/{token}.png"
        out = args.out_dir or Path(".")
        out.mkdir(parents=True, exist_ok=True)
        f = out / f"{re.sub(r'[^A-Za-z0-9]+', '-', args.label).strip('-').lower() or 'document'}-{token[:4]}.html"
        f.write_text("<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Internal notes</title></head>\n<body><h1>Internal notes</h1>\n"
                     f"<p>Draft, not for distribution.</p>\n<img src=\"{row['value']}\" width=\"1\" height=\"1\" alt=\"\"></body></html>\n", encoding="utf-8")
        show.append(f"file: {f}")
    store["canaries"].append(row)
    args.store.write_text(json.dumps(store, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{args.kind} canary for {args.label!r}: {row['value']}")
    for s in show:
        print(s)
    return 0


def _text(path: str) -> str:
    p = Path(path)
    if not p.is_file():
        raise InputError(f"file not found: {p}")
    if p.open("rb").read(2) == b"\x1f\x8b":
        with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    return windows_text(p)


def collect(args):
    canaries = load_store(Path(args.store), must_exist=True)["canaries"]
    if not canaries:
        raise InputError("the store has no canaries")
    by = {c["token"].lower(): c for c in canaries}
    rx = re.compile("|".join(re.escape(t) for t in sorted(by, key=len, reverse=True)), re.I)
    hits: dict = {}
    lines = 0
    for f in args.log:
        text = _text(f)
        if not text.strip():
            raise InputError(f"log is empty: {f}")
        for ln in text.splitlines():
            lines += 1
            for m in rx.finditer(ln):
                hits.setdefault(m.group(0).lower(), []).append((Path(f).name, ln.strip()))
    out = []
    for token, rows in sorted(hits.items()):
        c = by[token]
        out.append(finding("canary-touched", "high", f"{c['label']} ({c['kind']}): {len(rows)} time(s), first: {rows[0][1][:240]}", label=c["label"],
                           kind=c["kind"], events=len(rows), log=rows[0][0]))
    return out, {"canaries": len(canaries), "lines": lines}, ["planting a canary and testing the link yourself also counts as a touch"] if out else []


def main(argv: "list[str] | None" = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["check"]:
        def configure(ap):
            ap.add_argument("--store", required=True)
            ap.add_argument("--log", action="append", required=True, help="log file (repeatable)")
        return run(argv[1:], doc="Search own logs for planted canaries.", schema=SCHEMA, configure=configure, collect=collect, clean="quiet")
    ap = argparse.ArgumentParser(description="Own canaries: create one, then check your logs for it.")
    sub = ap.add_subparsers(dest="command", required=True)
    c = sub.add_parser("create", help="make a canary and remember it in the store")
    c.add_argument("--store", required=True, type=Path)
    c.add_argument("--kind", required=True, choices=KINDS)
    c.add_argument("--label", required=True, help="where you will plant it")
    c.add_argument("--base", required=True, help="host or domain of yours that writes a log")
    c.add_argument("--out-dir", type=Path, help="folder for the document canary")
    sub.add_parser("check", help="search logs for the canaries (check --help)")
    args = ap.parse_args(argv)
    try:
        return create(args)
    except (InputError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
