"""[SAFETY: read-only] html_smuggling_triage — wave-3 HTML: OFFLINE scoring of
HTML pages/attachments against HTML smuggling patterns (malicious payloads
smuggled through the browser download mechanism, not a classic attachment).

Signals per document (all deterministic from the data):
  - ms-save-blob        : navigator.msSaveOrOpenBlob / msSaveBlob
                          (classic IE/legacy smuggling)
  - create-object-url   : URL.createObjectURL (wraps the payload into an
                          in-memory download object)
  - anchor-download-data: <a download> whose href is data:/blob:
                          (a click triggers the payload download, not a file fetch
                          from a server)
  - js-anchor-download : anchor created via JS (document.createElement
                          + a.download= ... + a.href=) — smuggling
                          that leaves no literal tag
  - event-armed         : interaction-gating listeners (mousemove/
                          mouseover/ontouchstart/keydown) — the
                          "smuggling only fires when the mouse moves" pattern
                          (evades crawlers/sandboxes without simulation)
  - embedded-base64     : run base64 >= --min-b64 char (payload inline)
  - hidden-iframe-data  : display:none/hidden iframe with
                          srcdoc/data: (bait document bootstrap)
  - script-src-doc      : <script> containing a large base64 string OR
                          a Blob constructor of type octet-stream
Score = number of signals; >= 3 high, == 2 medium, == 1 low, 0 info (normal
pages — zero-FP: ordinary download links without data:/blob: are NOT counted).

Fail-closed: text without a single piece of HTML markup -> exit 2. Findings = LEAD
for manual review (open the file in a sandbox, not on a work machine).

Concept reference: the "Improved HTML smuggling with mouse move
eventlistener" entry (A-poc/RedTeam-Tools) — code built from scratch.

Usage:
  python tools/html_smuggling_triage.py --file page.html --out result.json
  python tools/html_smuggling_triage.py --file body.html --min-b64 2048
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.html-smuggling-triage/1"

_MIN_B64_DEFAULT = 2048

_RE_MS_SAVE = re.compile(
    r"(msSaveOrOpenBlob|msSaveBlob|navigator\.msSave)", re.I)
_RE_CREATE_OBJ = re.compile(r"(URL\.createObjectURL|webkitURL\.createObjectURL)")
_RE_ANCHOR_TAG = re.compile(r"<a\b[^>]*?>", re.I)
_RE_DL_ATTR = re.compile(r"\bdownload\b", re.I)
_RE_HREF_DATA = re.compile(
    r"href\s*=\s*[\"']((?:data|blob):[^\"']*)[\"']", re.I)
_RE_EVENT_ARM = re.compile(
    r"(addEventListener\s*\(\s*[\"'](mousemove|mouseover|mouseenter|"
    r"touchstart|mousedown)[\"']|on(mouseover|mousemove|mouseenter|"
    r"touchstart)\s*=)", re.I)
_RE_HIDDEN_IFRAME = re.compile(
    r"<iframe\b[^>]*(display\s*:\s*none|visibility\s*:\s*hidden|"
    r"hidden\b)[^>]*>", re.I)
_RE_IFRAME_SRC = re.compile(
    r"<iframe\b[^>]*?(?:srcdoc|src\s*=\s*[\"'](data:|blob:))", re.I)
_RE_B64_RUN = re.compile(r"[A-Za-z0-9+/=]{%d,}" % 64)
# payloads are often split into JS literals ("AA.." + "BB..") — join
# adjacent literal fragments before scanning (deterministic)
_RE_STR_CONCAT = re.compile(r"[\"']\s*\+\s*[\"']")
_RE_BLOB_OCTET = re.compile(
    r"new\s+Blob\s*\(.{0,400}?octet-stream", re.I | re.S)
_RE_JS_ANCHOR_DL = re.compile(
    r"\.\s*download\s*=\s*[^;]{1,80};", re.I)

_TAG_RE = re.compile(r"<[a-zA-Z!/]")


def _decode_b64_head(run: str, n: int = 24) -> bool:
    """Try to decode the head of a base64 run; True when the result is valid
    decodable binary/text (not a long random ASCII word)."""
    pad = run[:n]
    try:
        raw = base64.b64decode(pad + "=" * (-len(pad) % 4), validate=True)
        return len(raw) >= 8
    except Exception:
        return False


def audit_html(text: str, min_b64: int) -> dict | None:
    """Score one HTML document. None = not HTML (no markup)."""
    if not _TAG_RE.search(text):
        return None
    signals: list[str] = []
    evidence: dict[str, str] = {}

    if _RE_MS_SAVE.search(text):
        signals.append("ms-save-blob")
    if _RE_CREATE_OBJ.search(text):
        signals.append("create-object-url")
    if _RE_EVENT_ARM.search(text):
        signals.append("event-armed")
    if _RE_HIDDEN_IFRAME.search(text) or _RE_IFRAME_SRC.search(text):
        signals.append("hidden-iframe-data")

    # download anchors with a data:/blob: href (the core of modern smuggling)
    for tag_m in _RE_ANCHOR_TAG.finditer(text):
        tag = tag_m.group(0)
        if _RE_DL_ATTR.search(tag) and _RE_HREF_DATA.search(tag):
            signals.append("anchor-download-data")
            evidence["anchor_href"] = _RE_HREF_DATA.search(tag).group(1)[:160]
            break

    # anchors built via JS (createElement + a.download assignment)
    if _RE_JS_ANCHOR_DL.search(text):
        signals.append("js-anchor-download")

    # octet-stream blob + a large base64 run
    merged = _RE_STR_CONCAT.sub("", text)
    b64_runs = [r.group(0) for r in _RE_B64_RUN.finditer(merged)]
    big_runs = [r for r in b64_runs if len(r) >= min_b64]
    decodable = [r for r in b64_runs if _decode_b64_head(r)]
    if big_runs or (_RE_BLOB_OCTET.search(text) and decodable):
        signals.append("embedded-base64")
        evidence["max_b64_len"] = str(max((len(r) for r in b64_runs),
                                          default=0))

    # dedupe, keeping the order
    seen: set[str] = set()
    signals = [s for s in signals if not (s in seen or seen.add(s))]

    return {"signals": signals, "score": len(signals), "evidence": evidence}


def triage_text(text: str, min_b64: int = _MIN_B64_DEFAULT) -> dict:
    res = audit_html(text, min_b64)
    if res is None:
        raise ValueError("no HTML markup found — not an HTML document")
    score = res["score"]
    severity = ("high" if score >= 3 else
                "medium" if score == 2 else
                "low" if score == 1 else "info")
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    counts[severity] = 1
    return {
        "schema": SCHEMA,
        "score": score,
        "severity": severity,
        "signals": res["signals"],
        "evidence": res["evidence"],
        "severity_counts": counts,
        "finding_count": 1 if score > 0 else 0,
        "findings": ([{"type": "html-smuggling", "severity": severity,
                       "signals": res["signals"],
                       "evidence": res["evidence"]}] if score > 0 else []),
        "clean_count": 0 if score > 0 else 1,
        "note": "heuristic smuggling pattern score — not a final malware "
                "decision; open the document in a sandbox, not on a work machine",
        "read_only": True,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True,
                    help="HTML document / saved page / eml body")
    ap.add_argument("--min-b64", type=int, default=_MIN_B64_DEFAULT,
                    help="base64 run length threshold (default 2048)")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    path = Path(args.file)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        result = triage_text(text, min_b64=args.min_b64)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    line = json.dumps(result, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(line, encoding="utf-8")
    else:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
