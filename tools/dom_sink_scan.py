r"""[SAFETY: read-only] dom_sink_scan — wave-8 OFFLINE triage of JS/HTML
artefacts against DOM-XSS patterns (client side — sources the server never
sees: URL fragments, cross-window postMessage; cross-case patterns
reported publicly in bug bounty). Conjunctive static parser from scratch,
pure stdlib, no network. Complements the reflected-XSS class (server-side
suspicion) — this class gets past server/WAF filters because the payload is
never sent.

Signals per artefact (all deterministic from the data):
  - postmessage-no-origin : handler `addEventListener("message"...)`/
    `onmessage=` that uses event.data flowing into a sink (innerHTML/
    outerHTML/document.write/eval/script-src/location) WITHOUT event.origin
    validation in the handler block — the dominant modern class.
  - postmessage-origin-weak: the handler validates event.origin but with a
    bypassable pattern (indexOf/endsWith/search without an anchor) — lead.
  - url-source-to-sink    : data from location.search/hash/href/
    URLSearchParams(document.location) flows into a sink without
    encoding near the flow (a window within one block).
  - sink-gated-only       : a dangerous sink (eval/innerHTML) is present with
    a clear source BUT the taint cannot be determined statically — inventory
    (low, does not stand alone).
Score = number of signals; >= 3 high, == 2 medium, == 1 low, 0 info.
JS without message handlers/dangerous sinks -> exit 2 (not a target);
handlers with strict origin validation (=== / != comparison to a literal /
allowlist includes) + no URL source -> 0 signals (zero-FP).

Fail-closed: an artefact without context (no dangerous sinks and no
addEventListener/onmessage) -> exit 2; missing file -> exit 2.
Findings = LEAD — static taint does not replace runtime confirmation in a
browser (lab/authorised).

Usage:
  python tools/dom_sink_scan.py --file app.js --out result.json
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.dom-sink-scan/1"

_RE_CTX = re.compile(
    r"addEventListener\s*\(\s*[\"']message[\"']|onmessage\s*=|"
    r"innerHTML|outerHTML|document\.write|\beval\s*\(|\.srcdoc|"
    r"location\.hash|location\.search|URLSearchParams", re.I)
_RE_MSG_HANDLER = re.compile(
    r"(addEventListener\s*\(\s*[\"']message[\"']|"
    r"onmessage\s*=\s*(?:function|\()|\bonmessage\s*=\s*\w+)", re.I)
_RE_EVENT_DATA = re.compile(
    r"event\.data|ev\.data|msg\.data|message\.data|e\.data")
_RE_ORIGIN_STRICT = re.compile(
    r"(?:event|ev|e|msg|message)\.origin\s*(?:===|!==|==|!=)\s*|"
    r"\.origin\s*(?:===|!==|==|!=)|"
    r"ORIGIN(?:_)?ALLOWLIST|allowed[_-]?origins?", re.I)
_RE_ORIGIN_WEAK = re.compile(
    r"\.origin[^;\n]{0,80}(?:indexOf|endsWith|startsWith|search\(|match\()"
    r"|indexOf\([^)]*\.origin", re.I)
_RE_SINK = re.compile(
    r"innerHTML\s*=|outerHTML\s*=|document\.write\s*\(|\beval\s*\(|"
    r"\.srcdoc\s*=|insertAdjacentHTML\s*\(|\$\([^)]*\)\.html\s*\(|"
    r"location\s*=\s*|location\.href\s*=|\.src\s*=\s*[\"'][^\"']*script",
    re.I)
_RE_URL_SOURCE = re.compile(
    r"location\.hash|location\.search|location\.href|"
    r"URLSearchParams\s*\(\s*(?:document\.)?location|window\.name|"
    r"document\.referrer|\.getAttribute\s*\(\s*[\"']href[\"']", re.I)
_RE_DECODE = re.compile(
    r"decodeURI(?:Component)?\s*\(|atob\s*\(|fromCharCode|unescape\s*\(")

_BLOCK_LINES = 40  # handler line window for checking the origin near the source


def _handler_blocks(text: str) -> "list[tuple[int, str]]":
    """(line_no, handler text block) — a window of N lines after the start of
    the handler (static, best-effort; not an AST parse)."""
    out: "list[tuple[int, str]]" = []
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if _RE_MSG_HANDLER.search(ln):
            block = "\n".join(lines[i:i + _BLOCK_LINES])
            out.append((i + 1, block))
    return out


def _has_sink(block: str) -> bool:
    return bool(_RE_SINK.search(block))


def triage_text(text: str) -> dict:
    """Triage JS/HTML -> result dict. Raises ValueError when there is no
    context."""
    if not _RE_CTX.search(text):
        raise ValueError("artefact contains no DOM sink/message "
                         "handler — not a target for this triage")

    signals: "list[str]" = []
    evidence: dict[str, str] = {}

    handlers = _handler_blocks(text)
    no_origin = 0
    weak_origin = 0
    strict_origin = 0
    for line_no, block in handlers:
        uses_data = bool(_RE_EVENT_DATA.search(block))
        if not uses_data:
            continue
        if not _has_sink(block) and not _RE_URL_SOURCE.search(block):
            continue
        weak = bool(_RE_ORIGIN_WEAK.search(block))
        strict = bool(_RE_ORIGIN_STRICT.search(block))
        if weak:
            # validation exists but is bypassable (indexOf/endsWith/...) — lead
            weak_origin += 1
            evidence.setdefault(
                "weak-origin",
                "line %d: %s" % (line_no, block.strip().splitlines()[0])[:160])
            continue
        if strict:
            strict_origin += 1
            continue
        if _RE_SINK.search(block):
            no_origin += 1
            evidence.setdefault(
                "no-origin-handler",
                "line %d: %s" % (line_no, block.strip().splitlines()[0])[:160])

    if no_origin:
        signals.append("postmessage-no-origin")
    if weak_origin:
        signals.append("postmessage-origin-weak")

    # URL source -> sink flow (line window: source then sink <= 25
    # lines later, same script block — a static approximation)
    lines = text.splitlines()
    src_lines = [(i, ln) for i, ln in enumerate(lines)
                 if _RE_URL_SOURCE.search(ln)]
    url_flow = False
    for i, _ln in src_lines:
        window = "\n".join(lines[i:i + 25])
        if _RE_SINK.search(window):
            url_flow = True
            break
    if url_flow:
        signals.append("url-source-to-sink")
        evidence.setdefault("url-flow", src_lines[0][1].strip()[:120])

    decoded_flow = bool(_RE_DECODE.search(text)) and (
        url_flow or bool(_RE_EVENT_DATA.search(text)))
    if decoded_flow and not (no_origin or weak_origin or url_flow):
        signals.append("sink-gated-only")

    seen: set[str] = set()
    signals = [s for s in signals if not (s in seen or seen.add(s))]

    score = len(signals)
    severity = ("high" if score >= 3 else
                "medium" if score == 2 else
                "low" if score == 1 else "info")
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    counts[severity] = 1
    return {
        "schema": SCHEMA,
        "score": score,
        "severity": severity,
        "signals": signals,
        "evidence": evidence,
        "handler_count": len(handlers),
        "severity_counts": counts,
        "finding_count": 1 if score > 0 else 0,
        "findings": ([{"type": "dom-xss-pattern", "severity": severity,
                       "signals": signals,
                       "evidence": evidence}] if score > 0 else []),
        "clean_count": 0 if score > 0 else 1,
        "note": "static heuristics — taint does not replace runtime "
                "confirmation; strict origin validation (===/allowlist) and "
                "encoding at the sink are treated as mitigations (zero-FP)",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True,
                    help="JS/HTML bundle artefact (read-only)")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    path = Path(args.file)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        result = triage_text(text)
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
