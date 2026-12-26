"""[SAFETY: read-only] smuggling-clue-checker: HTTP request smuggling clues
from header FRAMING decisions (a public concept like smuggler, the PASSIVE
version: ZERO desync payloads are sent).

Analyses the stored response/request header evidence (.headers) and
detects the shapes that mark a desync surface:
  - two Content-Length headers with different values
  - Content-Length AND Transfer-Encoding present together
  - a non-"chunked" Transfer-Encoding value (TE.TE obfuscation variants)

A clue = an L1 lead "this surface needs manual desync testing in scope": this
skill deliberately does NOT test desync (a desync payload can poison other
people's front-end cache; real testing = an authorised playbook/staging).
No relevant headers = CLEAR L0; no header evidence = exit 2.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import read_headers
from findings import make_finding, write_findings


def _find_all(headers: dict, needle: str) -> list[str]:
    """Every value of a header with the same name (duplicates are kept by
    email.Message items(); in a JSON dict duplicates are already merged,
    so a list form is supported when present)."""
    vals = []
    for k, v in headers.items():
        if k.lower() == needle:
            if isinstance(v, list):
                vals.extend(str(x) for x in v)
            else:
                vals.append(str(v))
    return vals


def audit(url: str, headers: dict) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    cl = _find_all(headers, "content-length")
    te = _find_all(headers, "transfer-encoding")
    clues: list[str] = []
    if len(set(cl)) > 1:
        clues.append(f"duplicate Content-Length with different values: {cl}")
    if len(cl) > 1 and len(set(cl)) == 1:
        clues.append(f"duplicate identical Content-Length: {cl}")
    if cl and te:
        clues.append("Content-Length + Transfer-Encoding together")
    for v in te:
        if v.strip().lower() not in ("chunked", ""):
            clues.append(f"Transfer-Encoding non-chunked: {v!r}")
    if clues:
        rows.append(make_finding(
            tool="smuggling-clue-checker",
            title=f"Request smuggling clue on {url}",
            severity="low",
            description="; ".join(clues) + ": header shapes known "
                        "to trigger different interpretations between "
                        "front-end/back-end (a desync surface). ZERO "
                        "desync payloads sent; real testing needs scope "
                        "+ authorised staging (the playbook path).",
            recommendation="Normalise: one Content-Length OR "
                           "chunked Transfer-Encoding, never both; "
                           "reject duplicate headers at the edge.",
            cwe="CWE-444",
            target_url=url, response="; ".join(clues)[:300],
            evidence_kind="header", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "read-only",
                   "clues": clues}))
    else:
        rows.append(make_finding(
            tool="smuggling-clue-checker",
            title=f"No smuggling clue on {url}", severity="info",
            description="The framing headers are consistent (a single CL "
                        "or chunked TE, no ambiguous combination): "
                        "no visible desync surface "
                        "(CLEAR, not a guarantee).",
            target_url=url,
            response=f"CL={cl} TE={te}",
            evidence_kind="header", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "read-only"}))
    return rows, {"url": url, "requests": 0, "clues": clues,
                  "checked": "content-length+transfer-encoding"}


def main() -> int:
    ap = argparse.ArgumentParser(
        description="[SAFETY: read-only] smuggling-clue-checker")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True,
                    help="path evidence (sibling .headers)")
    ap.add_argument("--headers-file", default=None)
    ap.add_argument("--out", default="smuggling_clue_findings.json")
    args = ap.parse_args()
    headers = read_headers("smuggling-clue-checker", args.from_raw,
                           args.headers_file)
    if headers is None:
        return 2
    rows, meta = audit(args.url, headers)
    meta["safety_class"] = "read-only"
    write_findings(args.out, rows, meta)
    print(f"smuggling-clue-checker: {len(rows)} findings "
          f"({len(meta.get('clues', []))} clue) (0 request) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
