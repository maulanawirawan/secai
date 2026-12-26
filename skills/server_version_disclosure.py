"""[SAFETY: read-only] server-version-disclosure — Server version disclosure (version in Server header) — 0 request
Zero requests — only reads the sibling JSON header evidence (.headers).
"""
from __future__ import annotations
import argparse, sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import read_headers
from findings import make_finding, write_findings


def audit(url, headers):
    rows=[]
    low={k.lower():v for k,v in headers.items()}
    val=low.get("server","")
    sval=str(val) if val else ""
    has_version=bool(sval and __import__("re").search(r"\/\d+\.\d+|\d+\.\d+\.\d+", sval))
    if has_version:
        rows.append(make_finding(tool="server-version-disclosure", title=f"Version leak via header on {url}: {sval[:80]}", severity="low", description=f"Header leaks the version: {sval[:200]} (lead).", recommendation="Hide the version", cwe="CWE-200", target_url=url, response=sval[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","header":"server"}))  # FAO family quorum
    else:
        rows.append(make_finding(tool="server-version-disclosure", title=f"No version leak on {url}", severity="info", description="Header does not leak a version — CLEAR.", target_url=url, response=sval[:200] or "no header", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only","header":"server"}))  # FAO family quorum
    return rows, {"url":url, "requests":0}

def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] server-version-disclosure")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True)
    ap.add_argument("--headers-file", default=None)
    ap.add_argument("--out", default="server_version_disclosure_findings.json")
    args=ap.parse_args()
    headers=read_headers("server-version-disclosure", args.from_raw, args.headers_file)
    if headers is None:
        return 2
    rows,meta=audit(args.url, headers)
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear=sum(1 for r in rows if r.get("category")=="CLEAR")
    print(f"server-version-disclosure: {len(rows)} findings ({clear} CLEAR) (0 request) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
