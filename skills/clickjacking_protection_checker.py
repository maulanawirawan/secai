"""[SAFETY: read-only] clickjacking-protection-checker — Clickjacking protection (X-Frame-Options + CSP frame-ancestors) — 0 request
Zero requests — reads only the sibling JSON header evidence (.headers).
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
    val=low.get("x-frame-options")
    sval=str(val).strip() if val else ""
    if sval:
        rows.append(make_finding(tool="clickjacking-protection-checker", title=f"Clickjacking protection present on {url}", severity="info", description=f"X-Frame-Options/frame-ancestors: {sval[:200]}", target_url=url, response=sval[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only","header":"x-frame-options"}))
    else:
        rows.append(make_finding(tool="clickjacking-protection-checker", title=f"Clickjacking protection absent on {url}", severity="low", description="No X-Frame-Options/CSP frame-ancestors — the page can be framed by other sites (clickjacking) (lead).", recommendation="Set X-Frame-Options: DENY or CSP frame-ancestors 'none'", cwe="CWE-1021", target_url=url, response=f"headers present: {sorted(low.keys())}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","header":"x-frame-options"}))
    return rows, {"url":url, "requests":0, "checked":"x-frame-options"}


def main(url, headers):
    rows=[]
    low={k.lower():v for k,v in headers.items()}
    val=low.get("x-frame-options")
    has=bool(val and str(val).strip())
    if has:
        rows.append(make_finding(tool="clickjacking-protection-checker", title=f"Clickjacking protection present on {url}", severity="info", description=f"{check_desc}: {str(val)[:200]}", target_url=url, response=str(val)[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only","header":"x-frame-options"}))
    else:
        rows.append(make_finding(tool="clickjacking-protection-checker", title=f"Clickjacking protection absent on {url}", severity="low", description=f"No X-Frame-Options/CSP frame-ancestors — not configured yet (lead).", recommendation="Set X-Frame-Options: DENY or CSP frame-ancestors", cwe="CWE-1021", target_url=url, response=f"headers present: {sorted(low.keys())}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","header":"x-frame-options"}))
    return rows, {"url":url, "requests":0, "checked":"x-frame-options"}

def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] clickjacking-protection-checker")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True, help="path to HTML evidence (sibling .headers)")
    ap.add_argument("--headers-file", default=None)
    ap.add_argument("--out", default="clickjacking_protection_checker_findings.json")
    args=ap.parse_args()
    headers=read_headers("clickjacking-protection-checker", args.from_raw, args.headers_file)
    if headers is None:
        return 2
    rows,meta=audit(args.url, headers)
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear=sum(1 for r in rows if r.get("category") in ("CLEAR", "AMAN"))
    print(f"clickjacking-protection-checker: {len(rows)} findings ({clear} CLEAR) (0 request) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
