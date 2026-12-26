"""[SAFETY: read-only] port-banner-consistency-checker — Port banner consistency — 0 request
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
    val=low.get("server")
    sval=str(val).strip() if val else ""
    if sval:
        rows.append(make_finding(tool="port-banner-consistency-checker", title=f"Server banner present on {url}", severity="info", description=f"Server banner: {sval[:200]}", target_url=url, response=sval[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only","header":"server"}))
    else:
        rows.append(make_finding(tool="port-banner-consistency-checker", title=f"Server banner absent on {url}", severity="info", description="No Server banner — surface inventory (SURFACE), not a vulnerability.", target_url=url, response=f"headers present: {sorted(low.keys())}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"SURFACE","safety_class":"read-only","header":"server"}))
    return rows, {"url":url, "requests":0, "checked":"server"}


def main(url, headers):
    rows=[]
    low={k.lower():v for k,v in headers.items()}
    val=low.get("server")
    has=bool(val and str(val).strip())
    if has:
        rows.append(make_finding(tool="port-banner-consistency-checker", title=f"Banner consistent on {url}", severity="info", description=f"{check_desc}: {str(val)[:200]}", target_url=url, response=str(val)[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only","header":"server"}))
    else:
        rows.append(make_finding(tool="port-banner-consistency-checker", title=f"Banner inconsistent on {url}", severity="low", description=f"Banner not consistent — not configured yet (lead).", recommendation="Banner consistency", cwe=None, target_url=url, response=f"headers present: {sorted(low.keys())}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","header":"server"}))
    return rows, {"url":url, "requests":0, "checked":"server"}

def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] port-banner-consistency-checker")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True, help="path HTML evidence (sibling .headers)")
    ap.add_argument("--headers-file", default=None)
    ap.add_argument("--out", default="port_banner_consistency_checker_findings.json")
    args=ap.parse_args()
    headers=read_headers("port-banner-consistency-checker", args.from_raw, args.headers_file)
    if headers is None:
        return 2
    rows,meta=audit(args.url, headers)
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear=sum(1 for r in rows if r.get("category")=="CLEAR")
    print(f"port-banner-consistency-checker: {len(rows)} findings ({clear} CLEAR) (0 request) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
