"""[SAFETY: read-only] cache-control-posture — Cache-Control posture (no-store/private) — 0 request
Zero requests — only reads the sibling headers JSON evidence (.headers).
"""
from __future__ import annotations
import argparse, json, sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings

def _load_headers(from_raw, headers_file):
    """Header JSON from --headers-file or sibling <from-raw>.headers.
    Returns None when there is NO usable evidence (missing, unreadable,
    not a JSON object) -- the caller must then make no claim at all.
    An empty JSON object IS evidence (a response with no such headers)."""
    p = Path(headers_file) if headers_file else Path(str(from_raw) + ".headers")
    if not p.exists():
        print(f"WARN: header evidence {p} not found", file=sys.stderr)
        return None
    try:
        d = json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception as e:
        print(f"WARN: header evidence {p}: {e}", file=sys.stderr)
        return None
    if not isinstance(d, dict):
        print(f"WARN: header evidence {p} is not a JSON object", file=sys.stderr)
        return None
    return {str(k).lower(): v for k, v in d.items()}


def audit(url, headers):
    rows=[]
    low={k.lower():v for k,v in headers.items()}
    val=low.get("cache-control")
    sval=str(val).strip() if val else ""
    if sval:
        rows.append(make_finding(tool="cache-control-posture", title=f"Cache-Control present on {url}", severity="info", description=f"Cache-Control: {sval[:200]}", target_url=url, response=sval[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only","header":"cache-control"}))
    else:
        rows.append(make_finding(tool="cache-control-posture", title=f"Cache-Control absent on {url}", severity="low", description="Cache-Control is not set — caching follows the browser default behaviour (lead).", recommendation="Set Cache-Control: no-store for sensitive responses", cwe="CWE-524", target_url=url, response=f"headers present: {sorted(low.keys())}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","header":"cache-control"}))
    return rows, {"url":url, "requests":0, "checked":"cache-control"}


def main(url, headers):
    rows=[]
    low={k.lower():v for k,v in headers.items()}
    val=low.get("cache-control")
    has=bool(val and str(val).strip())
    if has:
        rows.append(make_finding(tool="cache-control-posture", title=f"Cache-Control present on {url}", severity="info", description=f"{check_desc}: {str(val)[:200]}", target_url=url, response=str(val)[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only","header":"cache-control"}))
    else:
        rows.append(make_finding(tool="cache-control-posture", title=f"Cache-Control absent on {url}", severity="low", description=f"Cache-Control is not set — not configured yet (lead).", recommendation="Set Cache-Control: no-store for sensitive responses", cwe="CWE-524", target_url=url, response=f"headers present: {sorted(low.keys())}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","header":"cache-control"}))
    return rows, {"url":url, "requests":0, "checked":"cache-control"}

def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] cache-control-posture")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True, help="path to the HTML evidence (sibling .headers)")
    ap.add_argument("--headers-file", default=None)
    ap.add_argument("--out", default="cache_control_posture_findings.json")
    args=ap.parse_args()
    headers=_load_headers(args.from_raw, args.headers_file)
    if headers is None:
        print("cache-control-posture: no header evidence (.headers) -> no "
              "claim (fail-closed; run banner_posture --save-raw "
              "first or pass --headers-file)", file=sys.stderr)
        return 2
    rows,meta=audit(args.url, headers)
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear=sum(1 for r in rows if r.get("category") in ("CLEAR","AMAN"))
    print(f"cache-control-posture: {len(rows)} findings ({clear} CLEAR) (0 request) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
