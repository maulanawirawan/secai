"""[SAFETY: read-only] hsts-preload-checker — HSTS preload readiness (preload+includeSubDomains+max-age) — 0 request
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
    val=low.get("strict-transport-security","")
    sval=str(val).strip()
    low_val=sval.lower()
    has_preload="preload" in low_val
    has_sub="includesubdomains" in low_val
    m=re.search(r"max-age\s*=\s*(\d+)", low_val)
    max_age=int(m.group(1)) if m else 0
    ready=has_preload and has_sub and max_age>=10886400
    if ready:
        rows.append(make_finding(tool="hsts-preload-checker", title=f"HSTS preload ready on {url}", severity="info", description=f"HSTS preload valid: {sval[:200]} — CLEAR (preload+includeSubDomains+max-age {max_age}).", target_url=url, response=sval[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only","header":"strict-transport-security"}))
    elif sval:
        rows.append(make_finding(tool="hsts-preload-checker", title=f"HSTS preload not ready on {url}", severity="low", description=f"HSTS present but not preload-ready yet: {sval[:200]} (need preload+includeSubDomains+max-age>=10886400) — lead.", recommendation="Add preload; includeSubDomains; max-age>=31536000 and submit to hstspreload.org", cwe="CWE-319", target_url=url, response=sval[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","header":"strict-transport-security"}))
        # consolidation extension (dir_probe legacy: hsts_short_maxage) —
        # HSTS present BUT short max-age = downgrade protection lapses fast
        if 0 < max_age < 2592000:
            rows.append(make_finding(tool="hsts-preload-checker", title=f"Short HSTS max-age (<30 days) on {url}", severity="low", description=f"max-age={max_age}s (<2592000) — HSTS protection lapses within days; SSL-stripping downgrade becomes possible again after expiry (lead).", recommendation="Raise max-age to >= 31536000 (1 year) once the rollout is known to be safe.", cwe="CWE-319", target_url=url, response=sval[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","header":"strict-transport-security","max_age":max_age}))
    else:
        rows.append(make_finding(tool="hsts-preload-checker", title=f"HSTS preload not ready on {url}", severity="low", description="No HSTS — preload is not configured (lead).", recommendation="Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload", cwe="CWE-319", target_url=url, response=f"headers present: {sorted(low.keys())}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","header":"strict-transport-security"}))
    return rows, {"url":url, "requests":0, "checked":"strict-transport-security"}

def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] hsts-preload-checker")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True, help="path to HTML evidence (sibling .headers)")
    ap.add_argument("--headers-file", default=None)
    ap.add_argument("--out", default="hsts_preload_checker_findings.json")
    args=ap.parse_args()
    headers=_load_headers(args.from_raw, args.headers_file)
    if headers is None:
        print("hsts-preload-checker: no header evidence (.headers) -> no "
              "claim (fail-closed; run banner_posture --save-raw "
              "first or pass --headers-file)", file=sys.stderr)
        return 2
    rows,meta=audit(args.url, headers)
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear=sum(1 for r in rows if r.get("category")=="CLEAR")
    print(f"hsts-preload-checker: {len(rows)} findings ({clear} CLEAR) (0 request) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
