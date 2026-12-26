"""[SAFETY: read-only] cookie-flags-aggregate — Cookie flags aggregate Secure/HttpOnly/SameSite — 0 request
Zero requests — only reads the sibling headers JSON evidence (.headers).
"""
from __future__ import annotations
import argparse, sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import read_headers, set_cookies
from findings import make_finding, write_findings


FLAGS = ("secure", "httponly", "samesite")


def _parse_cookies(lines: list[str]) -> list[dict]:
    """Name and attributes of each Set-Cookie line."""
    cookies: list[dict] = []
    for line in lines:
        pair, *rest = line.split(";")
        attrs = {}
        for a in rest:
            k, _, v = a.strip().partition("=")
            attrs[k.lower()] = v.strip()
        cookies.append({"name": pair.partition("=")[0].strip(), "attrs": attrs})
    return cookies


def audit(url, headers):
    rows=[]
    low={k.lower():v for k,v in headers.items()}
    lines=set_cookies(headers)
    cookies=_parse_cookies(lines)
    sval=", ".join(lines)
    if not sval:
        rows.append(make_finding(tool="cookie-flags-aggregate", title=f"No Set-Cookie on {url}", severity="info", description="No cookie in the evidence — nothing to protect (CLEAR, not a lead).", target_url=url, response=f"headers present: {sorted(low.keys())}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only","header":"set-cookie"}))
    else:
        # every cookie on its own: one protected cookie must not hide another
        missing=[f for f in FLAGS if any(f not in c["attrs"] for c in cookies)]
        if missing:
            bad=", ".join(c["name"] for c in cookies if any(f not in c["attrs"] for f in FLAGS))
            rows.append(make_finding(tool="cookie-flags-aggregate", title=f"Cookie flags missing on {url}: {','.join(missing)}", severity="low", description=f"Set-Cookie without flags: {','.join(missing)} (cookie: {bad}) — the cookie can leak via plaintext/JS (lead).", recommendation="Set Secure; HttpOnly; SameSite=Lax", cwe="CWE-614", target_url=url, response=sval[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","header":"set-cookie","missing":missing}))
        else:
            rows.append(make_finding(tool="cookie-flags-aggregate", title=f"Cookie flags OK on {url}", severity="info", description=f"Set-Cookie carries Secure/HttpOnly/SameSite: {sval[:200]}", target_url=url, response=sval[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only","header":"set-cookie"}))
        # consolidation extension (legacy dir_probe: cookie_prefix_insecure)
        # — the __Host-/__Secure- prefixes carry strict RFC 6265bis
        # requirements; a violation makes the prefix decorative (the
        # protection is ineffective)
        for c in cookies:
            name = c["name"]
            attrs = c["attrs"]
            viol: list[str] = []
            if name.startswith("__Host-"):
                if "secure" not in attrs:
                    viol.append("Secure missing")
                if "domain" in attrs:
                    viol.append("Domain is set (the __Host- prefix forbids it)")
                if attrs.get("path", "/") != "/":
                    viol.append(
                        f"Path={attrs.get('path') or '(empty)'} is not /")
                cwe = "CWE-1004"
            elif name.startswith("__Secure-"):
                if "secure" not in attrs:
                    viol.append("Secure missing")
                cwe = "CWE-614"
            if viol:
                rows.append(make_finding(tool="cookie-flags-aggregate", title=f"Cookie prefix {name.split('-')[0]} violated on {url}: {name}", severity="low", description=f"Prefix '{name.split('-')[0]}-' used without meeting its requirements: {'; '.join(viol)} — browsers only honour the prefix when the requirements are met, so the protection is ineffective (lead).", recommendation=f"For __Host-: Secure + no Domain attribute + Path=/; for __Secure-: Secure is mandatory.", cwe=cwe, target_url=url, response=sval[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","header":"set-cookie","cookie":name,"violations":viol}))
    return rows, {"url":url, "requests":0, "checked":"set-cookie"}


def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] cookie-flags-aggregate")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True, help="path to the HTML evidence (sibling .headers)")
    ap.add_argument("--headers-file", default=None)
    ap.add_argument("--out", default="cookie_flags_aggregate_findings.json")
    args=ap.parse_args()
    headers=read_headers("cookie-flags-aggregate", args.from_raw, args.headers_file)
    if headers is None:
        return 2
    rows,meta=audit(args.url, headers)
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear=sum(1 for r in rows if r.get("category") in ("CLEAR","AMAN"))
    print(f"cookie-flags-aggregate: {len(rows)} findings ({clear} CLEAR) (0 request) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
