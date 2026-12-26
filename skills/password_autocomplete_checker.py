"""[SAFETY: read-only] password-autocomplete-checker — Password autocomplete off check — 0 request
Zero requests: only reads stored HTML evidence.
"""
from __future__ import annotations
import argparse, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import read_page, tags
from findings import make_finding, write_findings
def audit(url, html):
    rows=[]
    pws=[a for _, a in tags(html, "input") if a.get("type", "").lower()=="password"]
    # Correct autocomplete values for a password field: current-password
    # (login form, helps password managers, Fp16), new-password
    # (signup/reset), off. No attribute / autocomplete=on = lead.
    ok={"off", "new-password", "current-password"}
    bad=[a for a in pws if not ok & set(a.get("autocomplete", "").lower().split())]
    sample=" ".join(f'{k}="{v}"' for k, v in bad[0].items()) if bad else ""
    if bad and pws:
        rows.append(make_finding(tool="password-autocomplete-checker", title=f"Password autocomplete risk on {url}: {len(bad)} field(s)", severity="low", description="Password field without autocomplete=current-password/new-password/off (lead).", recommendation="Set autocomplete=current-password (login) or new-password (signup/reset).", cwe="CWE-525", target_url=url, response=f"<input {sample}>"[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only"}))
    else:
        rows.append(make_finding(tool="password-autocomplete-checker", title=f"Password autocomplete posture OK on {url}", severity="info", description="No risky password field, or autocomplete is already off/new-password: CLEAR." if pws else "No password field: CLEAR.", target_url=url, response=f"pw fields {len(pws)}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only"}))
    return rows, {"url":url, "requests":0}
def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] password-autocomplete-checker")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True)
    ap.add_argument("--out", default="password_autocomplete_checker_findings.json")
    args=ap.parse_args()
    html=read_page("password-autocomplete-checker", args.from_raw)
    if html is None:
        return 2
    rows,meta=audit(args.url, html)
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear=sum(1 for r in rows if r.get("category") in ("CLEAR","AMAN"))
    print(f"password-autocomplete-checker: {len(rows)} findings ({clear} CLEAR) (0 request) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
