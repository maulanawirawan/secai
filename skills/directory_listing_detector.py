"""[SAFETY: read-only] directory-listing-detector — Directory listing detector — 0 request
Zero requests — only reads stored HTML evidence.

Opt-in flag --verify (+1 GET to --verify-url): when the evidence carries
a strict listing signature (autoindex structure: a "../" anchor + the
typical text), a re-GET showing the same structural signature is
REPRODUCED-2x evidence — the L1 lead rises deterministically to L3
(strategy D). A failed/mismatched re-GET stays L1 with an honest note
(fail-closed, no evidence is discarded).

Strict signature (anti-FP): the structural anchor <a href="../"> is
MANDATORY (the hallmark of apache/nginx/tomcat autoindex) AND one of the
typical texts (title/h1 "Index of /", "Parent Directory</a>", "Directory
Listing For /") — an article/blog post about nginx never satisfies both
at once. "Same" content is measured on the structural signature, NOT
byte-identity (apache listings carry mtimes that change).
"""
from __future__ import annotations
import argparse, json, sys, re, urllib.error, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import read_page
from findings import make_finding, write_findings
from ua import user_agent  # noqa: E402

UA = user_agent()

PAT = re.compile(r"""Index of /|Parent Directory""", re.I | re.S)

# strict signature: structural parent anchor + typical autoindex text
_PARENT_ANCHOR = re.compile(r'<a\s+href="\.\./"', re.I)
_STRICT_TEXTS = (
    ("title-index-of", re.compile(r"<title>[^<]*Index of /", re.I)),
    ("h1-index-of", re.compile(r"<h1>[^<]*Index of /", re.I)),
    ("parent-directory", re.compile(r">Parent Directory</a>", re.I)),
    ("tomcat-dir-listing", re.compile(r"Directory Listing For /", re.I)),
)


def strict_listing(html: str) -> str | None:
    """Strict-signature label when html is a real directory listing."""
    if not html or not _PARENT_ANCHOR.search(html):
        return None
    for label, pat in _STRICT_TEXTS:
        if pat.search(html):
            return label
    return None


def _fetch(url: str, timeout: float = 15.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"status": r.status,
                    "body": r.read(64_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        try:
            body = e.read(32_000).decode("utf-8", "replace")
        except Exception:
            body = ""
        return {"status": e.code, "body": body}
    except Exception as exc:
        return {"status": None, "body": "", "error": type(exc).__name__}


def audit(url, html):
    rows = []
    m = PAT.findall(html) if html else []
    strict = strict_listing(html or "")
    if m:
        sample = str(m[:3])[:300]
        desc = (f"Directory listing detector — 0 request: {sample} — "
                "(lead, 0 request).")
        if strict:
            desc += (f" Strict signature observed ({strict}) — the "
                     "--verify re-check path is available to reach L3.")
        rows.append(make_finding(tool="directory-listing-detector", title=f"Directory listing signature found on {url}", severity="low", description=desc, recommendation="Review the configuration.", cwe="CWE-548", target_url=url, response=sample, evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","strict": strict}))
    else:
        rows.append(make_finding(tool="directory-listing-detector", title=f"No directory listing on {url}", severity="info", description=f"No directory listing detector — 0 request in the HTML evidence — CLEAR observation (0 request).", target_url=url, response=f"len={len(html) if html else 0}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only"}))
    return rows, {"url":url, "requests":0, "matched":bool(m),
                  "strict": strict}


def apply_verify(rows, meta, verify_url: str, res: dict):
    """Raise the lead L1 -> L3 when a re-GET shows the same strict
    signature (REPRODUCED 2x). Failure/mismatch stays L1 + a note
    (fail-closed; the original evidence is not discarded)."""
    lead = next((r for r in rows if r.get("verdict") == 1), None)
    meta["verify"] = {"url": verify_url, "status": res.get("status"),
                      "outcome": None}
    if lead is None:
        meta["verify"]["outcome"] = "no-lead"
        return rows, meta
    live_strict = strict_listing(res.get("body", "") or "")
    if res.get("status") is None:
        meta["verify"]["outcome"] = "error"
        lead["description"] = (str(lead["description"])
                               + f" The re-check failed at the network "
                                 f"level ({res.get('error')}) — stays a "
                                 "lead (fail-closed).")
        return rows, meta
    if live_strict:
        meta["verify"]["outcome"] = "reproduced"
        lead["verdict"] = 3
        from findings import verdict_tag as _vt
        lead["verdict_tag"] = _vt(3)
        lead["reportable"] = True  # contract: L3 => reportable
        lead["request"] = f"GET {verify_url} (re-check)"
        lead["response"] = (f"capture-1 (evidence): {meta.get('strict')} | "
                            f"capture-2 (re-GET): HTTP "
                            f"{res.get('status')} — {live_strict}"
                            )[:300]
        lead["evidence_kind"] = "request-response"
        lead["finding_class"] = "weakness"
        lead["description"] = (
            "Directory listing REPRODUCED 2x: the same strict "
            f"structural signature in the stored evidence "
            f"({meta.get('strict')}) AND in a live re-GET (HTTP "
            f"{res.get('status')}, {live_strict}) — deterministic, not "
            "just a surface lead.")
        lead["extra"] = {**(lead.get("extra") or {}),
                         "verify": {"url": verify_url,
                                    "status": res.get("status"),
                                    "strict_1": meta.get("strict"),
                                    "strict_2": live_strict,
                                    "reproduced": True}}
        return rows, meta
    meta["verify"]["outcome"] = "not-reproduced"
    lead["description"] = (str(lead["description"])
                           + f" The re-GET to {verify_url} did NOT show "
                             f"the strict signature (HTTP "
                             f"{res.get('status')}) — the listing was not "
                             "re-confirmed; verify manually (fail-closed, "
                             "stays a lead).")
    return rows, meta


def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] directory-listing-detector")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True, help="path to the HTML evidence (0 request)")
    ap.add_argument("--out", default="directory_listing_detector_findings.json")
    ap.add_argument("--verify", action="store_true",
                    help="opt-in: 1 re-GET to --verify-url for reproduced evidence (L3)")
    ap.add_argument("--verify-url", default=None,
                    help="re-check URL (default: --url)")
    args=ap.parse_args()
    html=read_page("directory-listing-detector", args.from_raw)
    if html is None:
        return 2
    rows,meta=audit(args.url, html)
    if args.verify:
        vurl = args.verify_url or args.url
        if any(r.get("verdict") == 1 for r in rows):
            res = _fetch(vurl)
            rows, meta = apply_verify(rows, meta, vurl, res)
        else:
            # no lead — ZERO verification requests (honestly bounded)
            meta["verify"] = {"url": vurl, "outcome": "no-lead",
                              "status": None, "requests": 0}
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear=sum(1 for r in rows if r.get("category") in ("CLEAR","AMAN"))
    vinfo = meta.get("verify") or {}
    print(f"directory-listing-detector: {len(rows)} findings ({clear} CLEAR) "
          f"(0 request{' +1 verify: ' + str(vinfo.get('outcome')) if vinfo else ''}) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
