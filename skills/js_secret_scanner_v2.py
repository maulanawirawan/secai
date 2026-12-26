"""[SAFETY: read-only] js-secret-scanner-v2: secret scanner (canonical
member of the secret family), 0 requests, from evidence.
Canonical secret family: JS api-key/secret/token patterns + a sub-check for
HTML comments containing password/secret/api-key/TODO (formerly
html-comment-secret-scanner).

VALUE HYGIENE: values that match a pattern are MASKED in every evidence field
(`<masked:N-char>`): a finding must not carry raw credentials into
findings.json/the report (redaction discipline; the format + length stay
readable for triage).

Opt-in --verify flag (+1 GET to --url, refetching the source page):
  - the same pattern observed again = **L2 REPRODUCED** (evidence: match
    count + a MASKED sample from capture-2; capture-1 comes from the evidence);
  - the refetch does not show the pattern = changed/dynamic content -> stays
    L1 + an honest note;
  - network failure = stays L1 (fail-closed).
"""
from __future__ import annotations
import argparse, json, re, sys, urllib.error, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import read_page
from findings import make_finding, write_findings
from ua import user_agent  # noqa: E402

UA = user_agent()

PAT = re.compile(
    r"""(api[_-]?key|secret|token)\s*[:=]\s*["\'][A-Za-z0-9_\-]{16,}["\']""",
    re.I | re.S)
# Sub-check from the consolidation: HTML comments that mention credentials/TODO
HTML_COMMENT_PAT = re.compile(
    r"""<!--[^>]*?(password|secret|api[_-]?key|TODO)[^>]*?-->""",
    re.I | re.S)
# the value part of a match -> masked for the evidence
_VALUE = re.compile(r"""(["\'])[A-Za-z0-9_\-]{16,}(["\'])""")


def mask_sample(sample: str) -> str:
    """Mask the credential values in the match text; format + length are kept."""
    return _VALUE.sub(lambda m: f'"<masked:{len(m.group(0)) - 2}-char>"',
                      sample)


def _matches(html: str) -> list[str]:
    return [m.group(0) for m in PAT.finditer(html or "")]


def _fetch(url: str, timeout: float = 15.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"status": r.status,
                    "body": r.read(256_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        try:
            body = e.read(32_000).decode("utf-8", "replace")
        except Exception:
            body = ""
        return {"status": e.code, "body": body}
    except Exception as exc:
        return {"status": None, "body": "",
                "error": type(exc).__name__}


def audit(url, html):
    rows = []
    m = _matches(html) if html else []
    c = HTML_COMMENT_PAT.findall(html) if html else []
    if m:
        sample = mask_sample(str(m[:3])[:300])
        rows.append(make_finding(tool="js-secret-scanner-v2", title=f"JS secret-like found on {url}", severity="low", description=f"JS secret-like (apiKey/token) in the evidence, 0 request: {sample} (lead, 0 request). Values are masked (evidence hygiene); the --verify refetch path is available to reach L2.", recommendation="Review the configuration.", cwe="CWE-798", target_url=url, response=sample, evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","n_matches": len(m), "masked": True}))
    if c:
        sample = str(c[:3])[:300]
        rows.append(make_finding(tool="js-secret-scanner-v2", title=f"HTML comment secret-like found on {url}", severity="low", description=f"HTML comment containing password/secret/api-key/TODO, 0 request: {sample} (lead, 0 request).", recommendation="Remove comments containing credentials/TODOs from production markup.", cwe="CWE-798", target_url=url, response=sample, evidence_kind="request-response", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","source":"html-comment"}))
    if not m and not c:
        rows.append(make_finding(tool="js-secret-scanner-v2", title=f"No secret-like on {url}", severity="info", description=f"No secret-like value (JS api-key/token, HTML comment) in the HTML evidence: fail-closed, no marker, no finding (CLEAR observation, 0 request).", target_url=url, response=f"len={len(html) if html else 0}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only"}))
    return rows, {"url":url, "requests":0, "matched":bool(m or c)}


def apply_verify(rows, meta, verify_url: str, res: dict):
    """Refetch the source: same pattern = L2 REPRODUCED (masked evidence); not
    the same = stays L1 + an honest note; failure = stays L1 (fail-closed)."""
    lead = next((r for r in rows if r.get("verdict") == 1
                 and "JS secret-like" in r.get("title", "")), None)
    meta["verify"] = {"url": verify_url, "status": res.get("status"),
                      "outcome": None}
    if lead is None:
        meta["verify"]["outcome"] = "no-js-lead"
        return rows, meta
    if res.get("status") is None:
        meta["verify"]["outcome"] = "error"
        lead["description"] = (str(lead["description"])
                               + f" Refetch failed at the network level "
                                 f"({res.get('error')}): stays a lead "
                                 "(fail-closed).")
        return rows, meta
    m2 = _matches(res.get("body", "") or "")
    if res.get("status") == 200 and m2:
        meta["verify"].update({"outcome": "reproduced",
                               "n_matches_capture2": len(m2)})
        lead["verdict"] = 2
        from findings import verdict_tag as _vt
        lead["verdict_tag"] = _vt(2)
        lead["request"] = f"GET {verify_url} (source refetch)"
        lead["response"] = json.dumps(
            {"capture1_n": lead.get("n_matches"),
             "capture2_n": len(m2),
             "capture2_sample": mask_sample(str(m2[:2])[:200])},
            separators=(",", ":"))[:300]
        lead["evidence_kind"] = "request-response"
        lead["finding_class"] = "weakness"
        lead["description"] = (
            f"Secret-like value REPRODUCED: the source refetch shows the same "
            f"pattern again ({len(m2)} matches in capture-2; "
            f"{lead.get('n_matches', '?')} in capture-1): the values stay "
            "MASKED in the evidence (hygiene: a finding carries no "
            "raw credentials).")
        lead["extra"] = {**(lead.get("extra") or {}), "verify": True}
        return rows, meta
    meta["verify"]["outcome"] = "not-reproduced"
    lead["description"] = (str(lead["description"])
                           + f" Refetch -> HTTP {res.get('status')} without "
                             "the same pattern (content changed/dynamic?): stays "
                             "a lead, verify manually.")
    return rows, meta


def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] js-secret-scanner-v2")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True, help="path HTML evidence (0 request)")
    ap.add_argument("--out", default="js_secret_scanner_v2_findings.json")
    ap.add_argument("--verify", action="store_true",
                    help="opt-in: 1 GET refetch of --url for L2 evidence")
    args=ap.parse_args()
    html=read_page("js-secret-scanner-v2", args.from_raw)
    if html is None:
        return 2
    rows,meta=audit(args.url, html)
    if args.verify:
        if any(r.get("verdict") == 1 and "JS secret-like" in r.get("title", "")
               for r in rows):
            rows, meta = apply_verify(rows, meta, args.url, _fetch(args.url))
        else:
            meta["verify"] = {"url": args.url, "outcome": "no-js-lead",
                              "status": None, "requests": 0}
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear = sum(1 for r in rows if r.get("category") in ("CLEAR", "AMAN"))
    vinfo = meta.get("verify") or {}
    print(f"js-secret-scanner-v2: {len(rows)} findings ({clear} CLEAR) "
          f"(0 request{' +1 verify: ' + str(vinfo.get('outcome')) if vinfo else ''}) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
