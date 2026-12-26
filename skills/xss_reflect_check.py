"""[SAFETY: bounded-requests + scope-ack] xss-reflect-check: detects raw
reflection of input into an HTML context (CWE-79, the HTML injection class).

A VDP-friendly equivalent of the classic recon "dalfox" stage: NOT a
fuzzer, ONE request per parameter with a unique benign text marker
(no execution at all). Zero-FP: a finding only when the response is
text/html AND the marker appears RAW (unencoded) AND the escaped variant
is NOT present. Raw reflection = an L2 lead for manual verification
within program scope (L3+/PoC needs execution evidence: the playbook path).

Fail-closed: refused without --scope-ack. The operator declares they know
the rules of the program being reported allow this test (VDPs usually
forbid automated scanners; a single marker per param = manual-equivalent
testing, but checking the rules is still required).

Usage:
  python skills/xss_reflect_check.py --url https://host/search \
      --param q --param page --scope-ack --out f.json
"""
from __future__ import annotations

import argparse
import json
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

UA = user_agent()
MAX_PARAMS = 8


def probe(url: str, params: list[str], marker: str,
          timeout: float = 20.0) -> dict:
    """ONE request per parameter (max MAX_PARAMS). Returns per-param results."""
    out: dict = {}
    for p in params[:MAX_PARAMS]:
        q = urllib.parse.urlencode({p: f"<{marker}>"})
        sep = "&" if "?" in url else "?"
        req = urllib.request.Request(f"{url}{sep}{q}",
                                     headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                out[p] = {"status": r.status,
                          "content_type": r.headers.get("Content-Type") or "",
                          "body": r.read(64_000).decode("utf-8", "replace")}
        except urllib.error.HTTPError as e:
            out[p] = {"status": e.code,
                      "content_type": (e.headers.get("Content-Type") or "")
                      if e.headers else "",
                      "body": (e.read(64_000) or b"").decode("utf-8",
                                                             "replace")}
        except Exception as exc:
            out[p] = {"status": None,
                      "error": f"{type(exc).__name__}: {exc}",
                      "content_type": "", "body": ""}
    return out


def audit(url: str, param_results: dict, marker: str) \
        -> tuple[list[dict], dict]:
    rows: list[dict] = []
    raw = f"<{marker}>"
    escaped = f"&lt;{marker}"
    reflected: list[str] = []
    for param, res in param_results.items():
        ctype = (res.get("content_type") or "").lower()
        body = res.get("body", "")
        is_html = "text/html" in ctype or "application/xhtml" in ctype
        ok = (res.get("status") == 200 and is_html
              and raw in body and escaped not in body)
        if ok:
            reflected.append(param)
            rows.append(make_finding(
                tool="xss-reflect-check",
                title=f"Raw HTML reflection on {url} param '{param}'",
                severity="medium",
                description=f"Parameter '{param}' is reflected RAW into an "
                            "HTML context (the benign marker appears without "
                            "encoding; no escaped variant): the HTML "
                            "injection/reflected XSS class. L2 lead: needs "
                            "manual verification of the execution context within "
                            "program scope before reporting; the marker "
                            "does nothing.",
                recommendation="HTML-context output-encode all "
                               "input; a CSP that restricts inline scripts.",
                cwe="CWE-79",
                target_url=url,
                response=f"param '{param}' -> {res['status']} "
                         f"{ctype.split(';')[0]}; raw marker visible",
                evidence_kind="request-response", finding_class="weakness",
                confidence=1.0, status="confirmed", verdict=2,
                extra={"category": "INJECTION",
                       "safety_class": "bounded-requests",
                       "param": param, "marker": marker}))
        elif res.get("status") is None:
            rows.append(make_finding(
                tool="xss-reflect-check",
                title=f"Probe failed on {url} param '{param}'",
                severity="info",
                description=str(res.get("error"))[:300],
                target_url=url, evidence_kind="request-response",
                finding_class="posture", status="unconfirmed", verdict=1,
                extra={"category": "MISC",
                       "safety_class": "bounded-requests"}))
    silent = [p for p, r in param_results.items() if r.get("status") is None]
    unknown = bool(silent) and not reflected
    rows.append(make_finding(
        tool="xss-reflect-check",
        title=f"XSS reflection posture on {url}",
        severity="info",
        description=(f"{len(reflected)} of {len(param_results)} params "
                     f"reflected raw: {reflected}" if reflected else
                     f"{len(silent)} of {len(param_results)} params got no "
                     f"answer, so they were not checked: {silent}"
                     if silent else
                     f"No raw reflection in "
                     f"{len(param_results)} params (CLEAR/inventory)."),
        target_url=url, response=json.dumps(
            {p: r.get("status") for p, r in param_results.items()})[:300],
        evidence_kind="request-response", finding_class="posture",
        confidence=1.0, status="unconfirmed" if unknown else "confirmed",
        verdict=1 if reflected else 0,
        extra={"category": "INJECTION" if reflected else
               "MISC" if unknown else "CLEAR",
               "safety_class": "bounded-requests", "reflected": reflected,
               "checked": len(param_results) - len(silent)}))
    return rows, {"url": url, "requests": len(param_results),
                  "reflected": reflected, "marker": marker}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--param", action="append", required=True)
    ap.add_argument("--out", default="xss_reflect_findings.json")
    ap.add_argument("--scope-ack", action="store_true",
                    help="the operator declares the program rules allow it")
    args = ap.parse_args()
    import os
    if not args.scope_ack and os.environ.get("SCOPE_ACK") != "1":
        print("DENIED: needs --scope-ack / SCOPE_ACK=1 (active testing of "
              "dozens of hosts: verify the program rules first, fail-closed)",
              file=sys.stderr)
        return 3
    marker = f"xss-canary-{secrets.token_hex(6)}"
    results = probe(args.url, args.param, marker)
    rows, meta = audit(args.url, results, marker)
    write_findings(args.out, rows, {**meta,
                                    "safety_class": "bounded-requests",
                                    "scope_ack": True})
    print(f"xss-reflect-check: {len(rows)} findings "
          f"({len(meta.get('reflected', []))} reflected, {meta.get('requests', 0)} "
          f"request) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
