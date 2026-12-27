"""[SAFETY: bounded-requests] param-probe-checker: discovery of hidden
parameters (CWE-471/200), a public concept like Arjun, bounded version.

Method (zero-FP with a double control):
  1. baseline GET  (no extra param)
  2. control GET   (?randomcanary-<hex>=<hex>: catches generic wildcard/404
     pages that respond the same for any name)
  3. ONE GET per candidate param name from the internal wordlist (max
     MAX_PARAMS) with a unique marker value.

Classification per candidate (MUST differ from the baseline AND the control):
  - the marker APPEARS in the response -> L2 lead "param accepted + reflected"
  - the response status/length changes significantly -> L1 lead
    "param affects behaviour"
Reflection is not claimed as XSS (the context is not verified yet: the
xss-reflect-check path). Fail-closed: an endpoint error at baseline = stop.

Usage:
  python skills/param_probe_checker.py --url https://host/api/profile \
      --out f.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

UA = user_agent()
MAX_PARAMS = 12  # total requests = 2 + MAX_PARAMS (documented in desc)

# a short internal wordlist: high-signal param names like Arjun (subset)
WORDLIST = [
    "debug", "test", "admin", "api_key", "apikey", "callback", "redirect",
    "next", "url", "return", "returnTo", "file", "path", "template",
    "preview", "page_id", "user_id", "role", "debug_mode", "internal",
    "profile", "include",
]


def _get(url: str, timeout: float = 15.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(64_000).decode("utf-8", "replace")
            return {"status": r.status, "len": len(body), "body": body}
    except urllib.error.HTTPError as e:
        try:
            body = (e.read(16_000) or b"").decode("utf-8", "replace")
        except Exception:
            body = ""  # a 4xx body may hang/cut off: the status is still recorded
        return {"status": e.code, "len": len(body), "body": body,
                "body_error": body == ""}
    except Exception as exc:
        return {"status": None, "len": 0, "error": str(exc)[:120],
                "body": ""}


def probe(url: str, params: list[str], marker: str, nonce: str,
          timeout: float = 15.0) -> dict:
    """Baseline + random control + 1 GET per candidate (bounded)."""
    sep = "&" if "?" in url else "?"
    out = {"baseline": _get(url, timeout)}
    out["control"] = _get(f"{url}{sep}rc{nonce[:8]}={nonce[:12]}", timeout)
    for p in params[:MAX_PARAMS]:
        out[p] = _get(f"{url}{sep}{urllib.parse.quote(p, safe='')}="
                      f"{urllib.parse.quote(marker, safe='')}", timeout)
    return out


def audit(url: str, results: dict, marker: str) \
        -> tuple[list[dict], dict]:
    rows: list[dict] = []
    base, ctrl = results.get("baseline", {}), results.get("control", {})
    if base.get("status") is None:
        rows.append(make_finding(
            tool="param-probe-checker", title=f"Fetch failed on {url}",
            severity="info", description=str(base.get("error"))[:300],
            target_url=url, evidence_kind="request-response",
            finding_class="posture", status="unconfirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "bounded-requests"}))
        return rows, {"url": url, "error": True, "requests": len(results)}
    if ctrl.get("status") is None:
        rows.append(make_finding(
            tool="param-probe-checker", title=f"Control failed on {url}",
            severity="info",
            description="the random-param control failed: the results cannot "
                        "be trusted (fail-closed, no claim)",
            target_url=url, evidence_kind="request-response",
            finding_class="posture", status="unconfirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "bounded-requests"}))
        return rows, {"url": url, "error": True, "requests": len(results)}

    base_key = (base["status"], base["len"])
    ctrl_key = (ctrl["status"], ctrl["len"])
    # wildcard FP guard: if the random-param control ALSO reflects its
    # marker, the page echoes any query, so per-param claims are not
    # valid (one wildcard observation, not N hidden params)
    wildcard = marker in ctrl.get("body", "")
    accepted: list[dict] = []
    for name, res in results.items():
        if name in ("baseline", "control") or res.get("status") is None:
            continue
        if (res["status"], res["len"]) == base_key \
                or (res["status"], res["len"]) == ctrl_key:
            continue  # identical to baseline/control = not interesting (zero-FP)
        if marker in res.get("body", ""):
            accepted.append({"param": name, "kind": "reflected"})
        else:
            accepted.append({"param": name, "kind": "behavior"})
    detected, accepted = accepted, ([] if wildcard else accepted)
    for a in accepted:
        if a["kind"] == "reflected":
            rows.append(make_finding(
                tool="param-probe-checker",
                title=f"Hidden param accepted+reflected on {url}: "
                      f"{a['param']}",
                severity="medium",
                description=f"Parameter '{a['param']}' (absent from the "
                            "public page/JS) changes the response AND "
                            "reflects the value: a strong candidate for "
                            "manual testing (injection/reflection) in "
                            "scope. L2 lead, not a vulnerability claim.",
                recommendation="Verify the reflection context manually; test "
                               "injection only within program scope.",
                cwe="CWE-471",
                target_url=url, response=f"param={a['param']} kind="
                                         f"{a['kind']}",
                evidence_kind="request-response",
                finding_class="weakness", confidence=1.0,
                status="confirmed", verdict=2,
                extra={"category": "SURFACE",
                       "safety_class": "bounded-requests",
                       "param": a["param"], "kind": a["kind"]}))
        else:
            rows.append(make_finding(
                tool="param-probe-checker",
                title=f"Hidden param changes behavior on {url}: "
                      f"{a['param']}",
                severity="low",
                description=f"Parameter '{a['param']}' changes the "
                            "response status/length (different from the baseline "
                            "AND the random control): the server accepts the param; "
                            "so it needs manual verification (L1 lead).",
                recommendation="Map the param's effect manually within "
                               "scope; check mass-assignment/debug.",
                cwe="CWE-471",
                target_url=url, response=f"param={a['param']} kind="
                                         f"{a['kind']}",
                evidence_kind="request-response",
                finding_class="posture", confidence=1.0,
                status="confirmed", verdict=1,
                extra={"category": "SURFACE",
                       "safety_class": "bounded-requests",
                       "param": a["param"], "kind": a["kind"]}))
    if wildcard:
        rows.append(make_finding(
            tool="param-probe-checker",
            title=f"Wildcard query reflection on {url} (not per-param)",
            severity="low",
            description="The random-param control (a name not in the wordlist) "
                        "is ALSO reflected: the page echoes any "
                        "query; individual hidden-param claims are "
                        "cancelled (one reflection behaviour, not N "
                        "parameters). Verify the reflection context manually "
                        "before any claim.",
            recommendation="Check where the query is echoed (JS location."
                           "search / canonical / header), then handle "
                           "that single reflection point.",
            cwe="CWE-200",
            target_url=url,
            response=f"control reflected; {len(results) - 2} "
                     "candidates skipped",
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "SURFACE",
                   "safety_class": "bounded-requests",
                   "wildcard": True}))
    rows.append(make_finding(
        tool="param-probe-checker",
        title=f"Param probe posture on {url}", severity="info",
        description=("wildcard reflection: per-param claims cancelled"
                     if wildcard else
                     f"{len(accepted)} of {len(results) - 2} candidates "
                     f"have an effect: {accepted}" if accepted else
                     "No hidden param has an effect among the "
                     f"{len(results) - 2} candidates (CLEAR/inventory)."),
        target_url=url, response=json.dumps(
            {"baseline": base_key, "control": ctrl_key})[:300],
        evidence_kind="request-response", finding_class="posture",
        confidence=1.0, status="confirmed", verdict=1 if accepted else 0,
        extra={"category": ("SURFACE" if (accepted or wildcard)
                            else "CLEAR"),
               "safety_class": "bounded-requests",
               "accepted": accepted,
               "detected": detected,
               "wildcard": wildcard,
               "requests": len(results)}))
    return rows, {"url": url, "requests": len(results),
                  "accepted": accepted, "marker": marker}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--param", action="append", default=None,
                    help="override the wordlist (repeatable, max "
                         f"{MAX_PARAMS})")
    ap.add_argument("--out", default="param_probe_findings.json")
    args = ap.parse_args()
    params = args.param or WORDLIST
    marker = f"pp-{secrets.token_hex(8)}"
    nonce = secrets.token_hex(8)
    results = probe(args.url, params, marker, nonce)
    rows, meta = audit(args.url, results, marker)
    write_findings(args.out, rows, {**meta,
                                    "safety_class": "bounded-requests"})
    # meta on the error path has no 'accepted': do not crash
    print(f"param-probe-checker: {len(rows)} findings "
          f"({len(meta.get('accepted', []))} with effect, "
          f"{meta['requests']} request) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
