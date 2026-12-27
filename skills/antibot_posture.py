"""[SAFETY: bounded-requests] antibot-posture: a site's anti-bot defence
posture (seen the way a bot sees it): edge challenge signals, rate-limit
headers, response determinism, and (opt-in) N-trial throttling.
Material for auditing YOUR OWN site; on third-party targets it is only valid
with authorisation.

Default max 3 GETs (the main page 2x identical + /login 1x GET without
credentials). The optional --ntrial N flag (3..10) adds N sequential GETs
to the main path = measured throttling (pattern F59):
  - 429 / retry-after observed at trial k = the defence is PROVEN to
    work (a CLEAR row, verdict 0);
  - every trial succeeds with no throttling signal = "no throttling
    across N requests" REPRODUCED: the row rises to L2 (reproduced, every
    response code + timing kept in the evidence), replacing the L1
    header-absence lead;
  - a trial failing at the network level / a non-2xx3xx path = inconclusive:
    back to the L1 header-absence lead (fail-closed).
What is measured (factual, zero-FP: every signal comes from real responses):
  1. Anti-bot/WAF vendor at the edge: clear header/cookie/script markers
     (cf-mitigated, __cf_bm, datadome, _abck/ak_bm, Incap_ses, x-kpsdk,
     the recaptcha/turnstile/hcaptcha SDK in the HTML).
  2. Standard rate-limit headers: ratelimit-* / x-ratelimit-* / retry-after.
  3. Determinism: 2 identical GETs: exactly the same body AND the same set of
     cookie names = a predictable response for replay (a lead, not a
     vulnerability claim).
  4. N-trial (opt-in): see above; timing is recorded AS EVIDENCE only
     (no decision from timing: the sqli-time anti-FP discipline).
Default verdicts are at most an L1 lead; with --ntrial the unthrottled path can be L2
(reproduced). A detected vendor = a CLEAR/inventory row. A network
failure = unconfirmed (no claim).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

UA = user_agent()

# anti-bot/WAF vendor markers: (vendor name, header signals, cookie signals,
# body signals): only PRECISE signals (multi-word/exact keys)
VENDORS = [
    ("cloudflare", ("cf-mitigated",), ("__cf_bm", "cf_clearance"),
     ("checking your browser", "cf-browser-verification",
      "cf_chl_prog")),
    ("datadome", ("x-datadome",), ("datadome",),
     ("datadome",)),
    ("akamai", ("x-akamai-transformed",), ("_abck", "ak_bm", "bm_sv"),
     ("access denied",)),
    ("imperva", ("x-iinfo",), ("incap_ses", "visid_incap"),
     ("request unsuccessful. incapsula",)),
    ("kasada", ("x-kpsdk-ct",), ("kpsdk_ct",), ("kpsdk",)),
    ("aws-waf", ("x-amzn-waf-action",), ("awsalb", "aws-waf-token"),
     ()),
    ("recaptcha", (), (), ("recaptcha/api.js", "www.google.com/recaptcha")),
    ("hcaptcha", (), (), ("hcaptcha.com/1/api.js",)),
    ("turnstile", (), (), ("challenges.cloudflare.com/turnstile",)),
]
RATE_LIMIT_HEADERS = ("ratelimit-limit", "ratelimit-remaining",
                      "ratelimit-reset", "x-ratelimit-limit",
                      "x-ratelimit-remaining", "x-ratelimit-reset",
                      "retry-after")
MAX_GETS = 3
NTRIAL_MIN = 3
NTRIAL_MAX = 10
THROTTLE_STATUS = (429,)


def _get(url: str, timeout: float = 15.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"status": r.status,
                    "headers": {k.lower(): v
                                for k, v in r.headers.items()},
                    "body": r.read(64_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"status": e.code,
                "headers": {k.lower(): v for k, v in e.headers.items()},
                "body": (e.read(32_000) or b"").decode("utf-8", "replace")}
    except Exception as exc:
        return {"status": None, "headers": {}, "body": "",
                "error": type(exc).__name__}


def probe(base_url: str, check_login: bool = True,
          ntrial_n: int = 0, timeout: float = 15.0) -> dict:
    """Default max 3 GETs: main 2x (determinism) + /login 1x.

    ntrial_n (3..10) = opt-in throttling measurement: N sequential GETs to
    the main path AFTER the determinism pair (the total request count stays
    bounded, recorded in meta.gets).
    """
    base = base_url.rstrip("/")
    r1 = _get(base + "/", timeout=timeout)
    r2 = _get(base + "/", timeout=timeout)
    out: dict = {"main": r1, "main_repeat": r2, "login": None, "gets": 2,
                 "ntrial": None}
    if check_login and r1.get("status") is not None:
        out["login"] = _get(base + "/login", timeout=timeout)
        out["gets"] = 3
    if ntrial_n:
        n = max(NTRIAL_MIN, min(NTRIAL_MAX, int(ntrial_n)))
        path = base + "/"
        trials: list[dict] = []
        for i in range(n):
            t0 = time.monotonic()
            r = _get(path, timeout=timeout)
            trials.append({"i": i + 1,
                           "status": r.get("status"),
                           "retry_after": (r.get("headers") or {})
                                          .get("retry-after"),
                           "elapsed_s": round(time.monotonic() - t0, 3),
                           "error": r.get("error")})
        out["ntrial"] = {"path": "/", "n": n, "trials": trials,
                         "gets": n}
        out["gets"] = out.get("gets", 2) + n
    return out


def _vendors_seen(result: dict) -> list[str]:
    seen = []
    h = result.get("headers", {})
    body = (result.get("body", "") or "").lower()
    cookies = "; ".join(v for k, v in h.items()
                        if k == "set-cookie").lower()
    for name, headers, cookies_, bodies in VENDORS:
        hit = (any(x in h for x in headers)
               or any(x in cookies for x in cookies_)
               or any(x in body for x in bodies))
        if hit:
            seen.append(name)
    return seen


def _rate_headers(result: dict) -> list[str]:
    h = result.get("headers", {})
    return [k for k in RATE_LIMIT_HEADERS if k in h]


def _deterministic(r1: dict, r2: dict) -> bool | None:
    """True when 2 GETs are exactly identical (body + cookie names)."""
    if r1.get("status") is None or r2.get("status") is None:
        return None
    c1 = sorted(k for k in r1.get("headers", {}) if k == "set-cookie")
    c2 = sorted(k for k in r2.get("headers", {}) if k == "set-cookie")
    return r1.get("body") == r2.get("body") and c1 == c2


def _ntrial_verdict(nt: dict) -> dict:
    """Classify the N-trial: deterministic, ZERO decisions from timing
    (timing is evidence only; the sqli-time anti-FP discipline).

    throttled    = 429 OR retry-after observed in any trial.
    unthrottled  = every trial 2xx/3xx, no throttle signal.
    error/empty/inconclusive = no claim (back to the absence lead).
    """
    trials = nt.get("trials") or []
    if not trials:
        return {"outcome": "empty"}
    for t in trials:
        if t.get("status") is None:
            return {"outcome": "error", "at": t.get("i")}
    for t in trials:
        st = t.get("status")
        ra = t.get("retry_after")
        if (isinstance(st, int) and st in THROTTLE_STATUS) or \
                ra is not None:
            return {"outcome": "throttled", "at": t.get("i"),
                    "status": st, "retry_after": ra}
    if all(isinstance(t.get("status"), int)
           and 200 <= t["status"] < 400 for t in trials):
        return {"outcome": "unthrottled"}
    return {"outcome": "inconclusive"}


def _ntrial_evidence(nt: dict) -> tuple[str, str]:
    """Compact N-trial evidence for the request/response fields (stored)."""
    trials = nt.get("trials") or []
    request = (f"{len(trials)}x sequential GET {nt.get('path', '/')} "
               f"(N-trial, no credentials)")
    response = json.dumps({
        "statuses": [t.get("status") for t in trials],
        "retry_after": [t.get("retry_after") for t in trials],
        "elapsed_s": [t.get("elapsed_s") for t in trials],
    }, separators=(",", ":"))
    return request, response[:300]


def audit(base_url: str, results: dict) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    main = results.get("main", {})
    if main.get("status") is None:
        rows.append(make_finding(
            tool="antibot-posture",
            title=f"Anti-bot posture on {base_url}: cannot be judged",
            severity="info",
            description=(f"Request failed ({main.get('error')}): the anti-bot "
                         "posture was not judged (no claim, "
                         "fail-closed)."),
            target_url=base_url,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "bounded-requests"}))
        return rows, {"url": base_url, "error": True,
                      "requests": results.get("gets", 2)}

    vendors = _vendors_seen(main)
    if results.get("login"):
        vendors += [v for v in _vendors_seen(results["login"])
                    if v not in vendors]
    rate_h = _rate_headers(main)
    det = _deterministic(main, results.get("main_repeat", {}))

    # 1. anti-bot vendor detected = a defence EXISTS (CLEAR inventory)
    if vendors:
        rows.append(make_finding(
            tool="antibot-posture",
            title=f"Anti-bot/WAF edge detected on {base_url}: "
                  f"{', '.join(vendors)}",
            severity="info",
            description="Edge defence signals observed in the response "
                        "(specific headers/cookies/scripts): "
                        f"{vendors}: the first layer is in place "
                        "(CLEAR/inventory).",
            target_url=base_url,
            response=json.dumps({"vendors": vendors,
                                 "status": main.get("status")})[:300],
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "bounded-requests",
                   "vendors": vendors}))

    # 2. rate-limit headers
    if rate_h:
        rows.append(make_finding(
            tool="antibot-posture",
            title=f"Rate-limit headers present on {base_url}",
            severity="info",
            description=f"Rate-limiting headers observed: {rate_h}: "
                        "a throttling signal is in place (CLEAR/inventory).",
            target_url=base_url,
            response=json.dumps({k: main["headers"][k][:40]
                                 for k in rate_h})[:300],
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "bounded-requests",
                   "headers": rate_h}))
    else:
        ntv = _ntrial_verdict(results["ntrial"]) \
            if results.get("ntrial") else None
        if ntv and ntv.get("outcome") == "throttled":
            # the defence is PROVEN to work: a real 429/retry-after
            n_total = len((results.get("ntrial") or {})
                          .get("trials") or [])
            req, resp = _ntrial_evidence(results["ntrial"])
            rows.append(make_finding(
                tool="antibot-posture",
                title=f"Throttling behavior observed on {base_url} "
                      f"(trial {ntv.get('at')}/{n_total})",
                severity="info",
                description=f"Rate limiting PROVEN to work at the edge: "
                            f"status {ntv.get('status')} / retry-after "
                            f"observed at trial {ntv.get('at')} "
                            "(response codes + timing kept in the evidence): "
                            "CLEAR/defence inventory.",
                target_url=base_url, request=req, response=resp,
                evidence_kind="request-response",
                finding_class="posture", confidence=1.0,
                status="confirmed", verdict=0,
                extra={"category": "CLEAR",
                       "safety_class": "bounded-requests",
                       "ntrial": {"outcome": "throttled",
                                  "at": ntv.get("at"),
                                  "n": (results.get("ntrial") or {})
                                        .get("n")}}))
        elif ntv and ntv.get("outcome") == "unthrottled" and not vendors:
            # N-trial reproduced, WITHOUT an anti-bot vendor (if a vendor
            # is detected, an unthrottled claim is contradictory: stays L1)
            ntr = results["ntrial"]
            req, resp = _ntrial_evidence(ntr)
            rows.append(make_finding(
                tool="antibot-posture",
                title=f"No throttling across {ntr.get('n')} sequential "
                      f"GETs on {base_url}",
                severity="low",
                description=f"All {ntr.get('n')} sequential GETs were "
                            "2xx/3xx without 429/retry-after: no "
                            "throttling observed at the edge on this path "
                            "(REPRODUCED: per-trial response codes + timing "
                            "kept in the evidence). Stronger "
                            "than header absence; throttling may still "
                            "run on another path/layer (e.g. POST "
                            "login, per account): verify manually when "
                            "relevant.",
                recommendation="Throttle per identity + publish "
                               "standard rate-limit headers.",
                cwe="CWE-770", target_url=base_url,
                request=req, response=resp,
                evidence_kind="request-response",
                finding_class="weakness", confidence=1.0,
                status="confirmed", verdict=2,
                extra={"category": "BOT-DEFENSE",
                       "safety_class": "bounded-requests",
                       "ntrial": {"outcome": "unthrottled",
                                  "n": ntr.get("n"),
                                  "path": ntr.get("path")}}))
        else:
            rows.append(make_finding(
                tool="antibot-posture",
                title=f"No rate-limit headers on {base_url}",
                severity="low",
                description="No ratelimit-*/x-ratelimit-*/"
                            "retry-after header in the response: no throttling signal "
                            "observed at the edge (inventory lead; throttling "
                            "may still run without headers, but "
                            "well-behaved clients get no hint)."
                            + ("" if not results.get("ntrial") else
                               " N-trial inconclusive ("
                               f"{ntv.get('outcome') if ntv else '?'}): "
                               "back to the absence lead (fail-closed)."),
                recommendation="Publish standard rate-limit headers + "
                               "throttle per identity, not just per IP.",
                cwe="CWE-770",
                target_url=base_url,
                evidence_kind="request-response", finding_class="weakness",
                confidence=1.0, status="confirmed", verdict=1,
                extra={"category": "BOT-DEFENSE",
                       "safety_class": "bounded-requests",
                       **({"ntrial": ntv} if ntv else {})}))

    # 3. determinism of 2 identical GETs
    if det is True:
        rows.append(make_finding(
            tool="antibot-posture",
            title=f"Responses deterministic across repeated GETs on "
                  f"{base_url}",
            severity="low",
            description="Two identical GETs return EXACTLY the same body "
                        "and cookie set: no per-request nonce/"
                        "variance observed. A predictable "
                        "response makes replay and mass automation "
                        "easier (an inventory lead, not a vulnerability "
                        "claim).",
            recommendation="Inject a nonce/per-request variance + "
                           "bind tokens to the session (see the blueprint "
                           "L1-L2).",
            cwe="CWE-330",
            target_url=base_url,
            evidence_kind="request-response", finding_class="weakness",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "BOT-DEFENSE",
                   "safety_class": "bounded-requests"}))
    elif det is None:
        rows.append(make_finding(
            tool="antibot-posture",
            title=f"Anti-bot posture on {base_url}: determinism cannot "
                  f"be measured",
            severity="info",
            description="One of the 2 identical GETs failed: "
                        "determinism not judged (no claim).",
            target_url=base_url,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=1,
            extra={"category": "MISC",
                   "safety_class": "bounded-requests"}))

    if not rows:
        rows.append(make_finding(
            tool="antibot-posture",
            title=f"Anti-bot posture on {base_url}",
            severity="info",
            description="No anti-bot signal observed and "
                        "no other findings (inventory).",
            target_url=base_url,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "bounded-requests"}))
    return rows, {"url": base_url, "vendors": vendors,
                  "rate_headers": rate_h, "deterministic": det,
                  "ntrial": (_ntrial_verdict(results["ntrial"])
                       if results.get("ntrial") else None),
                  "requests": results.get("gets", 2)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="antibot_findings.json")
    ap.add_argument("--no-login", action="store_true",
                    help="skip GET /login (max requests becomes 2)")
    ap.add_argument("--ntrial", type=int, default=0,
                    help="opt-in: N sequential GETs to measure throttling "
                         f"(3..{NTRIAL_MAX}: raises the max requests)")
    args = ap.parse_args()
    if args.ntrial and not (NTRIAL_MIN <= args.ntrial <= NTRIAL_MAX):
        ap.error(f"--ntrial must be {NTRIAL_MIN}..{NTRIAL_MAX} (bounded)")
    results = probe(args.url, check_login=not args.no_login,
                    ntrial_n=args.ntrial)
    rows, meta = audit(args.url, results)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "bounded-requests"})
    print(f"antibot-posture: vendors={meta.get('vendors', [])} "
          f"rate_headers={len(meta.get('rate_headers', []))} "
          f"deterministic={meta.get('deterministic', '-')} "
          f"ntrial={meta.get('ntrial', '-')} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
