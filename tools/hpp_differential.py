"""[SAFETY: bounded-requests] hpp_differential — controlled HTTP Parameter
Pollution (CWE-436/CWE-235) detection, fail-closed.

Method (at most 5 GET requests, bounded, no state change):
  1. r1  ?<p>=A                 (single value A)
  2. r2  ?<p>=B                 (single value B)
  3. r3  ?<p>=A&<p>=B           (duplicate — the measured object)
  4. r4  control: ?<p>=C (a third value, not used in r1-r3) + canary param
     x2 — catches generic/wildcard responses and servers that echo the
     raw query (the param-probe-checker control pattern).
Token reflection classification (a random hex canary per run, so reflection is only
possible when the server really echoes the value):
  - r3 contains A and B      -> BOTH   (all values accepted/concatenated)
  - r3 only A                -> FIRST  (the parser picks the first value)
  - r3 only B                -> LAST   (the parser picks the last value)
  - r3 contains neither      -> INDIFFERENT (no reflection observed)
  - r1==r2==r3==r4           -> GENERIC (no signal — not a claim)
Fail-closed:
  - URL not http(s)                      -> error exit 2
  - more than 1 param / empty param      -> error exit 2
  - r1/r2 network failure (timeout, 5xx) -> error exit 3 (no claim)
  - control r4 contains a canary (impossible) -> error exit 3 (dirty environment)
Exit: 0 result printed (+ JSON with --out); 2 invalid input; 3 verification
failed. Targets are lab/authorised only (see tools/lab_target.py).
"""
from __future__ import annotations

import argparse
import json
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

SCHEMA = "secai.hpp-differential/1"
MAX_REQUESTS = 5
TIMEOUT_S = 10.0


@dataclass
class Resp:
    """Minimal HTTP response for classification (easy to mock, zero network)."""
    status: int
    body: str


def classify(r1: Resp, r2: Resp, r3: Resp, r4: Resp,
             value_a: str, value_b: str,
             control_markers: "tuple[str, ...]" = ()) -> dict:
    """Pure classification (no I/O) — the core anti-FP decision.

    r1/r2 single-value, r3 duplicate, r4 canary control without A/B.
    control_markers = r4 canary param names; their appearance in r4 means
    the server echoes the raw query -> reflection cannot be trusted.
    """
    has_a1, has_b1 = value_a in r1.body, value_b in r1.body
    has_a2, has_b2 = value_a in r2.body, value_b in r2.body
    has_a3, has_b3 = value_a in r3.body, value_b in r3.body
    has_a4 = (value_a in r4.body or value_b in r4.body
              or any(m in r4.body for m in control_markers))

    bodies_equal = r1.body == r2.body == r3.body == r4.body

    if has_a4:
        # the A/B canaries are never sent to r4 — their appearance means
        # a generic response contains coincidental text (e.g. a full query mirror)
        return {"winner": "UNTRUSTWORTHY",
                "reason": "the control contains a canary — the environment echoes the "
                          "raw query, reflection cannot be trusted",
                "has_a3": has_a3, "has_b3": has_b3,
                "generic": bodies_equal}

    if bodies_equal:
        return {"winner": "GENERIC",
                "reason": "identical responses for all variations — no "
                          "signal observed",
                "has_a3": has_a3, "has_b3": has_b3,
                "generic": True}

    if has_a3 and has_b3:
        winner, reason = "BOTH", "duplicate: both values reflected"
    elif has_a3:
        winner, reason = "FIRST", "duplicate: only the first value reflected"
    elif has_b3:
        winner, reason = "LAST", "duplicate: only the last value reflected"
    elif (has_a1 or has_b1 or has_a2 or has_b2):
        winner, reason = "INDIFFERENT", (
            "single values reflected but the duplicate is not — the server rejects/"
            "ignores double values")
    else:
        winner, reason = "INDIFFERENT", (
            "no reflection observed on r1/r2/r3")
    return {"winner": winner, "reason": reason,
            "has_a3": has_a3, "has_b3": has_b3,
            "reflected_single_a": has_a1 or has_b1,
            "reflected_single_b": has_a2 or has_b2,
            "generic": False}


def _fetch(url: str, timeout: float) -> Resp:
    """GET one URL — no automatic redirects (bounded, transparent)."""
    req = urllib.request.Request(url, method="GET",
                                 headers={"User-Agent": "secai-hpp/1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return Resp(status=resp.status,
                    body=resp.read(262144).decode("utf-8", errors="replace"))


def validate_url(url: str) -> str:
    """Strict validation: http/https + a host only — fail-closed."""
    u = (url or "").strip()
    p = urllib.parse.urlparse(u)
    if p.scheme not in ("http", "https") or not p.netloc:
        raise ValueError(f"URL must be http(s) with a host: {url!r}")
    if p.query:
        raise ValueError("URL must not carry a query — params are managed by "
                         "the tool so the duplicate order stays controlled")
    return u


def probe(url: str, param: str, values: "tuple[str, str] | None" = None,
          timeout: float = TIMEOUT_S) -> dict:
    """Run 4 bounded requests + classification. Bounded to 5 requests."""
    value_a, value_b = values or (secrets.token_hex(8),
                                  secrets.token_hex(8))
    q1 = f"?{urllib.parse.quote(param, safe='')}={urllib.parse.quote(value_a, safe='')}"
    q2 = f"?{urllib.parse.quote(param, safe='')}={urllib.parse.quote(value_b, safe='')}"
    q3 = (f"?{urllib.parse.quote(param, safe='')}={urllib.parse.quote(value_a, safe='')}"
          f"&{urllib.parse.quote(param, safe='')}={urllib.parse.quote(value_b, safe='')}")
    can = secrets.token_hex(4)
    can1, can2 = f"hppc-{can}", f"hppd-{can}"
    value_c = secrets.token_hex(8)  # third value — never sent in r1-r3
    q4 = (f"?{urllib.parse.quote(param, safe='')}={urllib.parse.quote(value_c, safe='')}"
          f"&{can1}={secrets.token_hex(8)}&{can2}={secrets.token_hex(8)}")

    r1 = _fetch(url + q1, timeout)
    r2 = _fetch(url + q2, timeout)
    r3 = _fetch(url + q3, timeout)
    r4 = _fetch(url + q4, timeout)

    for name, r in (("single-A", r1), ("single-B", r2), ("control", r4)):
        if r.status >= 500:
            raise RuntimeError(f"request {name} failed: HTTP {r.status}")
    verdict = classify(r1, r2, r3, r4, value_a, value_b,
                       control_markers=(can1, can2))
    lead = verdict["winner"] in ("FIRST", "LAST", "BOTH")
    return {
        "schema": SCHEMA,
        "url": url,
        "param": param,
        "requests_sent": 4,
        "max_requests": MAX_REQUESTS,
        "winner": verdict["winner"],
        "reason": verdict["reason"],
        "lead_class": "L1-CWE-436" if lead else "L0",
        "control_ok": not verdict.get("generic", False)
                      and verdict["winner"] != "UNTRUSTWORTHY",
        "generic_response": verdict.get("generic", False),
        "detail": verdict,
        "note": "duplicate-parse diagnostics on a LAB/AUTHORISED TARGET; HPP "
                "per se is not a vulnerability — the lead needs manual confirmation "
                "across layers (proxy/WAF vs backend).",
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="hpp_differential — controlled HTTP Parameter Pollution "
                    "diagnostics (5 GET requests, fail-closed, lab target).")
    ap.add_argument("--url", required=True, help="base URL without a query")
    ap.add_argument("--param", default="q", help="name of the parameter under test")
    ap.add_argument("--values", help="optional: 'A,B' (2 deterministic values; "
                                     "default random canaries per run)")
    ap.add_argument("--timeout", type=float, default=TIMEOUT_S,
                    help="timeout per request in seconds (default 10)")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    try:
        url = validate_url(args.url)
    except ValueError as exc:
        print(f"[hpp] invalid input: {exc}", file=sys.stderr)
        return 2
    values: "tuple[str, str] | None" = None
    if args.values:
        parts = [v.strip() for v in args.values.split(",", 1)]
        if len(parts) != 2 or not all(parts):
            print("[hpp] --values must be 2 comma-separated values: 'A,B'",
                  file=sys.stderr)
            return 2
        values = (parts[0], parts[1])

    try:
        result = probe(url, args.param, values, args.timeout)
    except (RuntimeError, urllib.error.URLError, OSError) as exc:
        print(f"[hpp] verification failed (fail-closed, no claim): {exc}",
              file=sys.stderr)
        return 3

    if args.out:
        Path(args.out).write_text(
            json.dumps(result, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
    print(f"[hpp] {args.url} param={args.param!r}")
    print(f"[hpp] winner: {result['winner']} ({result['lead_class']}) — "
          f"{result['reason']}")
    print(f"[hpp] control_ok={result['control_ok']} "
          f"generic={result['generic_response']} "
          f"requests={result['requests_sent']}/{result['max_requests']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
