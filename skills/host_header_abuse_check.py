"""[SAFETY: bounded-requests] host-header-abuse-check — a pre-check for
Host/X-Forwarded-Host header abuse (the reset-poisoning /
cache-poisoning class reported often in bug bounty): does the
application build absolute URLs from an attacker-controllable
X-Forwarded-Host? Read-only, 2 GETs to / with a deterministic canary
host.

Signals (all deterministic from the response):
  - hh-xforwarded-reflected : the response body for the canary
    X-Forwarded-Host contains the canary host BUT the baseline does
    not — the app trusts the attacker's header for absolute URLs
    (reset-poisoning/cache-poison lead).
  - hh-canonical-injected   : a canonical/og:url/link/Location element
    in the canary response uses the canary host — an absolute URL is
    built from the header (reinforces the first signal).
  - hh-always-reflects      : the canary host appears in the baseline
    response TOO (not header reflection — the content probably carries
    the string already; zero-FP: NOT counted as a finding).
Fail-closed: both GETs failing on the network -> no CLEAR claim.

Usage:
  python skills/host_header_abuse_check.py --url https://t --out o.json
Exit: 0 success; 2 bad url.
"""
from __future__ import annotations

import argparse
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

MAX_GETS = 2
TIMEOUT_S = 10.0
CANARY_HOST = "secai-hh-probe.example"
CANARY = re.compile(re.escape(CANARY_HOST), re.I)
_RE_ABS_URL = re.compile(
    r"(https?://[^\"'\s>]+)|(<link[^>]+rel=[\"']canonical[\"'][^>]*>)|"
    r"(<meta[^>]+property=[\"']og:url[\"'][^>]*>)", re.I)

HEADERS_FWD = {"User-Agent": "secai-host-header-check",
               "X-Forwarded-Host": CANARY_HOST,
               "X-Forwarded-Proto": "https"}
HEADERS_BASE = {"User-Agent": "secai-host-header-check"}


def _fetch(base: str, headers: dict) -> dict:
    req = urllib.request.Request(base + "/", method="GET", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return {"status": r.status,
                    "headers": dict(r.headers.items()),
                    "body": r.read(48_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"status": e.code,
                "headers": dict(e.headers.items()) if e.headers else {},
                "body": (e.read(24_000) or b"").decode("utf-8", "replace")}
    except Exception as exc:
        return {"status": None, "headers": {},
                "body": "", "error": "%s: %s" % (type(exc).__name__, exc)[:120]}


def audit(url: str, baseline: dict, forwarded: dict) -> tuple[list[dict], dict]:
    """Pure: two fetch results -> the (rows, meta) contract."""
    base = url.rstrip("/")
    signals: list[str] = []
    fwd_canary = bool(CANARY.search(forwarded.get("body") or "")) or \
        any(CANARY.search(str(v)) for v in (forwarded.get("headers") or {}).values())
    base_canary = bool(CANARY.search(baseline.get("body") or "")) or \
        any(CANARY.search(str(v)) for v in (baseline.get("headers") or {}).values())
    reflected = fwd_canary and not base_canary

    injected = False
    if reflected:
        for m in _RE_ABS_URL.finditer(forwarded.get("body") or ""):
            if CANARY.search(m.group(0)):
                injected = True
                break

    rows: list[dict] = []
    net_fail = (baseline.get("status") is None and
                forwarded.get("status") is None)
    if reflected:
        signals.append("hh-xforwarded-reflected")
        snippet = (forwarded.get("body") or "")[:240].replace("\n", " ")
        rows.append(make_finding(
            tool="host-header-abuse-check",
            title="X-Forwarded-Host reflected in the %s response" % base,
            severity="medium",
            description="The response to the canary X-Forwarded-Host=%s "
                        "carries the canary in its body/headers while the "
                        "baseline does not — absolute URLs are built from "
                        "the attacker's header. A reset-poisoning/"
                        "cache-poisoning lead; test the forgot-password/"
                        "cache flow manually in a lab."
                        % CANARY_HOST,
            recommendation="Validate/allowlist Host+X-Forwarded-Host at "
                           "the edge; build absolute URLs from "
                           "configuration, not from headers.",
            target_url=base,
            request="GET / (X-Forwarded-Host: %s)" % CANARY_HOST,
            response=snippet,
            evidence_kind="request-response", finding_class="posture",
            confidence=0.8, status="confirmed", verdict=1,
            extra={"category": "LEAD", "safety_class": "bounded-requests",
                   "signals": signals, "canary": CANARY_HOST}))
        if injected:
            signals.append("hh-canonical-injected")
            rows.append(make_finding(
                tool="host-header-abuse-check",
                title="Absolute URL (canonical/og:url/href) injected "
                      "from X-Forwarded-Host at %s" % base,
                severity="medium",
                description="An absolute-URL element in the canary "
                            "response uses the canary host — reinforces "
                            "the reset-poisoning lead (links in email "
                            "come from the header).",
                recommendation="Same: allowlist the host at the edge.",
                target_url=base,
                evidence_kind="request-response", finding_class="posture",
                confidence=0.8, status="confirmed", verdict=1,
                extra={"category": "LEAD", "safety_class":
                       "bounded-requests", "signals": signals}))
    elif base_canary:
        signals.append("hh-always-reflects")
        rows.append(make_finding(
            tool="host-header-abuse-check",
            title="Canary host appears in the baseline (not header "
                  "reflection)",
            severity="info",
            description="The canary string appears without the header — "
                        "the content already carries a similar pattern; "
                        "header reflection is NOT claimed (zero-FP).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "bounded-requests"}))
    elif net_fail:
        rows.append(make_finding(
            tool="host-header-abuse-check",
            title="Network failure on %s — no CLEAR claim" % base,
            severity="info",
            description="Both GETs failed on the network; a connection "
                        "failure is NOT evidence of not-vulnerable "
                        "(fail-closed).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=0,
            extra={"category": "MISC", "safety_class": "bounded-requests",
                   "network_error": True,
                   "error": forwarded.get("error") or ""}))
    else:
        rows.append(make_finding(
            tool="host-header-abuse-check",
            title="No X-Forwarded-Host reflection on %s" % base,
            severity="info",
            description="The canary response does not carry the canary "
                        "host (CLEAR/inventory — no reflection observed "
                        "on GET /; other flows were not tested).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "bounded-requests"}))

    meta = {"url": base, "requests": MAX_GETS, "reflected": reflected,
            "injected": injected, "signals": signals,
            "canary": CANARY_HOST}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="host_header_abuse_check.json")
    args = ap.parse_args()
    base = args.url.rstrip("/")
    if base and not base.startswith(("http://", "https://")):
        base = "https://" + base
    baseline = _fetch(base, HEADERS_BASE)
    forwarded = _fetch(base, HEADERS_FWD)
    rows, meta = audit(args.url, baseline, forwarded)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "bounded-requests"})
    print("host-header-abuse-check: reflected=%s -> %s"
          % (meta["reflected"], args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
