"""[SAFETY: bounded-requests] okta-posture: inventory/exposure of an Okta
identity provider from the target URL (identity POSTURE; the enterprise
identity-provider class). Read-only, max 3 GETs to
/.well-known/openid-configuration, /admin, /.

Strict signature (zero-FP): an "okta" token in the OKTA issuer/audience/body
(via the discovery JSON); the generic phrase "identity" is NOT counted. An
/admin console answering 200 without auth = an exposure lead; 401/302 to a
login = protected. Versions do not apply to SaaS, so there are no CVE claims.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

MAX_GETS = 3
TIMEOUT_S = 10.0
PROBES = ("/.well-known/openid-configuration", "/admin", "/")
_RE_OKTA = re.compile(r"okta(?:-emea|-au|-eu)?\.com|\"okta\"", re.I)
_RE_ADMIN_BLOCK = re.compile(
    r"login\.okta|signin|sign-in|<title>.*(login|sign in)", re.I)


def _fetch(base: str, path: str) -> dict:
    req = urllib.request.Request(base + path, method="GET",
                                 headers={"User-Agent": "secai-okta-posture"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return {"path": path, "status": r.status,
                    "headers": dict(r.headers.items()),
                    "body": r.read(32_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"path": path, "status": e.code,
                "headers": dict(e.headers.items()) if e.headers else {},
                "body": (e.read(8_000) or b"").decode("utf-8", "replace")}
    except Exception as exc:
        return {"path": path, "status": None, "headers": {}, "body": "",
                "error": "%s: %s" % (type(exc).__name__, exc)[:120]}


def audit(url: str, results: list[dict]) -> tuple[list[dict], dict]:
    """Pure: probe results -> (rows, meta) contract."""
    base = url.rstrip("/")
    by = {r.get("path"): r for r in results}
    oconf = by.get("/.well-known/openid-configuration") or {}
    admin = by.get("/admin") or {}

    issuer = None
    okta_detected = False
    try:
        disc = json.loads(oconf.get("body") or "{}")
        issuer = disc.get("issuer")
    except Exception:
        disc = {}
    blob_all = " ".join(
        (r.get("body") or "")[:4000] for r in results) + " " + str(issuer)
    okta_detected = bool(_RE_OKTA.search(blob_all))

    admin_open = admin.get("status") == 200 and not _RE_ADMIN_BLOCK.search(
        admin.get("body") or "")

    rows: list[dict] = []
    if okta_detected:
        rows.append(make_finding(
            tool="okta-posture",
            title="Okta identity provider detected on %s" % base,
            severity="info",
            description="Explicit okta token in the discovery/badge "
                        "(issuer=%s): identity surface inventory; check "
                        "the MFA/session policy + the tenant health check."
                        % (issuer or "?"),
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=0,
            extra={"category": "SURFACE", "safety_class": "bounded-requests",
                   "issuer": issuer}))
    if admin_open:
        rows.append(make_finding(
            tool="okta-posture",
            title="/admin answers 200 without a login redirect on %s" % base,
            severity="medium",
            description="The /admin path answers 200 with no sign of a "
                        "login page (admin console exposure lead; it may be "
                        "another app on that path: verify the content manually).",
            recommendation="Make sure /admin is reachable only via auth+"
                           "allowlist; check the response content.",
            target_url=base + "/admin", evidence_kind="request-response",
            finding_class="posture", confidence=0.6, status="confirmed",
            verdict=1,
            extra={"category": "LEAD", "safety_class": "bounded-requests"}))
    if not rows:
        net_fail = all(r.get("status") is None for r in results)
        rows.append(make_finding(
            tool="okta-posture",
            title=("Network failure on %s: no CLEAR claim" if net_fail
                   else "No Okta marker on %s") % base,
            severity="info",
            description=("Every GET failed at the network level (fail-closed)."
                         if net_fail else
                         "Okta discovery/marker not observed "
                         "(CLEAR/inventory, strict signature)."),
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0,
            status="unconfirmed" if net_fail else "confirmed",
            verdict=0,
            extra={"category": "MISC" if net_fail else "CLEAR",
                   "safety_class": "bounded-requests",
                   "network_error": net_fail,
                   "error": (results[0].get("error") if results else "") or ""}))

    meta = {"url": base, "requests": len(results),
            "detected": okta_detected, "issuer": issuer,
            "admin_open": admin_open}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="okta_posture.json")
    args = ap.parse_args()
    base = args.url.rstrip("/")
    if base and not base.startswith(("http://", "https://")):
        base = "https://" + base
    results = []
    for p in PROBES:
        if len(results) >= MAX_GETS:
            break
        results.append(_fetch(base, p))
    rows, meta = audit(args.url, results)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "bounded-requests"})
    print("okta-posture: detected=%s issuer=%s admin_open=%s -> %s"
          % (meta["detected"], meta["issuer"], meta["admin_open"], args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
