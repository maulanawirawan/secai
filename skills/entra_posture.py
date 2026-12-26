"""[SAFETY: bounded-requests] entra-posture — inventory/exposure of
Microsoft Entra ID (Azure AD) identity and M365 dependencies from a
target URL (enterprise identity POSTURE). Read-only, at most 3 GETs to
/.well-known/openid-configuration, /, /adfs/ls/idpinitiatedsignon.htm.

Strict signature (zero-FP): a discovery issuer based on
login.microsoftonline.com / the explicit tokens "Microsoft Entra"/"Azure
Active Directory"/"AADSTS"/"Office 365" — the generic phrase "cloud
identity" does NOT count. A tenant id in the issuer path is recorded as
a fact.

Signals:
  - entra-issuer-detected : Entra discovery issuer (inventory verdict 0,
    tenant id in the evidence).
  - entra-legacy-adfs     : an ADFS path responds with an ADFS marker —
    a legacy federation surface on the host (medium lead, the consumer
    endpoint must be verified manually).
  - entra-dep-marker      : the home page body references
    login.microsoftonline.com / Office 365 (inventory).
Fail-closed on network errors (no CLEAR claim).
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
PROBES = ("/.well-known/openid-configuration", "/",
          "/adfs/ls/idpinitiatedsignon.htm")
_RE_MS_ISSUER = re.compile(
    r"https://login\.microsoftonline(?:\.us|de)?\.com/([0-9a-fA-F-]{36}|[a-z0-9\-]+)",
    re.I)
_RE_ENTRA = re.compile(
    r"Microsoft Entra|Azure Active Directory|AADSTS|Office 365|"
    r"login\.microsoftonline", re.I)
_RE_ADFS = re.compile(r"\bADFS\b|Active Directory Federation Services", re.I)


def _fetch(base: str, path: str) -> dict:
    req = urllib.request.Request(base + path, method="GET",
                                 headers={"User-Agent": "secai-entra-posture"})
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
    home = by.get("/") or {}
    adfs = by.get("/adfs/ls/idpinitiatedsignon.htm") or {}

    issuer = None
    tenant = None
    try:
        disc = json.loads(oconf.get("body") or "{}")
        issuer = disc.get("issuer")
    except Exception:
        disc = {}
    m = _RE_MS_ISSUER.search(str(issuer or ""))
    if m:
        tenant = m.group(1)

    blob_all = " ".join((r.get("body") or "")[:4000] for r in results) + \
        " " + str(issuer)
    entra_marker = bool(_RE_ENTRA.search(blob_all))
    detected = bool(tenant) or entra_marker

    adfs_body = (adfs.get("body") or "")
    adfs_lead = adfs.get("status") == 200 and bool(_RE_ADFS.search(adfs_body))

    rows: list[dict] = []
    if detected:
        rows.append(make_finding(
            tool="entra-posture",
            title="Microsoft Entra ID/M365 dependency detected on %s" % base,
            severity="info",
            description="Issuer=%s%s; identity surface inventory — review "
                        "conditional access policy, tenant health, and "
                        "the set of applications that trust the tenant."
                        % (issuer or "(discovery not explicit)",
                           " tenant=%s" % tenant if tenant else ""),
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=0,
            extra={"category": "SURFACE", "safety_class": "bounded-requests",
                   "issuer": issuer, "tenant": tenant}))
    if adfs_lead:
        rows.append(make_finding(
            tool="entra-posture",
            title="ADFS endpoint exposed on %s (legacy federation)" % base,
            severity="medium",
            description="The idpinitiatedsignon path answers 200 with an "
                        "ADFS marker — a legacy federation surface is "
                        "still live on the host (classic identity attack "
                        "paths: token signing, relay, endpoint exposure).",
            recommendation="Migrate/retire ADFS to native Entra; patch + "
                           "audit ADFS per advisory; limit public "
                           "federation endpoint exposure.",
            target_url=base + "/adfs/ls/idpinitiatedsignon.htm",
            evidence_kind="request-response", finding_class="posture",
            confidence=0.8, status="confirmed", verdict=1,
            extra={"category": "LEAD", "safety_class": "bounded-requests"}))
    if not rows:
        net_fail = all(r.get("status") is None for r in results)
        rows.append(make_finding(
            tool="entra-posture",
            title=("Network failure on %s — no CLEAR claim" if net_fail
                   else "No Entra/M365 marker on %s") % base,
            severity="info",
            description=("All GETs failed at the network level "
                         "(fail-closed)." if net_fail else
                         "No Entra/M365 discovery or marker observed "
                         "(CLEAR/inventory — strict signature)."),
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0,
            status="unconfirmed" if net_fail else "confirmed",
            verdict=0,
            extra={"category": "MISC" if net_fail else "CLEAR",
                   "safety_class": "bounded-requests",
                   "network_error": net_fail,
                   "error": (results[0].get("error") if results else "") or ""}))

    meta = {"url": base, "requests": len(results), "detected": detected,
            "issuer": issuer, "tenant": tenant, "adfs": adfs_lead}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="entra_posture.json")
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
    print("entra-posture: detected=%s tenant=%s adfs=%s -> %s"
          % (meta["detected"], meta["tenant"], meta["adfs"], args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
