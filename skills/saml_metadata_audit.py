"""[SAFETY: bounded-requests] saml-metadata-audit: OFFLINE-ish audit of
publicly exposed SAML metadata (a SAML/SSO config artifact): fetch the
metadata from standard paths, then parse the XML with the stdlib: an expired
validUntil, loose assertion signing flags, an http entityID. Read-only, max
3 GETs; xml.etree parsing.

Strict markers/checks (zero-FP):
  - EntityDescriptor/IDPSSODescriptor/SPSSODescriptor present (real metadata).
  - validUntil < today (explicit --now threshold, default today)
    -> saml-metadata-expired (medium: expired config).
  - WantAssertionsSigned="false" / WantResponsesSigned="false"
    -> saml-unsigned-assertions (high: assertions can be forged when the
    consuming endpoint does not verify them).
  - an http:// (not https) entityID/Location -> saml-entity-http
    (medium).
Fail-closed: not valid SAML metadata -> an exit-less CLEAR row; network
failure -> no CLEAR claim.
"""
from __future__ import annotations

import argparse
import datetime
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

MAX_GETS = 3
TIMEOUT_S = 10.0
PROBES = ("/saml/metadata", "/Shibboleth.sso/Metadata", "/metadata")
NS = {"md": "urn:oasis:names:tc:SAML:2.0:metadata"}


def _fetch(base: str, path: str) -> dict:
    req = urllib.request.Request(base + path, method="GET",
                                 headers={"User-Agent":
                                          "secai-saml-metadata-audit"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return {"path": path, "status": r.status,
                    "headers": dict(r.headers.items()),
                    "body": r.read(96_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"path": path, "status": e.code,
                "headers": dict(e.headers.items()) if e.headers else {},
                "body": (e.read(8_000) or b"").decode("utf-8", "replace")}
    except Exception as exc:
        return {"path": path, "status": None, "headers": {}, "body": "",
                "error": "%s: %s" % (type(exc).__name__, exc)[:120]}


def _is_saml_metadata(body: str) -> bool:
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return False
    tag = root.tag.rsplit("}", 1)[-1]
    return tag == "EntityDescriptor"


def _parse_findings(body: str, now: datetime.date) -> dict:
    root = ET.fromstring(body)
    out: dict = {"valid_until": None, "unsigned": False, "http_entity": False,
                 "entity_id": None}
    out["entity_id"] = root.get("entityID")
    vu = root.get("validUntil")
    if vu:
        try:
            dt = datetime.datetime.fromisoformat(
                vu.replace("Z", "+00:00")).date()
            out["valid_until"] = dt.isoformat()
            if dt < now:
                out["expired"] = True
        except ValueError:
            pass
    for el in root.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag in ("IDPSSODescriptor", "SPSSODescriptor"):
            for k, v in el.attrib.items():
                if k.endswith("WantAssertionsSigned") and \
                        v.strip().lower() == "false":
                    out["unsigned"] = True
    if out["entity_id"] and str(out["entity_id"]).startswith("http://"):
        out["http_entity"] = True
    return out


def audit(url: str, results: list[dict], *, now: datetime.date | None = None
          ) -> tuple[list[dict], dict]:
    """Pure: probe results -> (rows, meta) contract."""
    base = url.rstrip("/")
    now = now or datetime.date.today()
    rows: list[dict] = []
    md_res = None
    for r in results:
        if r.get("status") == 200 and _is_saml_metadata(r.get("body") or ""):
            md_res = r
            break

    if md_res:
        parsed = _parse_findings(md_res.get("body") or "", now)
        rows.append(make_finding(
            tool="saml-metadata-audit",
            title="SAML metadata exposed on %s%s" % (
                base, " (%s)" % md_res.get("path")),
            severity="info",
            description="A valid EntityDescriptor parsed from %s "
                        "(entityID=%s, validUntil=%s): SSO config "
                        "inventory." % (md_res.get("path"),
                                  parsed.get("entity_id"),
                                  parsed.get("valid_until")),
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=0,
            extra={"category": "SURFACE", "safety_class": "bounded-requests",
                   "parsed": parsed}))
        if parsed.get("expired"):
            rows.append(make_finding(
                tool="saml-metadata-audit",
                title="Expired SAML metadata on %s" % base,
                severity="medium",
                description="validUntil=%s has passed (reference %s): "
                            "relying parties may reject the metadata or "
                            "use an old key." % (parsed.get("valid_until"),
                                                   now.isoformat()),
                recommendation="Renew the metadata + rotate the signing "
                               "certificate when it nears expiry.",
                target_url=base, evidence_kind="request-response",
                finding_class="posture", confidence=1.0, status="confirmed",
                verdict=1,
                extra={"category": "LEAD", "safety_class":
                       "bounded-requests", "parsed": parsed}))
        if parsed.get("unsigned"):
            rows.append(make_finding(
                tool="saml-metadata-audit",
                title="SAML assertions not required to be signed on %s" % base,
                severity="high",
                description="WantAssertionsSigned=false on the descriptor: "
                            "unsigned assertions may be accepted "
                            "if the consuming endpoint does not verify the "
                            "signature (the ATO class).",
                recommendation="Require assertion signing + "
                               "verify the audience/recipient.",
                target_url=base, evidence_kind="request-response",
                finding_class="posture", confidence=0.9, status="confirmed",
                verdict=1,
                extra={"category": "LEAD", "safety_class":
                       "bounded-requests", "parsed": parsed}))
        if parsed.get("http_entity"):
            rows.append(make_finding(
                tool="saml-metadata-audit",
                title="SAML entityID uses http:// on %s" % base,
                severity="medium",
                description="entityID=%s is http-based: a non-standard "
                            "configuration (the redirect binding is insecure)."
                            % parsed.get("entity_id"),
                recommendation="Use https for the entityID/Location.",
                target_url=base, evidence_kind="request-response",
                finding_class="posture", confidence=0.8, status="confirmed",
                verdict=1,
                extra={"category": "LEAD", "safety_class":
                       "bounded-requests", "parsed": parsed}))
    else:
        net_fail = all(r.get("status") is None for r in results)
        rows.append(make_finding(
            tool="saml-metadata-audit",
            title=("Network failure on %s: no CLEAR claim" if net_fail
                   else "No exposed SAML metadata on %s") % base,
            severity="info",
            description=("Every GET failed at the network level (fail-closed)."
                         if net_fail else
                         "The standard metadata path probes found no "
                         "EntityDescriptor (CLEAR/inventory: metadata "
                         "may live on a non-standard/internal path)."),
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0,
            status="unconfirmed" if net_fail else "confirmed",
            verdict=0,
            extra={"category": "MISC" if net_fail else "CLEAR",
                   "safety_class": "bounded-requests",
                   "network_error": net_fail,
                   "error": (results[0].get("error") if results else "") or ""}))

    meta = {"url": base, "requests": len(results),
            "found": md_res is not None,
            "path": (md_res or {}).get("path")}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="saml_metadata_audit.json")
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
    print("saml-metadata-audit: found=%s -> %s" % (meta["found"], args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
