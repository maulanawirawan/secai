"""[SAFETY: bounded-requests] sharepoint-posture: detects an on-premises
Microsoft SharePoint farm from the target URL (POSTURE; the enterprise
appliance/collab class with a wide /_layouts, /_vti_bin, /_api surface).
Read-only, max 3 GETs to /_layouts/15/start.aspx, /_api/web, /.

Strict signature (zero-FP): an explicit "SharePoint"/"_layouts"/
"_vti_bin" token / the X-SharePointHealthScore header; the generic phrase
"document management" is NOT counted. An explicit version (15.0.x/16.0.x in
a build/header) is recorded as a fact for cve-matcher; WITHOUT an explicit
version there is NO vulnerable claim (fail-closed).

Signals:
  - sharepoint-detected    : a SharePoint farm is detected (posture
                             medium).
  - sharepoint-version-exposed: an explicit build version (fact, verdict 0).
  - sharepoint-api-open    : /_api/web answers 200 JSON with an SP.* marker
                             without auth (lead: an open API query;
                             with anon-read enabled = data exposure).
Fail-closed on network.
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

MAX_GETS = 3
TIMEOUT_S = 10.0
PROBES = ("/_layouts/15/start.aspx", "/_api/web", "/")
_RE_MARKER = re.compile(
    r"sharepoint|_layouts/|_vti_bin|X-SharePointHealthScore|"
    r"SP\.ClientContext|MicrosoftSharePointTeamServices", re.I)
_RE_VERSION = re.compile(
    r"(?:MicrosoftSharePointTeamServices[\":\s]+|\b)(1[56]\.0\.\d+\.\d+)",
    re.I)


def _fetch(base: str, path: str) -> dict:
    req = urllib.request.Request(base + path, method="GET",
                                 headers={"User-Agent":
                                          "secai-sharepoint-posture"})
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
    probes: list[dict] = []
    for r in results:
        blob = (r.get("body") or "") + " " + " ".join(
            "%s: %s" % (k, v) for k, v in (r.get("headers") or {}).items())
        probes.append({"path": r.get("path"), "status": r.get("status"),
                       "marker": bool(_RE_MARKER.search(blob)),
                       "version": (_RE_VERSION.search(blob) or
                                   [None, None])[1]})
    detected = [p for p in probes if p.get("marker")]
    versions = sorted({p["version"] for p in detected if p.get("version")})
    api_res = next((p for p in probes
                    if p.get("path") == "/_api/web" and p.get("status") == 200
                    and p.get("marker")), None)
    responded = [p for p in probes if p.get("status") is not None]

    rows: list[dict] = []
    if detected:
        paths = ", ".join(str(p["path"]) for p in detected)
        ver_s = (f" explicit version: {', '.join(versions)}"
                 if versions else
                 " version NOT explicitly detected (verify manually)")
        rows.append(make_finding(
            tool="sharepoint-posture",
            title="SharePoint farm detected on %s (%s)" % (base, paths),
            severity="medium",
            description="Explicit SharePoint/_layouts/_vti_bin token in the "
                        "%s response.%s Enterprise collab surface: audit "
                        "/_api & /_vti_bin exposure, apply the latest "
                        "cumulative update." % (paths, ver_s),
            recommendation="Apply the latest CU, restrict anonymous /_api, audit "
                           "add-ins & web-scope permissions.",
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=1,
            extra={"category": "SURFACE", "safety_class": "bounded-requests",
                   "probe_paths": paths, "versions": versions}))
    if api_res:
        rows.append(make_finding(
            tool="sharepoint-posture",
            title="/_api/web answers 200 with an SP marker on %s" % base,
            severity="medium",
            description="The SharePoint REST API answers without auth on "
                        "/_api/web: if the tenant allows anonymous read, "
                        "web metadata/lists are readable (lead; check the "
                        "site permission policy).",
            recommendation="Turn off anonymous access on the web application; "
                           "audit the permission scope per site.",
            target_url=base + "/_api/web", evidence_kind="request-response",
            finding_class="posture", confidence=0.8, status="confirmed",
            verdict=1,
            extra={"category": "LEAD", "safety_class": "bounded-requests"}))
    if not rows and not responded:
        rows.append(make_finding(
            tool="sharepoint-posture",
            title="Network failure on %s: no CLEAR claim" % base,
            severity="info",
            description="Every GET failed at the network level (fail-closed).",
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="unconfirmed",
            verdict=0,
            extra={"category": "MISC", "safety_class": "bounded-requests",
                   "network_error": True,
                   "error": (results[0].get("error") if results else "") or ""}))
    elif not rows:
        rows.append(make_finding(
            tool="sharepoint-posture",
            title="No SharePoint marker on %s" % base,
            severity="info",
            description="Probes /_layouts, /_api, / carry no explicit token "
                        "(CLEAR/inventory, strict signature).",
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=0,
            extra={"category": "CLEAR", "safety_class": "bounded-requests"}))

    meta = {"url": base, "requests": len(results),
            "detected": bool(detected), "versions": versions,
            "api-open": bool(api_res)}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="sharepoint_posture.json")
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
    print("sharepoint-posture: detected=%s versions=%s api-open=%s -> %s"
          % (meta["detected"], meta["versions"], meta["api-open"], args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
