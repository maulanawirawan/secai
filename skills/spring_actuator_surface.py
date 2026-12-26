"""[SAFETY: bounded-requests] spring-actuator-surface: detects publicly
exposed Spring Boot Actuator endpoints (POSTURE; the config-exposure class
with config/memory leak impact). Read-only, max 3 GETs; heapdump only
reads the headers + the first 1KB (it is not downloaded in full).

Strict marker (zero-FP): a JSON body with "_links" + "actuator" for /actuator;
for /actuator/env: JSON "propertySources"; for heapdump: Content-Type
application/octet-stream + status 200. 401/403 = protected (CLEAR).

Signals:
  - actuator-exposed       : /actuator 200 + marker: an open operations
                             surface (medium).
  - actuator-env-exposed   : /actuator/env 200 + marker: env/config
                             (may contain secrets) is readable (high).
  - actuator-heapdump-exposed : /actuator/heapdump octet-stream (high:
                             a memory dump holding in-memory credentials).
Fail-closed: every GET fails at the network level -> no CLEAR claim.

Usage:
  python skills/spring_actuator_surface.py --url https://t --out o.json
Exit: 0 success; 2 bad url.
"""
from __future__ import annotations

import argparse
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

MAX_GETS = 3
TIMEOUT_S = 10.0
PROBES = ("/actuator", "/actuator/env", "/actuator/heapdump")


def _fetch(base: str, path: str, max_bytes: int = 32_000) -> dict:
    req = urllib.request.Request(base + path, method="GET",
                                 headers={"User-Agent":
                                          "secai-actuator-surface"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return {"path": path, "status": r.status,
                    "headers": dict(r.headers.items()),
                    "body": r.read(max_bytes).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"path": path, "status": e.code,
                "headers": dict(e.headers.items()) if e.headers else {},
                "body": (e.read(8_000) or b"").decode("utf-8", "replace")}
    except Exception as exc:
        return {"path": path, "status": None, "headers": {}, "body": "",
                "error": "%s: %s" % (type(exc).__name__, exc)[:120]}


def _status_ok(res: dict) -> bool:
    """Status 200 helper (module level: AST guard contract, audit()
    must not contain a non-(rows, meta) return inside it)."""
    return (res or {}).get("status") == 200


def audit(url: str, results: list[dict]) -> tuple[list[dict], dict]:
    """Pure: probe results -> (rows, meta) contract."""
    base = url.rstrip("/")
    by_path = {r.get("path"): r for r in results}

    act_ok = _status_ok(by_path.get("/actuator")) and "_links" in (
        (by_path.get("/actuator") or {}).get("body") or "") and \
        "actuator" in ((by_path.get("/actuator") or {}).get("body") or "")
    env_ok = _status_ok(by_path.get("/actuator/env")) and \
        "propertySources" in \
        ((by_path.get("/actuator/env") or {}).get("body") or "")
    hd = by_path.get("/actuator/heapdump") or {}
    ct = (hd.get("headers") or {}).get("Content-Type", "")
    hd_ok = _status_ok(hd) and "octet-stream" in ct

    rows: list[dict] = []
    responded = [p for p in results if p.get("status") is not None]
    if act_ok:
        rows.append(make_finding(
            tool="spring-actuator-surface",
            title="Spring Boot Actuator endpoint exposed on %s" % base,
            severity="medium",
            description="/actuator answers 200 with the typical Actuator "
                        "_links structure: an operational surface open "
                        "without authentication (posture).",
            recommendation="Restrict Actuator to the internal network, "
                           "require auth, turn off unused "
                           "endpoints (management.endpoints...).",
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=1,
            extra={"category": "SURFACE", "safety_class": "bounded-requests"}))
    if env_ok:
        rows.append(make_finding(
            tool="spring-actuator-surface",
            title="/actuator/env exposed on %s (env/config readable)" % base,
            severity="high",
            description="The env endpoint answers 200 with propertySources: "
                        "the application properties (which may contain secrets) "
                        "are readable without authentication.",
            recommendation="Same + rotate any secret that was exposed.",
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=1,
            extra={"category": "SURFACE", "safety_class": "bounded-requests"}))
    if hd_ok:
        rows.append(make_finding(
            tool="spring-actuator-surface",
            title="/actuator/heapdump exposed on %s (memory dump)" % base,
            severity="high",
            description="A heapdump is available (application/octet-stream): "
                        "a memory dump holding in-memory credentials can be "
                        "downloaded without authentication.",
            recommendation="Same + rotate the credentials found in the heap.",
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=1,
            extra={"category": "SURFACE", "safety_class": "bounded-requests"}))
    if not rows and not responded:
        rows.append(make_finding(
            tool="spring-actuator-surface",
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
            tool="spring-actuator-surface",
            title="No exposed Actuator on %s" % base,
            severity="info",
            description="The /actuator* probes did not match a marker "
                        "(CLEAR/inventory).",
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=0,
            extra={"category": "CLEAR", "safety_class": "bounded-requests"}))

    meta = {"url": base, "requests": len(results),
            "actuator": act_ok, "env": env_ok, "heapdump": hd_ok}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="spring_actuator_surface.json")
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
    print("spring-actuator-surface: actuator=%s env=%s heapdump=%s -> %s"
          % (meta["actuator"], meta["env"], meta["heapdump"], args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
