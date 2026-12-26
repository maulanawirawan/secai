"""[SAFETY: bounded-requests] beyondtrust-posture — detect a BeyondTrust
Remote Support / Privileged Remote Access appliance (formerly Bomgar)
from a target URL (F61d; background: Black October 2026 — auth bypass
zero-day CVE-2026-102764 CVSS 9.3 actively exploited, BT26-05, suspected
China-nexus actor "ARMORY CASTLE"; CISA urged patching 2026-10-16; SaaS
already patched 2026-10-09, on-prem patches itself).

Bounded to AT MOST 3 GETs against the public paths /login,
/appliance/login, /. Strict signature (zero-FP): a marker is ONLY the
explicit token "beyondtrust" or "bomgar" — the generic phrase "remote
support" is NEVER a marker. An explicit version (token adjacent to an
x.y.z number) is recorded as a fact for the cve-matcher (KEV alias
BeyondTrust :: Remote Support/PRA + watchlist seed CVE-2026-102764).
NO KB entry: the BT26-05 fixed version numbers are not publicly
verified — no fabricated ranges (fail-closed).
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
PROBES = ("/login", "/appliance/login", "/")
_RE_MARKER = re.compile(r"beyondtrust|bomgar", re.I)
_RE_VERSION = re.compile(
    r"(?:beyondtrust|bomgar)[ /v]*(\d+\.\d+\.\d+)", re.I)

_CVE_NOTE = ("Black October 2026: auth bypass zero-day "
             "CVE-2026-102764 (CVSS 9.3, BT26-05) actively exploited; "
             "the fixed version numbers are not publicly verified — "
             "manual verification against advisory BT26-05 is "
             "required.")


def audit(url: str) -> tuple[list[dict], dict]:
    """Pure(ish): 3 GETs (bounded) -> (rows, meta) contract."""
    base = url.rstrip("/")
    if base and not base.startswith(("http://", "https://")):
        base = "https://" + base
    probes: list[dict] = []
    for path in PROBES:
        if len(probes) >= MAX_GETS:
            break
        try:
            req = urllib.request.Request(
                base + path, method="GET",
                headers={"User-Agent": "secai-beyondtrust-posture"})
            with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
                body = r.read(32_000).decode("utf-8", "replace")
                headers = dict(r.headers.items())
                status = r.status
        except urllib.error.HTTPError as e:
            body = (e.read(16_000) or b"").decode("utf-8", "replace")
            headers = dict(e.headers.items()) if e.headers else {}
            status = e.code
        except Exception as exc:
            probes.append({"path": path, "status": None,
                           "error": f"{type(exc).__name__}: {exc}"[:120],
                           "marker": False, "version": None})
            continue
        blob = body + " " + " ".join(f"{k}: {v}" for k, v in headers.items())
        vm = _RE_VERSION.search(blob)
        marker = bool(_RE_MARKER.search(blob))
        probes.append({"path": path, "status": status, "marker": marker,
                       "version": vm.group(1) if vm else None,
                       "body_preview": body[:200]})
    detected = [p for p in probes if p.get("marker")]
    versions = sorted({p["version"] for p in detected
                       if p.get("version")})
    responded = [p for p in probes if p.get("status") is not None]
    rows: list[dict] = []
    if detected:
        paths = ", ".join(p["path"] for p in detected)
        ver_s = (f" explicit version: {', '.join(versions)}"
                 if versions else
                 " version NOT explicitly detected (verify manually)")
        rows.append(make_finding(
            tool="beyondtrust-posture",
            title=f"BeyondTrust/Bomgar appliance detected at {base} "
                  f"({paths})",
            severity="medium",
            description=f"Explicit token 'beyondtrust'/'bomgar' in the "
                        f"{paths} response.{ver_s}. {_CVE_NOTE} L1 lead "
                        "— verify the version + exposure manually.",
            recommendation="Apply the BT26-05 patch on on-prem "
                           "appliances (SaaS was patched 2026-10-09); "
                           "audit anomalous accounts/sessions; upgrade "
                           "unsupported versions.",
            cwe=None, target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "SURFACE", "safety_class":
                   "bounded-requests",
                   "probe_paths": [p["path"] for p in detected],
                   "versions": versions}))
        # fact for the cve-matcher (KEV alias + BeyondTrust watchlist):
        rows.append(make_finding(
            tool="beyondtrust-posture",
            title=f"beyondtrust remote support {versions[0]} appliance "
                  f"detected at {base}"
                  if versions else
                  f"beyondtrust remote support appliance candidate at "
                  f"{base} (version not yet explicit)",
            severity="info",
            description=f"beyondtrust remote support {versions[0]} "
                        "appliance"
                        if versions else
                        "beyondtrust remote support appliance (version "
                        "not explicit)",
            target_url=base,
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "SURFACE", "safety_class":
                   "bounded-requests", "kind": "version-fact"}))
    elif not responded:
        # Every probe failed at the network level — NO CLEAR claim
        # (fail-closed).
        rows.append(make_finding(
            tool="beyondtrust-posture",
            title=f"Network failure against {base} — no CLEAR claim",
            severity="info",
            description=f"{MAX_GETS} GETs to {', '.join(PROBES)} all "
                        "failed at the network level; a connection "
                        "failure is NOT evidence that no appliance is "
                        "present (fail-closed).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=0,
            extra={"category": "MISC", "safety_class":
                   "bounded-requests", "network_error": True}))
    else:
        rows.append(make_finding(
            tool="beyondtrust-posture",
            title=f"No BeyondTrust/Bomgar marker at {base}",
            severity="info",
            description=f"{MAX_GETS} GETs to {', '.join(PROBES)} with "
                        "no explicit token 'beyondtrust'/'bomgar' in "
                        "the headers/body (CLEAR/inventory, strict "
                        "signature — the generic phrase 'remote "
                        "support' does not count).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class":
                   "bounded-requests"}))
    meta = {"url": base, "requests": len(probes),
            "detected": bool(detected), "versions": versions}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="beyondtrust_posture.json")
    args = ap.parse_args()
    rows, meta = audit(args.url)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "bounded-requests"})
    print(f"beyondtrust-posture: detected={meta['detected']} "
          f"({meta['requests']} GET) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
