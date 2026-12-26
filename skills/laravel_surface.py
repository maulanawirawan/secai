"""[SAFETY: bounded-requests] laravel-surface: detects publicly exposed
Laravel/PHP framework artefacts (.env, Ignition debug, Telescope,
Horizon: the config/debug exposure class). Read-only, max 4 GETs.

Strict markers (zero-FP):
  - /.env       : 200 + an APP_NAME=/APP_KEY=/APP_ENV= line (a real config
                  file, not an SPA 404 page).
  - /_ignition/health-check : 200 + the JSON "canExecuteCommands" (Ignition
                  debug bar: a documented RCE path when enabled).
  - /telescope  : 200 + a "Telescope" token in the body.
  - /horizon    : 200 + a "Horizon" token in the body.
Signals: laravel-env-exposed (critical: APP_KEY + DB secret),
laravel-ignition-health (high), laravel-telescope-exposed (medium),
laravel-horizon-exposed (medium). Fail-closed on network failure.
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

MAX_GETS = 4
TIMEOUT_S = 10.0
PROBES = ("/.env", "/_ignition/health-check", "/telescope", "/horizon")
_RE_ENV = re.compile(r"^(APP_NAME|APP_KEY|APP_ENV|DB_PASSWORD)=", re.M)
_RE_IGNITION = re.compile(r"canExecuteCommands|ignition", re.I)
_RE_TELESCOPE = re.compile(r"\bTelescope\b")
_RE_HORIZON = re.compile(r"\bHorizon\b")


def _fetch(base: str, path: str, max_bytes: int = 16_000) -> dict:
    req = urllib.request.Request(base + path, method="GET",
                                 headers={"User-Agent": "secai-laravel-surface"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return {"path": path, "status": r.status,
                    "headers": dict(r.headers.items()),
                    "body": r.read(max_bytes).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"path": path, "status": e.code,
                "headers": dict(e.headers.items()) if e.headers else {},
                "body": (e.read(4_000) or b"").decode("utf-8", "replace")}
    except Exception as exc:
        return {"path": path, "status": None, "headers": {}, "body": "",
                "error": "%s: %s" % (type(exc).__name__, exc)[:120]}


def audit(url: str, results: list[dict]) -> tuple[list[dict], dict]:
    """Pure: probe results -> (rows, meta) contract."""
    base = url.rstrip("/")
    by = {r.get("path"): r for r in results}
    env = by.get("/.env") or {}
    ign = by.get("/_ignition/health-check") or {}
    tel = by.get("/telescope") or {}
    hor = by.get("/horizon") or {}

    env_ok = env.get("status") == 200 and bool(_RE_ENV.search(env.get("body") or ""))
    ign_ok = ign.get("status") == 200 and bool(_RE_IGNITION.search(ign.get("body") or ""))
    tel_ok = tel.get("status") == 200 and bool(_RE_TELESCOPE.search(tel.get("body") or ""))
    hor_ok = hor.get("status") == 200 and bool(_RE_HORIZON.search(hor.get("body") or ""))

    rows: list[dict] = []
    if env_ok:
        keys = _RE_ENV.findall(env.get("body") or "")
        rows.append(make_finding(
            tool="laravel-surface",
            title="Laravel .env file exposed on %s" % base,
            severity="critical",
            description="/.env is readable (marker: %s): it holds APP_KEY and "
                        "DB/mail credentials; a leaked APP_KEY = decryption of "
                        "the app's encrypted data + a documented RCE path."
                        % ", ".join(k + "=" for k in keys[:4]),
            recommendation="Block /.env on the web server; rotate APP_KEY and "
                           "DB/mail credentials; audit accounts.",
            target_url=base + "/.env", evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=1,
            extra={"category": "SURFACE", "safety_class": "bounded-requests",
                   "keys-seen": keys[:6]}))
    if ign_ok:
        rows.append(make_finding(
            tool="laravel-surface",
            title="Ignition health-check exposed on %s" % base,
            severity="high",
            description="/_ignition/health-check answers with the Ignition "
                        "marker: the debug bar is active in public (a "
                        "documented RCE path on vulnerable versions).",
            recommendation="Disable Ignition/Flare in production, "
                           "block the _ignition path, patch the package.",
            target_url=base + "/_ignition/health-check",
            evidence_kind="request-response", finding_class="posture",
            confidence=0.8, status="confirmed", verdict=1,
            extra={"category": "SURFACE", "safety_class": "bounded-requests"}))
    if tel_ok:
        rows.append(make_finding(
            tool="laravel-surface",
            title="Laravel Telescope exposed on %s" % base,
            severity="medium",
            description="The Telescope dashboard answers 200 with its marker: "
                        "the app request/exception log is readable without auth.",
            recommendation="Require auth + block it in production.",
            target_url=base + "/telescope", evidence_kind="request-response",
            finding_class="posture", confidence=0.9, status="confirmed",
            verdict=1,
            extra={"category": "SURFACE", "safety_class": "bounded-requests"}))
    if hor_ok:
        rows.append(make_finding(
            tool="laravel-surface",
            title="Laravel Horizon exposed on %s" % base,
            severity="medium",
            description="The Horizon dashboard answers 200 with its marker: "
                        "queue/job monitoring is readable without auth.",
            recommendation="Require auth + block it in production.",
            target_url=base + "/horizon", evidence_kind="request-response",
            finding_class="posture", confidence=0.9, status="confirmed",
            verdict=1,
            extra={"category": "SURFACE", "safety_class": "bounded-requests"}))

    responded = [p for p in results if p.get("status") is not None]
    if not rows and not responded:
        rows.append(make_finding(
            tool="laravel-surface",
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
            tool="laravel-surface",
            title="No exposed Laravel artefacts on %s" % base,
            severity="info",
            description="The .env/_ignition/telescope/horizon probes did not "
                        "match a marker (CLEAR/inventory).",
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=0,
            extra={"category": "CLEAR", "safety_class": "bounded-requests"}))

    meta = {"url": base, "requests": len(results), "env": env_ok,
            "ignition": ign_ok, "telescope": tel_ok, "horizon": hor_ok}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="laravel_surface.json")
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
    print("laravel-surface: env=%s ignition=%s telescope=%s horizon=%s -> %s"
          % (meta["env"], meta["ignition"], meta["telescope"],
             meta["horizon"], args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
