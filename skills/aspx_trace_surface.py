"""[SAFETY: bounded-requests] aspx-trace-surface — detects publicly
exposed ASP.NET debug artefacts (trace.axd, ELMAH error log, ASP.NET
version headers — a classic info-leak class). Read-only, max 3 GETs.

Strict markers (zero-FP):
  - /trace.axd : 200 + token "Application Trace" (a real trace page).
  - /elmah.axd : 200 + token "ELMAH" (a real error log).
  - X-AspNet-Version / X-AspNetMvc-Version headers (inventory).
Signals: aspx-trace-exposed (high — trace leaks request/session/
querystring), elmah-exposed (high — the error log holds stacktraces +
cookies), aspnet-version-header (info). Fail-closed on network errors.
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
PROBES = ("/trace.axd", "/elmah.axd", "/")
_RE_TRACE = re.compile(r"Application Trace|__ASPXTRACE", re.I)
_RE_ELMAH = re.compile(r"\bELMAH\b")
_RE_VERSION = re.compile(r"X-AspNet(?:Mvc)?-Version\s*:\s*([0-9.]+)", re.I)


def _fetch(base: str, path: str) -> dict:
    req = urllib.request.Request(base + path, method="GET",
                                 headers={"User-Agent": "secai-aspx-surface"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return {"path": path, "status": r.status,
                    "headers": dict(r.headers.items()),
                    "body": r.read(24_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"path": path, "status": e.code,
                "headers": dict(e.headers.items()) if e.headers else {},
                "body": (e.read(6_000) or b"").decode("utf-8", "replace")}
    except Exception as exc:
        return {"path": path, "status": None, "headers": {}, "body": "",
                "error": "%s: %s" % (type(exc).__name__, exc)[:120]}


def audit(url: str, results: list[dict]) -> tuple[list[dict], dict]:
    """Pure: probe results -> (rows, meta) contract."""
    base = url.rstrip("/")
    by = {r.get("path"): r for r in results}
    trace = by.get("/trace.axd") or {}
    elmah = by.get("/elmah.axd") or {}
    home = by.get("/") or {}

    trace_ok = trace.get("status") == 200 and bool(
        _RE_TRACE.search(trace.get("body") or ""))
    elmah_ok = elmah.get("status") == 200 and bool(
        _RE_ELMAH.search(elmah.get("body") or ""))
    versions = sorted({m.group(1) for m in
                       _RE_VERSION.finditer(_blob(home.get("headers") or {}))})

    rows: list[dict] = []
    if trace_ok:
        rows.append(make_finding(
            tool="aspx-trace-surface",
            title="trace.axd exposed on %s" % base,
            severity="high",
            description="The Application Trace page answers 200 — the "
                        "most recent requests (querystring, session, "
                        "headers) are publicly readable.",
            recommendation="Disable <trace> in the production web.config; "
                           "block the trace.axd path.",
            target_url=base + "/trace.axd", evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=1,
            extra={"category": "SURFACE", "safety_class": "bounded-requests"}))
    if elmah_ok:
        rows.append(make_finding(
            tool="aspx-trace-surface",
            title="ELMAH error log exposed on %s" % base,
            severity="high",
            description="The ELMAH page answers 200 — the error log "
                        "(stacktraces + cookies/sessions) is publicly "
                        "readable.",
            recommendation="Require auth for elmah.axd; rotate the "
                           "exposed sessions.",
            target_url=base + "/elmah.axd", evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=1,
            extra={"category": "SURFACE", "safety_class": "bounded-requests"}))
    if versions:
        rows.append(make_finding(
            tool="aspx-trace-surface",
            title="ASP.NET version disclosed via header on %s" % base,
            severity="info",
            description="X-AspNet-Version/X-AspNetMvc-Version: %s — "
                        "inventory (helps version mapping)."
                        % ", ".join(versions),
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=0,
            extra={"category": "SURFACE", "safety_class": "bounded-requests",
                   "versions": versions}))

    responded = [p for p in results if p.get("status") is not None]
    if not rows and not responded:
        rows.append(make_finding(
            tool="aspx-trace-surface",
            title="Network failure on %s — no CLEAR claim" % base,
            severity="info",
            description="All GETs failed at the network level "
                        "(fail-closed).",
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="unconfirmed",
            verdict=0,
            extra={"category": "MISC", "safety_class": "bounded-requests",
                   "network_error": True,
                   "error": (results[0].get("error") if results else "") or ""}))
    elif not rows:
        rows.append(make_finding(
            tool="aspx-trace-surface",
            title="No ASP.NET debug artefacts exposed on %s" % base,
            severity="info",
            description="The trace.axd/elmah.axd probes do not meet the "
                        "markers (CLEAR/inventory).",
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=0,
            extra={"category": "CLEAR", "safety_class": "bounded-requests"}))

    meta = {"url": base, "requests": len(results), "trace": trace_ok,
            "elmah": elmah_ok, "versions": versions}
    return rows, meta


def _blob(headers: dict) -> str:
    return " ".join("%s: %s" % (k, v) for k, v in (headers or {}).items())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="aspx_trace_surface.json")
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
    print("aspx-trace-surface: trace=%s elmah=%s versions=%s -> %s"
          % (meta["trace"], meta["elmah"], meta["versions"], args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
