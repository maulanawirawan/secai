"""[SAFETY: bounded-requests] console-exposure-checker — framework
consoles/panels open without auth (posture/200), 5 candidate paths
matched on body SIGNATURE (zero-FP: a generic login page does not
count):
  /actuator          -> JSON "_links" (Spring Boot Actuator)
  /actuator/env      -> "propertySources" (env exposed — more serious)
  /laravel/telescope -> "Telescope" page (Laravel debug console)
  /_profiler         -> "Symfony Profiler" / "symfony-profiler"
  /solr/admin        -> "Solr Admin"
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

UA = user_agent()
CANDIDATES = [
    ("/actuator", "spring-actuator", lambda b: "_links" in b),
    ("/actuator/env", "spring-actuator-env",
     lambda b: "propertySources" in b),
    ("/laravel/telescope", "laravel-telescope",
     lambda b: "telescope" in b.lower()),
    ("/_profiler", "symfony-profiler",
     lambda b: "symfony" in b.lower()),
    ("/solr/admin", "solr-admin", lambda b: "solr admin" in b.lower()),
]


def probe(base_url: str, timeout: float = 15.0) -> dict:
    out = {}
    for path, _n, _sig in CANDIDATES:
        req = urllib.request.Request(base_url.rstrip("/") + path,
                                     headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                out[path] = {"status": r.status,
                             "body": r.read(32_000).decode("utf-8",
                                                           "replace")}
        except urllib.error.HTTPError as e:
            try:
                body = (e.read(16_000) or b"").decode("utf-8", "replace")
            except Exception:
                body = ""
            out[path] = {"status": e.code, "body": body}
        except Exception as exc:
            out[path] = {"status": None, "error": f"{type(exc).__name__}",
                         "body": ""}
    return out


def audit(base_url: str, results: dict) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    open_consoles = []
    for path, name, sig in CANDIDATES:
        res = results.get(path, {})
        if res.get("status") == 200 and sig(res.get("body", "")):
            open_consoles.append(path)
            rows.append(make_finding(
                tool="console-exposure-checker",
                title=f"Framework console exposed on {base_url}{path} "
                      f"({name})",
                severity="high",
                description=f"Console '{name}' open without "
                            f"authentication at {path} (body matches the "
                            "signature — not a generic login page). A "
                            "debug/actuator console leaks configuration "
                            "and env vars and can become an escalation "
                            "entry point.",
                recommendation="Turn it off in production; if it is "
                               "required, lock it behind auth + a network "
                               "allowlist.",
                cwe=None,
                target_url=base_url.rstrip("/") + path,
                response=str(res.get("body", ""))[:300],
                evidence_kind="request-response",
                finding_class="weakness", confidence=1.0,
                status="confirmed", verdict=2,
                extra={"category": "EXPOSURE",
                       "safety_class": "bounded-requests",
                       "console": name, "path": path}))
    silent = [p for p, r in results.items() if r.get("status") is None]
    unknown = bool(silent) and not open_consoles
    rows.append(make_finding(
        tool="console-exposure-checker",
        title=f"Console exposure posture on {base_url}", severity="info",
        description=(f"{len(open_consoles)} open console(s): "
                     f"{open_consoles}" if open_consoles else
                     f"{len(silent)} of {len(results)} candidate paths did "
                     f"not answer, so they were not checked: {silent}"
                     if silent else
                     "No framework console open on the 5 candidate paths "
                     "(CLEAR/inventory)."),
        target_url=base_url,
        response=json.dumps({p: r.get("status")
                             for p, r in results.items()})[:300],
        evidence_kind="request-response", finding_class="posture",
        confidence=1.0, status="unconfirmed" if unknown else "confirmed",
        verdict=1 if open_consoles else 0,
        extra={"category": "EXPOSURE" if open_consoles else
               "MISC" if unknown else "CLEAR",
               "safety_class": "bounded-requests",
               "open": open_consoles, "checked": len(results) - len(silent),
               "not_answered": silent}))
    return rows, {"url": base_url, "requests": len(results),
                  "open": open_consoles}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="console_exposure_findings.json")
    args = ap.parse_args()
    results = probe(args.url)
    rows, meta = audit(args.url, results)
    write_findings(args.out, rows, {**meta,
                                    "safety_class": "bounded-requests"})
    print(f"console-exposure-checker: {len(rows)} findings "
          f"({len(meta.get('open', []))} open) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
