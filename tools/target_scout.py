"""[LEGION] Target scout — cheap recon before an expensive scan.

Inspired by sapper-v2's "scout" pattern: the first 4 minutes are spent measuring
the target's difficulty, then the force decision follows the measurement — soldiers
(mass, cheap) or generals (assault, expensive). Built from scratch for
secai: the scout does NOT exploit and does NOT guess — it sends
at most 2 benign GET requests (/, /robots.txt), records raw evidence
per target, and maps it to a force tier:

  SOFT        : responds 2xx HTML quickly      -> full tier0 scan
  GUARDED     : 401/403/404/5xx or a redirect  -> tier0 with a lean budget
  UNREACHABLE : DNS failure / refused / timeout -> skip + an audit line
                (like nightrun: budget 0 = SKIP recorded, not silent)

Fail-closed: one target failing to probe does NOT stop the sweep —
tier UNREACHABLE with its error evidence, the report still comes out. The verdict
is a surface HEURISTIC (not a vulnerability claim); the final force decision
stays with the operator/nightrun config.

Usage:
  python tools/target_scout.py --targets targets.txt
  python tools/target_scout.py https://lab.local https://staging.internal
  python tools/target_scout.py --targets t.txt --json --out scout.json

Per the repo's rules: only targets you are entitled to test (your own /
written permission / local lab — natural pair: tools/lab_target.py).
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

USER_AGENT = "secai-target-scout/1.0"
CONNECT_TIMEOUT = 5.0
READ_TIMEOUT = 8.0
PROBE_PATHS = ("/", "/robots.txt")
MAX_BODY_SNIP = 300

# Surface score from the response status (purely from evidence, no guessing).
STATUS_TIER = {
    "2xx": "SOFT",
    "3xx": "GUARDED",  # redirect — the surface is behind a door
    "4xx": "GUARDED",  # 401/403 = protected surface; 404 = unclear
    "5xx": "GUARDED",  # fragile server — cheap mass probe first, do not push
}


def normalize_target(raw: str) -> str | None:
    """Normalise a target -> origin URL (scheme://host[:port]).

    Returns None when the argument cannot be parsed (reported, no crash).
    """
    value = raw.strip()
    if not value:
        return None
    if "://" not in value:
        value = "http://" + value
    parsed = urllib.parse.urlparse(value)
    if not parsed.netloc:
        return None
    origin = f"{parsed.scheme or 'http'}://{parsed.netloc}"
    return origin.rstrip("/")


def probe_target(origin: str, fetch=None) -> dict:
    """Benign probe of one origin: at most len(PROBE_PATHS) GET requests.

    Returns raw evidence: per-path status/latency/bytes/snippet + error.
    No claims — classification happens in classify_evidence().
    """
    evidence: dict = {"origin": origin, "paths": {}, "error": None}
    for path in PROBE_PATHS:
        url = origin + path
        started = time.monotonic()
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.1",
            })
            opener = fetch or _default_fetch
            body, status, headers = opener(url)
            latency_ms = round((time.monotonic() - started) * 1000, 1)
            snippet = body[:MAX_BODY_SNIP]
            if isinstance(snippet, bytes):
                snippet = snippet.decode("utf-8", errors="replace")
            evidence["paths"][path] = {
                "status": status,
                "latency_ms": latency_ms,
                "server": headers.get("Server"),
                "content_type": headers.get("Content-Type"),
                "bytes": len(body),
                "snippet": snippet,
            }
        except Exception as exc:  # noqa: BLE001 — error evidence = data
            evidence["paths"][path] = {
                "status": None,
                "latency_ms": round((time.monotonic() - started) * 1000, 1),
                "error": f"{type(exc).__name__}: {exc}"[:200],
            }
    return evidence


def _default_fetch(url: str) -> tuple[bytes, "object", "object"]:
    """GET one URL (strict timeout + never sends data).

    4xx/5xx = legitimate status evidence (urllib raises HTTPError for
    those — caught here, not treated as a probe failure).
    """
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=READ_TIMEOUT) as resp:
            return resp.read(), resp.status, dict(resp.headers)
    except urllib.error.HTTPError as exc:
        body = exc.read() if hasattr(exc, "read") else b""
        return body, exc.code, dict(exc.headers or {})


def classify_evidence(evidence: dict) -> dict:
    """Raw evidence -> force tier + reasons. Pure, no network.

    Rules (public documentation, easy to audit):
      - / fails entirely                  -> UNREACHABLE
      - / robots.txt exists but / fails   -> UNREACHABLE (the server is alive
                                            but the root does not respond —
                                            still needs manual research)
      - / 2xx                            -> SOFT
      - / 3xx/4xx/5xx                    -> GUARDED
    """
    root = evidence.get("paths", {}).get("/", {})
    status = root.get("status")
    reasons: list[str] = []
    if status is None:
        reasons.append(f"/ did not respond: {root.get('error', '?')}")
        tier = "UNREACHABLE"
    elif status is not None and 200 <= status < 300:
        tier = "SOFT"
        reasons.append(f"/ responded {status} in {root.get('latency_ms')}ms")
    else:
        bucket = f"{status // 100}xx"
        tier = STATUS_TIER.get(bucket, "GUARDED")
        reasons.append(f"/ responded {status}")
    suggestion = {
        "SOFT": "full tier0 scan (default budget)",
        "GUARDED": "lean tier0 budget + manual surface check",
        "UNREACHABLE": "skip — record an audit line, research DNS/route manually",
    }[tier]
    return {"tier": tier, "reasons": reasons, "suggestion": suggestion}


def scout(targets: list[str], fetch=None) -> dict:
    """Sweep all targets -> full report (JSON-able)."""
    results: list[dict] = []
    skipped: list[dict] = []
    for raw in targets:
        origin = normalize_target(raw)
        if not origin:
            skipped.append({"input": raw, "reason": "cannot be parsed"})
            continue
        evidence = probe_target(origin, fetch=fetch)
        verdict = classify_evidence(evidence)
        results.append({**verdict, "evidence": evidence})
    tiers = {"SOFT": 0, "GUARDED": 0, "UNREACHABLE": 0}
    for result in results:
        tiers[result["tier"]] += 1
    return {"scouted_at": _now_iso(), "results": results,
            "skipped": skipped, "tier_counts": tiers,
            "note": "tier = surface heuristic from 2 GET requests; "
                    "not a vulnerability claim"}


def _now_iso() -> str:
    import datetime
    return (datetime.datetime.now(datetime.timezone.utc)
            .strftime("%Y-%m-%dT%H:%M:%S+00:00"))


def _safe_console() -> None:
    """Never crash on a narrow console (Windows cp1252): unencodable
    characters are escaped instead of raising UnicodeEncodeError."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass


def main(argv: list[str] | None = None) -> int:
    _safe_console()
    parser = argparse.ArgumentParser(
        description="Cheap scout: force tier classification per target "
                    "(SOFT/GUARDED/UNREACHABLE) before an expensive scan.")
    parser.add_argument("targets", nargs="*",
                        help="target URL/host (your own/authorised/lab)")
    parser.add_argument("--targets-file", default=None,
                        help="file containing one target per line")
    parser.add_argument("--json", action="store_true",
                        help="full JSON output")
    parser.add_argument("--out", default=None,
                        help="write the JSON report to this file")
    args = parser.parse_args(argv)

    targets = list(args.targets)
    if args.targets_file:
        try:
            # utf-8-sig: a BOM must not become part of the first target
            lines = Path(args.targets_file).read_text(
                encoding="utf-8-sig").splitlines()
        except (OSError, ValueError) as exc:
            print(f"[target-scout] input error: --targets-file "
                  f"{args.targets_file}: {exc} (fail-closed)",
                  file=sys.stderr)
            return 2
        targets += [line for line in (l.strip() for l in lines) if line]
    if not targets:
        parser.error("give positional targets or --targets-file")

    report = scout(targets)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    for result in report["results"]:
        print(f"[{result['tier']:<11}] {result['evidence']['origin']}  "
              f"({result['reasons'][0]})")
        print(f"               -> {result['suggestion']}")
    for skip in report["skipped"]:
        print(f"[SKIP       ] {skip['input']}  ({skip['reason']})")
    print(f"tier: {report['tier_counts']['SOFT']} SOFT / "
          f"{report['tier_counts']['GUARDED']} GUARDED / "
          f"{report['tier_counts']['UNREACHABLE']} UNREACHABLE"
          + (f" (+{len(report['skipped'])} skip)" if report["skipped"] else ""))
    if args.out:
        print(f"report : {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
