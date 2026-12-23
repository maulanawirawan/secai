"""[SAFETY: max-2-request] Plex Media Server banner audit.

Skill v2 (SecAI product). Completes the F66 queue: the Plex2Shell
watchlist seed already exists in `assets/intel/watchlist-seeds.json`, but
its banner detection did not — this skill fills that gap.

Hard limit: AT MOST TWO GETs:
  1. GET root '/' — Plex Media Server marks every HTTP response of its
     own with the distinctive header `X-Plex-Protocol` (not used by any
     other product) and `X-Plex-Version`;
  2. only if (1) carries no Plex marker, GET /web/ (the built-in web
     interface — often served behind a reverse proxy that filters
     headers). No parameter probing.

Product marker (strict, anti-FP): header `x-plex-protocol` OR the phrase
"plex media server" (word-boundary, case-insensitive). A bare "plex" /
"multiplex" is NOT considered enough.

Version marker: header `X-Plex-Version` (format 1.41.2.9054-...) or a
similar format in the body. A version that is NOT exposed => CVE mapping
is NOT claimed (fail-closed, zero-FP).

Usage:
  python skills/banner_plex.py --url http://media.example.lan:32400/ \
      --out findings/tier0-example/banner_plex.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

UA = user_agent()

WEB_PATH = "/web/"
PRODUCT_HEADER = "x-plex-protocol"
VERSION_HEADER = "x-plex-version"
PRODUCT_PHRASE = re.compile(r"\bplex media server\b", re.I)
VERSION_BODY = re.compile(r"\b1\.\d{1,2}\.\d{1,4}\.\d{1,5}(?:-[0-9a-f]{8,12})?\b")
MAX_REQUESTS = 2


def fetch_once(url: str, timeout: float = 30.0) -> dict:
    """ONE GET, no retry (a retry = an extra request, breaking the limit)."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(256_000).decode("utf-8", errors="replace")
            headers = {k.lower(): v for k, v in r.headers.items()}
            return {"url": url, "status": r.status, "headers": headers,
                    "body": body}
    except Exception as exc:
        return {"url": url, "status": None, "headers": {},
                "body": f"__fetch_error__ {type(exc).__name__}: {exc}"}


def _hdrs(result: dict) -> dict:
    """Headers normalised to lowercase (fetch_once already does this;
    manual input is accepted too — defensive)."""
    return {k.lower(): v for k, v in result.get("headers", {}).items()}


def _product_hit(result: dict) -> bool:
    """True if this response carries a sufficient Plex marker (strict)."""
    if result.get("status") is None or not (200 <= result["status"] < 400):
        return False
    if PRODUCT_HEADER in _hdrs(result):
        return True
    blob = result.get("body", "") + " " + " ".join(
        f"{k}={v}" for k, v in _hdrs(result).items())
    return bool(PRODUCT_PHRASE.search(blob))


def _version_marker(result: dict) -> str | None:
    """Explicit version from the header (primary) or body (fallback)."""
    v = _hdrs(result).get(VERSION_HEADER)
    if v:
        return v[:80]
    m = VERSION_BODY.search(result.get("body", ""))
    return m.group(0) if m else None


def probe(base_url: str, timeout: float = 30.0) -> tuple[list[dict], int]:
    """Run 1-2 GETs within the limit. Returns (results, requests_used)."""
    base = base_url.rstrip("/")
    r1 = fetch_once(base + "/", timeout=timeout)
    results = [r1]
    if not _product_hit(r1):
        results.append(fetch_once(base + WEB_PATH, timeout=timeout))
    return results, len(results)


def audit(url: str, results: list[dict]) -> tuple[list[dict], dict]:
    """Audit purely from fetch results (used by the CLI and by tests —
    ZERO network on the audit side). results = [root, web?] from probe()."""
    rows: list[dict] = []
    viewed = [r for r in results if r]
    best = next((r for r in viewed if _product_hit(r)), viewed[-1])

    def finding(title, sev, desc, rec="", category="MISC", verdict=0,
                response=""):
        rows.append(make_finding(
            tool="banner-plex", title=title, severity=sev,
            description=desc, recommendation=rec, target_url=url,
            response=response[:300], evidence_kind="request-response",
            finding_class="posture", confidence=1.0,
            status="confirmed", verdict=verdict,
            extra={"category": category, "safety_class": "2-request"}))

    if best.get("status") is None:
        rows.append(make_finding(
            tool="banner-plex",
            title=f"Fetch failed on {url}",
            severity="info", description=best.get("body", "")[:300],
            target_url=url, evidence_kind="request-response",
            finding_class="posture", status="unconfirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "2-request"}))
        return rows, {"url": url, "error": True, "requests": len(viewed)}

    hit = _product_hit(best)
    marker = _version_marker(best) if hit else None

    if hit:
        via = ("header X-Plex-Protocol"
               if PRODUCT_HEADER in _hdrs(best)
               else "the phrase 'Plex Media Server' in the body")
        finding(f"Plex Media Server banner observed on {url}",
                "info",
                f"Plex media server exposed publicly (detected via "
                f"{via}; page: {best['url']}). The data is visible to "
                "anyone who opens this address.",
                category="SURFACE", verdict=0,
                response=f"GET {best['url']} -> {best['status']}")
        if marker:
            finding(f"Plex version exposed on {url}: {marker}",
                    "low",
                    "X-Plex-Version / version marker exposed on a public "
                    "page — an input fact for cve-matcher (Plex2Shell "
                    "watchlist). An explicit version = the next layer may "
                    "do CVE mapping.",
                    rec="Hide X-Plex-Version from unauthenticated "
                        "responses (if the server does not need to be "
                        "discovered by LAN clients).",
                    category="SURFACE", verdict=1,
                    response=f"version={marker}")
        else:
            finding(f"Version not exposed on {url} (CVE mapping NOT claimed)",
                    "info",
                    "Plex product detected but the version is not "
                    "exposed; no CVE mapping is done (fail-closed — no "
                    "version, no claim).",
                    category="SURFACE", verdict=0,
                    response=f"GET {best['url']} -> {best['status']}")
    else:
        finding(f"No Plex banner on {url}",
                "info",
                "No Plex marker on root or on /web/ "
                "(max 2 GETs). Nothing is claimed.",
                category="MISC", verdict=0,
                response=f"GET {results[0]['url']} -> "
                         f"{results[0]['status']}")

    return rows, {
        "url": url,
        "status": best.get("status"),
        "products": ["Plex Media Server"] if hit else [],
        "version_marker": marker,
        "requests": len(viewed),
        "probed": [r.get("url") for r in viewed],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True,
                    help="base Plex URL (AT MOST 2 automatic GETs)")
    ap.add_argument("--out", default="banner_plex.json")
    args = ap.parse_args()

    results, used = probe(args.url)
    rows, meta = audit(args.url, results)
    meta["requests"] = used
    write_findings(args.out, rows, {**meta, "safety_class": "2-request"})
    print(f"banner-plex: {len(rows)} findings "
          f"({used}/{MAX_REQUESTS} request) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
