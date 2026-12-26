"""[SAFETY: bounded-requests] cached-sensitive-files: detects sensitive
responses cached into public static files (CWE-538/312).

A real pattern: a WordPress cache plugin (e.g. WP Fastest Cache) writes the
rendered output of an internal page into a public static directory. A
documented case (CVE-2026-111464, 1.5.3): the multisite `wp-activate.php`
response, which shows the plaintext username + password from the activation,
gets cached to `/wp-content/cache/all/wp-activate.php/index.html` and can be
read by anyone without logging in. Patch 1.5.4 added a `pagenow` guard + an
exclude list, so the file is never written.

Two GETs to PUBLICLY DOCUMENTED static paths (no brute force,
no directory scan):
  1. /wp-content/cache/all/wp-activate.php/index.html  (WPFC pattern)
  2. /wp-content/cache/supercache/{host}/wp-activate.php/index.html
     (the WP Super Cache variant with a per-host path)

Fail-closed / zero-FP:
  - 404                -> no finding (the file was never written).
  - no answer          -> a row that says so; not a finding, not clean.
  - 200 WITHOUT marker -> not an activation result page; NO finding.
  - 200 + marker
    `signup-welcome` (the WordPress core multisite activation success block,
    only shown AFTER a successful activation) -> a confirmed L3 finding
    with an evidence snippet.

This marker is absent from the activation form page, so the response cannot
be confused with a normal input page.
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
from evidence import not_assessed  # noqa: E402
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

UA = user_agent()

# The WordPress core multisite activation success block. Only rendered on a
# SUCCESSFUL activation page (not the input form): a low-FP marker.
SUCCESS_MARKER = "signup-welcome"
# Plaintext credentials are rendered inside that success block.
CRED_HINT = re.compile(
    r"(username|password)[^<>]{0,40}(?:<[^>]+>\s*)*[A-Za-z0-9!@#$%^&*_.-]{4,}",
    re.IGNORECASE,
)

MAX_LIVE = 2  # hard limit: two GETs to documented static paths


def fetch_once(url: str, timeout: float = 30.0) -> dict:
    """ONE GET per cache path. No retries (that would break the limit)."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(256_000).decode("utf-8", errors="replace")
            return {"status": r.status, "body": body}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "body": ""}
    except Exception as exc:
        return {"status": None, "body": f"__fetch_error__ {type(exc).__name__}: {exc}"}


def cache_paths(base_url: str) -> list[str]:
    """Two documented static cache paths (fixed, no brute force)."""
    base = base_url.rstrip("/")
    host = urllib.parse.urlparse(base_url).netloc
    return [
        base + "/wp-content/cache/all/wp-activate.php/index.html",
        base + "/wp-content/cache/supercache/" + host + "/wp-activate.php/index.html",
    ]


def audit(url: str, result: dict) -> tuple[list[dict], dict]:
    """Classify one cache response. Fail-closed: only 200 + marker.

    Skill contract: return (rows, meta); meta carries the cache status that
    was checked, so a reviewer can tell 'clear' apart from 'not checked'.
    """
    body = result.get("body", "")
    status = result.get("status")
    meta = {"url": url, "status": status, "cached_page_seen": False}
    if status != 200:
        return [], meta
    if SUCCESS_MARKER not in body:
        return [], meta
    meta["cached_page_seen"] = True
    snippet = ""
    idx = body.find(SUCCESS_MARKER)
    if idx >= 0:
        snippet = body[max(0, idx - 120): idx + 400]
    cred_visible = bool(CRED_HINT.search(snippet))
    severity = "high" if cred_visible else "medium"
    conf = 0.9 if cred_visible else 0.75
    desc = (
        "A public cache file holds a WordPress multisite activation result page "
        "(marker 'signup-welcome'): the plaintext username and password from the "
        "activation are stored with it and readable without logging in. The same pattern "
        "is documented for WP Fastest Cache <= 1.5.3 (CVE-2026-111464)."
    )
    if not cred_visible:
        desc += " The credential pattern is not verified in this snippet."
    f = make_finding(
        tool="cached-sensitive-files",
        title="Cached wp-activate success page is publicly readable",
        severity=severity,
        description=desc,
        recommendation=(
            "Update the cache plugin to a version that excludes wp-activate.php, "
            "delete the old cache directory, and rotate the credentials of accounts "
            "activated during the exposure period."
        ),
        cwe="CWE-538",
        target_url=url,
        request="GET " + url,
        response=snippet[:400],
        evidence_kind="in-band-marker",
        finding_class="exposure",
        confidence=conf,
        status="confirmed",
        verdict=3,
    )
    return [f], meta


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Detect static cache files that leak the WordPress "
                    "multisite activation page (read-only, 2 GETs)."
    )
    ap.add_argument("--url", required=True, help="target base URL (e.g. https://site.id/)")
    ap.add_argument("--out", required=True, help="findings.json output path")
    args = ap.parse_args()

    probes = cache_paths(args.url)[:MAX_LIVE]
    findings: list[dict] = []
    audits_meta: list[dict] = []
    for probe_url in probes:
        res = fetch_once(probe_url)
        rows, a_meta = audit(probe_url, res)
        findings.extend(rows)
        audits_meta.append(a_meta)

    silent = [a["url"] for a in audits_meta if a["status"] is None]
    if silent and not findings:
        findings.append(not_assessed(
            "cached-sensitive-files", f"Fetch failed on {args.url}", args.url,
            f"{len(silent)} of {len(probes)} cache paths did not answer, so "
            f"they were not checked: {', '.join(silent)}", "bounded-requests"))

    meta = {
        "tool": "cached-sensitive-files",
        "target": args.url,
        "requests": len(probes),
        "safety": "bounded-requests",
        "probes": probes,
        "audit": audits_meta,
    }
    write_findings(args.out, findings, meta)
    print(
        f"cached-sensitive-files: {len(findings)} findings "
        f"({len(probes)} request) -> {args.out}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
