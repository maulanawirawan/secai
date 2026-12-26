"""[SAFETY: bounded-requests] wp-plugin-surface: WordPress plugin surface
(F66c; Black October 2026 background: Bricksforge CVE-2026-85097
CVSS 10.0 upload + PHP execution, exploited 2026-10-07; wp-posture F60
only covers core, not plugins).

Bounded to MAX 6 GETs: / (WP marker) + the readme.txt of 5 candidate plugins
(bricksforge, elementor, woocommerce, contact-form-7, wordpress-seo).
A public readme.txt is a legitimate version source (WordPress.org convention);
the version is extracted from 'Stable tag:' or 'Version:'.

Zero-FP: a plugin counts as detected ONLY when readme.txt is 200 AND matches
the readme shape (a '===' header / 'Stable tag:' / 'Requires at least:');
404/403/redirects do not count. The version = a cve-matcher fact + a watchlist
token (e.g. bricksforge CVE-2026-85097). No marker = CLEAR; a network failure
on the main probe = no CLEAR claim.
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
from findings import make_finding, write_findings  # noqa: E402

MAX_GETS = 6
TIMEOUT_S = 10.0
PLUGINS = ("bricksforge", "elementor", "woocommerce",
           "contact-form-7", "wordpress-seo")
_RE_WP = re.compile(r"wp-content|wp-includes|wp-json", re.I)
_RE_STABLE = re.compile(r"(?im)^\s*Stable tag:\s*([0-9][0-9A-Za-z.\-]*)")
_RE_VERSION = re.compile(r"(?im)^\s*Version:\s*([0-9][0-9A-Za-z.\-]*)")


def _get(base: str, path: str):
    try:
        req = urllib.request.Request(
            base + path, method="GET",
            headers={"User-Agent": "secai-wp-plugin-surface"})
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return (r.status, r.read(64_000).decode("utf-8", "replace"),
                    dict(r.headers.items()))
    except urllib.error.HTTPError as e:
        return (e.code,
                (e.read(16_000) or b"").decode("utf-8", "replace"),
                dict(e.headers.items()) if e.headers else {})
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"[:120], {}


def _readme_shape(body: str) -> bool:
    return (body.lstrip().startswith("===")
            or "Stable tag:" in body
            or "Requires at least:" in body)


def audit(url: str) -> tuple[list[dict], dict]:
    """Pure(ish): max 6 GETs -> (rows, meta) contract."""
    base = url.rstrip("/")
    if base and not base.startswith(("http://", "https://")):
        base = "https://" + base

    rows: list[dict] = []
    st, body, _ = _get(base, "/")
    n_get = 1
    responded = 1 if st is not None else 0
    is_wp = st == 200 and bool(_RE_WP.search(body))

    if not is_wp:
        if responded == 0:
            rows.append(make_finding(
                tool="wp-plugin-surface",
                title=f"Network failure on {base}: no CLEAR claim",
                severity="info",
                description="The homepage GET failed at the network level; a connection "
                            "failure is NOT evidence that there is no marker "
                            "(fail-closed).",
                target_url=base,
                evidence_kind="request-response",
                finding_class="posture", confidence=1.0,
                status="unconfirmed", verdict=0,
                extra={"category": "MISC", "safety_class":
                       "bounded-requests", "network_error": True}))
        else:
            rows.append(make_finding(
                tool="wp-plugin-surface",
                title=f"No target CMS marker on {base} (1 GET)",
                severity="info",
                description="The homepage has no wp-content/"
                            "wp-includes/wp-json marker: the CMS plugin skill "
                            "stops (CLEAR/scope).",
                target_url=base,
                evidence_kind="request-response",
                finding_class="posture", confidence=1.0,
                status="confirmed", verdict=0,
                extra={"category": "CLEAR", "safety_class":
                       "bounded-requests"}))
        return rows, {"url": base, "requests": n_get, "is_wp": False,
                      "plugins": {}, "plugin_count": 0}

    found: dict[str, str | None] = {}
    for slug in PLUGINS:
        if n_get >= MAX_GETS:
            break
        st_p, body_p, _ = _get(
            base, f"/wp-content/plugins/{slug}/readme.txt")
        n_get += 1
        if st_p == 200 and _readme_shape(body_p):
            m = _RE_STABLE.search(body_p) or _RE_VERSION.search(body_p)
            found[slug] = m.group(1) if m else None

    for slug, ver in found.items():
        rows.append(make_finding(
            tool="wp-plugin-surface",
            title=f"Plugin {slug} detected on {base} "
                  f"(version {ver or 'not explicit'})",
            severity="info",
            description=f"The public readme.txt of plugin {slug} is readable"
                        + (f" (Stable tag/Version: {ver})" if ver else "")
                        + ": a version fact for cve-matcher/watchlist.",
            target_url=base + f"/wp-content/plugins/{slug}/readme.txt",
            request=f"GET /wp-content/plugins/{slug}/readme.txt -> 200",
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "SURFACE", "safety_class":
                   "bounded-requests", "plugin": slug,
                   "plugin_version": ver,
                   "tech": (f"{slug} {ver}" if ver else f"{slug} plugin")}))

    if found:
        versions_s = ", ".join(
            f"{slug} {ver or '?'}" for slug, ver in found.items())
        rows.append(make_finding(
            tool="wp-plugin-surface",
            title=f"Public plugin versions exposed on {base} "
                  f"({len(found)} plugin)",
            severity="low",
            description=f"Public readme.txt files leak plugin versions: "
                        f"{versions_s}. Public versions make "
                        "advisory matching easy (e.g. Bricksforge "
                        "CVE-2026-85097, ≤3.1.8.9 fixed 3.1.8.10 — "
                        "a watchlist lead, not a claim).",
            recommendation="Update plugins to a patched release, remove unused "
                           "plugins, consider hiding "
                           "readme/versions (defense-in-depth).",
            cwe="CWE-200", target_url=base + "/wp-content/plugins/",
            request="GET candidate plugin readme.txt -> 200",
            response=versions_s[:200],
            evidence_kind="request-response", finding_class="weakness",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "SURFACE", "safety_class":
                   "bounded-requests", "plugins": found}))
    else:
        rows.append(make_finding(
            tool="wp-plugin-surface",
            title=f"None of the searched plugins on {base} "
                  f"({n_get} GET)",
            severity="info",
            description="The readme.txt of the 5 candidate plugins is not readable "
                        "in a valid readme shape: CLEAR/"
                        "inventory (other plugins outside the candidate list "
                        "may still exist).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class":
                   "bounded-requests"}))

    meta = {"url": base, "requests": n_get, "is_wp": True,
            "plugins": found, "plugin_count": len(found)}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="wp_plugin_surface.json")
    args = ap.parse_args()
    rows, meta = audit(args.url)
    write_findings(args.out, rows, {**meta,
                                    "safety_class": "bounded-requests"})
    print(f"wp-plugin-surface: wp={meta['is_wp']} "
          f"plugins={len(meta['plugins'])} ({meta['requests']} GET) "
          f"-> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
