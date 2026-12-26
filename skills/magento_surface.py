"""[SAFETY: bounded-requests] magento-surface — detect Adobe Commerce /
Magento from a target URL (F66d; background Black October 2026:
CVE-2026-48356 arbitrary file upload -> RCE, added to CISA KEV
2026-10-27; headline campaign 'PolyShell' — body details are not fully
verified, so this skill does inventory + version facts ONLY, with NO
vulnerability claim).

Bounded, AT MOST 3 GETs: /magento_version (the official public
endpoint), /customer/account/login/, /downloader/. Strict signature:
the regex Magento/X.Y.Z for the version; a word-boundary 'magento'
token on the login/downloader pages. An explicit version is a fact for
cve-matcher + the watchlist (magento token) — a product-level lead,
manual verification required.

Zero-FP: a generic page without a 'magento' token does not count. No
marker = CLEAR. All probes failing on the network = NO CLEAR claim.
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
PROBES = ("/magento_version", "/customer/account/login/", "/downloader/")
_RE_VER = re.compile(r"Magento/(\d+\.\d+(?:\.\d+)?)", re.I)
_RE_TOKEN = re.compile(r"\bmagento\b", re.I)
_CVE_NOTE = ("Black October 2026: CVE-2026-48356 (arbitrary file "
             "upload -> RCE) added to CISA KEV 2026-10-27 — the KEV entry "
             "carries no version range; product-level lead, manual "
             "verification of the exposed version required.")


def _get(base: str, path: str):
    try:
        req = urllib.request.Request(
            base + path, method="GET",
            headers={"User-Agent": "secai-magento-surface"})
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return (r.status, r.read(64_000).decode("utf-8", "replace"),
                    dict(r.headers.items()))
    except urllib.error.HTTPError as e:
        return (e.code,
                (e.read(16_000) or b"").decode("utf-8", "replace"),
                dict(e.headers.items()) if e.headers else {})
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"[:120], {}


def _hget(headers: dict, name: str) -> str:
    lname = name.lower()
    for k, v in headers.items():
        if str(k).lower() == lname:
            return str(v)
    return ""


def audit(url: str) -> tuple[list[dict], dict]:
    """Mostly pure: at most 3 GETs -> the (rows, meta) contract."""
    base = url.rstrip("/")
    if base and not base.startswith(("http://", "https://")):
        base = "https://" + base

    rows: list[dict] = []
    probes: list[dict] = []
    versions: list[str] = []
    for path in PROBES:
        if len(probes) >= MAX_GETS:
            break
        st, body, hdrs = _get(base, path)
        blob = body + " " + " ".join(f"{k}: {v}" for k, v in hdrs.items())
        ver = None
        m = _RE_VER.search(blob)
        if m:
            ver = m.group(1)
            versions.append(ver)
        marker = bool(_RE_TOKEN.search(blob))
        if path == "/magento_version" and ver:
            marker = True
        probes.append({"path": path, "status": st, "marker": marker,
                       "version": ver, "body_preview": body[:120]})

    detected = [p for p in probes if p.get("marker")]
    responded = [p for p in probes if p.get("status") is not None]

    if detected:
        paths = ", ".join(p["path"] for p in detected)
        ver_s = (f" explicit version: {', '.join(sorted(set(versions)))}"
                 if versions else
                 " version NOT explicit (verify manually)")
        rows.append(make_finding(
            tool="magento-surface",
            title=f"Adobe Commerce/Magento detected on {base} "
                  f"({paths})",
            severity="medium",
            description=f"Explicit Magento token/page on {paths}."
                        f"{ver_s}. {_CVE_NOTE}",
            recommendation="Verify the version against the Adobe Commerce "
                           "patches (Oct 2026 CPU); make sure "
                           "/magento_version and /downloader are not "
                           "publicly exposed.",
            cwe=None, target_url=base,
            request=f"GET {'/'.join(p['path'] for p in detected)}",
            response="marker magento" + (f" {versions[0]}"
                                         if versions else ""),
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "SURFACE", "safety_class":
                   "bounded-requests",
                   "probe_paths": [p["path"] for p in detected],
                   "versions": sorted(set(versions)),
                   "tech": ("magento " + versions[0]) if versions
                   else "magento"}))
        if versions:
            rows.append(make_finding(
                tool="magento-surface",
                title=f"Magento version exposed via /magento_version "
                      f"on {base} ({versions[0]})",
                severity="low",
                description=f"Magento/{versions[0]} visible on a public "
                            "endpoint — it makes advisory matching easy "
                            "(lead, not a vulnerability claim).",
                recommendation="Restrict access to /magento_version where "
                               "possible; keep patching.",
                cwe="CWE-200", target_url=base + "/magento_version",
                request="GET /magento_version -> 200",
                response=f"Magento/{versions[0]}"[:150],
                evidence_kind="request-response",
                finding_class="posture", confidence=1.0,
                status="confirmed", verdict=1,
                extra={"category": "SURFACE", "safety_class":
                       "bounded-requests", "version": versions[0]}))
    elif not responded:
        rows.append(make_finding(
            tool="magento-surface",
            title=f"Network failure on {base} — no CLEAR claim",
            severity="info",
            description=f"All {MAX_GETS} GETs to {', '.join(PROBES)} "
                        "failed on the network; a connection failure is "
                        "NOT evidence of no instance (fail-closed).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=0,
            extra={"category": "MISC", "safety_class":
                   "bounded-requests", "network_error": True}))
    else:
        rows.append(make_finding(
            tool="magento-surface",
            title=f"No searched-for marker on {base} "
                  f"({len(probes)} GETs)",
            severity="info",
            description="No word-boundary 'magento' token / "
                        "Magento/X.Y.Z across the 3 probes — "
                        "CLEAR/inventory, strict signature.",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class":
                   "bounded-requests"}))

    meta = {"url": base, "requests": len(probes),
            "detected": bool(detected),
            "versions": sorted(set(versions))}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="magento_surface.json")
    args = ap.parse_args()
    rows, meta = audit(args.url)
    write_findings(args.out, rows, {**meta,
                                    "safety_class": "bounded-requests"})
    print(f"magento-surface: detected={meta['detected']} "
          f"versions={meta['versions']} ({meta['requests']} GET) -> "
          f"{args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
