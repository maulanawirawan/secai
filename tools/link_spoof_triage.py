r"""[SAFETY: read-only] link_spoof_triage — wave-6 OFFLINE detection of
HTML/JS phishing artefacts using link spoofing: an anchor click handler
calls `event.preventDefault()` and then sends navigation to a URL
DIFFERENT from the displayed href (technique reference "Link spoofing with
PreventDefault JavaScript method" from a reference library; code built
from scratch, pure stdlib, no network).

Mechanism: static-conjunctive — the core signal ONLY when preventDefault
and a navigation mutation to an ABSOLUTE URL (a `http(s)://` string literal)
appear together in the artefact; relative navigation (SPA router/modules) is NOT
considered, so legitimate SPA patterns are not touched (zero-FP).

Signals per file (all deterministic from the data):
  - preventdefault-redirect : preventDefault() + navigation mutation to an absolute
    URL (location[.href|]= / location.assign/replace / window.open)
    — the core combination of the spoof technique.
  - href-target-mismatch    : the destination absolute URL domain is NOT among
    the anchor hrefs in the same artefact (only assessed when
    preventdefault-redirect is present — prevents router/SPA FPs).
  - inline-onclick-nav      : onclick attribute on <a> containing a direct
    location/window.open mutation (without an honest href).
  - status-bar-spoof        : `window.status=` / `self.status=` set to an
    absolute URL (old-style status bar spoof).
Score = number of signals; >= 3 high, == 2 medium, == 1 low, 0 info.
Pages with preventDefault for modals/forms WITHOUT absolute navigation ->
0 signals (clean, zero-FP).

Fail-closed: file without any context (no preventDefault,
location mutation, onclick, or anchors) -> exit 2; missing file ->
exit 2. Findings = LEAD (legitimate absolute redirects exist in SSO/analytics —
confirm the destination domain before acting).

Usage:
  python tools/link_spoof_triage.py --file page.html --out result.json
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.link-spoof-triage/1"

_RE_ANCHOR = re.compile(r"<a\b[^>]*\bhref\s*=\s*[\"']([^\"']*)[\"']", re.I)
_RE_PD = re.compile(r"\.\s*preventDefault\s*\(", re.I)
_RE_NAV_ABS = re.compile(
    r"(?:window\s*\.\s*)?location(?:\s*\.\s*(?:href|assign|replace)\s*|\s*"
    r"=\s*)[=(]?\s*[\"'](https?://[^\"']+)[\"']"
    r"|\bwindow\s*\.\s*open\s*\(\s*[\"'](https?://[^\"']+)[\"']", re.I)
_RE_ONCLICK_NAV = re.compile(
    r"<a\b[^>]*\bonclick\s*=\s*[\"'][^\"']*(?:location|window\.open)"
    r"[^\"']*[\"']", re.I)
_RE_STATUS = re.compile(
    r"(?:window|self)\s*\.\s*status\s*=\s*[\"'][^\"']*https?://", re.I)
_RE_CTX = re.compile(
    r"preventDefault|location\s*\.\s*(href|assign|replace)|window\s*\.\s*"
    r"open|onclick\s*=|addEventListener\s*\(\s*[\"']click|"
    r"(?:window|self)\s*\.\s*status\s*=", re.I)


def _url_domain(url: str) -> str:
    m = re.match(r"https?://([^/:?#]+)", url, re.I)
    return m.group(1).lower() if m else ""


def triage_text(text: str) -> dict:
    """Triage HTML/JS -> result dict. Raises ValueError when there is no
    context (not a navigation/handler artefact)."""
    if not _RE_CTX.search(text) or not _RE_ANCHOR.search(text):
        raise ValueError("artefact contains no handler/"
                         "navigation + anchor context — not a target for this triage")

    signals: "list[str]" = []
    evidence: dict[str, str] = {}

    hrefs = [h for h in _RE_ANCHOR.findall(text) if h.strip()]
    href_domains = {d for d in (_url_domain(h) for h in hrefs) if d}

    nav_abs = _RE_NAV_ABS.findall(text)
    nav_urls: "list[str]" = []
    for tup in nav_abs:
        nav_urls.append(tup[0] if tup[0] else tup[1])

    has_pd = bool(_RE_PD.search(text))

    if has_pd and nav_urls:
        signals.append("preventdefault-redirect")
        evidence["redirect"] = nav_urls[0][:140]
        nav_domains = {d for d in (_url_domain(u) for u in nav_urls) if d}
        baited = href_domains - nav_domains
        if href_domains and baited:
            signals.append("href-target-mismatch")
            evidence["bait-href"] = ", ".join(sorted(baited)[:4])[:160]
            evidence["nav-domain"] = ", ".join(sorted(nav_domains)[:4])

    if _RE_ONCLICK_NAV.search(text):
        signals.append("inline-onclick-nav")
        evidence["onclick"] = _RE_ONCLICK_NAV.search(text).group(0)[:140]

    if _RE_STATUS.search(text):
        signals.append("status-bar-spoof")

    seen: set[str] = set()
    signals = [s for s in signals if not (s in seen or seen.add(s))]

    score = len(signals)
    severity = ("high" if score >= 3 else
                "medium" if score == 2 else
                "low" if score == 1 else "info")
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    counts[severity] = 1
    return {
        "schema": SCHEMA,
        "score": score,
        "severity": severity,
        "signals": signals,
        "evidence": evidence,
        "anchor_count": len(hrefs),
        "severity_counts": counts,
        "finding_count": 1 if score > 0 else 0,
        "findings": ([{"type": "link-spoof", "severity": severity,
                       "signals": signals,
                       "evidence": evidence}] if score > 0 else []),
        "clean_count": 0 if score > 0 else 1,
        "note": "legitimate absolute redirects exist in SSO/analytics/campaigns — "
                "verify the destination domain's reputation before "
                "acting; static single artefact, not a runtime analysis",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True,
                    help="HTML/JS artefact (phishing attachment, landing page)")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    path = Path(args.file)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        result = triage_text(text)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    line = json.dumps(result, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(line, encoding="utf-8")
    else:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
