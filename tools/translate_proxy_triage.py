r"""[SAFETY: read-only] translate_proxy_triage — wave-7 OFFLINE triage of
URL lists / web logs / email attachments against phishing via
translation proxies (the technique of hiding a malicious host behind a trusted
translation service domain; parser built from scratch, pure
stdlib, no network).

Supported patterns:
  - proxy host : <target-hyphenated>.translate.goog with the parameters
                 _x_tr_sl/_x_tr_tl/_x_tr_hl (the original content is served from
                 the target encoded into the hostname).
  - legacy redirect: translate.google.com/translate?...&u=<url> or
                 /translate_a/...?u=<url> — wrapper open-redirect.

Signals per artefact (all deterministic from the data):
  - translate-proxy-host   : URL with host *.translate.goog — the original
                             content is served through a trusted domain.
  - translate-target-host  : the original target encoded in the proxy
                             hostname is parsed (paired with the proxy
                             signal — extra evidence, does not stand alone).
  - translate-redirect-param: translate.google.com URL with the parameter
                             u=<url> — wrapper redirect.
Score = number of signals; >= 3 high, == 2 medium, == 1 low, 0 info. URL
plain translate.google.com (without u=) -> 0 signals (zero-FP).

Fail-closed: artefact without any translation-service URL at all ->
exit 2; missing file -> exit 2. Findings = LEAD (proxies are legitimately used by
cross-language readers — check the original target before acting).

Usage:
  python tools/translate_proxy_triage.py --file urls.txt --out result.json
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.translate-proxy-triage/1"

_RE_CTX = re.compile(
    r"translate\.goog|translate\.google\w*\.com|_x_tr_sl=|_x_tr_tl=", re.I)
_RE_PROXY_HOST = re.compile(
    r"https?://([a-z0-9\-]+(?:\.[a-z0-9\-]+)*)\.translate\.goog"
    r"(/[^\s\"'<>]*)?(?:\?([^\s\"'<>]*))?", re.I)
_RE_XTR = re.compile(r"_x_tr_sl=([^&\s]+)", re.I)
_RE_REDIRECT = re.compile(
    r"https?://translate\.google(?:\w{2})?\.com/translate[^\s\"'<>]*"
    r"[?&]u=([^&\s\"<>]+)", re.I)


def _proxy_target(host_label: str) -> str:
    """Proxy hostname label turned back: '-' marks '.'."""
    return host_label.replace("-", ".")


def triage_text(text: str) -> dict:
    """Triage a URL artefact -> result dict. Raises ValueError when there is no
    context."""
    if not _RE_CTX.search(text):
        raise ValueError("artefact contains no translation-service URL "
                         "at all")

    signals: "list[str]" = []
    evidence: dict[str, str] = {}

    proxies = _RE_PROXY_HOST.findall(text)
    if proxies:
        signals.append("translate-proxy-host")
        labels = [h[0] for h in proxies]
        evidence["proxy-hosts"] = ", ".join(
            "%s.translate.goog" % l for l in labels[:4])[:220]
        targets = sorted({_proxy_target(l) for l in labels})
        signals.append("translate-target-host")
        evidence["proxy-targets"] = ", ".join(targets[:4])[:220]
        q = _RE_XTR.findall(text)
        if q:
            evidence["x-tr-sl"] = ", ".join(sorted(set(q))[:6])

    redirects = _RE_REDIRECT.findall(text)
    if redirects:
        signals.append("translate-redirect-param")
        evidence["redirect-targets"] = ", ".join(redirects[:4])[:220]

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
        "severity_counts": counts,
        "finding_count": 1 if score > 0 else 0,
        "findings": ([{"type": "translate-proxy-phish", "severity": severity,
                       "signals": signals,
                       "evidence": evidence}] if score > 0 else []),
        "clean_count": 0 if score > 0 else 1,
        "note": "translation proxies are legitimately used by cross-language readers — "
                "verify the original target and the link distribution context "
                "before acting",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True,
                    help="URL list / access log / attachment text")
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
