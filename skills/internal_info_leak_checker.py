"""[SAFETY: 1-request] internal-info-leak-checker: traces of internal
infrastructure in API responses (CWE-200), ported from legacy deep_probe
(private-ip-leak / internal-hostname-leak).

ONE GET. ZERO-FP discipline:
  - ONLY NON-HTML responses (application/json, text/plain): public HTML
    pages often show sample IPs in documentation = an FP nest, skipped;
  - ONLY complete RFC1918 private IPv4 (10/8, 172.16/12, 192.168/16)
    with valid octets: loopback 127.0.0.1 and documentation ranges do not
    trigger because of the non-HTML + full-form context;
  - IPs are truncated (two octets) in the evidence to keep output low-profile.

Fail-closed: no match = CLEAR L0 (inventory).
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
from ua import user_agent  # noqa: E402

UA = user_agent()

OCT = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
PRIVATE_IP = re.compile(
    rf"\b(10\.{OCT}\.{OCT}\.{OCT}"
    rf"|192\.168\.{OCT}\.{OCT}"
    rf"|172\.(?:1[6-9]|2\d|3[01])\.{OCT}\.{OCT})\b")
HTML_TYPES = ("text/html", "application/xhtml")


def probe(url: str, timeout: float = 20.0) -> dict:
    """ONE GET; returns {status, content_type, body}."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"status": r.status,
                    "content_type": (r.headers.get("Content-Type") or ""),
                    "body": r.read(64_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"status": e.code,
                "content_type": (e.headers.get("Content-Type") or "")
                if e.headers else "",
                "body": (e.read(4096) or b"").decode("utf-8", "replace")}
    except Exception as exc:
        return {"status": None, "error": f"{type(exc).__name__}: {exc}",
                "content_type": "", "body": ""}


def audit(url: str, result: dict) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    ctype = (result.get("content_type") or "").lower()
    body = result.get("body", "")
    if result.get("status") is None:
        rows.append(make_finding(
            tool="internal-info-leak-checker",
            title=f"Fetch failed on {url}", severity="info",
            description=str(result.get("error"))[:300],
            target_url=url, evidence_kind="request-response",
            finding_class="posture", status="unconfirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "1-request"}))
        return rows, {"url": url, "error": True, "requests": 1}
    is_html = any(t in ctype for t in HTML_TYPES)
    # zero-FP: non-HTML context only (HTML documentation = an FP nest)
    hits: list[str] = [] if is_html else \
        [m.group(0) for m in PRIVATE_IP.finditer(body)]
    uniq = sorted(set(hits))
    if uniq:
        redacted = ", ".join(ip.rsplit(".", 2)[0] + ".x.x"
                             for ip in uniq)[:300]
        rows.append(make_finding(
            tool="internal-info-leak-checker",
            title=f"Internal IP leak via API response on {url}",
            severity="low",
            description=f"The {ctype.split(';')[0] or 'non-HTML'} response "
                        f"contains {len(uniq)} private RFC1918 IP addresses "
                        "(internal network topology readable in public: "
                        "lead; truncated in the evidence).",
            recommendation="Do not include internal addresses in API "
                           "responses; also check proxies/reverse proxies "
                           "that inject internal headers.",
            cwe="CWE-200",
            target_url=url,
            response=f"private ips (redacted): {redacted}",
            evidence_kind="request-response", finding_class="weakness",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "EXPOSURE", "safety_class": "1-request",
                   "count": len(uniq)}))
    else:
        rows.append(make_finding(
            tool="internal-info-leak-checker",
            title=f"No internal IP leak on {url}", severity="info",
            description=("HTML context: not audited (anti-FP)."
                         if is_html else
                         "No private RFC1918 IP in the response "
                         "(CLEAR, inventory)."),
            target_url=url,
            response=f"content-type: {ctype or 'none'}",
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "1-request",
                   "html_skip": is_html}))
    return rows, {"url": url, "requests": 1, "hits": len(uniq),
                  "html_skip": is_html}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="internal_info_leak_findings.json")
    args = ap.parse_args()
    result = probe(args.url)
    rows, meta = audit(args.url, result)
    write_findings(args.out, rows, {**meta, "safety_class": "1-request"})
    # meta does NOT always carry 'hits' (the fetch-failed path): do not crash
    print(f"internal-info-leak-checker: {len(rows)} findings "
          f"({meta.get('hits', 0)} hit) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
