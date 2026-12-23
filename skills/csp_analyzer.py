"""[SAFETY: read-only] CSP analyzer from evidence headers

Content-Security-Policy analysis from stored header evidence.
Zero requests to the target; only reads the sibling headers JSON
evidence file (.headers) or an explicit --headers-file.

Checks:
  - missing CSP            -> L1 low CWE-693, category MISC
  - unsafe-inline present  -> L1 low CWE-693, category MISC
  - wildcard (*) present   -> L1 low CWE-693, category MISC
  - else                   -> CLEAR info verdict 0, category CLEAR
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402


def _load_headers(from_raw: str, headers_file: str | None) -> "dict | None":
    """Header JSON from --headers-file or sibling <from-raw>.headers.
    Returns None when there is NO usable evidence (missing, unreadable,
    not a JSON object) -- the caller must then make no claim at all.
    An empty JSON object IS evidence (a response with no such headers)."""
    p = Path(headers_file) if headers_file else Path(str(from_raw) + ".headers")
    if not p.exists():
        print(f"WARN: header evidence {p} not found", file=sys.stderr)
        return None
    try:
        d = json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception as e:
        print(f"WARN: header evidence {p}: {e}", file=sys.stderr)
        return None
    if not isinstance(d, dict):
        print(f"WARN: header evidence {p} is not a JSON object", file=sys.stderr)
        return None
    return {str(k).lower(): v for k, v in d.items()}


def audit(url: str, headers: dict) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    csp_value: str | None = None
    for k, v in headers.items():
        if k.lower() == "content-security-policy":
            csp_value = str(v)
            break

    if csp_value is None or not csp_value.strip():
        rows.append(make_finding(
            tool="csp-analyzer",
            title=f"CSP missing on {url}",
            severity="low",
            description="The response has no Content-Security-Policy: CSP-based XSS/clickjacking protection is not configured (lead, not a vulnerability).",
            recommendation="Configure a minimal CSP: default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'.",
            cwe="CWE-693",
            target_url=url,
            response=json.dumps({k: headers.get(k) for k in ("content-type", "server")})[:300] if headers else "no headers",
            evidence_kind="header",
            finding_class="posture",
            confidence=1.0,
            status="confirmed",
            verdict=1,
            extra={"category": "MISC", "safety_class": "read-only",
                   "header": "content-security-policy"},  # FAO family quorum
        ))
        return rows, {"url": url, "requests": 0, "csp_present": False}

    low = csp_value.lower()

    if "'unsafe-inline'" in low:
        rows.append(make_finding(
            tool="csp-analyzer",
            title=f"CSP contains unsafe-inline on {url}",
            severity="low",
            description=f"The CSP contains 'unsafe-inline', which weakens XSS protection: {csp_value[:200]}",
            recommendation="Remove 'unsafe-inline'; use a nonce or hash for the inline scripts you need.",
            cwe="CWE-693",
            target_url=url,
            response=csp_value[:400],
            evidence_kind="header",
            finding_class="posture",
            confidence=1.0,
            status="confirmed",
            verdict=1,
            extra={"category": "MISC", "safety_class": "read-only",
                   "header": "content-security-policy"},  # FAO family quorum
        ))
        return rows, {"url": url, "requests": 0, "csp_present": True, "csp_value": csp_value[:300]}

    if re.search(r"(?:^|[\s;\"'])\*(?:[\s;\"']|$)", csp_value):
        rows.append(make_finding(
            tool="csp-analyzer",
            title=f"CSP contains wildcard on {url}",
            severity="low",
            description=f"The CSP contains an overly permissive '*' wildcard: {csp_value[:200]}",
            recommendation="Replace the '*' wildcard with an explicit source list (e.g. 'self' + trusted domains).",
            cwe="CWE-693",
            target_url=url,
            response=csp_value[:400],
            evidence_kind="header",
            finding_class="posture",
            confidence=1.0,
            status="confirmed",
            verdict=1,
            extra={"category": "MISC", "safety_class": "read-only",
                   "header": "content-security-policy"},  # FAO family quorum
        ))
        return rows, {"url": url, "requests": 0, "csp_present": True, "csp_value": csp_value[:300]}

    rows.append(make_finding(
        tool="csp-analyzer",
        title=f"CSP present and restrictive on {url}",
        severity="info",
        description=f"Content-Security-Policy configured without unsafe-inline/wildcard: {csp_value[:200]}",
        target_url=url,
        response=csp_value[:400],
        evidence_kind="header",
        finding_class="posture",
        confidence=1.0,
        status="confirmed",
        verdict=0,
        extra={"category": "CLEAR", "safety_class": "read-only",
                   "header": "content-security-policy"},  # FAO family quorum
    ))
    return rows, {"url": url, "requests": 0, "csp_present": True, "csp_value": csp_value[:300]}


def main() -> int:
    ap = argparse.ArgumentParser(description="[SAFETY: read-only] CSP analyzer from evidence headers")
    ap.add_argument("--url", required=True, help="target URL (finding label)")
    ap.add_argument("--from-raw", required=True, help="evidence HTML path (the sibling .headers holds the header JSON)")
    ap.add_argument("--headers-file", default=None, help="explicit header JSON path (overrides the sibling)")
    ap.add_argument("--out", default="csp_findings.json", help="path output findings JSON")
    args = ap.parse_args()

    headers = _load_headers(args.from_raw, args.headers_file)
    if headers is None:
        print("csp-analyzer: no header evidence (.headers) -> no "
              "claim (fail-closed; run banner_posture --save-raw "
              "first or pass --headers-file)", file=sys.stderr)
        return 2
    rows, meta = audit(args.url, headers)
    meta["safety_class"] = "read-only"
    write_findings(args.out, rows, meta)
    clear = sum(1 for r in rows if r.get("category") in ("CLEAR", "AMAN"))
    print(f"csp-analyzer: {len(rows)} findings ({clear} CLEAR) (0 request) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
