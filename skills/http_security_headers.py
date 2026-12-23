"""[SAFETY: read-only] HTTP security headers — canonical skill for the
header family.

One skill for the whole security-header family (F18 consolidation):
  - presence/absence of the 6 main headers (HSTS, CSP, XFO, XCTO,
    Referrer-Policy, Permissions-Policy) with a per-header severity
  - disclosure sub-check: version leak via Server & X-Powered-By
    (CWE-200) — the former header-leak-detector + x-powered-by-leak

Read-only mode: 100% from stored evidence (banner_posture --save-raw).
ZERO requests to the target. Input: the sibling .headers JSON or
--headers-file.

Usage:
  python skills/http_security_headers.py --url https://example.go.id/ \\
      --from-raw evidence/banner.html --out findings/hsh.json
  # explicit headers JSON:
  python skills/http_security_headers.py --url https://example.go.id/ \\
      --headers-file evidence/banner.html.headers --out findings/hsh.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

TOOL = "http-security-headers"

# (header_lower, Label, CWE, severity_when_missing, recommendation)
SECURITY_HEADERS: list[tuple[str, str, str, str, str]] = [
    ("strict-transport-security", "Strict-Transport-Security", "CWE-319", "medium",
     "Set Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    ("content-security-policy", "Content-Security-Policy", "CWE-693", "low",
     "Set a minimal CSP: default-src 'self'; frame-ancestors 'none'; object-src 'none'"),
    ("x-frame-options", "X-Frame-Options", "CWE-1021", "low",
     "Set X-Frame-Options: DENY or frame-ancestors via CSP"),
    ("x-content-type-options", "X-Content-Type-Options", "CWE-693", "low",
     "Set X-Content-Type-Options: nosniff"),
    ("referrer-policy", "Referrer-Policy", "CWE-693", "info",
     "Set Referrer-Policy: strict-origin-when-cross-origin"),
    ("permissions-policy", "Permissions-Policy", "CWE-693", "info",
     "Set Permissions-Policy to restrict sensitive browser features"),
]

# Disclosure sub-check (former header-leak-detector & x-powered-by-leak):
# a header whose value carries a version leaks version info (CWE-200).
VERSION_RE = re.compile(r"/\d+\.\d+|\d+\.\d+\.\d+")
DISCLOSURE_HEADERS: list[tuple[str, str, str]] = [
    ("server", "Server", "Hide the version in the Server header (e.g. Server: apache with no version number)"),
    ("x-powered-by", "X-Powered-By", "Remove the X-Powered-By header from production responses"),
]


def load_headers(from_raw: str | None,
                 headers_path: str | None) -> "dict | None":
    """Load the headers JSON from --headers-file or the sibling
    <from-raw>.headers file.
    Fail-CLOSED: with no readable evidence (missing file / corrupt / not a
    JSON object) -> None, and main() makes no claim at all (the old
    fail-soft {} produced 5 bogus "absent" claims from ZERO evidence). An
    empty JSON object is still valid evidence (a response without those
    headers)."""
    path = Path(headers_path) if headers_path else (
        Path(str(from_raw) + ".headers") if from_raw else None)
    if path is None or not path.exists():
        print(f"WARN: header evidence {path} missing", file=sys.stderr)
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        print(f"WARN: header {path} unreadable: {exc}", file=sys.stderr)
        return None
    if isinstance(data, dict):
        return {str(k).lower(): v for k, v in data.items()}
    print(f"WARN: header {path} is not a JSON object", file=sys.stderr)
    return None


def audit(url: str, headers: dict) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    low = {k.lower(): v for k, v in headers.items()}
    present: list[str] = []
    missing: list[str] = []

    for key, label, cwe, sev_missing, rec in SECURITY_HEADERS:
        val = low.get(key)
        # HSTS only matters for https — on http, absence is not a finding
        if key == "strict-transport-security" and not url.lower().startswith("https://"):
            continue
        if val:
            present.append(label)
            rows.append(make_finding(
                tool=TOOL,
                title=f"Security header present on {url}: {label}",
                severity="info",
                description=f"{label}: {str(val)[:160]}",
                target_url=url,
                response=f"{label}: {str(val)[:200]}",
                evidence_kind="header", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=0,
                extra={"category": "CLEAR", "safety_class": "read-only", "header": key}))
        else:
            missing.append(label)
            rows.append(make_finding(
                tool=TOOL,
                title=f"Security header absent on {url}: {label}",
                severity=sev_missing,  # type: ignore[arg-type]
                description=f"Response does not include {label} — header hardening is incomplete (lead, not a vulnerability).",
                recommendation=rec,
                cwe=cwe, target_url=url,
                response=f"headers present: {sorted(low.keys())}",
                evidence_kind="header", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=1,
                extra={"category": "MISC", "safety_class": "read-only", "header": key}))

    # --- disclosure sub-check: version in Server / X-Powered-By ---
    for key, label, rec in DISCLOSURE_HEADERS:
        sval = str(low.get(key, "") or "").strip()
        if sval and VERSION_RE.search(sval):
            rows.append(make_finding(
                tool=TOOL,
                title=f"Version leak via {label} on {url}: {sval[:80]}",
                severity="low",
                description=f"The {label} header leaks a version: {sval[:200]} (lead).",
                recommendation=rec,
                cwe="CWE-200", target_url=url,
                response=sval[:300],
                evidence_kind="header", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=1,
                extra={"category": "MISC", "safety_class": "read-only", "header": key}))
        else:
            rows.append(make_finding(
                tool=TOOL,
                title=f"No version leak via {label} on {url}",
                severity="info",
                description=f"The {label} header does not leak a version — CLEAR.",
                target_url=url,
                response=sval[:200] or "no header",
                evidence_kind="header", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=0,
                extra={"category": "CLEAR", "safety_class": "read-only", "header": key}))

    # Aggregate summary — 1 extra finding for the dashboard
    total = len(present) + len(missing)
    if missing:
        rows.append(make_finding(
            tool=TOOL,
            title=f"Security headers posture on {url}: {len(present)}/{total} present",
            severity="low" if len(missing) >= 2 else "info",
            description=f"Present: {', '.join(present) or '-'}; "
                        f"Absent: {', '.join(missing) or '-'} — "
                        f"{len(missing)} header(s) not set yet (lead).",
            target_url=url,
            response=json.dumps({"present": present, "missing": missing}, ensure_ascii=False)[:500],
            evidence_kind="header", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "read-only",
                   "family": "header", "present": present, "missing": missing}))
    else:
        rows.append(make_finding(
            tool=TOOL,
            title=f"Security headers complete on {url}: {len(present)}/{total} present",
            severity="info",
            description=f"All main security headers present: {', '.join(present)}.",
            target_url=url,
            response=json.dumps({"present": present}, ensure_ascii=False)[:400],
            evidence_kind="header", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "read-only",
                   "family": "header", "present": present}))

    meta = {"url": url, "present": present, "missing": missing,
            "headers_seen": sorted(low.keys()), "requests": 0}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True, help="target URL (finding label)")
    ap.add_argument("--from-raw", default=None,
                    help="stored HTML evidence (sibling .headers holds the JSON)")
    ap.add_argument("--headers-file", default=None,
                    help="explicit headers JSON path (overrides the sibling)")
    ap.add_argument("--out", default="hsh_findings.json", help="output findings.json path")
    args = ap.parse_args()
    headers = load_headers(args.from_raw, args.headers_file)
    if headers is None:
        print("http-security-headers: no header evidence (.headers) -> no "
              "claim (fail-closed; run banner_posture --save-raw first "
              "or pass --headers-file)", file=sys.stderr)
        return 2
    rows, meta = audit(args.url, headers)
    write_findings(args.out, rows, {**meta, "safety_class": "read-only"})
    clear = sum(1 for r in rows if r.get("category") == "CLEAR")
    print(f"{TOOL}: {len(rows)} findings ({clear} CLEAR) (0 request) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
