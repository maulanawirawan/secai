"""[SAFETY: 1-request] security.txt discovery — disclosure channel finder.

RFC 9116 standard: many organizations publish /.well-known/security.txt
with Contact (reporting channel), Policy (program rules), etc. This skill
sends ONE GET per standard location (max 2 GETs: /.well-known/ and
/security.txt) to find a domain's official reporting channel — the most
standard and legitimate way into "find a program without registering".

Result: L0 inventory (channel found) / L1 lead (no security.txt — the
organization has not published a channel). ZERO other probing.

Usage:
  python skills/security_txt.py --domain example.org --out f.json
"""
from __future__ import annotations

import argparse
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import not_assessed
from findings import make_finding, write_findings
from ua import user_agent  # noqa: E402  # noqa: E402

UA = user_agent()
PATHS = ["/.well-known/security.txt", "/security.txt"]
FIELDS = ("contact", "policy", "acknowledgments", "hiring", "csaf",
          "preferred-languages", "expires")


def fetch(url: str, timeout: float = 15.0) -> str | None:
    """The file, or None when the server says that there is none. Without
    such an answer (host down, blocked, server error) ConnectionError: that
    says nothing about the file."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            if r.status == 200 and "text/plain" in (r.headers.get(
                    "content-type") or ""):
                return r.read(16_000).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if exc.code not in (404, 410):
            raise ConnectionError(f"HTTP {exc.code}") from exc
    except Exception as exc:
        raise ConnectionError(f"{type(exc).__name__}: {exc}") from exc
    return None


def parse(body: str) -> dict:
    out: dict[str, list[str]] = {}
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            k = k.strip().lower()
            if k in FIELDS:
                out.setdefault(k, []).append(v.strip())
    return out


def audit(domain: str) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    found: dict | None = None
    found_at: str | None = None
    gets = 0
    silent: list[str] = []
    base = f"https://{domain}"
    for p in PATHS:
        gets += 1
        try:
            body = fetch(base + p)
        except ConnectionError as exc:
            silent.append(f"{p} ({exc})")
            continue
        if body is not None:
            found = parse(body)
            found_at = p
            break

    if found:
        rows.append(make_finding(
            tool="security-txt",
            title=f"security.txt found on {domain} at {found_at}",
            severity="info",
            description="Official disclosure channel found (RFC 9116) — a "
                        "legitimate reporting path for this domain. The "
                        "contents are analysed as evidence.",
            target_url=base + (found_at or ""),
            response=(body or "")[:400],
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "SURFACE", "safety_class": "1-request",
                   **{k: v for k, v in found.items()}}))
        if "contact" not in found:
            rows.append(make_finding(
                tool="security-txt",
                title=f"security.txt on {domain} has no Contact field",
                severity="low",
                description="File exists but has no Contact — reporters "
                            "have no official channel (violates RFC 9116).",
                rec="Add a Contact field.",
                target_url=base + (found_at or ""),
                evidence_kind="request-response", finding_class="posture",
                status="confirmed", verdict=1,
                extra={"category": "MISC", "safety_class": "1-request"}))
        elif "expires" not in found:
            # Sub-check from the security-txt-enhanced consolidation:
            # RFC 9116 recommends Expires so the file contents are not
            # used indefinitely.
            rows.append(make_finding(
                tool="security-txt",
                title=f"security.txt on {domain} has no Expires field",
                severity="low",
                description="File exists with Contact but without Expires "
                            "— the contents can be used indefinitely "
                            "(RFC 9116 recommends an expiry date).",
                rec="Add an Expires field (RFC 9116).",
                target_url=base + (found_at or ""),
                evidence_kind="request-response", finding_class="posture",
                status="confirmed", verdict=1,
                extra={"category": "MISC", "safety_class": "1-request"}))
    elif silent:
        rows.append(not_assessed(
            "security-txt", f"security.txt not checked on {domain}: no answer",
            base, f"No usable answer for {', '.join(silent)[:300]}, so it is "
                  "unknown whether the domain publishes one.", "1-request"))
    else:
        rows.append(make_finding(
            tool="security-txt",
            title=f"No security.txt on {domain}",
            severity="low",
            description="The domain does not publish security.txt — no "
                        "official disclosure channel found via the "
                        "standard. Look manually on the site (security/"
                        "contact page).",
            rec="Publish /.well-known/security.txt (RFC 9116).",
            cwe=None, target_url=base,
            evidence_kind="request-response", finding_class="posture",
            status="confirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "1-request"}))

    return rows, {"domain": domain, "found": bool(found),
                  "path": found_at, "fields": found or {},
                  "requests": gets}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--domain", required=True)
    ap.add_argument("--out", default="sectxt_findings.json")
    args = ap.parse_args()
    rows, meta = audit(args.domain)
    write_findings(args.out, rows, {**meta, "safety_class": "1-request"})
    print(f"security-txt: {len(rows)} findings ({meta.get('requests', 0)} GET) "
          f"-> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
