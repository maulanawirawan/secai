"""[SAFETY: read-only] Cookie scope audit — CWE-1004 (evidence-based).

Unlike cookie-flags-aggregate (Secure/HttpOnly/SameSite), this skill
judges a cookie's SCOPE: whether Domain/Path is wider than needed, so a
sensitive cookie travels to other surfaces too:
  - Domain attribute set (the cookie goes to ALL subdomains) -> L1 lead
  - Path=/ for a sensitively named cookie (session/auth/token/sid) -> L1
  - host-only (no Domain) + a specific path -> CLEAR L0
Fail-closed: no Set-Cookie = CLEAR L0 (not a lead).

Usage (evidence-based, 0 requests):
  python skills/cookie_scope.py --url https://host/ \
      --from-raw <evidence.json> --out f.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

SENSITIVE_NAMES = ("session", "sess", "auth", "token", "sid", "jwt",
                   "remember", "api")


def _parse_set_cookie(sval: str) -> list[dict]:
    """One Set-Cookie header can hold several comma-separated cookies:
    a naive split (at the '=name,' boundary) is enough for a scope audit."""
    cookies: list[dict] = []
    chunks, cur = [], ""
    for part in sval.split(","):
        cur = (cur + "," + part) if cur and "=" not in part.split(";")[0] \
            else part
        if "=" in cur.split(";")[0]:
            chunks.append(cur.strip())
            cur = ""
    if cur.strip():
        chunks.append(cur.strip())
    for c in chunks:
        kv = c.split(";", 1)
        name, _, value = kv[0].partition("=")
        attrs = {}
        for a in kv[1].split(";") if len(kv) > 1 else []:
            k, _, v = a.strip().partition("=")
            attrs[k.lower()] = v.strip() if v else ""
        cookies.append({"name": name.strip(), "value": value.strip(),
                        "attrs": attrs})
    return [c for c in cookies if c["name"]]


def audit(url: str, headers: dict) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    low = {k.lower(): v for k, v in headers.items()}
    sval = str(low.get("set-cookie", "")).strip()
    cookies = _parse_set_cookie(sval)
    if not cookies:
        rows.append(make_finding(
            tool="cookie-scope", title=f"No Set-Cookie on {url}",
            severity="info",
            description="No cookie in the evidence: no scope "
                        "to judge (CLEAR, not a lead).",
            target_url=url, evidence_kind="header", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "read-only"}))
        return rows, {"url": url, "requests": 0, "cookies": 0, "matched": False}

    from urllib.parse import urlparse
    host = urlparse(url).netloc or ""
    leads = 0
    for c in cookies:
        attrs = c["attrs"]
        name_low = c["name"].lower()
        domain = attrs.get("domain", "")
        path = attrs.get("path", "") or "/"
        sensitive = any(s in name_low for s in SENSITIVE_NAMES)
        if domain:
            rows.append(make_finding(
                tool="cookie-scope",
                title=f"Cookie '{c['name']}' uses an explicit Domain "
                      f"({domain}): cross-subdomain scope",
                severity="low",
                description="The Domain attribute sends the cookie to every "
                            "subdomain in that scope: the leak surface "
                            "widens if any subdomain is risky "
                            "(CWE-1004).",
                recommendation="Avoid the Domain attribute (host-only) unless "
                               "cross-subdomain sharing is really needed.",
                cwe="CWE-1004", target_url=url,
                response=f"name={c['name']} domain={domain}",
                evidence_kind="header", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=1,
                extra={"category": "MISC", "safety_class": "read-only",
                       "cookie": c["name"], "domain": domain}))
            leads += 1
        if sensitive and path == "/":
            rows.append(make_finding(
                tool="cookie-scope",
                title=f"Sensitive cookie '{c['name']}' uses Path=/",
                severity="low",
                description=f"A sensitively named cookie ({name_low}) is sent "
                            "to EVERY application path: the exposed surface "
                            "widens (CWE-1004).",
                recommendation="Lock Path to the prefix that really "
                               "needs that cookie.",
                cwe="CWE-1004", target_url=url,
                response=f"name={c['name']} path=/",
                evidence_kind="header", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=1,
                extra={"category": "MISC", "safety_class": "read-only",
                       "cookie": c["name"], "path": path}))
            leads += 1
    if leads == 0:
        rows.append(make_finding(
            tool="cookie-scope",
            title=f"Cookie scope reasonable on {url} ({len(cookies)} cookie)",
            severity="info",
            description="Every cookie is host-only and no sensitive name "
                        "uses Path=/: reasonable scope (CLEAR, not a lead).",
            target_url=url,
            response="; ".join(c["name"] for c in cookies)[:300],
            evidence_kind="header", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "read-only"}))
    return rows, {"url": url, "requests": 0, "cookies": len(cookies),
                  "matched": leads > 0}


def _load_headers(from_raw: str) -> "dict | None":
    """Header dict from --from-raw itself (a JSON headers file) or, as the
    scan engine passes it, from the sibling <evidence>.headers of a saved
    HTML body (banner_posture --save-raw). None = no usable evidence."""
    for cand in (Path(from_raw), Path(str(from_raw) + ".headers")):
        if not cand.is_file():
            continue
        try:
            data = json.loads(cand.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            return data
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True,
                    help="headers evidence file (JSON dict)")
    ap.add_argument("--out", default="cookie_scope_findings.json")
    args = ap.parse_args()
    headers = _load_headers(args.from_raw)
    if headers is None:
        print("cookie-scope: no header evidence (JSON dict in "
              "--from-raw or the sibling .headers) -> no claim "
              "(fail-closed)", file=sys.stderr)
        return 2
    rows, meta = audit(args.url, headers)
    write_findings(args.out, rows, {**meta, "safety_class": "read-only"})
    print(f"cookie-scope: {len(rows)} findings ({meta.get('cookies', 0)} cookie) "
          f"-> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
