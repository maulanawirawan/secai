"""[SAFETY: 1-request] Banner posture audit — ONE GET to the home page.

Skill v2 (SecAI product). Hard limit: EXACTLY ONE GET request to the
host home page — equivalent to a single browser visit. No path
bruteforce, no directory scan, no parameter probing. This is the class
of data anyone opening the site in a browser sees.

What is collected: response headers (server, security headers), cookie
flags, <title>, product markers (e.g. Zimbra), and version/build markers
in resource URLs. A product version that is NOT exposed => CVE mapping
is NOT claimed (fail-closed, zero-FP).

Usage:
  python skills/banner_posture.py --url https://mail.example.go.id/ \
      --out findings/tier0-example/banner_posture.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import (  # noqa: E402
    FETCH_ERROR, not_assessed, read_headers, read_page, set_cookies)
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

UA = user_agent()

# Product markers in HTML/cookies (generic names, not a vulnerability
# claim). Matching uses a word-boundary regex — a plain substring causes
# FPs (real case: "owa" matched inside "reflowApp" on a Zimbra page).
PRODUCT_MARKERS = {
    "zimbra": "Zimbra Collaboration Suite",
    "roundcube": "Roundcube",
    "owa": "Outlook Web App / Exchange",
    "outlook web app": "Outlook Web App / Exchange",
    "horde": "Horde",
    "sogo": "SOGo",
    "nextcloud": "Nextcloud",
}

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS"),
    ("x-frame-options", "X-Frame-Options"),
    ("content-security-policy", "CSP"),
    ("x-content-type-options", "X-Content-Type-Options"),
]


def fetch_once(url: str, timeout: float = 30.0) -> dict:
    """EXACTLY ONE GET. Return {status, headers, set_cookies, body}.
    Duplicate Set-Cookie headers are kept (list) — a header dict would
    lose duplicates. No retry (a retry is a second request, which would
    break the 1-request limit)."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(256_000).decode("utf-8", errors="replace")
            set_cookies = [v for k, v in r.headers.items()
                           if k.lower() == "set-cookie"]
            headers = {k.lower(): v for k, v in r.headers.items()
                       if k.lower() != "set-cookie"}
            return {"status": r.status, "headers": headers,
                    "set_cookies": set_cookies, "body": body}
    except Exception as exc:
        return {"status": None, "headers": {}, "set_cookies": [],
                "body": f"{FETCH_ERROR} {type(exc).__name__}: {exc}"}


def cookie_audit(url: str, set_cookies: list[str]) -> list[dict]:
    """Analyse the security flags of each cookie (Secure/HttpOnly/SameSite)."""
    rows: list[dict] = []
    for c in set_cookies:
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        missing = [flag for flag in ("secure", "httponly", "samesite")
                   if flag not in low]
        if missing:
            rows.append(make_finding(
                tool="banner-posture",
                title=f"Cookie without security flags on {url}: {name} "
                      f"missing {', '.join(m.upper() for m in missing)}",
                severity="low",
                description=f"Cookie '{name}' sent without flags: "
                            f"{', '.join(m.upper() for m in missing)}. "
                            "Without Secure it can leak over http; without "
                            "HttpOnly it can be stolen by JS (XSS); without "
                            "SameSite it is exposed to CSRF.",
                recommendation="Set Secure; HttpOnly; SameSite=Lax/Strict.",
                cwe="CWE-614", target_url=url,
                response=f"set-cookie: {c[:120]}",
                evidence_kind="request-response", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=1,
                extra={"category": "MISC", "safety_class": "1-request"}))
        else:
            rows.append(make_finding(
                tool="banner-posture",
                title=f"Cookie flags OK on {url}: {name}", severity="info",
                description=f"Cookie '{name}' carries Secure+HttpOnly+SameSite.",
                target_url=url, response=f"set-cookie: {c[:120]}",
                evidence_kind="request-response", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=0,
                extra={"category": "CLEAR", "safety_class": "1-request"}))
    return rows


def audit(url: str, result: dict) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    # None = the headers are not known (a saved page without its .headers)
    known = result.get("headers") is not None
    headers = {k.lower(): v for k, v in (result.get("headers") or {}).items()}
    body = result.get("body", "")

    def finding(title, sev, desc, rec="", category="MISC", verdict=0,
                cwe=None, header=None):
        extra = {"category": category, "safety_class": "1-request"}
        if header:
            # tag the header for the FAO family quorum (header x3 across tools)
            extra["header"] = header
        rows.append(make_finding(
            tool="banner-posture", title=title, severity=sev,
            description=desc, recommendation=rec, cwe=cwe, target_url=url,
            # x-powered-by is recorded too: the version fact source for
            # cve-matcher (e.g. PHP/8.2.34 -> KB php2shell)
            response=json.dumps({k: headers.get(k) for k in
                                 ("server", "content-type",
                                  "x-powered-by")})[:300],
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=verdict,
            extra=extra))

    if result["status"] is None:
        # fail-closed: an access failure is recorded, not silenced
        rows.append(make_finding(
            tool="banner-posture", title=f"Fetch failed on {url}",
            severity="info", description=body[:300],
            target_url=url, evidence_kind="request-response",
            finding_class="posture", status="unconfirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "1-request"}))
        return rows, {"url": url, "error": True}

    title_m = re.search(r"<title>([^<]{0,120})</title>", body, re.I)
    title = title_m.group(1).strip() if title_m else ""
    blob = body.lower() + " " + " ".join(
        f"{k}={v}" for k, v in headers.items()).lower()

    # Product from public markers — word-boundary, anti-FP substring
    detected = [name for pat, name in PRODUCT_MARKERS.items()
                if re.search(rf"\b{re.escape(pat)}\b", blob)]
    if detected:
        finding(f"Product banner observed on {url}: {', '.join(detected)}",
                "info",
                f"Page title: \"{title}\". Product detected from public "
                "markers (login/landing page) — data visible to any "
                "ordinary visitor.",
                category="SURFACE", verdict=0)

    # Build/version markers in resource URLs (?v=..., ?version=...) — dedupe
    vm = sorted(set(re.findall(r"[?&](?:v|version|ver|build)=(\d{6,15})", body)))
    if detected and not vm:
        rows.append(make_finding(
            tool="banner-posture",
            title=f"Version not exposed on {url} (CVE mapping NOT claimed)",
            severity="info",
            description="Product detected but the product version is not "
                        "exposed on the public page; CVE mapping is not "
                        "performed (fail-closed — no version, no claim).",
            target_url=url, evidence_kind="request-response",
            finding_class="posture", status="confirmed", verdict=0,
            extra={"category": "SURFACE", "safety_class": "1-request"}))

    # Security headers: present ones recorded as CLEAR, absent ones as leads
    if not known:
        rows.append(not_assessed(
            "banner-posture", f"Security headers not checked on {url}", url,
            "The saved page has no usable .headers file next to it, so "
            "nothing is said about its headers and cookies.", "1-request"))
    hsts_present = False
    for key, label in SECURITY_HEADERS if known else ():
        if key in headers:
            if key == "strict-transport-security":
                hsts_present = True
            finding(f"Security header present on {url}: {label}",
                    "info",
                    f"{headers[key][:120]}",
                    category="CLEAR", verdict=0, header=key)
        else:
            finding(f"Security header absent on {url}: {label}", "low",
                    f"Response does not include {label} — header "
                    "hardening is incomplete (lead, not a vulnerability).",
                    rec=f"Set the {label} header in the reverse proxy/app.",
                    category="MISC", verdict=1, cwe="CWE-693", header=key)
    if known and result["status"] == 200 and not hsts_present and url.startswith("https://"):
        finding(f"No HSTS on https host {url}", "low",
                "HTTPS host without Strict-Transport-Security: a client "
                "with no prior preference can be downgraded to HTTP (lead).",
                rec="Set Strict-Transport-Security max-age>=15768000.",
                category="MISC", verdict=1, cwe="CWE-319",
                header="strict-transport-security")

    # Cookie flags (F10) — only when set-cookie data is present
    rows.extend(cookie_audit(url, result.get("set_cookies", [])))

    return rows, {
        "url": url, "status": result["status"], "title": title,
        "server": headers.get("server"), "products": detected,
        "version_markers": vm, "requests": 1,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True, help="home page (ONE GET)")
    ap.add_argument("--out", default="banner_findings.json")
    ap.add_argument("--save-raw", default=None,
                    help="optional path to store the raw body")
    ap.add_argument("--from-raw", default=None,
                    help="audit from a stored HTML body — ZERO request "
                         "to the target (re-run/verification mode)")
    args = ap.parse_args()
    if args.from_raw:
        raw = read_page("banner-posture", args.from_raw)
        if raw is None:
            return 2
        hdrs = read_headers("banner-posture", args.from_raw)
        cookies = set_cookies(hdrs or {})
        if hdrs:
            hdrs.pop("set-cookie", None)  # as in fetch_once: kept apart
        result = {"status": 200, "headers": hdrs, "set_cookies": cookies,
                  "body": raw}
        requests_used = 0
    else:
        result = fetch_once(args.url)
        requests_used = 1
    save = bool(args.save_raw) and not args.from_raw
    failed = result["status"] is None
    if save and not failed:
        p = Path(args.save_raw)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(result["body"], encoding="utf-8", errors="replace")
        hp = Path(str(args.save_raw) + ".headers")
        saved = dict(result["headers"])
        if result["set_cookies"]:
            saved["set-cookie"] = result["set_cookies"]  # one entry per cookie
        hp.write_text(json.dumps(saved, indent=2), encoding="utf-8")
    rows, meta = audit(args.url, result)
    meta["requests"] = requests_used
    write_findings(args.out, rows, {**meta, "safety_class": "1-request"})
    clear = sum(1 for r in rows if r.get("category") == "CLEAR")
    print(f"banner-posture: {len(rows)} findings ({clear} CLEAR) "
          f"({requests_used} request) -> {args.out}")
    if save and failed:
        # saved as a page, the error text would be judged by every later skill
        why = result["body"].removeprefix(FETCH_ERROR).strip()
        print(f"banner-posture: the request failed ({why}), nothing saved to "
              f"{args.save_raw} -> no evidence (fail-closed)", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
