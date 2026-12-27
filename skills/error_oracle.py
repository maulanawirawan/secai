"""[SAFETY: 1-request] error-oracle: the error page as a leak oracle
(CWE-209): ONE GET to a random canary path (guaranteed not a real page),
the body is classified with STRICT signatures:
  - database error (SQL syntax, driver exception) -> L2;
  - application stack trace (Python/Java/Go/.NET) -> L2;
  - framework debug page (Werkzeug, DEBUG=True, Xdebug,
    ASP.NET source error)                          -> L1.
A generic 404 page = CLEAR. Status 403/429 (WAF/challenge) = no claim
(FP lesson: a reflected challenge page is not an application signal).
Signatures are specific multi-word phrases: generic words ("error",
"exception" on their own) are never counted.
"""
from __future__ import annotations

import argparse
import re
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

UA = user_agent()

# database errors: specific multi-word phrases, lowercase
DB_SIGNATURES = (
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "unterminated quoted string",
    "sqlite3.operationalerror",
    "sqlite3.syntaxerror",
    "sqlite error",
    "pdoexception",
    "sqlstate[",
    "pg::syntaxerror",
    "pg::error",
    "syntax error at or near",
    "syntax error in query expression",
    "mysqlsyntaxerrorexception",
    "sql syntax error",
)
# application stack traces: specific multi-word/positional markers
STACK_SIGNATURES = (
    "traceback (most recent call last)",
    "file \"",                 # python traceback frame
    ".py\", line",
    "at java.",                # java stack frame
    "at org.",
    "at sun.reflect",
    "at com.",
    "javax.servlet.servletexception",
    "org.apache.catalina",
    "exception in thread",
    "panic: runtime error",    # go
    "goroutine ",
    "system.nullreferenceexception",  # .NET
    "at microsoft.",
    "stack trace:",
)

# framework debug pages: specific banners
DEBUG_SIGNATURES = (
    "werkzeug debugger",
    "you're seeing this error because debug",
    "django.views.debug",
    "xdebug",
    "app_debug",
    "server error in '/' application",
    "source error:",
    "an unhandled exception occurred",
)

_ORA_RE = re.compile(r"ora-\d{5}")


def _match(body: str) -> str | None:
    low = body.lower()
    for sig in DB_SIGNATURES:
        if sig in low:
            return f"db:{sig}"
    if _ORA_RE.search(low):
        return f"db:{_ORA_RE.search(low).group(0)}"
    for sig in STACK_SIGNATURES:
        if sig in low:
            return f"stack:{sig}"
    for sig in DEBUG_SIGNATURES:
        if sig in low:
            return f"debug:{sig}"
    return None


def probe(base_url: str, timeout: float = 15.0) -> dict:
    """ONE GET to a random canary path (per run, never cached)."""
    path = f"/secai-err-{secrets.token_hex(8)}"
    req = urllib.request.Request(base_url.rstrip("/") + path,
                                 headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"status": r.status,
                    "body": r.read(64_000).decode("utf-8", "replace"),
                    "path": path}
    except urllib.error.HTTPError as e:
        try:
            body = (e.read(64_000) or b"").decode("utf-8", "replace")
        except Exception:
            body = ""
        return {"status": e.code, "body": body, "path": path}
    except Exception as exc:
        return {"status": None, "body": "", "path": path,
                "error": type(exc).__name__}


def audit(base_url: str, result: dict) -> tuple[list[dict], dict]:
    status = result.get("status")
    body = result.get("body", "")
    hit = _match(body) if body else None

    if result.get("error") or status is None:
        rows = [make_finding(
            tool="error-oracle",
            title=f"Error oracle on {base_url}: cannot be assessed",
            severity="info",
            description=(f"Request failed ({result.get('error')}): error "
                         "page not assessed (no claim, fail-closed)."),
            target_url=base_url,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "1-request"})]
        return rows, {"url": base_url, "hit": None, "error": True}
    if status in (403, 429):
        # FP lesson: a challenge/WAF page is not an application signal
        rows = [make_finding(
            tool="error-oracle",
            title=f"Error oracle on {base_url}: WAF/challenge interference",
            severity="info",
            description=f"Status {status} on the canary path: the response "
                        "is likely a challenge/WAF page, not an application "
                        "error; not assessed (no claim).",
            target_url=base_url,
            response=body[:200],
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "1-request",
                   "status": status})]
        return rows, {"url": base_url, "hit": None, "waf": True}

    kind = hit.split(":", 1)[0] if hit else None
    if hit:
        verdict = 2 if kind in ("db", "stack") else 1
        sev = "medium" if verdict == 2 else "low"
        cwe = "CWE-209"
        cat = {"db": "ERROR-DISCLOSURE", "stack": "ERROR-DISCLOSURE",
               "debug": "DEBUG-EXPOSURE"}[kind]
        what = {"db": "database exception", "stack": "application stack trace"}.get(kind, "framework debug page")
        rows = [make_finding(
            tool="error-oracle",
            title=f"Verbose error disclosure on {base_url} ({kind})",
            severity=sev,
            description=f"The error page on the canary path contains the signature "
                        f"'{hit}': internal detail ({what}) "
                        "is open to ordinary visitors; it can become an oracle "
                        "for building further attacks.",
            recommendation="Show a generic error page to end users; log "
                           "the details on the server only.",
            cwe=cwe,
            target_url=base_url,
            response=body[:300],
            evidence_kind="request-response", finding_class="weakness",
            confidence=1.0, status="confirmed", verdict=verdict,
            extra={"category": cat, "safety_class": "1-request",
                   "signature": hit})]
        return rows, {"url": base_url, "hit": hit}

    rows = [make_finding(
        tool="error-oracle",
        title=f"Error oracle posture on {base_url}",
        severity="info",
        description="The canary path error page does NOT contain a "
                    "database/stack-trace/debug signature: a generic error "
                    "(CLEAR/inventory).",
        target_url=base_url,
        response=body[:200],
        evidence_kind="request-response", finding_class="posture",
        confidence=1.0, status="confirmed", verdict=0,
        extra={"category": "CLEAR", "safety_class": "1-request"})]
    return rows, {"url": base_url, "hit": None}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="error_oracle_findings.json")
    args = ap.parse_args()
    result = probe(args.url)
    rows, meta = audit(args.url, result)
    write_findings(args.out, rows, {**meta, "requests": 1,
                                    "safety_class": "1-request"})
    print(f"error-oracle: {len(rows)} rows (hit={meta.get('hit', 0)}) "
          f"-> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
