"""[SAFETY: 1-request] brotli-stack-surface — the HTTP stack on the
Brotli compression path (F66b; background, Black October 2026:
CVE-2026-111497 out-of-bounds write in the Brotli decoder of Node.js
22/24/26 — the operator KB and the 'node.js' watchlist seed already
exist, but no skill looked at the compression path + active stack).

ONE GET / with Accept-Encoding: br, gzip. Claims:
  - Content-Encoding carrying the whole token 'br' = Brotli active
    (L0 posture);
  - explicit stack markers: X-Powered-By Express / connect.sid cookie /
    __NEXT_DATA__ / _next/ = Node.js stack (L1 lead — watchlist token
    node.js); Server Kestrel / X-AspNet-Version / ASP.NET cookie /
    .AspNetCore. = ASP.NET stack (L1 inventory);
  - an explicit x.y.z version in Server/X-Powered-By is passed on as a
    cve-matcher fact when a product token sits next to it.

Zero-FP: 'br' counts only as a whole token in Content-Encoding; stack
markers require an explicit token (the generic word 'server' does not
count). No marker = CLEAR. Network failure = no CLEAR claim.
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

TIMEOUT_S = 10.0
_RE_VER = re.compile(
    r"(?:express|node(?:\.js)?|kestrel|asp\.net(?: core)?)[ /v]*"
    r"(\d+(?:\.\d+)+)", re.I)
_CVE_NOTE = ("Black October 2026: CVE-2026-111497 (out-of-bounds write "
             "in the Brotli decoder of Node.js 22/24/26, fix 22.23.4/"
             "24.22.1/26.12.1; Node 20.x EOL without patch) — operator "
             "KB + node.js watchlist; manual version check required.")


def _get(base: str, path: str, headers: dict):
    try:
        req = urllib.request.Request(
            base + path, method="GET",
            headers={"User-Agent": "secai-brotli-stack", **headers})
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
    """Pure(ish): ONE GET with Accept-Encoding br -> (rows, meta)."""
    base = url.rstrip("/")
    if base and not base.startswith(("http://", "https://")):
        base = "https://" + base

    rows: list[dict] = []
    st, body, hdrs = _get(base, "/", {"Accept-Encoding": "br, gzip"})
    responded = 1 if st is not None else 0
    lower = {str(k).lower(): str(v) for k, v in hdrs.items()}
    ce = lower.get("content-encoding", "").lower()
    brotli = any(t.strip() == "br" for t in ce.split(","))
    xb = lower.get("x-powered-by", "").lower()
    srv = lower.get("server", "").lower()
    cookie = lower.get("set-cookie", "").lower()
    low_body = body.lower()

    stack: list[str] = []
    if ("express" in xb or "connect.sid" in cookie
            or "__next_data__" in low_body or "/_next/" in low_body
            or "next.js" in xb):
        stack.append("node.js")
    if ("kestrel" in srv or "asp.net" in xb
            or "x-aspnet-version" in lower
            or "asp.net_sessionid" in cookie
            or ".aspnetcore." in cookie):
        stack.append("asp.net")
    versions = [m.group(1) for m in _RE_VER.finditer(f"{xb} {srv}")]

    if brotli:
        rows.append(make_finding(
            tool="brotli-stack-surface",
            title=f"Brotli active on the response of {base} "
                  f"(Content-Encoding: br)",
            severity="info",
            description="The response carries the whole token 'br' in "
                        f"Content-Encoding. {_CVE_NOTE}",
            recommendation="Make sure the runtime/gateway on the "
                           "compression path is not a vulnerable Node.js "
                           "Brotli decoder; check the Node version "
                           "(+ /metrics if available).",
            cwe=None, target_url=base + "/",
            request="GET / (Accept-Encoding: br, gzip)",
            response=f"Content-Encoding: {ce}"[:150],
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "SURFACE", "safety_class":
                   "1-request", "brotli": True}))
    if "node.js" in stack:
        ver_s = f" explicit version: {versions[0]}" if versions else ""
        rows.append(make_finding(
            tool="brotli-stack-surface",
            title=f"Node.js stack detected on {base}"
                  + (f" ({versions[0]})" if versions else ""),
            severity="low",
            description="Explicit stack markers (Express/connect.sid/"
                        "__NEXT_DATA__/_next/)." + ver_s
                        + f" {_CVE_NOTE}",
            recommendation="Check the Node.js version against the fix for "
                           "CVE-2026-111497 (22.23.4/24.22.1/26.12.1); "
                           "Node 20.x is EOL and unpatched — upgrade.",
            cwe=None, target_url=base + "/",
            request="GET / (Accept-Encoding: br, gzip)",
            response=(f"X-Powered-By: {xb}" if xb else "body marker")[:150],
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "SURFACE", "safety_class": "1-request",
                   "version": versions[0] if versions else None,
                   "tech": ("node.js " + versions[0]) if versions
                   else "node.js"}))
    elif "asp.net" in stack:
        rows.append(make_finding(
            tool="brotli-stack-surface",
            title=f"ASP.NET stack detected on {base}",
            severity="info",
            description="Explicit stack markers (Kestrel/ASP.NET/"
                        "X-AspNet-Version/.AspNetCore. cookie) — "
                        "inventory, not a vulnerability claim.",
            target_url=base + "/",
            request="GET / (Accept-Encoding: br, gzip)",
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "SURFACE", "safety_class": "1-request",
                   "tech": "asp.net"}))
    elif responded == 0:
        rows.append(make_finding(
            tool="brotli-stack-surface",
            title=f"Network failure on {base} — no CLEAR claim",
            severity="info",
            description="The GET with Accept-Encoding br failed at the "
                        "network level; a connection failure is NOT "
                        "evidence of no-marker (fail-closed).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=0,
            extra={"category": "MISC", "safety_class": "1-request",
                   "network_error": True}))
    else:
        rows.append(make_finding(
            tool="brotli-stack-surface",
            title=f"None of the searched markers on {base} (1 GET)",
            severity="info",
            description="No Content-Encoding br and no explicit stack "
                        "marker (Express/connect.sid/Kestrel/ASP.NET) — "
                        "CLEAR/inventory.",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "1-request"}))

    meta = {"url": base, "requests": 1, "brotli": brotli,
            "stack": stack, "versions": versions}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="brotli_stack_surface.json")
    args = ap.parse_args()
    rows, meta = audit(args.url)
    write_findings(args.out, rows, {**meta,
                                    "safety_class": "1-request"})
    print(f"brotli-stack-surface: brotli={meta['brotli']} "
          f"stack={meta['stack']} ({meta['requests']} GET) -> "
          f"{args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
