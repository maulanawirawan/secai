"""[SAFETY: 1-request] egress-fingerprint-check: self-check of this run's
network identity (the "consistent fingerprint across layers" pattern).

Default mode: ZERO requests to the target: audits the process's own egress
configuration (the substitute pattern from the bridge review: UA vs host OS
consistency, proxy env vs stack capability, credentials logged redacted).

--target (optional): 1 GET to your own echo endpoint (e.g. an
httpbin-style /headers in your own lab); compares the UA SENT
vs the UA the server SEES. A target that does not echo headers back -> info
unconfirmed (zero-FP: no claim without echo evidence).

No TLS/device fingerprint spoofing and no rotation: this
skill only CHECKS what is already configured.
"""
from __future__ import annotations
import argparse, json, os, platform, sys, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills"))
from findings import make_finding, write_findings
from ua import user_agent, BROWSER_UA  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from redact import redact_headers, redact_url  # noqa: E402

PROXY_KEYS = ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
              "ALL_PROXY", "all_proxy")
VALID_SCHEMES = ("http://", "https://", "socks5://")

# mapping of UA platform tokens -> the tokens expected per host OS
UA_PLATFORM_TOKENS = {
    "Windows": ("windows nt",),
    "Linux": ("linux", "x11", "android"),
    "Darwin": ("macintosh", "mac os"),
}


def active_proxies() -> dict[str, str]:
    """Active proxy env (both casings), unredacted: the CALLER must redact
    before writing output. The Windows env is case-insensitive: keys
    that differ but hold the SAME value are deduplicated (one proxy = one row)."""
    out: dict[str, str] = {}
    for k in PROXY_KEYS:
        v = os.environ.get(k, "").strip()
        if v and v not in out.values():
            out[k] = v
    return out


def audit(target: str | None, echo_result: dict | None) -> tuple[list, dict]:
    """Rows + meta. Always audits the configuration (0 requests); adds an
    echo row when echo_result is given (the result of 1 GET to the echo endpoint)."""
    rows = []
    ua = user_agent()
    os_name = platform.system()

    # 1. Active identity inventory (L0: not a vulnerability claim)
    rows.append(make_finding(
        tool="egress-fingerprint-check",
        title=f"Active egress UA: {ua[:80]}",
        severity="info",
        description=("The network identity this run uses (from the "
                     "central skills/ua.py). Default = an honest tool "
                     "identity; --ua changes it for black-box testing of "
                     "your own assets."),
        target_url=target, evidence_kind="self-check",
        finding_class="posture", confidence=1.0, status="confirmed",
        verdict=0,
        extra={"category": "EGRESS", "safety_class": "1-request",
               "ua_source": "ua.py"}))

    # 2. Consistency across layers: the 'browser' profile vs the host OS
    #    (a UA that says Windows on a Linux host = a contradiction that can
    #    mark automation: a lead, not a vulnerability claim)
    if ua == BROWSER_UA and os_name in UA_PLATFORM_TOKENS:
        tokens = UA_PLATFORM_TOKENS[os_name]
        if not any(t in ua.lower() for t in tokens):
            rows.append(make_finding(
                tool="egress-fingerprint-check",
                title=f"The 'browser' UA profile does not match the host OS ({os_name})",
                severity="low",
                description=("The Chrome UA uses a platform token that differs "
                             "from the host OS: a cross-layer contradiction "
                             "(UA vs other signals) that makes automation "
                             "stand out. Pick a UA profile that is "
                             "consistent with the host OS."),
                target_url=target, evidence_kind="self-check",
                finding_class="posture", confidence=0.9,
                status="confirmed", verdict=1,
                extra={"category": "EGRESS", "safety_class": "1-request",
                       "os_host": os_name}))
    # 3. Egress proxy: presence, validity, stack capability
    proxies = active_proxies()
    proxy_meta = {k: redact_url(v) for k, v in proxies.items()}
    pysocks_ok = True
    try:
        __import__("socks")  # PySocks
    except ImportError:
        pysocks_ok = False
    socks_seen = False
    for k, v in sorted(proxies.items()):
        red = redact_url(v)
        if not v.lower().startswith(VALID_SCHEMES):
            rows.append(make_finding(
                tool="egress-fingerprint-check",
                title=f"Proxy env {k} scheme not supported",
                severity="low",
                description=(f"The value {red} is not http://, https:// or "
                             "socks5://: urllib ignores it and the "
                             "requests go DIRECTLY from the real IP without "
                             "you noticing (fail-loud is needed)."),
                target_url=target, evidence_kind="self-check",
                finding_class="posture", confidence=0.9,
                status="confirmed", verdict=1,
                extra={"category": "EGRESS", "safety_class": "1-request",
                       "proxy": red}))
            continue
        if v.lower().startswith("socks5://"):
            socks_seen = True
        rows.append(make_finding(
            tool="egress-fingerprint-check",
            title=f"Egress proxy active via {k}: {red}",
            severity="info",
            description=("Every skill request of this process goes through that "
                         "proxy (per-skill round-robin is handled by the "
                         "orchestrator --proxies). Credentials are redacted "
                         "in this output."),
            target_url=target, evidence_kind="self-check",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=0,
            extra={"category": "EGRESS", "safety_class": "1-request",
                   "proxy": red}))
    if socks_seen and not pysocks_ok:
        rows.append(make_finding(
            tool="egress-fingerprint-check",
            title="Egress socks5 without PySocks: requests go direct",
            severity="medium",
            description=("The built-in urllib does not support socks5; without "
                         "PySocks requests do NOT go through the proxy (the real IP "
                         "is used): not silent, but the operation does "
                         "not go as planned. pip install pysocks."),
            target_url=target, evidence_kind="self-check",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=1,
            extra={"category": "EGRESS", "safety_class": "1-request"}))

    # 4. Echo (optional, 1 request): UA sent vs UA seen by the server
    echo_meta = None
    if echo_result is not None:
        seen = echo_result.get("seen_ua")
        headers = echo_result.get("headers", {})
        status = echo_result.get("status")
        if echo_result.get("error"):
            rows.append(make_finding(
                tool="egress-fingerprint-check",
                title=f"Echo target cannot be verified: {target}",
                severity="info",
                description=(f"{echo_result['error']}: the echo endpoint "
                             "must echo the request headers back (e.g. "
                             "an httpbin-style /headers in your own lab); "
                             "without that there is no claim (zero-FP)."),
                target_url=target, evidence_kind="self-check",
                finding_class="posture", confidence=1.0,
                status="unconfirmed", verdict=1,
                extra={"category": "EGRESS", "safety_class": "1-request"}))
        elif seen is None:
            rows.append(make_finding(
                tool="egress-fingerprint-check",
                title=f"Target response carries no UA echo: {target}",
                severity="info",
                description=("A 200 response, but the header/body does not carry "
                             "the User-Agent that was sent: the endpoint is not "
                             "an echo; switch to your own echo endpoint "
                             "to verify. No claim."),
                target_url=target, evidence_kind="self-check",
                finding_class="posture", confidence=1.0,
                status="unconfirmed", verdict=1,
                extra={"category": "EGRESS", "safety_class": "1-request",
                       "status": status}))
        elif seen == ua:
            rows.append(make_finding(
                tool="egress-fingerprint-check",
                title="The server sees the same UA that was sent",
                severity="info",
                description="The egress identity reaches the server intact.",
                target_url=target, evidence_kind="differential",
                finding_class="posture", confidence=1.0,
                status="confirmed", verdict=0,
                extra={"category": "CLEAR", "safety_class": "1-request"}))
        else:
            rows.append(make_finding(
                tool="egress-fingerprint-check",
                title="The UA that reaches the server DIFFERS from the one sent",
                severity="medium",
                description=("Something on the path changes the identity "
                             "(a transparent proxy / middleware): "
                             "reproduced via your own echo "
                             "endpoint. Check the egress chain."),
                target_url=target, evidence_kind="differential",
                finding_class="posture", confidence=1.0,
                status="confirmed", verdict=2,
                extra={"category": "EGRESS", "safety_class": "1-request"}))
        echo_meta = {"seen_ua": (seen or "")[:120],
                     "headers": redact_headers(headers),
                     "status": status}

    meta = {"ua": ua, "os_host": os_name, "proxies": proxy_meta,
            "pysocks": pysocks_ok,
            "requests": 1 if echo_result is not None else 0}
    if echo_meta is not None:
        meta["echo"] = echo_meta
    return rows, meta


def fetch_echo(target: str, timeout: float = 20.0) -> dict:
    """1 GET to your own echo endpoint; returns the UA the server
    sees (from an echo header or the body). NO retries: one request."""
    ua = user_agent()
    try:
        req = urllib.request.Request(target, headers={"User-Agent": ua})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            headers = {k.lower(): v for k, v in r.headers.items()}
            body = r.read(65536).decode(errors="replace")
        seen = None
        for k in ("user-agent", "x-sent-user-agent"):
            if k in headers:
                seen = headers[k]
                break
        if seen is None and ua in body:
            seen = ua
        return {"status": r.status, "headers": headers, "seen_ua": seen}
    except Exception as e:
        return {"status": None, "headers": {},
                "error": f"__error__ {type(e).__name__}: {e}"}


def main():
    ap = argparse.ArgumentParser(description="[SAFETY: 1-request] egress-fingerprint-check")
    ap.add_argument("--out", default="egress_fingerprint_check_findings.json")
    ap.add_argument("--target", default=None,
                    help="URL of your own echo endpoint (optional, 1 request)")
    args = ap.parse_args()
    target = (args.target or "").strip() or None
    echo = fetch_echo(target) if target else None
    rows, meta = audit(target, echo)
    meta["safety_class"] = "1-request"
    write_findings(args.out, rows, meta)
    n_req = meta["requests"]
    print(f"egress-fingerprint-check: {len(rows)} findings "
          f"({n_req} request) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
