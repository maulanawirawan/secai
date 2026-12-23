"""[F37] Egress preflight — checks the health of outbound paths BEFORE a scan.

Problem solved (from the 2026-10-19 live-target demo): 4 of 17
skills failed purely because of the environment (UDP 53 blocked by a VPN, CDX timeout),
and report readers had no way to tell "target problem" apart from
"local network problem". The preflight answers this ONCE at the start of a run:
  - DoH 443  : HTTPS to a public resolver (the path that almost always gets through)
  - UDP 53   : classic DNS (often blocked by VPNs/corporate networks)
  - TCP 53   : AXFR path (needed by dns-axfr-check)
Result: JSON status + a list of impacts per capability. ZERO requests to the target
— only to public resolver infrastructure (2-3 requests, bounded).

Usage:
  python tools/egress_preflight.py --out findings/egress-state.json
  python tools/egress_preflight.py --text   # print a summary
"""
from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import write_findings  # noqa: E402  (for --findings mode)
from ua import user_agent  # noqa: E402
import dns_light  # noqa: E402

UA = user_agent()
TIMEOUT = 5.0
PROBE_DOMAIN = "example.com"  # neutral test domain (RFC 2606)


def check_doh(timeout: float = TIMEOUT) -> dict:
    """DoH JSON (Cloudflare) over HTTPS 443."""
    url = ("https://cloudflare-dns.com/dns-query?name="
           f"{PROBE_DOMAIN}&type=A")
    req = urllib.request.Request(url, headers={
        "User-Agent": UA, "Accept": "application/dns-json"})
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read(4096).decode("utf-8", "replace"))
        ok = data.get("Status") == 0
        return {"check": "doh-443", "ok": ok,
                "detail": f"status={data.get('Status')}",
                "elapsed_s": round(time.monotonic() - t0, 2)}
    except Exception as exc:
        return {"check": "doh-443", "ok": False,
                "detail": type(exc).__name__, "elapsed_s": 0.0}


def check_udp53(timeout: float = TIMEOUT) -> dict:
    """Classic DNS over UDP 53 (often blocked by VPNs/corporate networks)."""
    t0 = time.monotonic()
    res = dns_light.udp_query("1.1.1.1", PROBE_DOMAIN, dns_light.QTYPE_A,
                              timeout=timeout)
    return {"check": "udp-53", "ok": res is not None,
            "detail": ("rcode=%d" % res["rcode"]) if res else "timeout/blocked",
            "elapsed_s": round(time.monotonic() - t0, 2)}


def check_tcp53(timeout: float = TIMEOUT) -> dict:
    """TCP 53 (AXFR path) — connect + a light query, only to 1.1.1.1."""
    t0 = time.monotonic()
    try:
        query = dns_light.build_query(PROBE_DOMAIN, dns_light.QTYPE_A)
        with socket.create_connection(("1.1.1.1", 53), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(struct.pack(">H", len(query)) + query)
            hdr = s.recv(2)
            ok = len(hdr) == 2
        return {"check": "tcp-53", "ok": ok,
                "detail": "answer received" if ok else "connection dropped",
                "elapsed_s": round(time.monotonic() - t0, 2)}
    except (OSError, ValueError):
        return {"check": "tcp-53", "ok": False,
                "detail": "timeout/blocked", "elapsed_s": 0.0}


# product capabilities affected when a given path is down
IMPACT = {
    "udp-53": ["classic DNS record reads (spf-dmarc-posture)"],
    "tcp-53": ["zone transfer AXFR (dns-axfr-check)"],
    "doh-443": ["DNS fallback + DoH sources"],
}


def run_preflight() -> dict:
    checks = [check_doh(), check_udp53(), check_tcp53()]
    blocked = [c["check"] for c in checks if not c["ok"]]
    impact: list[str] = []
    for c in checks:
        if not c["ok"]:
            impact.extend(IMPACT.get(c["check"], []))
    return {
        "checked_at_epoch": int(time.time()),
        "checks": checks,
        "all_ok": not blocked,
        "blocked": blocked,
        "impact": sorted(set(impact)),
        "note": ("all egress paths healthy" if not blocked else
                 f"{len(blocked)} paths blocked — affected skills "
                 "will go into the fail-closed section of the report (not a "
                 "target problem); retry when the network is healthy"),
    }


def render_text(state: dict) -> str:
    lines = ["Preflight egress:"]
    for c in state["checks"]:
        mark = "OK  " if c["ok"] else "FAIL"
        lines.append(f"  [{mark}] {c['check']:8} {c['detail']} "
                     f"({c['elapsed_s']}s)")
    if state["impact"]:
        lines.append("  impact: " + "; ".join(state["impact"]))
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=None,
                    help="write the state JSON to a file (for report_pdf --egress)")
    ap.add_argument("--text", action="store_true", help="print a summary")
    args = ap.parse_args()
    state = run_preflight()
    if args.text or not args.out:
        print(render_text(state))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(state, indent=1),
                                  encoding="utf-8")
        print(f"state egress -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
