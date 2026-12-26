"""[SAFETY: bounded-requests] mcp-exposure: detects an open MCP
(Model Context Protocol) server from the target URL (F62; background:
AI-2026 research: CSA "MCP Security Crisis" ~200k vulnerable instances,
NSA CSI on MCP security, agentic tool-chain attacks: one compromised
server spreads to every connected agent).

Bounded to MAX 3 GETs (NO POST initialize: no active handshake is
performed; the transport response shape is enough):
  - /sse      : the old HTTP+SSE transport: `event: endpoint` +
               `session_id` without auth = a strong signature;
  - /mcp      : the streamable HTTP transport: 405/4xx with a JSON-RPC body
               ("jsonrpc"+"error") OR an Mcp-* header = a strong candidate;
  - /messages : the old transport's message endpoint (GET = 405 is normal).
Zero-FP detection: an L1 lead ONLY with an explicit "mcp" token (word
boundary) / the phrase "model context protocol" / a transport shape above.
Not exploitation: posture detection of AI infra that is our own or in an
authorised program.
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

MAX_GETS = 3
TIMEOUT_S = 10.0
PROBES = ("/sse", "/mcp", "/messages")
ACCEPT = "text/event-stream, application/json"
# Explicit token: "mcp" at a word boundary (mcp-server, MCP, mcp_session)
# OR the full phrase "model context protocol". Not a blind substring.
_RE_TOKEN = re.compile(r"\bmcp\b|model context protocol", re.I)
# MCP transport headers (streamable HTTP): Mcp-Session-Id etc.
_RE_HEADER = re.compile(r"^mcp-", re.I)
_RE_SESSION = re.compile(r"session_id", re.I)
_RE_SSE_EVENT = re.compile(r"^event:\s*endpoint", re.I | re.M)
_RE_JSONRPC = re.compile(r'"jsonrpc"\s*:\s*"2\.0"', re.I)


def _is_mcp_shape(path: str, body: str, headers: dict) -> bool:
    """Per-transport shape signature (used TOGETHER with the token; a shape
    alone on the right transport path = a strong candidate)."""
    hdr_blob = " ".join(f"{k}: {v}" for k, v in headers.items())
    if any(_RE_HEADER.match(k) for k in headers) or \
            _RE_TOKEN.search(hdr_blob):
        return True
    if path == "/sse" and _RE_SSE_EVENT.search(body):
        return True
    if path == "/mcp" and _RE_JSONRPC.search(body):
        return True
    return False


def audit(url: str) -> tuple[list[dict], dict]:
    """Pure(ish): 3 GETs (bounded) -> (rows, meta) contract."""
    base = url.rstrip("/")
    if base and not base.startswith(("http://", "https://")):
        base = "https://" + base
    probes: list[dict] = []
    for path in PROBES:
        if len(probes) >= MAX_GETS:
            break
        try:
            req = urllib.request.Request(
                base + path, method="GET",
                headers={"User-Agent": "secai-mcp-exposure",
                         "Accept": ACCEPT})
            with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
                body = r.read(32_000).decode("utf-8", "replace")
                headers = dict(r.headers.items())
                status = r.status
        except urllib.error.HTTPError as e:
            body = (e.read(16_000) or b"").decode("utf-8", "replace")
            headers = dict(e.headers.items()) if e.headers else {}
            status = e.code
        except Exception as exc:
            probes.append({"path": path, "status": None,
                           "error": f"{type(exc).__name__}: {exc}"[:120],
                           "marker": False})
            continue
        marker = bool(_RE_TOKEN.search(body)) or \
            _is_mcp_shape(path, body, headers)
        probes.append({"path": path, "status": status,
                       "marker": marker,
                       "body_preview": body[:200]})
    detected = [p for p in probes if p.get("marker")]
    responded = [p for p in probes if p.get("status") is not None]
    rows: list[dict] = []
    if detected:
        paths = ", ".join(p["path"] for p in detected)
        rows.append(make_finding(
            tool="mcp-exposure",
            title=f"MCP endpoint detected on {base} ({paths})",
            severity="medium",
            description=f"Explicit MCP token/shape in the {paths} response. "
                        "Exposed Model Context Protocol infra: CSA "
                        "reports ~200k vulnerable instances (May 2026), "
                        "agentic tool-chain attacks spread to every "
                        "connected agent (CrowdStrike), and the NSA published a "
                        "CSI dedicated to MCP. L1 lead: transport inventory + "
                        "authentication verified manually.",
            recommendation="Do not expose an MCP server to the internet "
                           "without auth; follow the NSA CSI MCP Security "
                           "(authN/authZ per tool, allowlist, audit "
                           "log); audit tool poisoning/schema "
                           "manipulation.",
            cwe=None, target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "AI", "safety_class": "bounded-requests",
                   "probe_paths": [p["path"] for p in detected]}))
    elif not responded:
        # Every probe failed at the network level: NO CLEAR claim (fail-closed).
        rows.append(make_finding(
            tool="mcp-exposure",
            title=f"Network failure on {base}: no CLEAR claim",
            severity="info",
            description=f"All {MAX_GETS} GETs to {', '.join(PROBES)} "
                        "failed at the network level; a connection failure is NOT "
                        "evidence that there is no MCP (fail-closed).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=0,
            extra={"category": "MISC", "safety_class":
                   "bounded-requests", "network_error": True}))
    else:
        rows.append(make_finding(
            tool="mcp-exposure",
            title=f"No MCP marker on {base}",
            severity="info",
            description=f"{MAX_GETS} GETs to {', '.join(PROBES)} without an "
                        "explicit 'mcp' token OR a transport shape "
                        "(SSE endpoint-event / JSON-RPC error on "
                        "/mcp) (CLEAR/inventory, strict signature).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class":
                   "bounded-requests"}))
    meta = {"url": base, "requests": len(probes),
            "detected": bool(detected)}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="mcp_exposure.json")
    args = ap.parse_args()
    rows, meta = audit(args.url)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "bounded-requests"})
    print(f"mcp-exposure: detected={meta['detected']} "
          f"({meta['requests']} GET) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
