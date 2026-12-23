r"""[SAFETY: read-only] ws_handshake_audit — OFFLINE audit of WebSocket handshake
evidence for CSWSH/missing auth/plaintext (T1559.100? — the OWASP
A01/A05 domain; the real-time communication class). NO network.

Input -> mechanism -> output:
  - Input : a JSON file (array) or JSONL, one object per line:
      (a) handshake: {"url": "ws(s)://...", "status": 101|403|...,
          "request_headers": {...}, "response_headers": {...}}
          (headers case-insensitive; optional fields per check type)
      (b) page: {"url": "https://...", "html": "<...>"}
          — ws:// references are searched in HTTPS pages (mixed transport).
  - Mechanism: deterministic per-record checks + small correlations:
    an evil Origin answered with 101 = CSWSH; an accepted handshake without
    credentials = no auth at upgrade; key/RFC requirements not
    honoured = loose validation; URL queries carrying tokens = credentials in the
    URL; ws:// references in https pages = mixed transport.
  - Output: findings {check, severity, url, message} + stats + notes
    (the WS message domain — per-message authz, rate limits, content injection —
    needs a live session, recorded explicitly, NOT concluded as clear).

Checks:
  cswsh-origin-unvalidated (high) : a probe with a foreign/evil Origin answered
                                    101 Switching Protocols — hijack
                                    of browser sessions via an attacker page.
  nonconform-key-accepted  (high) : upgrade 101 without Sec-WebSocket-Key
                                    in the request (RFC 6455 requires it).
  anon-handshake-accepted  (medium): upgrade 101 without any cookie/authorization
                                    in the request (the endpoint may really
                                    be public — context review).
  ws-plaintext             (medium): ws:// endpoints (not wss://).
  mixed-ws-on-https-page   (medium): https:// pages referencing ws://.
  token-in-query           (medium): token/key/auth/secret di query URL.
  permessage-deflate       (low)   : compression negotiated (a CRIME-like
                                    side channel when the content is secret).
  subprotocol-echo         (low)   : Sec-WebSocket-Protocol request
                                    echoed in full (loose negotiation).

Fail-closed:
  - Invalid evidence / zero parsed records -> exit 2.
  - 4xx status with an evil Origin is recorded in notes (origin ENFORCED —
    positive evidence, not darkness).
  - Message-level authz & rate limits cannot be assessed from handshake
    evidence — recorded as unassessed coverage.

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.

Usage:
  python tools/ws_handshake_audit.py --evidence handshake-evidence.jsonl
  python tools/ws_handshake_audit.py --evidence burp.json --fail-on medium
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.ws-handshake-audit/1"
MAX_FILE_BYTES = 16 * 1024 * 1024

_TOKEN_QUERY = re.compile(r"[?&](token|key|auth|secret|jwt|session)=", re.I)
_RE_WS_REF = re.compile(r"""["']ws://[^"'\s]+["']""", re.I)


def _norm_headers(headers: "dict | None") -> "dict[str, str]":
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        if isinstance(k, str) and isinstance(v, str):
            out[k.lower()] = v
    return out


def load_evidence(path: Path) -> "list[dict]":
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ValueError(f"evidence unreadable: {exc}") from exc
    if len(raw.encode("utf-8")) > MAX_FILE_BYTES:
        raise ValueError("evidence exceeds size limit")
    stripped = raw.strip()
    if not stripped:
        raise ValueError("empty evidence")
    if stripped.startswith("["):
        try:
            records = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON array: {exc}") from exc
    else:
        records = []
        for lineno, line in enumerate(raw.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"JSONL line {lineno} is invalid: {exc}") from exc
    if not isinstance(records, list):
        raise ValueError("JSON is not an array")
    valid: list[dict] = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        if isinstance(rec.get("url"), str) and isinstance(rec.get("html"), str):
            valid.append({"kind": "page", "url": rec["url"],
                          "html": rec["html"]})
        elif isinstance(rec.get("url"), str) and "status" in rec:
            valid.append({
                "kind": "handshake", "url": rec["url"],
                "status": rec["status"],
                "req": _norm_headers(rec.get("request_headers")),
                "resp": _norm_headers(rec.get("response_headers")),
            })
    if not valid:
        raise ValueError(
            "zero valid records (needs handshake url+status or page "
            "url+html)")
    return valid


def _auth_cookie_present(req: "dict[str, str]") -> bool:
    return any(h in req for h in ("cookie", "authorization",
                                  "sec-websocket-protocol-token",
                                  "x-api-key"))


def analyze(evidence: "list[dict]") -> "dict":
    findings: "list[dict]" = []
    n_handshake = 0
    origin_enforced: "list[str]" = []

    for rec in evidence:
        if rec["kind"] == "page":
            for m in _RE_WS_REF.findall(rec["html"]):
                findings.append({
                    "check": "mixed-ws-on-https-page", "severity": "medium",
                    "url": rec["url"],
                    "message": (
                        f"The HTTPS page references the plaintext endpoint {m} — "
                        "mixed transport; ws:// frames are readable by a network "
                        "observer."),
                })
            continue

        n_handshake += 1
        url = rec["url"]
        status = rec["status"]
        req, resp = rec["req"], rec["resp"]
        try:
            status = int(status)
        except (TypeError, ValueError):
            status = None

        # CSWSH: a foreign Origin answered with 101.
        origin = req.get("origin", "")
        if origin and status == 101:
            # "evil"/"attacker"/non-target domains = a deliberately foreign probe.
            # The evidence is declared probe-evil by the recorder; recognised by
            # the X-Probe-Evil: 1 header OR an origin labelled evil/attacker.
            probe_evil = (
                req.get("x-probe-evil") == "1"
                or any(t in origin.lower() for t in ("evil", "attacker")))
            if probe_evil:
                findings.append({
                    "check": "cswsh-origin-unvalidated", "severity": "high",
                    "url": url,
                    "message": (
                        f"Upgrade 101 accepted with Origin '{origin}' "
                        "(foreign probe) — the Origin is not validated during the "
                        "handshake; an attacker page can open a WS using the "
                        "victim's cookies (CSWSH)."),
                })
            else:
                origin_enforced.append(f"{url} (origin {origin} -> {status})")
        elif origin and status in (403, 400):
            origin_enforced.append(f"{url} (origin {origin} -> {status})")

        # RFC 6455: an upgrade without Sec-WebSocket-Key accepted.
        if status == 101 and "sec-websocket-key" not in req:
            findings.append({
                "check": "nonconform-key-accepted", "severity": "high",
                "url": url,
                "message": (
                    "Upgrade 101 without Sec-WebSocket-Key in the request — "
                    "loose handshake validation (RFC 6455 §4.2.1 requires the "
                    "key); the server accepts non-conformant clients."),
            })

        # Anonymous upgrade accepted.
        if status == 101 and not _auth_cookie_present(req):
            findings.append({
                "check": "anon-handshake-accepted", "severity": "medium",
                "url": url,
                "message": (
                    "Upgrade 101 without cookie/authorization — no "
                    "auth at the handshake; the endpoint may really be public "
                    "(review the context), if its data is private this is access "
                    "without identity."),
            })

        # Transport plaintext + token di URL.
        if url.lower().startswith("ws://"):
            findings.append({
                "check": "ws-plaintext", "severity": "medium",
                "url": url,
                "message": "ws:// endpoint (no TLS) — frames are readable by a "
                           "network observer.",
            })
        if _TOKEN_QUERY.search(url):
            findings.append({
                "check": "token-in-query", "severity": "medium",
                "url": url,
                "message": (
                    "Credentials in the URL query (token/key/auth=...) — the URL "
                    "is stored in proxy/browser logs/history."),
            })

        # Extensions & subprotocols.
        ext = resp.get("sec-websocket-extensions", "")
        if "permessage-deflate" in ext.lower():
            findings.append({
                "check": "permessage-deflate", "severity": "low",
                "url": url,
                "message": (
                    "permessage-deflate compression negotiated — when "
                    "frames carry secrets together with controlled data, "
                    "a compression side channel (CRIME-like) is possible; disable it "
                    "if not required."),
            })
        req_proto = req.get("sec-websocket-protocol", "")
        resp_proto = resp.get("sec-websocket-protocol", "")
        if req_proto and resp_proto and req_proto.strip() == resp_proto.strip():
            findings.append({
                "check": "subprotocol-echo", "severity": "low",
                "url": url,
                "message": (
                    f"Sec-WebSocket-Protocol '{req_proto}' echoed in full — "
                    "negotiation without a whitelist; clients can choose "
                    "arbitrary subprotocols."),
            })

    notes: "list[str]" = []
    if origin_enforced:
        notes.append(
            "origin ENFORCED on: " + "; ".join(origin_enforced))
    if n_handshake:
        notes.append(
            "message-level authz (IDOR/channel subscribe), rate limits, and "
            "frame content injection need a live WS session — not assessed from "
            "handshake evidence, do not conclude it is clear from this darkness.")
    else:
        notes.append("no handshake records in the evidence — the checks only "
                     "touch page references.")

    return {"findings": findings, "notes": notes,
            "handshakes": n_handshake}


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="WebSocket handshake evidence audit (offline, zero network).")
    ap.add_argument("--evidence", required=True,
                    help="JSON array / JSONL evidence (handshake url+status"
                         "+headers, or page url+html)")
    ap.add_argument("--fail-on", default="high",
                    choices=["low", "medium", "high"],
                    help="minimum severity that triggers exit 1 (default high)")
    ap.add_argument("--out", default=None,
                    help="write the JSON report to a file (default stdout)")
    args = ap.parse_args(argv)

    path = Path(args.evidence)
    try:
        evidence = load_evidence(path)
    except ValueError as exc:
        print(json.dumps({
            "schema": SCHEMA, "error": str(exc), "source": str(path),
        }, ensure_ascii=False), file=sys.stderr)
        return 2

    result = analyze(evidence)
    threshold = SEVERITY_ORDER[args.fail_on]
    hit = [f for f in result["findings"]
           if SEVERITY_ORDER.get(f["severity"], 0) >= threshold]
    report = {
        "schema": SCHEMA,
        "source": str(path),
        "handshakes": result["handshakes"],
        "findings": result["findings"],
        "notes": result["notes"],
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
