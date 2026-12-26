"""[SAFETY: bounded-requests] openwebui-posture: detects an open Open WebUI
(a web interface for Ollama/OpenAI-compatible backends) from the
target URL (F64b; background: AI infra recon: Open WebUI is often exposed
in public, carrying chat history + provider API keys in its configuration).

Bounded to MAX 3 GETs: /api/config, /api/version, /health.
Zero-FP detection: an L1 lead ONLY with an explicit "open-webui" /
"openwebui" / "open webui" token in the header/body. A generic
{"version":"x.y.z"} shape is NEVER a marker on its own (Ollama/Open WebUI
both use it: anti-FP across gateways). An explicit version from /api/version
is recorded as a fact for cve-matcher. Not exploitation: posture detection
of AI infra that is our own or in an authorised program.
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
PROBES = ("/api/config", "/api/version", "/health")
_RE_MARKER = re.compile(r"open[\-_ ]?webui", re.I)
_RE_VERSION = re.compile(r'[\"\']?version[\"\']?\s*:\s*'
                         r'[\"\']?(\d+\.\d+\.\d+)', re.I)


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
                headers={"User-Agent": "secai-openwebui-posture"})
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
                           "marker": False, "version": None})
            continue
        blob = body + " " + " ".join(f"{k}: {v}" for k, v in headers.items())
        vm = _RE_VERSION.search(blob)
        marker = bool(_RE_MARKER.search(blob))
        probes.append({"path": path, "status": status, "marker": marker,
                       "version": vm.group(1) if vm else None,
                       "body_preview": body[:200]})
    detected = [p for p in probes if p.get("marker")]
    versions = sorted({p["version"] for p in probes
                       if p.get("version")}) if detected else []
    responded = [p for p in probes if p.get("status") is not None]
    rows: list[dict] = []
    if detected:
        paths = ", ".join(p["path"] for p in detected)
        ver_s = (f" explicit version: {', '.join(versions)}"
                 if versions else
                 " version NOT explicitly detected (verify manually)")
        rows.append(make_finding(
            tool="openwebui-posture",
            title=f"Open WebUI detected on {base} ({paths})",
            severity="medium",
            description=f"Explicit 'open-webui' token in the "
                        f"{paths} response.{ver_s} An exposed Open WebUI carries "
                        "multi-user chat history + the connection config "
                        "for LLM providers (API keys on the server side). "
                        "L1 lead: verify the exposure + auth manually.",
            recommendation="Do not expose Open WebUI to the internet "
                           "without auth (ENABLE_SIGNUP=false, auth required); "
                           "track Open WebUI CVEs for the installed version.",
            cwe=None, target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "AI", "safety_class": "bounded-requests",
                   "probe_paths": [p["path"] for p in detected],
                   "versions": versions}))
        # fact for cve-matcher (allowlist += openwebui-posture):
        rows.append(make_finding(
            tool="openwebui-posture",
            title=f"open-webui {versions[0]} detected on {base}"
                  if versions else
                  f"open-webui candidate on {base} (version not explicit yet)",
            severity="info",
            description=f"open webui {versions[0]} instance"
                        if versions else
                        "open webui instance (version not explicit)",
            target_url=base,
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "AI", "safety_class": "bounded-requests",
                   "kind": "version-fact"}))
    elif not responded:
        # Every probe failed at the network level: NO CLEAR claim (fail-closed).
        rows.append(make_finding(
            tool="openwebui-posture",
            title=f"Network failure on {base}: no CLEAR claim",
            severity="info",
            description=f"All {MAX_GETS} GETs to {', '.join(PROBES)} "
                        "failed at the network level; a connection failure is NOT "
                        "evidence that there is no Open WebUI (fail-closed).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=0,
            extra={"category": "MISC", "safety_class":
                   "bounded-requests", "network_error": True}))
    else:
        rows.append(make_finding(
            tool="openwebui-posture",
            title=f"No Open WebUI marker on {base}",
            severity="info",
            description=f"{MAX_GETS} GETs to {', '.join(PROBES)} without an "
                        "explicit 'open-webui' token in the header/body "
                        "(CLEAR/inventory, strict signature: the generic "
                        "version shape is not counted).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class":
                   "bounded-requests"}))
    meta = {"url": base, "requests": len(probes),
            "detected": bool(detected), "versions": versions}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="openwebui_posture.json")
    args = ap.parse_args()
    rows, meta = audit(args.url)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "bounded-requests"})
    print(f"openwebui-posture: detected={meta['detected']} "
          f"({meta['requests']} GET) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
