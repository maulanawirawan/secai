"""[SAFETY: bounded-requests] vllm-posture: detects an open vLLM server
from the target URL (F64a; background: AI infra recon: vLLM is the most
common OpenAI-compatible serving engine; the Prometheus /metrics endpoint is
OPEN by default with dozens of "vllm:*" metrics (an info leak + a strong
signature), /v1/models without auth = a model inventory).

Bounded to MAX 3 GETs: /metrics, /version, /v1/models.
Zero-FP detection: an L1 lead ONLY with an explicit "vllm" token (including
the "vllm:" metric prefix on /metrics) in the header/body. The generic
OpenAI /v1/models shape is NEVER a marker on its own (litellm/vLLM/OpenAI
all use it: anti-FP across gateways). An explicit version from /version is
recorded as a fact for cve-matcher. Not exploitation: posture detection of
AI infra that is our own or in an authorised program.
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
PROBES = ("/metrics", "/version", "/v1/models")
_RE_MARKER = re.compile(r"\bvllm\b|vllm:", re.I)
_RE_VERSION = re.compile(r'[\"\']?version[\"\']?\s*[:=]\s*'
                         r'[\"\']?(\d+\.\d+\.\d+)', re.I)


def audit(url: str) -> tuple[list[dict], dict]:
    """Pure(ish): 3 GETs (bounded) -> (rows, meta) contract."""
    base = url.rstrip("/")
    if base and not base.startswith(("http://", "https://")):
        base = "https://" + base
    probes: list[dict] = []
    n_models = 0
    for path in PROBES:
        if len(probes) >= MAX_GETS:
            break
        try:
            req = urllib.request.Request(
                base + path, method="GET",
                headers={"User-Agent": "secai-vllm-posture"})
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
        if path == "/v1/models" and '"data"' in body and '"id"' in body:
            try:
                import json
                n_models = len(json.loads(body).get("data") or [])
            except Exception:  # noqa: BLE001
                n_models = 0
        probes.append({"path": path, "status": status, "marker": marker,
                       "version": vm.group(1) if vm else None,
                       "body_preview": body[:200]})
    detected = [p for p in probes if p.get("marker")]
    # The version comes from EVERY successful probe once the server is detected.
    versions = sorted({p["version"] for p in probes
                       if p.get("version")}) if detected else []
    responded = [p for p in probes if p.get("status") is not None]
    rows: list[dict] = []
    if detected:
        paths = ", ".join(p["path"] for p in detected)
        ver_s = (f" explicit version: {', '.join(versions)}"
                 if versions else
                 " version NOT explicitly detected (verify manually)")
        model_s = (f" {n_models} models served without auth"
                   if n_models else "")
        rows.append(make_finding(
            tool="vllm-posture",
            title=f"vLLM server detected on {base} ({paths})",
            severity="medium",
            description=f"Explicit 'vllm' token in the {paths} response."
                        f"{ver_s}.{model_s} An open Prometheus /metrics "
                        "= an operational info leak; /v1/models without auth "
                        "= an exposed model inventory. L1 lead: "
                        "verify the version + exposure manually.",
            recommendation="Do not expose vLLM to the internet without auth "
                           "(API key/gateway); turn off/close /metrics "
                           "to the public network; track vLLM CVEs "
                           "for the installed version.",
            cwe=None, target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "AI", "safety_class": "bounded-requests",
                   "probe_paths": [p["path"] for p in detected],
                   "versions": versions, "models_count": n_models}))
        # fact for cve-matcher (allowlist += vllm-posture):
        rows.append(make_finding(
            tool="vllm-posture",
            title=f"vllm {versions[0]} server detected on {base}"
                  if versions else
                  f"vllm server candidate on {base} (version not "
                  "explicit yet)",
            severity="info",
            description=f"vllm {versions[0]} server"
                        if versions else
                        "vllm server (version not explicit)",
            target_url=base,
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "AI", "safety_class": "bounded-requests",
                   "kind": "version-fact"}))
    elif not responded:
        # Every probe failed at the network level: NO CLEAR claim (fail-closed).
        rows.append(make_finding(
            tool="vllm-posture",
            title=f"Network failure on {base}: no CLEAR claim",
            severity="info",
            description=f"All {MAX_GETS} GETs to {', '.join(PROBES)} "
                        "failed at the network level; a connection failure is NOT "
                        "evidence that there is no vLLM (fail-closed).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=0,
            extra={"category": "MISC", "safety_class":
                   "bounded-requests", "network_error": True}))
    else:
        rows.append(make_finding(
            tool="vllm-posture",
            title=f"No vLLM marker on {base}",
            severity="info",
            description=f"{MAX_GETS} GETs to {', '.join(PROBES)} without an "
                        "explicit 'vllm' token in the header/body "
                        "(CLEAR/inventory, strict signature: the generic "
                        "OpenAI /v1/models shape is not counted).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class":
                   "bounded-requests"}))
    meta = {"url": base, "requests": len(probes),
            "detected": bool(detected), "versions": versions,
            "models_count": n_models}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="vllm_posture.json")
    args = ap.parse_args()
    rows, meta = audit(args.url)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "bounded-requests"})
    print(f"vllm-posture: detected={meta['detected']} "
          f"({meta['requests']} GET) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
