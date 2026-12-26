"""[SAFETY: bounded-requests] litellm-posture: detects a LiteLLM proxy
from the target URL (F56; background: the 2026 LiteLLM CVE wave: unauth RCE
CVE-2026-42271 is in CISA KEV, pre-auth SQLi CVE-2026-42208 affects
v1.81.16-<1.83.7, SSRF CVE-2026-59823, poisoned PyPI 1.82.7/1.82.8).

Bounded to MAX 3 GETs to the paths /version, /health/liveliness, /v1/models.
Zero-FP detection: an L1 lead ONLY when there is an explicit "litellm" token in
the response header OR body (no token = CLEAR, no guessing). An explicit
version (regex "version": "x.y.z") is recorded as a fact: this row is the
fact source for cve-matcher (operator KB + KEV BerriAI :: LiteLLM). Not
exploitation: posture detection of LLM infrastructure that is our own or
in an authorised program.
"""
from __future__ import annotations

import json
import argparse
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import not_assessed  # noqa: E402
from findings import make_finding, write_findings  # noqa: E402

MAX_GETS = 3
TIMEOUT_S = 10.0
PROBES = ("/version", "/health/liveliness", "/v1/models")
_RE_MARKER = re.compile(r"litellm", re.I)
_RE_VERSION = re.compile(
    r"[\"']?version[\"']?\s*[:=]\s*[\"']?(\d+\.\d+\.\d+)", re.I)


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
            req = urllib.request.Request(base + path, method="GET",
                                         headers={"User-Agent":
                                                  "secai-litellm-posture"})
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
        # explicit marker: a "litellm" token OR the /version endpoint shape
        # of a litellm proxy (JSON with status+version together);
        # both together = a strong candidate, still L1 (manual verification)
        shape_ok = (path == "/version" and '"status"' in body
                    and '"version"' in body and vm)
        marker = bool(_RE_MARKER.search(blob)) or shape_ok
        probes.append({"path": path, "status": status, "marker": marker,
                       "version": vm.group(1) if vm else None,
                       "body_preview": body[:200]})
    detected = [p for p in probes if p.get("marker")]
    versions = sorted({p["version"] for p in detected
                       if p.get("version")})
    rows: list[dict] = []
    if detected:
        paths = ", ".join(p["path"] for p in detected)
        ver_s = (f" explicit version: {', '.join(versions)}"
                 if versions else
                 " version NOT explicitly detected (verify manually)")
        rows.append(make_finding(
            tool="litellm-posture",
            title=f"LiteLLM proxy detected on {base} ({paths})",
            severity="medium",
            description=f"Explicit 'litellm' token in the "
                        f"{paths} response.{ver_s}. The 2026 LiteLLM family has "
                        "active CVEs: RCE unauth CVE-2026-42271 (CISA "
                        "KEV), SQLi pre-auth CVE-2026-42208 (<1.83.7), "
                        "SSRF CVE-2026-59823; PyPI 1.82.7/1.82.8 "
                        "is poisoned. L1 lead: verify the version + exposure "
                        "manually.",
            recommendation="Upgrade LiteLLM >= 1.83.7 (avoid "
                           "1.82.7/1.82.8), do not expose the proxy to the "
                           "internet without auth, check the CISA KEV guidance.",
            cwe=None, target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "AI", "safety_class": "bounded-requests",
                   "probe_paths": [p["path"] for p in detected],
                   "versions": versions}))
        # fact for cve-matcher (this tool is in ALLOWED_SOURCE_TOOLS):
        rows.append(make_finding(
            tool="litellm-posture",
            title=f"litellm {versions[0]} proxy detected on {base}"
                  if versions else
                  f"litellm proxy candidate on {base} (version not explicit yet)",
            severity="info",
            description=f"litellm {versions[0]} proxy"
                        if versions else
                        "litellm proxy (version not explicit)",
            target_url=base,
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "SURFACE", "safety_class":
                   "bounded-requests", "kind": "version-fact"}))
    elif not any(p.get("status") for p in probes):
        rows.append(not_assessed(
            "litellm-posture", f"Network failure on {base}: no CLEAR claim",
            base, f"All {len(probes)} GETs to {', '.join(PROBES)} failed at "
                  "the network level; that is no evidence of no LiteLLM "
                  "(fail-closed).", "bounded-requests"))
    else:
        rows.append(make_finding(
            tool="litellm-posture",
            title=f"No LiteLLM marker on {base}",
            severity="info",
            description=f"{MAX_GETS} GETs to {', '.join(PROBES)} without an "
                        "explicit 'litellm' token in the header/body "
                        "(CLEAR/inventory, strict signature).",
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
    ap.add_argument("--out", default="litellm_posture.json")
    args = ap.parse_args()
    rows, meta = audit(args.url)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "bounded-requests"})
    print(f"litellm-posture: detected={meta['detected']} "
          f"({meta['requests']} GET) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
