"""[SAFETY: bounded-requests] ollama-posture: detects an open Ollama API
from the target URL (F63; background: Probllama CVE-2024-37032
path-traversal RCE, fixed in 0.1.34 (Wiz/GHSA); thousands of Ollama servers
are exposed in public; CVE-2026-7482, a memory leak via crafted GGUF, targets
exposed servers).

Bounded to MAX 2 GETs: /api/version ({"version":"x.y.z"}) + /api/tags
(installed model inventory). Zero-FP detection: an L1 lead ONLY with an
explicit "ollama" token in the header/body OR the exclusive shape
(/api/tags JSON with "models"+"name"+"digest"). An explicit version
is recorded as a fact: this row becomes the fact source for cve-matcher
(operator KB CVE-2024-37032: v < 0.1.34). Model names are NOT put in the
finding (only the count: the inventory may be sensitive). Not exploitation:
posture detection of AI infra that is our own or in an authorised program.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

MAX_GETS = 2
TIMEOUT_S = 10.0
PROBES = ("/api/version", "/api/tags")
_RE_MARKER = re.compile(r"ollama", re.I)
_RE_VERSION = re.compile(r'[\"\']?version[\"\']?\s*:\s*'
                         r'[\"\']?(\d+\.\d+\.\d+)', re.I)


def _shape_ok(path: str, body: str) -> bool:
    """The exclusive Ollama shape without a token: /api/tags JSON with
    "models" holding "name"+"digest" items (the Ollama manifest format)."""
    if path != "/api/tags":
        return False
    try:
        doc = json.loads(body)
    except Exception:  # noqa: BLE001
        return False
    if not isinstance(doc, dict):
        return False
    models = doc.get("models")
    if not isinstance(models, list) or not models:
        return False
    return all(isinstance(m, dict) and "name" in m and "digest" in m
               for m in models)


def audit(url: str) -> tuple[list[dict], dict]:
    """Pure(ish): 2 GETs (bounded) -> (rows, meta) contract."""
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
                headers={"User-Agent": "secai-ollama-posture"})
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
        marker = bool(_RE_MARKER.search(blob)) or _shape_ok(path, body)
        if path == "/api/tags":
            try:
                n_models = len(json.loads(body).get("models") or [])
            except Exception:  # noqa: BLE001
                n_models = 0
        probes.append({"path": path, "status": status, "marker": marker,
                       "version": vm.group(1) if vm else None,
                       "body_preview": body[:200]})
    detected = [p for p in probes if p.get("marker")]
    # The version is taken from EVERY successful probe once the server is
    # detected: the version lives on /api/version, the shape marker on /api/tags.
    versions = sorted({p["version"] for p in probes
                       if p.get("version")}) if detected else []
    responded = [p for p in probes if p.get("status") is not None]
    rows: list[dict] = []
    if detected:
        paths = ", ".join(p["path"] for p in detected)
        ver_s = (f" explicit version: {', '.join(versions)}"
                 if versions else
                 " version NOT explicitly detected (verify manually)")
        model_s = (f" {n_models} installed models inventoried"
                   if n_models else "")
        rows.append(make_finding(
            tool="ollama-posture",
            title=f"Open Ollama API on {base} ({paths})",
            severity="medium",
            description=f"Explicit 'ollama' token/exclusive shape in the "
                        f"{paths} response.{ver_s}.{model_s} An Ollama API "
                        "without auth = exposed AI infra (Probllama "
                        "CVE-2024-37032 RCE, fix 0.1.34; CVE-2026-7482 "
                        "memory leak targets exposed servers). L1 "
                        "lead: verify the version + exposure manually.",
            recommendation="Upgrade Ollama >= 0.1.34 (latest); do not "
                           "expose 11434 to the internet; OLLAMA_HOST "
                           "127.0.0.1 + an authenticated reverse proxy when "
                           "remote access is needed.",
            cwe=None, target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "AI", "safety_class": "bounded-requests",
                   "probe_paths": [p["path"] for p in detected],
                   "versions": versions, "models_count": n_models}))
        # fact for cve-matcher (allowlist += ollama-posture):
        rows.append(make_finding(
            tool="ollama-posture",
            title=f"ollama {versions[0]} API detected on {base}"
                  if versions else
                  f"ollama API candidate on {base} (version not explicit yet)",
            severity="info",
            description=f"ollama {versions[0]} API"
                        if versions else
                        "ollama API (version not explicit)",
            target_url=base,
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "AI", "safety_class": "bounded-requests",
                   "kind": "version-fact"}))
    elif not responded:
        # Every probe failed at the network level: NO CLEAR claim (fail-closed).
        rows.append(make_finding(
            tool="ollama-posture",
            title=f"Network failure on {base}: no CLEAR claim",
            severity="info",
            description=f"All {MAX_GETS} GETs to {', '.join(PROBES)} "
                        "failed at the network level; a connection failure is NOT "
                        "evidence that there is no Ollama (fail-closed).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=0,
            extra={"category": "MISC", "safety_class":
                   "bounded-requests", "network_error": True}))
    else:
        rows.append(make_finding(
            tool="ollama-posture",
            title=f"No Ollama marker on {base}",
            severity="info",
            description=f"{MAX_GETS} GETs to {', '.join(PROBES)} without an "
                        "explicit 'ollama' token OR the exclusive shape "
                        "/api/tags (CLEAR/inventory, strict signature).",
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
    ap.add_argument("--out", default="ollama_posture.json")
    args = ap.parse_args()
    rows, meta = audit(args.url)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "bounded-requests"})
    print(f"ollama-posture: detected={meta['detected']} "
          f"({meta['requests']} GET) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
