"""[SAFETY: bounded-requests] gitlab-posture — detects a self-managed
GitLab instance from the target URL (F61c; background: Black October
2026 — unauthenticated RCE CVE-2026-110264 CVSS 10.0, integer overflow
in regex compilation, present since GitLab 7.0/2014; as of 2026-10-25
not yet in the CISA KEV; its companion path traversal CVE-2026-85706
CVSS 10.0 is reported as actively exploited).

Bounded to a MAX of 3 GETs against the public paths /users/sign_in,
/help, /explore. Zero-FP detection: an L1 lead ONLY when an explicit
"gitlab" token appears in the response headers OR body (no token =
CLEAR, no guessing). An explicit version (a "gitlab" token next to an
x.y.z number) is recorded as a fact — that row becomes a fact source
for cve-matcher (operator KB, multi-branch CVE-2026-110264). Not
exploitation — posture detection for your own installation or an
authorized program.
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
PROBES = ("/users/sign_in", "/help", "/explore")
_RE_MARKER = re.compile(r"gitlab", re.I)
_RE_VERSION = re.compile(r"gitlab[ /v-]*(\d+\.\d+\.\d+)", re.I)

# Fixed reference text in the description (Black October 2026):
_CVE_NOTE = ("Self-managed GitLab Black October 2026 family: unauth "
             "RCE CVE-2026-110264 (CVSS 10.0, regex engine, fixed in "
             "18.11.13/19.0.10/19.1.9/19.2.9/19.3.6/19.4.3/19.5.1) + "
             "path traversal CVE-2026-85706 (CVSS 10.0, active).")


def audit(url: str) -> tuple[list[dict], dict]:
    """Mostly pure: 3 GETs (bounded) -> the (rows, meta) contract."""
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
                                                  "secai-gitlab-posture"})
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
    versions = sorted({p["version"] for p in detected
                       if p.get("version")})
    responded = [p for p in probes if p.get("status") is not None]
    rows: list[dict] = []
    if detected:
        paths = ", ".join(p["path"] for p in detected)
        ver_s = (f" explicit version: {', '.join(versions)}"
                 if versions else
                 " version NOT detected explicitly (verify manually)")
        rows.append(make_finding(
            tool="gitlab-posture",
            title=f"GitLab instance detected at {base} ({paths})",
            severity="medium",
            description=f"Explicit 'gitlab' token in the {paths} "
                        f"response.{ver_s}. {_CVE_NOTE} L1 lead — verify "
                        "the version + exposure manually.",
            recommendation="Verify the GitLab version manually; "
                           "self-managed < 18.11.13/19.0.10/19.1.9/"
                           "19.2.9/19.3.6/19.4.3/19.5.1 = patch "
                           "CVE-2026-110264 immediately (GitLab advisory "
                           "19.5.1).",
            cwe=None, target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "SURFACE", "safety_class":
                   "bounded-requests",
                   "probe_paths": [p["path"] for p in detected],
                   "versions": versions}))
        # fact for cve-matcher (this tool is in ALLOWED_SOURCE_TOOLS):
        rows.append(make_finding(
            tool="gitlab-posture",
            title=f"gitlab {versions[0]} instance detected at {base}"
                  if versions else
                  f"candidate gitlab instance at {base} (version not yet "
                  "explicit)",
            severity="info",
            description=f"gitlab {versions[0]} instance"
                        if versions else
                        "gitlab instance (version not explicit)",
            target_url=base,
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "SURFACE", "safety_class":
                   "bounded-requests", "kind": "version-fact"}))
    elif not responded:
        # Every probe failed on the network — NO CLEAR claim (fail-closed).
        rows.append(make_finding(
            tool="gitlab-posture",
            title=f"Network failure on {base} — no CLEAR claim",
            severity="info",
            description=f"{MAX_GETS} GETs to {', '.join(PROBES)} all "
                        "failed on the network; a connection failure is "
                        "NOT evidence of no-GitLab (fail-closed).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=0,
            extra={"category": "MISC", "safety_class":
                   "bounded-requests", "network_error": True}))
    else:
        rows.append(make_finding(
            tool="gitlab-posture",
            title=f"No GitLab marker on {base}",
            severity="info",
            description=f"{MAX_GETS} GETs to {', '.join(PROBES)} with "
                        "no explicit 'gitlab' token in the headers/body "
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
    ap.add_argument("--out", default="gitlab_posture.json")
    args = ap.parse_args()
    rows, meta = audit(args.url)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "bounded-requests"})
    print(f"gitlab-posture: detected={meta['detected']} "
          f"({meta['requests']} GET) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
