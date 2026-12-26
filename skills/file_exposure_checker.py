"""[SAFETY: bounded-requests] file-exposure-checker — backup/SCM file
exposed on common paths (CWE-538/200) — ported from legacy dir_probe.

5 GETs (one per candidate path, matching the bounded-requests budget
estimate). ZERO-FP: a path counts as EXPOSED only when the status is
200 AND the response body matches that file's characteristic shape
(magic/signature), not a generic error/login page:

  /.git/config    -> a "[core]" / "[branch" / "[remote" line
  /.env           -> KEY=value lines (>=1, key of letters/underscores)
  /.svn/wc.db     -> SQLite magic "SQLite format 3"
  /.DS_Store      -> Bud1 magic
  /backup.zip     -> PK\x03\x04 magic

Fail-closed: 404/403/redirect = not a finding (CLEAR).
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

UA = user_agent()
MAX_PATHS = 5  # = orchestrator bounded-requests estimate; do not exceed

# (path, name, body-shape check) — the shape check is what makes it zero-FP
CANDIDATES = [
    ("/.git/config", "git-config",
     lambda b: any(f"[{s}" in b for s in ("core", "branch", "remote"))),
    ("/.env", "dotenv",
     lambda b: any(__import__("re").match(r"[A-Za-z_][A-Za-z0-9_]*\s*=",
                                          line) for line in b.splitlines())),
    ("/.svn/wc.db", "svn-wcdb",
     lambda b: b.startswith("SQLite format 3")),
    ("/.DS_Store", "ds-store",
     lambda b: b.startswith(b"\x00\x00\x00\x01Bud1".decode("latin-1"))),
    ("/backup.zip", "backup-archive",
     lambda b: b.startswith("PK\x03\x04")),
]


def probe(base_url: str, timeout: float = 15.0) -> dict:
    """ONE GET per candidate path (max 5). Returns {path: result}."""
    out: dict = {}
    for path, name, _check in CANDIDATES[:MAX_PATHS]:
        req = urllib.request.Request(base_url.rstrip("/") + path,
                                     headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read(4096).decode("utf-8", "replace")
                out[path] = {"status": r.status, "body": body}
        except urllib.error.HTTPError as e:
            out[path] = {"status": e.code, "body": ""}
        except Exception as exc:
            out[path] = {"status": None, "error": f"{type(exc).__name__}"}
    return out


def audit(base_url: str, results: dict) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    shape_by_path = {p: n for p, n, _ in CANDIDATES}
    exposed = []
    for path, res in results.items():
        check = next((c for p, _n, c in CANDIDATES if p == path), None)
        if res.get("status") == 200 and check and check(res.get("body", "")):
            name = shape_by_path[path]
            exposed.append(path)
            rows.append(make_finding(
                tool="file-exposure-checker",
                title=f"Sensitive file exposed on {base_url}{path} ({name})",
                severity="medium",
                description=f"File '{name}' is exposed without "
                            f"authentication at {path} — the body matches "
                            "that file's characteristic shape (signature "
                            "check, not a generic page). Repo "
                            "metadata/.env/backup = an attack map + "
                            "potential credentials (lead).",
                recommendation="Block public access to SCM/backup paths "
                               "(web server rule), move them outside the "
                               "webroot, drop them from the deploy.",
                cwe="CWE-538",
                target_url=base_url.rstrip("/") + path,
                response=str(res.get("body", ""))[:300],
                evidence_kind="request-response", finding_class="weakness",
                confidence=1.0, status="confirmed", verdict=1,
                extra={"category": "EXPOSURE", "safety_class":
                       "bounded-requests", "file_kind": name,
                       "path": path}))
    silent = [p for p, r in results.items() if r.get("status") is None]
    unknown = bool(silent) and not exposed
    rows.append(make_finding(
        tool="file-exposure-checker",
        title=f"File exposure posture on {base_url}",
        severity="info",
        description=(f"{len(exposed)} of {len(results)} candidate paths "
                     f"are exposed: {exposed}" if exposed else
                     f"{len(silent)} of {len(results)} candidate paths did "
                     f"not answer, so they were not checked: {silent}"
                     if silent else
                     "No backup/SCM file is exposed on the 5 candidate "
                     "paths (CLEAR, inventory)."),
        target_url=base_url,
        response=json.dumps({p: r.get("status") for p, r in
                             results.items()})[:300],
        evidence_kind="request-response", finding_class="posture",
        confidence=1.0, status="unconfirmed" if unknown else "confirmed",
        verdict=1 if exposed else 0,
        extra={"category": "EXPOSURE" if exposed else
               "MISC" if unknown else "CLEAR",
               "safety_class": "bounded-requests",
               "exposed": exposed, "checked": len(results) - len(silent),
               "not_answered": silent}))
    return rows, {"url": base_url, "requests": len(results),
                  "exposed": exposed}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="file_exposure_findings.json")
    args = ap.parse_args()
    results = probe(args.url)
    rows, meta = audit(args.url, results)
    write_findings(args.out, rows, {**meta,
                                    "safety_class": "bounded-requests"})
    print(f"file-exposure-checker: {len(rows)} findings "
          f"({len(meta.get('exposed', []))} exposed, "
          f"{meta.get('requests', 0)} requests) "
          f"-> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
