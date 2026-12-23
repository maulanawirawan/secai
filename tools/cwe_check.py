"""[F43] CWE check — audits CWE references in code against the local MITRE catalogue.

A reliable product = does not cite outdated knowledge: every
"CWE-xxx" in skills/tools/core + registry.json is verified against
the MITRE catalogue (assets/intel/cwe-1000.csv, synced by intel_sync):
  - ID missing from the catalogue = lead (typo/invalid ID);
  - ID with Deprecated status = lead (stale reference — move to
    its successor in the catalogue);
  - all clean = a single CLEAR row (inventory).
ZERO requests (local catalogue); missing catalogue = an audit row
"run intel_sync", not a crash. Contract: (rows, meta).

Usage:
  python tools/intel_sync.py --components cwe     # once (TTL 7 days)
  python tools/cwe_check.py --out findings/cwe-check.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "tools"))

from findings import make_finding, write_findings  # noqa: E402
import intel_sync  # noqa: E402

DEFAULT_PATHS = ["skills", "tools", "core", "skills/registry.json"]
_RE_CWE = re.compile(r"CWE-\d{1,5}")


def collect_cwe_refs(rel_paths: list[str]) -> dict[str, list[str]]:
    """Collect CWE references from allowlisted files/dirs -> {cwe: [file]}.
    A dir = recursive *.py; a file = a single file (py/json)."""
    refs: dict[str, list[str]] = {}
    seen_files: set[Path] = set()
    for rel in rel_paths:
        p = ROOT / rel
        if p.is_dir():
            files = sorted(p.rglob("*.py"))
        elif p.is_file():
            files = [p]
        else:
            continue
        for f in files:
            if f in seen_files or f.name == "cwe_check.py":
                continue  # the audit is not a reference source
            seen_files.add(f)
            try:
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel_s = f.relative_to(ROOT).as_posix()
            for m in _RE_CWE.finditer(text):
                refs.setdefault(m.group(0), []).append(rel_s)
    return refs


def check_cwes(refs: dict[str, list[str]],
               catalog: dict[str, dict] | None) -> tuple[list[dict], dict]:
    """Pure: references x catalogue -> (rows, meta). catalog None/{} without
    a file = a fail-closed audit row (not a clean claim)."""
    rows: list[dict] = []
    if catalog is None:
        rows.append(make_finding(
            tool="cwe-check",
            title="CWE catalogue not available — audit skipped",
            severity="medium",
            description="assets/intel/cwe-1000.csv is missing; CWE references "
                        "in code can NOT be verified (fail-closed, "
                        "no clean claim).",
            recommendation="python tools/intel_sync.py --components cwe",
            target_url="intel:cwe",
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "CWE-CHECK", "catalog_missing": True}))
        return rows, {"refs": len(refs), "catalog_missing": True,
                      "unknown": 0, "deprecated": 0, "clean": 0}

    unknown = {c: fs for c, fs in refs.items() if c not in catalog}
    deprecated = {c: fs for c, fs in refs.items()
                  if c in catalog and catalog[c].get("status") == "Deprecated"
                  and c not in unknown}
    for c, fs in sorted(unknown.items()):
        rows.append(make_finding(
            tool="cwe-check",
            title=f"Reference {c} unknown to the MITRE catalogue",
            severity="medium",
            description=f"{c} is not in the CWE catalogue ({len(catalog)} "
                        "entries) — probably a typo or an invalid ID. "
                        f"Used in: {', '.join(sorted(set(fs))[:4])}.",
            recommendation="Fix the ID according to the current MITRE catalogue.",
            cwe=None, target_url="intel:cwe",
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "CWE-CHECK", "cwe": c, "kind": "unknown",
                   "files": sorted(set(fs))[:8]}))
    for c, fs in sorted(deprecated.items()):
        rows.append(make_finding(
            tool="cwe-check",
            title=f"Reference {c} is stale (Deprecated in the MITRE catalogue)",
            severity="low",
            description=f"{c} ({catalog[c].get('name', '')}) has "
                        "Deprecated status — outdated knowledge; the catalogue "
                        f"points to its successor. Used in: "
                        f"{', '.join(sorted(set(fs))[:4])}.",
            recommendation="Follow the successor entry in the MITRE catalogue.",
            cwe=c, target_url="intel:cwe",
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "CWE-CHECK", "cwe": c,
                   "kind": "deprecated", "files": sorted(set(fs))[:8]}))
    if not rows:
        rows.append(make_finding(
            tool="cwe-check",
            title=f"All CWE references are valid ({len(refs)} unique IDs, "
                  "local MITRE catalogue)",
            severity="info",
            description=f"All {len(refs)} unique CWE IDs in the code are listed "
                        "in the MITRE catalogue and none are Deprecated "
                        "(CLEAR/inventory).",
            target_url="intel:cwe",
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR"}))
    meta = {"refs": len(refs), "catalog_missing": False,
            "unknown": len(unknown), "deprecated": len(deprecated),
            "clean": len(refs) - len(unknown) - len(deprecated),
            "catalog_entries": len(catalog)}
    return rows, meta


def knowledge_audit() -> tuple[list[dict], dict]:
    """Repo-wide audit for the orchestrator (nightrun/report_pack): the local
    catalogue when present, None when not (fail-closed audit row)."""
    cat_path = ROOT / "assets" / "intel" / "cwe-1000.csv"
    catalog = intel_sync.load_cwe_catalog() if cat_path.exists() else None
    refs = collect_cwe_refs(DEFAULT_PATHS)
    return check_cwes(refs, catalog)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="findings/cwe-check.json")
    ap.add_argument("--paths", nargs="*", default=DEFAULT_PATHS,
                    help="files/dirs to audit (default skills+tools+core)")
    args = ap.parse_args()

    catalog_path = ROOT / "assets" / "intel" / "cwe-1000.csv"
    catalog = intel_sync.load_cwe_catalog() if catalog_path.exists() else None
    refs = collect_cwe_refs(args.paths)
    rows, meta = check_cwes(refs, catalog)
    write_findings(args.out, rows,
                   {**meta, "run": "cwe-check", "safety_class": "read-only",
                    "requests": 0})
    print(f"cwe-check: {meta['refs']} ref | unknown={meta['unknown']} "
          f"deprecated={meta['deprecated']} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
