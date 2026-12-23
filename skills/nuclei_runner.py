"""[SAFETY: active-probe — LAB-ONLY] nuclei adapter -> the findings.json contract.

A third-party scan engine (nuclei) behind the same contract: nuclei's JSONL
results are mapped to the single findings.json format. Community templates
become our AMMUNITION, while the verdict ladder, evidence and precision
metrics stay ours (the layer templates do not have).

Mapping (zero-FP):
  - only matcher-status=true lines become findings
  - a nuclei match = a CANDIDATE (status unconfirmed, L1 LEAD), not L3.
    Community template quality varies (word matchers on public pages
    can hit the wrong target); "Proof, not claims" = a third-party engine
    must not raise the verdict. Independent verification raises it.
  - the template severity maps directly; template metadata (id, tags,
    url, matched-at, curl-command) is carried as evidence & extension

Fail-closed: without --lab / LAB=1 -> refuses to run (active-probe).

Usage:
  python skills/nuclei_runner.py --target http://127.0.0.1:3000 \
      --templates assets/intel/nuclei-templates --out f.json \
      [--tags exposure,panel] [--severity critical,high,medium] [--lab]
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from findings import make_finding, write_findings  # noqa: E402

SEV_MAP = {"critical": "critical", "high": "high", "medium": "medium",
           "low": "low", "info": "info", "unknown": "info"}


def stage_kev_templates(tpl_dir: Path, kev_path: Path,
                        staging: Path) -> tuple[int, int]:
    """F9, intel priority: only templates that target CVEs in CISA KEV
    are staged (exploited in the wild = run first).
    Returns (number of staged templates, number of CVEs in KEV)."""
    kev = json.loads(Path(kev_path).read_text(encoding="utf-8"))
    cves = {v["cveID"] for v in kev.get("vulnerabilities", [])
            if v.get("cveID")}
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)
    staged = 0
    for y in list(tpl_dir.rglob("*.yaml")) + list(tpl_dir.rglob("*.yml")):
        try:
            text = y.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        hits = set(re.findall(r"CVE-\d{4}-\d{4,7}", text))
        if hits & cves:
            dest = staging / y.relative_to(tpl_dir)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(y, dest)
            staged += 1
    return staged, len(cves)


def parse_jsonl(raw: str) -> tuple[list[dict], list[str]]:
    """Valid JSONL lines + a list of broken lines (not dropped silently).
    2026-10 audit: a partial result must not pass as a complete scan;
    the parse status goes into the run metadata (complete/partial)."""
    rows, bad = [], []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            bad.append(line[:120])
    if bad:
        print(f"WARN: {len(bad)} invalid JSONL lines skipped", file=sys.stderr)
    return rows, bad


def to_findings(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        if r.get("matcher-status") is not True:
            continue  # nuclei also writes attempts that did not match
        info = r.get("info", {}) or {}
        sev = SEV_MAP.get(str(info.get("severity", "info")).lower(), "info")
        tid = r.get("template-id") or r.get("template") or "unknown"
        name = info.get("name") or tid
        matched = r.get("matched-at") or r.get("host") or ""
        out.append(make_finding(
            tool="nuclei",
            title=f"[{tid}] {name}",
            severity=sev,
            description=str(info.get("description") or
                            "Match from a nuclei template (deterministic request-response)."),
            recommendation="",
            target_url=r.get("host") or "",
            request=r.get("curl-command"),
            response=json.dumps({"matched-at": matched,
                                 "extracted": r.get("extracted-results")})[:400],
            poc=r.get("curl-command"),
            evidence_kind="request-response",   # candidate: L1 (evidence gate)
            finding_class="weakness",
            confidence=0.6,
            status="unconfirmed",
            lab_only=True,
            extra={
                "category": "NUCLEI",
                "safety_class": "active-probe",
                "template_id": tid,
                "template_path": r.get("template"),
                "cve_ids": info.get("classification", {}).get("cve-id"),
                "tags": info.get("tags", []),
                "matcher_name": r.get("matcher-name"),
                "type": r.get("type"),
            },
        ))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--target", required=True)
    ap.add_argument("--templates", required=True,
                    help="template corpus folder (from intel-sync)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--tags", default=None, help="template tag filter (comma-separated)")
    ap.add_argument("--severity", default="critical,high,medium",
                    help="template severity filter (default: critical,high,medium)")
    ap.add_argument("--rate-limit", type=int, default=50)
    ap.add_argument("--timeout", type=int, default=1200,
                    help="total timeout in seconds (default 1200)")
    ap.add_argument("--nuclei", default="nuclei",
                    help="path to the nuclei binary")
    ap.add_argument("--kev-only", action="store_true",
                    help="only templates that target CVEs in CISA KEV "
                         "(intel priority: exploited in the wild = first)")
    ap.add_argument("--kev", default=str(ROOT / "assets/intel/kev.json"),
                    help="KEV feed path (from intel-sync)")
    ap.add_argument("--lab", action="store_true",
                    help="REQUIRED: confirms the target is your own lab")
    args = ap.parse_args()

    import os
    if not args.lab and os.environ.get("LAB") != "1":
        print("DENIED: an active-probe skill needs --lab / LAB=1 "
              "(fail-closed: no lab authorisation, no run)", file=sys.stderr)
        return 3

    tpl_dir = Path(args.templates)
    if not tpl_dir.exists():
        print(f"template corpus missing: {tpl_dir}: run "
              "tools/intel_sync.py first (fail-closed)", file=sys.stderr)
        return 2

    kev_note = {"kev_only": False, "kev_templates": None}
    if args.kev_only:
        kev_path = Path(args.kev)
        if not kev_path.exists():
            print(f"KEV feed missing: {kev_path}: run "
                  "tools/intel_sync.py first (fail-closed)", file=sys.stderr)
            return 2
        staged, total_cves = stage_kev_templates(
            tpl_dir, kev_path, ROOT / "assets/intel/.kev-staging")
        if staged == 0:
            print("no template targets a CVE in KEV: "
                  "fail-closed (not a silent empty scan)", file=sys.stderr)
            return 4
        tpl_dir = ROOT / "assets/intel/.kev-staging"
        kev_note = {"kev_only": True, "kev_templates": staged,
                    "kev_cves": total_cves}
        print(f"KEV priority: {staged} template "
              f"from {total_cves} CVEs exploited in the wild")

    argv = [args.nuclei, "-u", args.target, "-templates", str(tpl_dir),
            "-jsonl", "-silent", "-nc",
            "-rl", str(args.rate_limit),
            "-severity", args.severity,
            "-no-color"]
    if args.tags:
        argv += ["-tags", args.tags]

    proc = subprocess.run(argv, capture_output=True, text=True,
                          timeout=args.timeout)
    if proc.returncode not in (0, 1):
        # nuclei exit 1 = a match in some versions; anything else is an error
        print(f"nuclei exit {proc.returncode}: "
              f"{(proc.stderr or '')[-400:]}", file=sys.stderr)
        return 1

    rows, bad_lines = parse_jsonl(proc.stdout)
    findings = to_findings(rows)
    write_findings(args.out, findings, {
        "target": args.target,
        "templates_dir": str(tpl_dir),
        "tags": args.tags,
        "severity_filter": args.severity,
        "method": "nuclei-jsonl",
        "requests": 0,  # skeleton: nuclei request count not tracked yet; the metrics quartet follows later
        "requests_untracked": True,
        # 2026-10 audit: a partial scan does not pass as complete
        "parse_status": "partial" if bad_lines else "complete",
        "parse_bad_lines": bad_lines,
        "safety_class": "active-probe",
        "lab": bool(args.lab or os.environ.get("LAB") == "1"),
        **kev_note,
    })
    print(f"nuclei-runner: {len(findings)} findings "
          f"({len(rows)} jsonl lines, parse {bad_lines and 'PARTIAL: ' or ''}"
          f"{len(bad_lines)} broken lines) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
