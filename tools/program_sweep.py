"""[F15] Program sweep — TIER 0 (public data) across all open programs.

Reads programs/index.json, runs `secai scan --mode tier0`
for each program's domains (DNS/CT/RDAP/security.txt/banner/TLS — all
public data, zero active testing), then:
  - findings per program  : findings/programs/<id>/findings.json
  - security.txt found    : recorded back into programs/index.json
    (field "discovered") as the official reporting channel per program
  - summary sweep         : findings/programs/sweep-summary.json

Tier 0 is legitimate for any domain (public data). Active testing is NOT
run here — it needs the policy read + accepted=true per program.

Usage:
  python tools/program_sweep.py [--only id1,id2] [--out findings/programs]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from _core_exe import BUILD, core_exe  # noqa: E402

EXE = core_exe()
INDEX = ROOT / "programs" / "index.json"
DIFF_ADDED_CAP = 50  # keep diff.json compact (deterministic ids stay intact)


def load_last_findings(out_dir: Path) -> dict | None:
    """Snapshot of the previous run's findings from <out_dir>/findings.json —
    {mtime_epoch, ids: {id: finding}}; None when missing/broken."""
    p = out_dir / "findings.json"
    if not p.exists():
        return None
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        ids = {f.get("id"): f for f in doc.get("findings", [])
               if isinstance(f, dict) and f.get("id")}
        return {"mtime": int(p.stat().st_mtime), "ids": ids}
    except Exception:
        return None


def diff_since_last(old: dict | None, new_doc: dict) -> dict:
    """Diff based on deterministic finding IDs (sha256
    tool|title|target|file|param) — a title whose text changed counts as a
    different finding; that note goes into the methodology field."""
    new_ids = {f.get("id"): f for f in new_doc.get("findings", [])
               if isinstance(f, dict) and f.get("id")}
    if old is None:
        return {"first_sweep": True, "since_epoch": None,
                "added": [], "fixed": [],
                "added_count": 0, "fixed_count": 0,
                "persist": 0, "total_now": len(new_ids)}
    old_ids, new_idset = set(old["ids"]), set(new_ids)
    added = sorted(new_idset - old_ids)
    fixed = sorted(old_ids - new_idset)
    return {
        "first_sweep": False,
        "since_epoch": old["mtime"],
        "added": [{"id": i, "title": new_ids[i].get("title", ""),
                   "severity": new_ids[i].get("severity", "")}
                  for i in added[:DIFF_ADDED_CAP]],
        "fixed": [{"id": i, "title": old["ids"][i].get("title", "")}
                  for i in fixed[:DIFF_ADDED_CAP]],
        "added_count": len(added),
        "fixed_count": len(fixed),
        "persist": len(old_ids & new_idset),
        "total_now": len(new_ids),
    }


def evidence_scan(prog_id: str, domain: str, target: str, out_dir: Path,
                  root: Path, exe: Path) -> dict:
    """Evidence mode (F19): ONE banner GET stored as evidence
    (--save-raw), then `secai scan --evidence` runs the evidence-based
    read-only skill family with ZERO requests to the target.
    Returns a summary {findings, requests, family_quorum} or {error}."""
    ev_dir = out_dir / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    banner_html = ev_dir / "banner.html"
    probe = subprocess.run(
        [sys.executable, "skills/banner_posture.py", "--url", target,
         "--save-raw", str(banner_html),
         "--out", str(ev_dir / "banner-probe.json")],
        capture_output=True, text=True, cwd=str(root), timeout=120)
    if probe.returncode != 0 or not banner_html.exists():
        return {"error": (probe.stderr or probe.stdout)[-200:]}
    ev = subprocess.run(
        [str(exe), "scan", "--mode", "tier0", "--evidence", str(banner_html),
         "--domain", domain, "--target", target, "--out", str(ev_dir)],
        capture_output=True, text=True, cwd=str(root), timeout=600)
    if ev.returncode != 0:
        return {"error": (ev.stderr or ev.stdout)[-200:]}
    doc = json.loads((ev_dir / "findings.json").read_text(encoding="utf-8"))
    return {"findings": doc["data"].get("total_findings", 0),
            "requests": doc.get("requests", 0),
            "family_quorum": sum(1 for f in doc.get("findings", [])
                                 if f.get("family_quorum"))}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--only", default=None, help="specific program ids (comma-separated)")
    ap.add_argument("--out", default="findings/programs")
    ap.add_argument("--max-requests", type=int, default=64,
                    help="request budget per program for secai scan "
                         "(default 64, less than a single scan: many sites, "
                         "and 600 seconds for each)")
    ap.add_argument("--with-evidence", action="store_true",
                    help="add evidence mode per program: 1 banner GET "
                         "stored, then scan --evidence (zero requests) "
                         "for the evidence-based read-only skill family")
    args = ap.parse_args()

    if not EXE.is_file():
        print(f"native core not found: {EXE} (build it: {BUILD})",
              file=sys.stderr)
        return 2
    try:
        idx = json.loads(INDEX.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"program list not usable: {exc} (fail-closed)", file=sys.stderr)
        return 2
    only = {x.strip() for x in args.only.split(",")} if args.only else None

    cmd_budget = (["--max-requests", str(args.max_requests)]
                  if args.max_requests else [])

    results = []
    for prog in idx.get("programs", []):
        pid = prog.get("id", "")
        if only and pid not in only:
            continue
        domain = prog.get("domain") or prog.get("id")  # fallback
        target = prog.get("target") or f"https://{domain}/"
        out_dir = Path(args.out) / pid
        last = load_last_findings(out_dir)  # snapshot BEFORE the scan overwrites it
        t0 = time.perf_counter()
        r = subprocess.run(
            [str(EXE), "scan", "--mode", "tier0",
             "--domain", domain, "--target", target,
             "--out", str(out_dir)] + cmd_budget,
            capture_output=True, text=True, cwd=str(ROOT), timeout=600)
        elapsed = round(time.perf_counter() - t0, 1)
        ok = r.returncode == 0
        summary = {"id": pid, "domain": domain, "ok": ok,
                   "elapsed_s": elapsed}
        if ok:
            doc = json.loads((out_dir / "findings.json")
                             .read_text(encoding="utf-8"))
            summary["findings"] = doc["data"].get("total_findings", 0)
            summary["requests"] = doc.get("requests", 0)
            budget = doc["data"].get("budget") or {}
            if budget.get("skipped"):
                summary["budget_skipped"] = budget["skipped"]
            # take the security.txt found (official reporting channel)
            sectxt = [f for f in doc["findings"]
                      if f.get("tool") == "security-txt"
                      and f.get("title", "").startswith("security.txt found")]
            if sectxt:
                summary["report_channel_discovered"] = {
                    k: sectxt[0].get(k) for k in ("contact", "policy")
                    if sectxt[0].get(k)}
            # automatic diff-since-last per target (F18): deterministic id,
            # not the title — robust to wording changes
            d = diff_since_last(last, doc)
            diff_path = out_dir / "diff.json"
            diff_path.write_text(json.dumps(
                {"program": pid, "method": "deterministic-finding-id",
                 **d}, indent=2, ensure_ascii=False), encoding="utf-8")
            summary["diff"] = {"first_sweep": d["first_sweep"],
                               "added": d["added_count"],
                               "fixed": d["fixed_count"],
                               "persist": d["persist"]}
            if args.with_evidence:
                summary["evidence"] = evidence_scan(
                    pid, domain, target, out_dir, ROOT, EXE)
        else:
            summary["error"] = (r.stderr or r.stdout)[-300:]
        results.append(summary)
        print(json.dumps(summary, ensure_ascii=False))

    # record the reporting channels found into the index (field "discovered")
    for prog in idx.get("programs", []):
        match = next((r for r in results if r["id"] == prog.get("id")
                      and r.get("report_channel_discovered")), None)
        if match:
            prog["discovered"] = match["report_channel_discovered"]
    idx["last_sweep_epoch"] = int(time.time())
    INDEX.write_text(json.dumps(idx, indent=2, ensure_ascii=False),
                     encoding="utf-8")

    out = Path(args.out) / "sweep-summary.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "sweep_at_epoch": int(time.time()),
        "mode": "tier0-public-data",
        "results": results,
    }, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"sweep finished: {len(results)} programs -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
