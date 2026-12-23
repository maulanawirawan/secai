"""[F40] Detection freshness — the answer to "don't let it go stale".

One command that reports HOW FRESH the product's detection coverage is:
  - intel components (nuclei-templates, KEV): age vs TTL, number of
    files/entries vs the manifest (drift detected = lead);
  - concrete action advice (refresh command) per stale component.

Not a replacement for intel_sync — it consumes its report. With --sync, intel
is refreshed FIRST and then measured (flow: refresh -> measure -> report).

Usage:
  python tools/detection_freshness.py                 # report only
  python tools/detection_freshness.py --sync          # refresh + report
  python tools/detection_freshness.py --max-age-hours 48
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
sys.path.insert(0, str(ROOT / "core"))

import intel_sync  # noqa: E402
from findings import make_finding, write_findings  # noqa: E402


def freshness_report(manifest: dict, now_epoch: float | None = None,
                     max_age_hours: float = 24.0) -> tuple[list[dict], dict]:
    """Pure: scores the age of each intel component vs the threshold. Returns
    (rows, meta) — a report in the findings contract."""
    now = now_epoch if now_epoch is not None else time.time()
    rows: list[dict] = []
    comps = manifest.get("components", {}) or {}
    stale: list[str] = []
    for name, ttl in intel_sync.TTL_HOURS.items():
        comp = comps.get(name) or {}
        synced_at = comp.get("synced_at")
        if not synced_at:
            rows.append(make_finding(
                tool="detection-freshness",
                title=f"Intel '{name}' has never been synced",
                severity="medium",
                description=f"Intel component '{name}' is missing from the "
                            "manifest — detection coverage from this source is "
                            "ZERO. Run intel_sync to populate it.",
                recommendation=f"python tools/intel_sync.py --components {name}",
                cwe="CWE-1104",
                target_url="intel:manifest",
                evidence_kind="request-response", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=1,
                extra={"category": "INTEL-FRESHNESS", "component": name,
                       "missing": True}))
            stale.append(name)
            continue
        age_h = (now - float(synced_at)) / 3600.0
        if age_h > max_age_hours:
            stale.append(name)
            rows.append(make_finding(
                tool="detection-freshness",
                title=f"Intel '{name}' stale: {age_h:.0f} hours "
                      f"(TTL {ttl:.0f} hours)",
                severity="low",
                description=f"Last synced {age_h/24:.1f} days ago "
                            f"(threshold {max_age_hours:.0f} hours) — detection "
                            "coverage from this source stopped at that "
                            "point; CVEs/templates newer than that date "
                            "are not covered.",
                recommendation=("python tools/intel_sync.py --components "
                                + name),
                cwe="CWE-1104",
                target_url="intel:manifest",
                response=json.dumps({
                    "age_hours": round(age_h, 1),
                    "count": comp.get("template_count")
                    or comp.get("entry_count")})[:300],
                evidence_kind="request-response", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=1,
                extra={"category": "INTEL-FRESHNESS", "component": name,
                       "age_hours": round(age_h, 1)}))
    # drift: real file/entry counts vs the manifest (verify_counts returns an int;
    # its console report belongs to intel_sync — silence it here)
    import io
    import contextlib
    with contextlib.redirect_stdout(io.StringIO()):
        drift_count = intel_sync.verify_counts()
    if drift_count:
        rows.append(make_finding(
            tool="detection-freshness",
            title=f"Intel drift: {drift_count} components do not match the "
                  f"manifest",
            severity="medium",
            description=f"{drift_count} components have a real count on "
                        "disk that differs from the manifest; the last sync "
                        "was not clean or files are "
                        "missing/extra.",
            recommendation="python tools/intel_sync.py (full re-sync)",
            cwe="CWE-1104",
            target_url="intel:manifest",
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "INTEL-FRESHNESS", "drift": True,
                   "count": drift_count}))
    if not rows:
        rows.append(make_finding(
            tool="detection-freshness",
            title="Detection coverage FRESH",
            severity="info",
            description=f"All intel components are fresh (<= {max_age_hours:.0f}"
                        " hours), file/entry counts match the manifest "
                        "(CLEAR/inventory).",
            target_url="intel:manifest",
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR"}))
    return rows, {"stale": stale, "drift": drift_count,
                  "components": {k: (v or {}).get("synced_at")
                                 for k, v in comps.items()}}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="findings/freshness.json")
    ap.add_argument("--sync", action="store_true",
                    help="refresh intel first (intel_sync) before measuring")
    ap.add_argument("--max-age-hours", type=float, default=24.0)
    args = ap.parse_args()

    if args.sync:
        print("[freshness] refreshing intel via intel_sync ...",
              file=sys.stderr)
        r = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "intel_sync.py"),
             "--components", "nuclei-templates,kev,cwe,watchlist,"
                             "nvd-ranges"],
            capture_output=True, text=True, timeout=900)
        rc = r.returncode
        if rc != 0:
            print("[freshness] warning: the sync did not fully succeed — "
                  "the report is still built from the last state",
                  file=sys.stderr)

    manifest = intel_sync.load_manifest()
    rows, meta = freshness_report(manifest, max_age_hours=args.max_age_hours)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "read-only"})
    print(f"detection-freshness: stale={len(meta['stale'])} "
          f"drift={meta['drift']} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
