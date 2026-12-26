"""[F72][SAFETY: read-only] benchmark-accuracy — SecAI Verification
Benchmark: measures precision/recall/false-positive rate against
ground truth whose correctness is known (a local test application).

Three runs, one target codebase (tools/benchmark_target.py):
  vulnerable        : 11 planted security conditions -> the scanner MUST
                      find them (recall + precision)
  hardened          : the same conditions fixed  -> the scanner MUST stay silent
                      (false-positive rate; every finding here = an FP)
  vulnerable-repeat : vulnerable repeated -> reproducibility

Pipeline per run (fixes from the benchmark-full-run session 2026-10-30):
  1. the test server is brought up (serve_forever in a daemon thread — a server that
     does not run serve_forever never serves connections and
     its shutdown() deadlocks; the lesson of the old "Fetch failed" run);
  2. CAPTURE PHASE: 5 read-only GETs (root + /files/ + /debug + /swagger +
     /api-docs) — bodies merged into ONE evidence file (section markers
     WITHOUT slashes so they do not trigger skill signatures) + root headers
     stored as a sibling `.headers` (the format read by the skills' load_headers);
     a failed root fetch = the run is CANCELLED (fail-closed, no metrics);
  3. TWO scans per mode, results merged on the harness side:
     a. an evidence scan `secai scan --evidence <capture>` — 11
        requires_evidence skills consume the capture (binary policy:
        1-request skills are skipped with --evidence, zero-request evidence mode);
     b. a live scan without --evidence — 3 1-request skills fetch on their own
        (cors-checker, robots-txt-surface, error-oracle);
  4. metrics are computed from the merged findings of both scans (the run dir is cleaned
     first — leftover skill files from old runs must not be counted).

Counting rules (deliberately documented — metrics must be replicable):
  - detection = findings rows with verdict >= 1 (L0 inventory is not
    counted — that is a fact, not an alarm)
  - match = tool level (one planted condition maps to one skill)
  - FP = detections whose tool is outside the expected list
  - reproducibility = two vulnerable runs; equal when the set of
    (tool, title) is identical AFTER the target URL (the ephemeral port changes
    between runs) is normalised to <TARGET>

Mini registry (tools/benchmark_registry.json) = 11 ground-truth skills +
3 noise skills (analytics-tracker-surface, http2-support-checker,
tech-fingerprint — all silent on the fixture). TWO old noise skills
were REMOVED with a documented reason: cdn-detector and
waf-fingerprint give verdict 1 BY ABSENCE (no CDN/WAF header
= lead) — in a local lab without a CDN both always fire in BOTH
modes, so they do not measure detection accuracy of planted conditions but are
a posture-lead design; their value is assessed separately from this benchmark.

Usage:
  python tools/benchmark_accuracy.py --run        # full benchmark + metrics
  python tools/benchmark_accuracy.py --report f.json   # metrics from stored results
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from _core_exe import BUILD, core_exe  # noqa: E402
from benchmark_target import serve  # noqa: E402

UA = "Mozilla/5.0 (compatible; secai-benchmark/1.0)"
FETCH_TIMEOUT = 15.0

# planted condition -> the skill expected to find it (vulnerable mode)
GROUND_TRUTH = [
    ("http-security-headers", "root security headers not set"),
    ("clickjacking-protection-checker", "no X-Frame-Options"),
    ("cookie-flags-aggregate", "cookie without Secure/HttpOnly/SameSite"),
    ("server-version-disclosure", "versioned Server header"),
    ("directory-listing-detector", "directory listing /files/"),
    ("debug-page-detector", "/debug page leaks version+stack"),
    ("robots-txt-surface", "robots leaks /admin/"),
    ("cors-checker", "CORS * + credentials"),
    ("swagger-ui-surface", "swagger exposed"),
    ("api-docs-surface", "api-docs exposed"),
    ("error-oracle", "database error message reflected"),
    ("antibot-posture",
     "no rate-limit header + N-trial 3 GET without 429 (L2 reproduced)"),
]
EXPECTED_TOOLS = {t for t, _ in GROUND_TRUTH}

# capture probe paths (WITHOUT root) — common surface conventions, bounded to 4;
# section names in markers WITHOUT slashes so they do not trigger skill signatures
PROBE_PATHS = ["/files/", "/debug", "/swagger", "/api-docs"]


def detections(findings_doc: dict) -> list[dict]:
    """findings.json rows that count as a 'detection' (verdict >= 1)."""
    return [f for f in findings_doc.get("findings", [])
            if f.get("verdict", 0) >= 1]


def _norm(tool: str, title: str, target: str) -> tuple[str, str]:
    """Normalise (tool, title): the target URL (the ephemeral port changes
    between runs) is replaced with <TARGET> so the reproducibility comparison
    measures detection consistency, not port consistency."""
    return (tool, title.replace(target, "<TARGET>"))


def metrics(expected_tools: set[str], rows: list[dict]) -> dict:
    hit_tools = {r.get("tool", "?") for r in rows}
    tp = len(expected_tools & hit_tools)
    fp_rows = [r for r in rows if r.get("tool", "?") not in expected_tools]
    fn = sorted(expected_tools - hit_tools)
    precision = tp / (tp + len(fp_rows)) if (tp + len(fp_rows)) else 1.0
    recall = tp / len(expected_tools) if expected_tools else 1.0
    return {
        "expected_tools": sorted(expected_tools),
        "hit_tools": sorted(expected_tools & hit_tools),
        "tp": tp, "fn": fn,
        "fp_count": len(fp_rows),
        "fp_tools": sorted({r.get("tool", "?") for r in fp_rows}),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "detections": len(rows),
    }


def _serve_alive(mode: str):
    """Bring up the test server and RUN it: serve_forever in a daemon thread.
    Without this connections just pile up in the backlog (never accepted —
    the cause of the old 'Fetch failed' run) and shutdown() deadlocks."""
    httpd, port = serve(mode)
    t = threading.Thread(target=httpd.serve_forever,
                         kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return httpd, port


def _fetch(url: str) -> tuple[int, str, dict]:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as r:
            return r.status, r.read(1_000_000).decode("utf-8",
                                                      errors="replace"), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(1_000_000).decode("utf-8",
                                                errors="replace"), dict(e.headers)


def _capture_evidence(base: str, capture_dir: Path) -> dict:
    """Capture phase: root (body + headers) + bounded probe paths.
    Bodies are merged into ONE file (skills accept one @EVIDENCE@);
    section markers without slashes. Fail-closed: root failure = raise."""
    capture_dir.mkdir(parents=True, exist_ok=True)
    code, root_body, headers = _fetch(base + "/")
    if code != 200:
        raise RuntimeError(f"capture of root {base}/ failed: HTTP {code} "
                           f"(the test server is unhealthy — run cancelled, "
                           f"no metrics)")
    sections = [f"<!-- secai-evidence section=0 name=root -->\n{root_body}"]
    for i, p in enumerate(PROBE_PATHS, start=1):
        code_p, body_p, _ = _fetch(base + p)
        name = p.strip("/").replace("/", "-") or f"probe{i}"
        sections.append(f"<!-- secai-evidence section={i} "
                        f"name={name} status={code_p} -->\n{body_p}")
    page = capture_dir / "page.html"
    page.write_text("\n".join(sections), encoding="utf-8")
    # sibling headers — the format read by the skills' load_headers: a JSON dict
    Path(str(page) + ".headers").write_text(
        json.dumps(headers, ensure_ascii=False, indent=1), encoding="utf-8")
    return {"page": str(page), "root_status": code,
            "probes": PROBE_PATHS, "requests": 1 + len(PROBE_PATHS)}


def _run_scan(binary: str, target: str, out_dir: Path, mode: str,
              evidence: Path | None, registry: str | None = None,
              suffix: str = "") -> dict:
    """One scan. evidence=None = a live scan (1-request skills run,
    requires_evidence skills are skipped by the binary); evidence set = an evidence scan
    (binary policy: 1-request skills are skipped with --evidence — zero-request
    evidence mode). The benchmark needs BOTH, merged by the caller."""
    out = out_dir / f"run-{mode}{suffix}"
    # a clean run dir — leftover skill files from old runs must not be read
    # as new run results (metric contamination)
    shutil.rmtree(out, ignore_errors=True)
    cmd = [binary, "scan", "--mode", "tier0", "--target", target,
           "--out", str(out)]
    if evidence is not None:
        cmd += ["--evidence", str(evidence)]
    if registry:
        cmd += ["--registry", registry]
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=600, cwd=str(ROOT))
    if proc.returncode != 0:
        raise RuntimeError(f"scan {mode}{suffix} exit {proc.returncode}: "
                           f"{proc.stderr[-400:]}")
    merged = out / "findings.json"
    if not merged.exists():
        raise RuntimeError(f"scan {mode}{suffix}: findings.json was not "
                           f"created (fail-closed — no metrics)")
    return json.loads(merged.read_text(encoding="utf-8"))


def _scan_both(binary: str, target: str, out_dir: Path, mode: str,
               capture_page: Path, registry: str | None) -> tuple[list, list]:
    """Evidence scan (12 evidence skills) + live scan (3 1-request skills),
    returns (all merged findings rows, merged detection rows).
    1-request skills are skipped by the binary with --evidence (zero-request evidence
    mode policy) — split into separate scans, merged on the harness side."""
    doc_e = _run_scan(binary, target, out_dir, mode, capture_page, registry)
    doc_l = _run_scan(binary, target, out_dir, mode, None, registry,
                      suffix="-live")
    rows = (doc_e.get("findings", []) + doc_l.get("findings", []))
    req = (doc_e.get("requests", 0) + doc_l.get("requests", 0))
    return rows, [r for r in rows if r.get("verdict", 0) >= 1], req


def run_benchmark(binary: str, out_dir: Path,
                  registry: str | None = None) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    result: dict = {"started_at": time.time(), "registry": registry,
                    "harness": "benchmark_accuracy/2 (capture+serve_forever)",
                    "runs": {}}
    norm_sets: dict[str, set] = {}
    targets: dict[str, str] = {}

    for mode in ("vulnerable", "hardened"):
        httpd, port = _serve_alive(mode)
        try:
            base = f"http://127.0.0.1:{port}"
            cap = _capture_evidence(base, out_dir / f"capture-{mode}")
            rows, det, req_total = _scan_both(
                binary, base, out_dir, mode, Path(cap["page"]), registry)
        finally:
            httpd.shutdown()
            httpd.server_close()
        targets[mode] = base
        # request per mode: 5 capture + live (3 skill 1-request + antibot
        # N-trial = 2+3 with --no-login) — taken from the real run meta
        result["runs"][mode] = {"capture": cap,
                                "requests_total": 5 + req_total}
        expected = EXPECTED_TOOLS if mode == "vulnerable" else set()
        m = metrics(expected, det)
        m["raw_titles"] = [f"{r.get('tool')}: {r.get('title', '')[:90]}"
                           for r in det]
        result["runs"][mode].update(m)
        norm_sets[mode] = {_norm(r.get("tool", "?"), r.get("title", ""), base)
                           for r in det}

    # reproducibility: vulnerable repeated, the (tool, normalised title) sets are equal
    httpd, port = _serve_alive("vulnerable")
    try:
        base2 = f"http://127.0.0.1:{port}"
        cap2 = _capture_evidence(base2, out_dir / "capture-vulnerable-repeat")
        _, det2, _req2 = _scan_both(binary, base2, out_dir,
                                    "vulnerable-repeat",
                                    Path(cap2["page"]), registry)
    finally:
        httpd.shutdown()
        httpd.server_close()
    targets["vulnerable-repeat"] = base2
    norm_sets["vulnerable-repeat"] = {
        _norm(r.get("tool", "?"), r.get("title", ""), base2) for r in det2}
    result["reproducible"] = (norm_sets["vulnerable"]
                              == norm_sets["vulnerable-repeat"])
    result["verdict"] = _verdict(result)
    result["finished_at"] = time.time()
    (out_dir / "accuracy.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return result


def _verdict(result: dict) -> str:
    v = result["runs"]["vulnerable"]
    h = result["runs"]["hardened"]
    if v["recall"] >= 0.8 and h["fp_count"] == 0 and result["reproducible"]:
        return "PASS"
    if v["recall"] >= 0.5:
        return "WARN"
    return "FAIL"


def print_report(result: dict) -> None:
    for mode in ("vulnerable", "hardened"):
        r = result["runs"][mode]
        print(f"[{mode}] detections={r['detections']} TP={r['tp']} "
              f"FP={r['fp_count']} FN={len(r['fn'])} "
              f"precision={r['precision']} recall={r['recall']} "
              f"(requests={r.get('requests_total', '?')})")
        if r["fn"]:
            print("  FN (not found):", ", ".join(r["fn"]))
        if r["fp_tools"]:
            print("  FP (outside expectations):", ", ".join(r["fp_tools"]))
    print(f"reproducible: {result.get('reproducible')} | "
          f"verdict: {result.get('verdict')}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", action="store_true",
                    help="run the full benchmark (two scan runs + repeat)")
    ap.add_argument("--binary", default=str(core_exe()))
    ap.add_argument("--out", default=str(ROOT / "findings" / "benchmark"))
    ap.add_argument("--report", default=None,
                    help="print metrics from accuracy.json without scanning")
    ap.add_argument("--registry", default=str(ROOT / "tools"
                                              / "benchmark_registry.json"),
                    help="registry for the benchmark scan (default: mini 14 skills)")
    args = ap.parse_args()
    if args.report:
        try:
            report = json.loads(
                Path(args.report).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"--report unreadable/not JSON: {exc} (fail-closed)",
                  file=sys.stderr)
            return 2
        if not isinstance(report, dict):
            print("--report must be an accuracy JSON object (fail-closed)",
                  file=sys.stderr)
            return 2
        print_report(report)
        return 0
    if not args.run:
        ap.error("use --run (full benchmark) or --report (metrics)")
    if not Path(args.binary).is_file():
        print(f"native core not found: {args.binary} (build it: {BUILD})",
              file=sys.stderr)
        return 2
    result = run_benchmark(args.binary, Path(args.out), args.registry)
    print_report(result)
    return 0 if result.get("verdict") != "FAIL" else 1


if __name__ == "__main__":
    raise SystemExit(main())
