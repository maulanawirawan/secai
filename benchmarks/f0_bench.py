"""[BENCHMARK] F0 — baseline numbers for the reference platform + runtime baseline.

Measures what can be measured LOCALLY (without a Docker daemon):
  1. reference node_modules size (robocopy list-only)
  2. web dev server cold start (time until the port answers)
  3. worker cold start (time until the first output line / failure for lack of infra)
  4. PyInstaller sidecar binary cold start (--version, 5x median)
  5. Playwright Chromium footprint in the user cache
  6. python & bun startup baseline (empty subprocess)
Result: benchmarks/f0-results.json (raw numbers + method).

Path of the comparison platform via env SECAI_BENCH_REF (optional): sections
1-4 are skipped automatically when the directory does not exist; sections 5-6 run
anywhere. The benchmark does not depend on a particular machine.
"""
from __future__ import annotations

import json
import os
import statistics
import subprocess
import time
import urllib.request
from pathlib import Path

REF = Path(os.environ.get("SECAI_BENCH_REF", "scratch/reference-src"))
OUT = Path(__file__).resolve().parents[1] / "benchmarks" / "f0-results.json"


def measure_cmd(cmd, cwd=None, n=5):
    """Median wall-clock (seconds) of running cmd to completion."""
    times = []
    for _ in range(n):
        t0 = time.perf_counter()
        subprocess.run(cmd, cwd=cwd, capture_output=True)
        times.append(time.perf_counter() - t0)
    return {"runs": [round(t, 4) for t in times],
            "median_s": round(statistics.median(times), 4)}


def dir_stats(path: Path) -> dict:
    """Directory size via robocopy list mode into an empty temporary folder
    (robocopy src==dest yields ZERO lines — do not use it)."""
    import re
    import tempfile
    t0 = time.perf_counter()
    dest = tempfile.mkdtemp(prefix="rcempty_")
    r = subprocess.run(
        ["robocopy", str(path), dest, "/L", "/S", "/NJH", "/BYTES",
         "/FP", "/NC", "/NDL", "/XJ"],
        capture_output=True, text=True, timeout=600)
    elapsed = time.perf_counter() - t0
    lines = [l for l in r.stdout.splitlines()
             if re.match(r"^\s*\d+\s+[A-Za-z]:\\", l)]
    total = 0
    for l in lines:
        m = re.match(r"^\s*(\d+)\s+", l)
        if m:
            total += int(m.group(1))
    return {"bytes": total, "files": len(lines), "measure_s": round(elapsed, 1)}


def wait_port(url: str, timeout_s: float) -> float | None:
    """Poll until the URL answers; return the elapsed time, or None on timeout.
    Polls 'localhost' (not 127.0.0.1) — vite 8 may bind IPv6-only.
    Long per-attempt timeout: SSR dev (TanStack Start/nitro) compiles
    on demand on the first GET, so the first byte really is slow in dev."""
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < timeout_s:
        remaining = timeout_s - (time.perf_counter() - t0)
        try:
            with urllib.request.urlopen(url, timeout=min(30, remaining)) as r:
                if r.status:
                    return round(time.perf_counter() - t0, 3)
        except Exception:
            time.sleep(0.3)
    return None


def main() -> int:
    results: dict = {"date": "2026-10-06", "note": "Docker daemon is DOWN on this machine; container benchmarks (ZAP/postgres/redis) cannot run — local footprint + cold start only."}

    # 1. reference node_modules
    nm = REF / "node_modules"
    if nm.exists():
        results["node_modules_ref"] = dir_stats(nm)

    # 5. Playwright chromium cache
    pw = Path.home() / "AppData/Local/ms-playwright"
    if pw.exists():
        results["playwright_cache"] = dir_stats(pw)

    # 2. web dev server cold start (vite dev directly, without turbo).
    #    Windows note: bun x spawns a child node — the kill must be
    #    taskkill /T (tree) or the child survives and holds the port.
    #    Skipped when the comparison platform is not available.
    vite_port = 5219
    if not (REF / "apps/web").exists():
        results["web_dev_cold_start"] = {
            "ready_s": None,
            "skipped": f"REF '{REF}/apps/web' does not exist — "
                       "set SECAI_BENCH_REF to measure",
        }
        return _worker_and_rest(results)
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        ["bun", "x", "vite", "dev", "--port", str(vite_port), "--strictPort"],
        cwd=str(REF / "apps/web"),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    ready = wait_port(f"http://localhost:{vite_port}/", timeout_s=300)
    subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                   capture_output=True)
    results["web_dev_cold_start"] = {
        "ready_s": ready,
        "method": f"bun x vite dev --port {vite_port} --strictPort; "
                  "poll GET http://localhost until HTTP 200 "
                  "(includes the on-demand compile of the first GET); kill tree",
        "killed": True,
    }
    if ready is None:
        results["web_dev_cold_start"]["note"] = (
            "port did not answer within 150s — check manually; "
            " TanStack Start dev (nitro) may need more time "
            "or failed to start")

    return _worker_and_rest(results)


def _worker_and_rest(results: dict) -> int:
    # 3. worker cold start (without redis/pg infra): measure the time to the FIRST
    #    output line, then kill the process — the condition is recorded honestly.
    #    Skipped when the comparison platform is not available.
    if not (REF / "apps/worker").exists():
        results["worker_cold_start"] = {
            "skipped": f"REF '{REF}/apps/worker' does not exist — "
                       "set SECAI_BENCH_REF to measure",
        }
        return _tail(results)
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        ["bun", "src/index.ts"], cwd=str(REF / "apps/worker"),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    first_line, elapsed = None, None
    try:
        for line in proc.stdout:
            if line.strip():
                elapsed = round(time.perf_counter() - t0, 3)
                first_line = line.strip()[:200]
                break
        time.sleep(1.0)  # see whether it stops by itself (fail-fast?)
    finally:
        alive = proc.poll() is None
        proc.kill()
    results["worker_cold_start"] = {
        "first_output_at_s": elapsed,
        "first_output": first_line,
        "still_running_without_infra": alive,
        "method": "bun src/index.ts without redis/pg; measure the first line then kill",
    }

    return _tail(results)


def _tail(results: dict) -> int:
    # 4. PyInstaller sidecar cold start (skipped when absent)
    exe = REF / "sidecar/secai/dist/secai.exe"
    if exe.exists():
        results["sidecar_pyinstaller"] = {
            "bytes": exe.stat().st_size,
            "startup_version": measure_cmd([str(exe), "--version"], n=5),
        }

    # 6. baseline runtime startup
    results["baseline"] = {
        "python_c": measure_cmd(["python", "-c", "pass"], n=10),
        "bun_eval": measure_cmd(["bun", "-e", "process.exit(0)"], n=10),
    }

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(results, indent=2, ensure_ascii=False),
                   encoding="utf-8")
    print(json.dumps(results, indent=2, ensure_ascii=False)[:2600])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
