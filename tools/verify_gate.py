"""[GATE] Verify gate — claims need FRESH evidence before they may be stated.

Strict fail-closed:
  - a gate without check definitions    -> BLOCKED (not VERIFIED)
  - a single failing check              -> BLOCKED
  - artefact evidence older than the run -> BLOCKED (stale evidence = no evidence)
  - a command timeout                   -> BLOCKED
Machine-readable output (evidence JSON) + verdict; exit 0 only when
VERIFIED (repo convention: 2 = invalid input).

Gate function mechanism (five steps, all mandatory):
  1. IDENTIFY : checks are defined explicitly in the gate file (JSON), not
     in someone's head — a list of commands that PROVE the claim.
  2. RUN      : EVERY command is executed FRESH when the gate runs
     (old output is never trusted).
  3. READ     : exit code + stdout/stderr are captured in full.
  4. VERIFY   : expect_exit matches + expect_regex (optional) is in the
     output + evidence artefacts (optional) exist & are fresh (mtime >= run start).
  5. ONLY THEN: verdict VERIFIED + a timestamp; otherwise BLOCKED
     with a list of causes.

Format gate file (JSON):
  {
    "claim": "secai suite green for this PR",
    "checks": [
      {
        "name": "core unittest",
        "cmd": ["python", "-m", "pytest", "tests/test_f25_exploit.py", "-q"],
        "expect_exit": 0,                      // optional, default 0
        "expect_regex": "[0-9]+ passed",        // optional
        "artifacts": ["build/output.bin"],      // optional, must be fresh
        "timeout_sec": 300                      // optional, default 300
      }
    ]
  }
  cmd: an argv list (recommended, no shell) OR a string (shlex.split,
  no shell). Windows paths use forward slashes (python accepts them).

Usage:
  python tools/verify_gate.py --gate gate.json --out gate-evidence.json
  python tools/verify_gate.py --claim "x" --cmd "python -m pytest -q" \
      --expect-regex "[0-9]+ passed"
  (the `gate` mode in secai.py forwards here.)
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_TIMEOUT_SEC = 300
VERDICT_VERIFIED = "VERIFIED"
VERDICT_BLOCKED = "BLOCKED"


def _as_argv(cmd: "str | list[str]") -> list[str]:
    """Normalise cmd to an argv list; strings are shlex.split (no shell)."""
    if isinstance(cmd, list):
        if not cmd or not all(isinstance(x, str) for x in cmd):
            raise ValueError("a cmd list must contain strings and not be empty")
        return list(cmd)
    if isinstance(cmd, str) and cmd.strip():
        parts = shlex.split(cmd)
        if not parts:
            raise ValueError("cmd string empty after parsing")
        return parts
    raise ValueError("cmd must be an argv list or a non-empty string")


def _read_check(check: dict) -> dict:
    """Validate one check; raises ValueError with a clear message."""
    if not isinstance(check, dict):
        raise ValueError("every check must be an object")
    name = check.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("check without a 'name'")
    # idempotent: raw checks have 'cmd', normalised ones have 'argv'
    raw_cmd = check.get("cmd", check.get("argv"))
    if raw_cmd is None:
        raise ValueError(f"check '{name}' without a 'cmd'")
    out = {
        "name": name,
        "argv": _as_argv(raw_cmd),
        "expect_exit": int(check.get("expect_exit", 0)),
        "expect_regex": check.get("expect_regex"),
        "artifacts": list(check.get("artifacts") or []),
        "timeout_sec": float(check.get("timeout_sec", DEFAULT_TIMEOUT_SEC)),
    }
    if out["timeout_sec"] <= 0:
        raise ValueError(f"check '{name}': timeout_sec must be > 0")
    if out["expect_regex"] is not None:
        try:
            re.compile(out["expect_regex"])
        except re.error as exc:
            raise ValueError(f"check '{name}': invalid regex: {exc}")
    return out


def load_gate(path: str) -> dict:
    """Read + validate a gate file. Fail-closed: broken/empty = error (exit 2)."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"gate file not found: {path}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"gate file is not valid JSON: {exc}")
    if not isinstance(data, dict):
        raise ValueError("gate file must be a JSON object")
    claim = data.get("claim")
    if not isinstance(claim, str) or not claim.strip():
        raise ValueError("gate without a 'claim' (what claim is being proven?)")
    checks_raw = data.get("checks")
    if not isinstance(checks_raw, list) or not checks_raw:
        raise ValueError("gate without 'checks' — a gate without checks = BLOCKED, "
                         "not VERIFIED (fail-closed)")
    return {"claim": claim, "checks": [_read_check(c) for c in checks_raw]}


def _check_artifacts(argv_paths: list[str], run_start: float,
                     cwd: Path) -> "tuple[list[str], list[str]]":
    """Check evidence artefacts: exist + mtime >= run_start (fresh).

    Returns (ok list, failure reasons). Relative paths are evaluated
    against the gate run's cwd.
    """
    ok, bad = [], []
    for art in argv_paths:
        p = (cwd / art).resolve() if not Path(art).is_absolute() else Path(art)
        if not p.is_file():
            bad.append(f"evidence artefact not found: {art}")
            continue
        try:
            mtime = p.stat().st_mtime
        except OSError as exc:
            bad.append(f"evidence artefact unreadable: {art}: {exc}")
            continue
        if mtime < run_start:
            ok.append(f"{art} (stale: mtime < run start)")  # still recorded
            bad.append(f"stale evidence: {art} is older than the run start "
                       f"(mtime {mtime:.0f} < {run_start:.0f})")
        else:
            ok.append(f"{art} fresh (mtime {mtime:.0f})")
    return ok, bad


def run_gate(gate: dict, now: "float | None" = None) -> dict:
    """Run all gate checks. Fail-closed: one failure = BLOCKED.

    now: time injection for deterministic tests (None = real time).
    Return evidence dict machine-readable.
    """
    if not gate.get("checks"):
        # fail-closed: a gate without checks must not be VERIFIED
        return {
            "schema": "secai.verify-gate/1",
            "verdict": VERDICT_BLOCKED,
            "claim": str(gate.get("claim", "")),
            "started_utc": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(now if now is not None
                                                  else time.time())),
            "finished_utc": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "checks_total": 0, "checks_passed": 0, "results": [],
            "blocked_by": [{"name": "(gate)", "failures":
                            ["gate without checks — no evidence at all"]}],
        }
    # idempotent normalisation: raw gates (cmd string/list) and the
    # load_gate result are both accepted — the same fail-closed contract.
    checks = [_read_check(c) for c in gate["checks"]]
    started = now if now is not None else time.time()
    started_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started))
    results: list[dict] = []
    verdict = VERDICT_VERIFIED
    for check in checks:
        entry: dict = {"name": check["name"], "cmd": check["argv"]}
        t0 = time.time()
        try:
            proc = subprocess.run(
                check["argv"], capture_output=True, text=True,
                timeout=check["timeout_sec"], shell=False, check=False,
            )
            exit_code, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
            entry["timed_out"] = False
        except subprocess.TimeoutExpired:
            exit_code, stdout, stderr = None, "", ""
            entry["timed_out"] = True
        except OSError as exc:
            exit_code, stdout, stderr = None, "", str(exc)
            entry["timed_out"] = False
        entry["duration_sec"] = round(time.time() - t0, 3)
        entry["exit_code"] = exit_code
        failures: list[str] = []
        if entry["timed_out"]:
            failures.append(f"timeout {check['timeout_sec']}s")
        if exit_code != check["expect_exit"]:
            failures.append(f"exit_code {exit_code} != expect "
                            f"{check['expect_exit']}")
        if check["expect_regex"] is not None and not re.search(
                check["expect_regex"], stdout or stderr or ""):
            failures.append(f"expect_regex '{check['expect_regex']}' "
                            "not in the output")
        art_ok, art_bad = [], []
        if check["artifacts"]:
            art_ok, art_bad = _check_artifacts(
                check["artifacts"], started, Path.cwd())
            failures.extend(art_bad)
        if art_ok:
            entry["artifacts"] = art_ok
        entry["failures"] = failures
        entry["status"] = "pass" if not failures else "fail"
        results.append(entry)
        if failures:
            verdict = VERDICT_BLOCKED  # fail-closed: no short-circuit
    evidence = {
        "schema": "secai.verify-gate/1",
        "verdict": verdict,
        "claim": gate["claim"],
        "started_utc": started_iso,
        "finished_utc": time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "checks_total": len(results),
        "checks_passed": sum(1 for r in results if r["status"] == "pass"),
        "results": results,
    }
    if verdict != VERDICT_VERIFIED:
        evidence["blocked_by"] = [
            {"name": r["name"], "failures": r["failures"]}
            for r in results if r["failures"]
        ]
    return evidence


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Verify gate — claims need fresh evidence (fail-closed).")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--gate", help="gate file JSON (claim + checks)")
    src.add_argument("--claim", help="one-line claim (quick 1-check mode)")
    ap.add_argument("--cmd", help="verification command (quick mode)")
    ap.add_argument("--expect-exit", type=int, default=0,
                    help="expected exit code (default 0)")
    ap.add_argument("--expect-regex", help="regex that must be in the output")
    ap.add_argument("--artifact", action="append", dest="artifacts",
                    help="evidence artefact that must be fresh (repeatable)")
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SEC,
                    help="timeout per command in seconds (default 300)")
    ap.add_argument("--out", help="write the evidence JSON to a file")
    args = ap.parse_args(argv)

    try:
        if args.gate:
            gate = load_gate(args.gate)
        else:
            if not args.cmd:
                print("--claim needs --cmd (the command that proves it)",
                      file=sys.stderr)
                return 2
            gate = {"claim": args.claim, "checks": [_read_check({
                "name": args.cmd[:60], "cmd": args.cmd,
                "expect_exit": args.expect_exit,
                "expect_regex": args.expect_regex,
                "artifacts": args.artifacts or [],
                "timeout_sec": args.timeout,
            })]}
    except (ValueError, FileNotFoundError) as exc:
        print(f"[gate] invalid input: {exc}", file=sys.stderr)
        return 2

    evidence = run_gate(gate)
    rendered = json.dumps(evidence, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    for r in evidence["results"]:
        mark = "PASS" if r["status"] == "pass" else "FAIL"
        print(f"[{mark}] {r['name']} (exit={r['exit_code']}, "
              f"{r['duration_sec']}s)")
        for f in r["failures"]:
            print(f"       reason: {f}")
    print(f"[gate] {evidence['verdict']}: {evidence['claim']}")
    print(f"[gate] checks {evidence['checks_passed']}/"
          f"{evidence['checks_total']} passed; evidence"
          f"{' in ' + args.out if args.out else ' only on stdout'}")
    return 0 if evidence["verdict"] == VERDICT_VERIFIED else 1


if __name__ == "__main__":
    sys.exit(main())
