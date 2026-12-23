"""[GATE: read-only on the target repo] patch_proof — three-arm proof of a
bug fix (baseline FAILS -> patched PASSES -> control PASSES in both).

The "three-arm proof" concept (the representative must FAIL on the baseline and PASS
on the patched version; the control PASSES in both arms; each arm is stored as a
receipt) follows the prove-patch skill in the trailofbits/skills repo (8k+
stars, CC-BY-SA-4.0) — built from scratch WITHOUT code from that repo.
secai licence: PolyForm NC.

The problem answered: "the bug is fixed" claims are often tested on only one
side (passes after the patch) without proving the previous arm really FAILED
— a patch that was never red proves nothing. patch_proof
runs the SAME harness in two clean checkouts (git worktree) at the
baseline SHA and the patched SHA, then decides fail-closed.

Harness contract (strictly enforced; violations = INCONCLUSIVE):
  - harness = one Python file; run with the same interpreter,
    cwd = the worktree; the tool never changes the harness.
  - stdout contains zero or more `PATCH_CASE {json}` lines with the
    required fields: id (str), role ("representative"|"control"), pass (bool).
  - the LAST non-empty stdout line must be exactly `PATCH_REACHED` — proof
    the harness reached the verdict point, not that it died halfway.
  - exit code: 0 = all cases pass; non-zero = something failed.

Verdicts (fail-closed, tested in order):
  1. operational failures (worktree failed, timeout, missing marker,
     broken/over-limit PATCH_CASE)         -> INCONCLUSIVE
  2. the case set (id+role) differs between arms -> NOT_PROVED
  3. no representative                     -> NOT_PROVED
  4. a control fails in either arm          -> NOT_PROVED
  5. a representative PASSES on the baseline -> NOT_PROVED (the bug does not reproduce)
  6. a representative FAILS on patched      -> NOT_PROVED (the patch does not fix it)
  7. exit patched != 0 OR exit baseline == 0 -> NOT_PROVED (exit contract)
  8. otherwise                              -> PROVED

Read-only with respect to the target repo: the active checkout is not touched — the proof
goes through separate `git worktree add --detach` worktrees that are always cleaned up (finally).
ZERO network. Output: JSON proof (schema secai.patch-proof/1) + a summary.
Exit: 0 PROVED; 1 NOT_PROVED; 2 input error; 3 INCONCLUSIVE.

Usage:
  python tools/patch_proof.py --repo path/to/repo --baseline <sha> \
      --patched <sha> --harness path/to/harness.py --out proof.json
  python tools/patch_proof.py ... --timeout-sec 60    # per arm
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCHEMA = "secai.patch-proof/1"
CASE_PREFIX = "PATCH_CASE "
REACHED_MARKER = "PATCH_REACHED"
ROLES = ("representative", "control")
MAX_CASES = 1000
MAX_STREAM_CHARS = 64 * 1024
DEFAULT_TIMEOUT_SEC = 120

EXIT_PROVED = 0
EXIT_NOT_PROVED = 1
EXIT_INPUT_ERROR = 2
EXIT_INCONCLUSIVE = 3


class InputError(Exception):
    """Invalid input -> exit 2."""


class Inconclusive(Exception):
    """Operational failure -> fail-closed, exit 3. .record = the arm receipt."""

    record: dict | None = None


def _bail(rec: dict, msg: str) -> "Inconclusive":
    """Build an Inconclusive carrying the partial arm receipt."""
    exc = Inconclusive(msg)
    exc.record = rec
    return exc


def resolve_sha(repo: Path, ref: str) -> str:
    """Resolve a ref/SHA to a full commit SHA; failure = input error."""
    r = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{ref}^{{commit}}"],
        capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise InputError(f"ref does not resolve to a commit: {ref!r} ({r.stderr.strip()[:120]})")
    return r.stdout.strip()


def _tail(text: str, limit: int = MAX_STREAM_CHARS) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    return text[-limit:], True


def parse_cases(stdout: str) -> tuple[list[dict], bool, list[str]]:
    """Parse PATCH_CASE lines + the PATCH_REACHED marker from one arm.

    Return (cases, reached, problems); cases = [{id, role, pass, line}].
    """
    problems: list[str] = []
    cases: list[dict] = []
    lines = stdout.splitlines()
    nonempty = [ln for ln in lines if ln.strip()]
    reached = bool(nonempty) and nonempty[-1].strip() == REACHED_MARKER
    for i, line in enumerate(lines):
        s = line.strip()
        if not s.startswith(CASE_PREFIX):
            continue
        raw = s[len(CASE_PREFIX):]
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            problems.append(f"PATCH_CASE line {i + 1}: not valid JSON")
            continue
        if not isinstance(obj, dict):
            problems.append(f"PATCH_CASE line {i + 1}: not an object")
            continue
        cid, role, passed = obj.get("id"), obj.get("role"), obj.get("pass")
        if not isinstance(cid, str) or not cid:
            problems.append(f"PATCH_CASE line {i + 1}: the id field must be a non-empty string")
            continue
        if role not in ROLES:
            problems.append(f"PATCH_CASE line {i + 1}: unknown role: {role!r}")
            continue
        if not isinstance(passed, bool):
            problems.append(f"PATCH_CASE line {i + 1}: the pass field must be a bool")
            continue
        if len(cases) >= MAX_CASES:
            problems.append(f"PATCH_CASE count exceeds the limit {MAX_CASES}")
            break
        cases.append({"id": cid, "role": role, "pass": passed, "line": i + 1})
    return cases, reached, problems


def run_arm(repo: Path, sha: str, harness: Path, work_root: Path,
            timeout_sec: float) -> dict:
    """Run one arm: a clean worktree at `sha`, run the harness.

    The worktree is always cleaned up (finally). Operational failures -> Inconclusive.
    """
    arm_dir = work_root / f"arm-{sha[:12]}"
    rec: dict = {"sha": sha, "worktree": None, "command": None, "exit": None,
                 "duration_sec": None, "stdout_tail": "", "stderr_tail": "",
                 "stdout_truncated": False, "stderr_truncated": False,
                 "timeout": False}
    added = False
    try:
        r = subprocess.run(
            ["git", "-C", str(repo), "worktree", "add", "--detach",
             str(arm_dir), sha],
            capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise Inconclusive(
                f"worktree add failed for {sha[:12]}: {r.stderr.strip()[:200]}")
        added = True
        rec["worktree"] = str(arm_dir)
        cmd = [sys.executable, str(harness)]
        rec["command"] = cmd
        start = time.monotonic()
        try:
            run = subprocess.run(cmd, cwd=str(arm_dir), capture_output=True,
                                 text=True, timeout=timeout_sec)
        except subprocess.TimeoutExpired as e:
            rec["timeout"] = True
            rec["duration_sec"] = round(time.monotonic() - start, 3)
            out = (e.stdout or "")
            err = (e.stderr or "")
            if isinstance(out, bytes):
                out = out.decode("utf-8", "replace")
            if isinstance(err, bytes):
                err = err.decode("utf-8", "replace")
            rec["stdout_tail"], rec["stdout_truncated"] = _tail(out)
            rec["stderr_tail"], rec["stderr_truncated"] = _tail(err)
            raise _bail(rec, f"harness timeout in arm {sha[:12]} "
                             f"after {timeout_sec}s")
        rec["exit"] = run.returncode
        rec["duration_sec"] = round(time.monotonic() - start, 3)
        rec["stdout_tail"], rec["stdout_truncated"] = _tail(run.stdout)
        rec["stderr_tail"], rec["stderr_truncated"] = _tail(run.stderr)
        cases, reached, problems = parse_cases(run.stdout)
        rec["cases"] = cases
        rec["patch_reached"] = reached
        rec["parse_problems"] = problems
        if not reached:
            raise _bail(rec, f"the {REACHED_MARKER} marker is not the last "
                             f"line in arm {sha[:12]} — the harness died "
                             "before the verdict point")
        if problems:
            raise _bail(rec, f"harness contract violated in arm {sha[:12]}: "
                             f"{problems[0]}"
                             + (f" (+{len(problems) - 1} more)" if len(problems) > 1
                                else ""))
        return rec
    finally:
        if added:
            subprocess.run(
                ["git", "-C", str(repo), "worktree", "remove", "--force",
                 str(arm_dir)], capture_output=True, text=True, timeout=60)
            subprocess.run(["git", "-C", str(repo), "worktree", "prune"],
                           capture_output=True, text=True, timeout=60)


def _case_keys(cases: list[dict]) -> list[tuple[str, str]]:
    return sorted((c["id"], c["role"]) for c in cases)


def decide(base: dict, patched: dict) -> tuple[str, list[str]]:
    """The fail-closed verdict ladder (see the docstring) -> (verdict, reasons)."""
    reasons: list[str] = []
    bcases, pcases = base["cases"], patched["cases"]
    if _case_keys(bcases) != _case_keys(pcases):
        reasons.append(
            "the case set (id+role) differs between arms — the harness is not "
            f"stable (baseline={len(bcases)}, patched={len(pcases)})")
        return "NOT_PROVED", reasons
    reps = [c for c in pcases if c["role"] == "representative"]
    ctrls = [c for c in pcases if c["role"] == "control"]
    if not reps:
        reasons.append("no representative cases — there is no differential "
                       "that can be proven")
        return "NOT_PROVED", reasons
    bmap = {(c["id"], c["role"]): c["pass"] for c in bcases}
    for c in ctrls:
        if not c["pass"] or not bmap[(c["id"], c["role"])]:
            reasons.append(
                f"control {c['id']!r} failed on "
                f"{'patched' if not c['pass'] else 'baseline'} — controls must "
                "pass on both")
            return "NOT_PROVED", reasons
    failed_base = [c["id"] for c in reps if not bmap[(c["id"], c["role"])]]
    if len(failed_base) != len(reps):
        reasons.append(
            "representative did not FAIL on the baseline: "
            f"{[c['id'] for c in reps if bmap[(c['id'], c['role'])]]} — bug "
            "does not reproduce, there is nothing to prove")
        return "NOT_PROVED", reasons
    failed_patch = [c["id"] for c in reps if not c["pass"]]
    if failed_patch:
        reasons.append(
            f"representative still FAILS on patched: {failed_patch} — the patch "
            "does not fix it")
        return "NOT_PROVED", reasons
    if patched["exit"] != 0:
        reasons.append(
            f"exit patched = {patched['exit']} (contract: 0 when all pass)")
        return "NOT_PROVED", reasons
    if base["exit"] == 0:
        reasons.append(
            "exit baseline = 0 although a representative failed (contract: non-zero) "
            "— the harness verdict is inconsistent")
        return "NOT_PROVED", reasons
    reasons.append(
        f"{len(reps)} representatives fail on the baseline and pass on patched; "
        f"{len(ctrls)} controls pass on both; the exit contract is satisfied")
    return "PROVED", reasons


def run_proof(repo: Path, baseline_ref: str, patched_ref: str, harness: Path,
              timeout_sec: float) -> tuple[dict, int]:
    """Run the full proof -> (proof dict, exit code)."""
    if not repo.is_dir():
        raise InputError(f"repo not found: {repo}")
    if not (repo / ".git").exists():
        raise InputError(f"not a git repository: {repo}")
    if not harness.is_file():
        raise InputError(f"harness not found: {harness}")
    harness = harness.resolve()
    base_sha = resolve_sha(repo, baseline_ref)
    patch_sha = resolve_sha(repo, patched_ref)
    if base_sha == patch_sha:
        raise InputError(
            f"baseline == patched ({base_sha[:12]}) — there is no differential "
            "that can be proven")
    work_root = Path(tempfile.mkdtemp(prefix="patch-proof-"))
    base: dict | None = None
    patched: dict | None = None
    try:
        base = run_arm(repo, base_sha, harness, work_root, timeout_sec)
        patched = run_arm(repo, patch_sha, harness, work_root, timeout_sec)
    except Inconclusive as e:
        # fail-closed: operational failures STILL produce a proof
        # (receipts of arms that ran/partially ran), verdict INCONCLUSIVE.
        failed_arm = getattr(e, "record", None)
        if base is None:
            base = failed_arm
        else:
            patched = failed_arm
        proof = {"schema": SCHEMA, "verdict": "INCONCLUSIVE",
                 "reasons": [str(e)], "repo": str(repo),
                 "harness": str(harness), "baseline": base,
                 "patched": patched, "timeout_sec": timeout_sec}
        return proof, EXIT_INCONCLUSIVE
    finally:
        shutil.rmtree(work_root, ignore_errors=True)
    verdict, reasons = decide(base, patched)
    proof = {"schema": SCHEMA, "verdict": verdict, "reasons": reasons,
             "repo": str(repo), "harness": str(harness),
             "baseline": base, "patched": patched,
             "timeout_sec": timeout_sec}
    exits = {"PROVED": EXIT_PROVED, "NOT_PROVED": EXIT_NOT_PROVED,
             "INCONCLUSIVE": EXIT_INCONCLUSIVE}
    return proof, exits[verdict]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="patch_proof — three-arm proof of a bug fix "
                    "(baseline FAILS / patched PASSES / control PASSES in both)")
    ap.add_argument("--repo", required=True, help="target git repository path")
    ap.add_argument("--baseline", required=True, help="SHA/ref baseline (S0)")
    ap.add_argument("--patched", required=True, help="SHA/ref patched (S1)")
    ap.add_argument("--harness", required=True,
                    help="Python harness file (PATCH_CASE/PATCH_REACHED contract)")
    ap.add_argument("--out", default=None, help="write the JSON proof to this file")
    ap.add_argument("--timeout-sec", type=float, default=DEFAULT_TIMEOUT_SEC,
                    help=f"timeout per arm (default {DEFAULT_TIMEOUT_SEC})")
    args = ap.parse_args(argv)
    try:
        proof, code = run_proof(Path(args.repo), args.baseline, args.patched,
                                Path(args.harness), args.timeout_sec)
    except InputError as e:
        print(f"[INPUT-ERROR] {e}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    except Inconclusive as e:
        print(f"[INCONCLUSIVE] {e}", file=sys.stderr)
        return EXIT_INCONCLUSIVE
    payload = json.dumps(proof, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(payload + "\n", encoding="utf-8")
    print(payload)
    tag = {"PROVED": "L3", "NOT_PROVED": "L1"}.get(proof["verdict"], "L0")
    print(f"patch_proof: {proof['verdict']} ({tag}) — {proof['reasons'][-1]}",
          file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
