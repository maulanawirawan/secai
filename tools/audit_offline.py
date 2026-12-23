"""[F74][SAFETY: local-source audit] audit-offline — reviews local sources
with the network DENIED before connecting (enforced).

The anthropics/oss-scanner pattern (docs/RISET-OSS-SCANNER-2026-10.md): build/
preparation may be online, the AUDIT runs without internet. SecAI uses
net-guard (Phase 2-B) to enforce that: every skill process spawned by the
runner inherits env SECAI_NET_GUARD=1 + a LIMIT 0 budget file — any
connection (TCP/UDP) is DENIED BEFORE connect(); only skills that are
truly 0-request get through (needs=source).

Usage:
  python tools/audit_offline.py --source <dir> --out <dir>

Fail-closed: missing --source = exit 2; failed scan = exit 1 without
metrics; the summary JSON always carries enforcement evidence (the number of
denied connection attempts from the net-guard audit log).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

# net-guard env contract (MUST match core/net_guard.py — two
# implementations of one contract, the anthropics/oss-scanner pattern). Not
# imported: `import net_guard` could be swallowed by the namespace package
# tools/net_guard/ (containing sitecustomize) instead of core/net_guard.py.
GUARD_ENV = "SECAI_NET_GUARD"
BUDGET_ENV = "SECAI_NET_BUDGET_FILE"
AUDIT_ENV = "SECAI_NET_AUDIT"


def build_env(source_dir: Path, out_dir: Path,
              base_env: dict | None = None) -> tuple[dict, Path, Path]:
    """Env for the offline scan process + budget/audit file paths.
    Budget LIMIT 0 = every connection denied (deny-all enforced)."""
    env = dict(base_env if base_env is not None else os.environ)
    out_dir.mkdir(parents=True, exist_ok=True)
    budget = out_dir / "offline-budget.json"
    audit = out_dir / "offline-audit.jsonl"
    budget.write_text(json.dumps({"limit": 0, "used": 0}), encoding="utf-8")
    env[GUARD_ENV] = "1"
    env[BUDGET_ENV] = str(budget)
    env[AUDIT_ENV] = str(audit)
    # the net-guard sitecustomize is loaded by Python via PYTHONPATH (repo root
    # first so `core.net_guard` imports; then tools/net_guard for
    # its sitecustomize entry)
    root_s = str(ROOT)
    ng_s = str(ROOT / "tools" / "net_guard")
    existing = env.get("PYTHONPATH", "")
    parts = [p for p in existing.split(os.pathsep) if p]
    for p in (root_s, ng_s):
        if p not in parts:
            parts.insert(0 if p == root_s else len(parts), p)
    env["PYTHONPATH"] = os.pathsep.join(parts)
    return env, budget, audit


def denied_count(audit_file: Path) -> int:
    """Number of connection attempts DENIED by net-guard (enforcement evidence)."""
    if not audit_file.exists():
        return 0
    n = 0
    for line in audit_file.read_text(encoding="utf-8").splitlines():
        try:
            if not json.loads(line).get("allowed", True):
                n += 1
        except Exception:
            continue
    return n


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--source", required=True,
                    help="local source folder being audited (needs=source)")
    ap.add_argument("--out", required=True,
                    help="output folder (findings + enforcement evidence)")
    ap.add_argument("--registry", default=str(ROOT / "skills" / "registry.json"))
    ap.add_argument("--binary", default=str(ROOT / "core-rs" / "target"
                                            / "release" / "secai.exe"))
    ap.add_argument("--evidence", default=None,
                    help="optional: evidence capture for read-only skills")
    args = ap.parse_args()

    src = Path(args.source).resolve()
    if not src.is_dir():
        print(f"FAIL-CLOSED: source folder not found: {src}", file=sys.stderr)
        return 2
    binary = Path(args.binary)
    if not binary.exists():
        print(f"FAIL-CLOSED: binary not found: {binary} "
              f"(cargo build --release first)", file=sys.stderr)
        return 2
    out_dir = Path(args.out).resolve()
    env, budget, audit = build_env(src, out_dir)

    cmd = [str(binary), "scan", "--mode", "tier0", "--source", str(src),
           "--out", str(out_dir / "run"), "--registry", args.registry]
    if args.evidence:
        cmd += ["--evidence", args.evidence]
    print(f"[audit-offline] scan (network DENIED): {' '.join(cmd)}")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=1800, cwd=str(ROOT), env=env)
    except subprocess.TimeoutExpired:
        print("FAIL-CLOSED: scan exceeded 30 minutes", file=sys.stderr)
        return 1
    if proc.returncode != 0:
        print(f"FAIL-CLOSED: scan exit {proc.returncode}: "
              f"{(proc.stderr or proc.stdout)[-400:]}", file=sys.stderr)
        return 1
    merged = out_dir / "run" / "findings.json"
    if not merged.exists():
        print("FAIL-CLOSED: findings.json was not created", file=sys.stderr)
        return 1

    doc = json.loads(merged.read_text(encoding="utf-8"))
    denied = denied_count(audit)
    skills = sorted({str(s.get("skill"))
                     for s in doc.get("data", {}).get("sources", [])
                     if s.get("skill")})
    summary = {
        "mode": "offline-audit",
        "source": str(src),
        "offline_enforced": True,
        "budget": {"limit": 0, "file": str(budget)},
        "denied_connections": denied,
        "total_findings": doc.get("data", {}).get("total_findings", 0),
        "requests": doc.get("requests", 0),
        "skills_run": skills,
    }
    (out_dir / "offline-summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    print(f"[audit-offline] finished: {summary['total_findings']} findings, "
          f"{denied} connection attempts DENIED (deny-all enforced)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
