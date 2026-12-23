"""MCP server for secai skills — use the skills from Claude Code/Cursor.

The registry (skills/registry.json) is an ALLOWLIST: only registered
skills can be run, and only tier0 mode classes (read-only /
1-request / bounded-requests) are exposed. Lab classes (active-probe,
credential-bearing, state-changing) are NOT exposed — fail-closed, the same
as the mode gate in the orchestrator.

Execution: subprocess without a shell, hard timeout, output to findings/mcp/,
results are validated against the contract (core/findings.py) BEFORE being returned
— documents that violate the contract never reach the client.

Usage (configured in Claude Code / Cursor):
  command: python
  args:    [tools/mcp_server.py]

Dependencies: pip install "mcp[cli]"
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(os.environ.get("SECAI_ROOT",
                           Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(ROOT / "core"))
from findings import validate_finding  # noqa: E402

REGISTRY_PATH = ROOT / "skills" / "registry.json"
OUT_DIR = ROOT / "findings" / "mcp"

# Classes that may be exposed via MCP = the tier0 gate (single source of truth
# with orchestrator.rs allowed_safety_classes).
TIER0_CLASSES = ("read-only", "1-request", "bounded-requests")
LAB_CLASSES = ("active-probe", "credential-bearing", "state-changing")

DEFAULT_TIMEOUT_S = 180


def load_registry(path: Path | None = None) -> dict:
    p = Path(path) if path else REGISTRY_PATH
    reg = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(reg, dict) or not reg.get("skills"):
        raise ValueError("registry invalid — fail-closed")
    return reg


def selectable_skills(reg: dict) -> list[dict]:
    """Skills that MAY be exposed via MCP: tier0 classes only (fail-closed)."""
    out = []
    for s in reg.get("skills", []):
        if s.get("safety_class") not in TIER0_CLASSES:
            continue
        if s.get("lab_only"):
            continue
        out.append({
            "name": s["name"],
            "safety_class": s.get("safety_class"),
            "needs": s.get("needs"),
            "requires_evidence": bool(s.get("requires_evidence")),
            "desc": s.get("desc", ""),
        })
    return out


def resolve_skill(reg: dict, name: str) -> dict:
    """Fetch one skill from the allowlist. Not in the registry = error
    (no arbitrary command execution)."""
    for s in reg.get("skills", []):
        if s.get("name") == name:
            return s
    raise LookupError(
        f"skill '{name}' is not in the registry — allowlist, fail-closed")


def gate_skill(s: dict, target: str | None, domain: str | None,
               evidence: str | None) -> None:
    """Fail-closed gate before execution. Raises ValueError with a
    specific reason."""
    cls = s.get("safety_class")
    if cls in LAB_CLASSES or s.get("lab_only"):
        raise ValueError(f"class '{cls}' is lab-only — not exposed via MCP")
    if cls not in TIER0_CLASSES:
        raise ValueError(f"class '{cls}' is outside the tier0 gate — fail-closed")
    if s.get("requires_evidence") and not evidence:
        raise ValueError(f"skill '{s['name']}' needs evidence (--evidence) — "
                         "zero-request mode does not apply here")
    if evidence and cls == "1-request":
        raise ValueError("zero-request policy in evidence mode: "
                         "1-request skills are not run with --evidence")
    need = s.get("needs")
    if need == "target" and not target:
        raise ValueError(f"skill '{s['name']}' needs a target parameter")
    if need == "domain" and not domain:
        raise ValueError(f"skill '{s['name']}' needs a domain parameter")


def build_argv(s: dict, target: str | None, domain: str | None,
               evidence: str | None, out_path: Path,
               python_exe: str | None = None) -> list[str]:
    """Expand the @TARGET@/@DOMAIN@/@EVIDENCE@/@OUT@ placeholders — identical
    to orchestrator.rs. python -> the running interpreter."""
    py = python_exe or sys.executable
    argv = []
    for a in s["cmd"]:
        if a in ("python", "python3"):
            a = py
        argv.append(a
                    .replace("@TARGET@", target or "")
                    .replace("@DOMAIN@", domain or "")
                    .replace("@EVIDENCE@", evidence or "")
                    .replace("@OUT@", str(out_path)))
    return argv


def run_skill(name: str, target: str | None = None,
              domain: str | None = None, evidence: str | None = None,
              timeout_s: int = DEFAULT_TIMEOUT_S,
              registry_path: Path | None = None) -> str:
    """Run one skill from the allowlist + contract validation. Returns JSON
    (str). Documents that fail the contract are NOT returned (fail-closed)."""
    reg = load_registry(registry_path)
    try:
        s = resolve_skill(reg, name)
        gate_skill(s, target, domain, evidence)
    except (LookupError, ValueError) as e:
        return json.dumps({"ok": False, "error": str(e)})

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_path = OUT_DIR / f"{name}-{int(time.time())}.json"
    argv = build_argv(s, target, domain, evidence, out_path)
    t0 = time.time()
    try:
        proc = subprocess.run(argv, cwd=str(ROOT), shell=False,
                              capture_output=True, text=True,
                              timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return json.dumps({"ok": False,
                           "error": f"timeout {timeout_s}s — fail-closed"})
    if proc.returncode != 0:
        return json.dumps({"ok": False,
                           "error": f"exit {proc.returncode}",
                           "stderr": proc.stderr[-2000:]})
    doc = json.loads(out_path.read_text(encoding="utf-8"))
    if not doc.get("ok"):
        return json.dumps({"ok": False,
                           "error": "skill reported ok=false — fail-closed"})
    # Per-row contract validation — an invalid row = a hard error, not silence.
    errs: list[str] = []
    for i, f in enumerate(doc.get("findings", [])):
        errs.extend(f"findings[{i}]: {e}" for e in validate_finding(f))
    if errs:
        return json.dumps({"ok": False,
                           "error": "result violates the contract — fail-closed",
                           "details": errs[:10]})
    rows = doc.get("findings", [])
    return json.dumps({
        "ok": True,
        "skill": name,
        "out": str(out_path),
        "elapsed_s": round(time.time() - t0, 2),
        "total_findings": len(rows),
        "reportable": sum(1 for f in rows if f.get("reportable")),
        "requests": doc.get("requests", 0),
        "findings": rows,
    }, ensure_ascii=False)


def main() -> None:
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError:
        print("package 'mcp' is not installed: pip install 'mcp[cli]' — "
              "fail-closed", file=sys.stderr)
        raise SystemExit(2)
    mcp = FastMCP("secai")

    @mcp.tool()
    def secai_list_skills() -> str:
        """List of secai skills that may be run (tier0 allowlist)."""
        reg = load_registry()
        return json.dumps({
            "ok": True,
            "registry_version": reg.get("version"),
            "count": len(selectable_skills(reg)),
            "skills": selectable_skills(reg),
            "verdict_ladder": "0 OBSERVED, 1 SUSPECTED, 2 REPRODUCED, "
                              "3 DETERMINISTICALLY_VERIFIED, 4 IMPACT_VERIFIED, "
                              "5 BLIND_VALIDATED, -1 REJECTED (L3+ = reportable)",
        }, ensure_ascii=False)

    @mcp.tool()
    def secai_run_skill(name: str, target: str = "", domain: str = "",
                          evidence: str = "") -> str:
        """Run one secai skill against a target/domain. Only
        read-only/1-request/bounded-requests skills (lab classes are not
        exposed). Results are contract-validated before being returned."""
        return run_skill(
            name,
            target=target or None,
            domain=domain or None,
            evidence=evidence or None,
        )

    mcp.run()


if __name__ == "__main__":
    main()
