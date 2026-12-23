"""[AUDIT: read-only] npm_script_audit — local npm lifecycle-script audit,
ZERO requests.

Mechanism (deterministic, read-only): reads ONE package.json file (--manifest
mode) or ONE node_modules/ tree (--root mode, default), extracts
all npm lifecycle scripts, flags the dangerous ones. Every script is an
L0 OBSERVED lead — the script's existence = a static fact, not proof of exploitation.

Scoring (deterministic, public regexes):
  - network execution/obfuscation patterns (curl|wget ... | sh, node -e,
    base64 -d, eval, powershell -enc) -> severity HIGH
  - other lifecycle scripts (including empty-needs-check) -> severity LOW
  - NO lifecycle script -> not emitted (meta counts it)

Fail-closed:
  - missing file/tree OR not JSON               -> error exit 2
  - unreadable package.json inside the tree     -> counted in meta.unreadable,
    not a silent clean claim
  - forbidden threats (NEVER-LIST) are irrelevant here — a pure read tool
Exit: 0 findings.json written (complete meta); 2 invalid input.

Usage:
  python tools/npm_script_audit.py --root /path/project --out findings/npm/findings.json
  python tools/npm_script_audit.py --manifest /path/package.json --out f.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from findings import make_finding, write_findings  # noqa: E402

# lifecycle scripts that npm runs during `npm install` / `npm ci`
LIFECYCLE_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")
# high-risk execution patterns in script content (deterministic, public)
HIGH_RISK_PATTERNS = (
    (r"\bcurl\b[^|;&]*\|\s*(ba)?sh", "curl piped to shell"),
    (r"\bwget\b[^|;&]*\|\s*(ba)?sh", "wget piped to shell"),
    (r"\bnode\s+(-e|--eval)\b", "node -e (eval inline)"),
    (r"\beval\s*\(", "explicit eval()"),
    (r"base64\s+-d|frombase64|atob\s*\(", "base64 decoding at execution time"),
    (r"powershell(\.exe)?\s+(-enc|-command)", "powershell enc/command"),
    (r"\birm\b|\biwr\b|\bInvoke-WebRequest\b", "inline PowerShell download"),
    (r"npm\s+config\s+set\s+[^;|&]*(pre|post)_", "overwrite lifecycle npm"),
)

_RE_HIGH = tuple((re.compile(p, re.I), label) for p, label in HIGH_RISK_PATTERNS)


def load_manifest(path: Path) -> tuple[dict, list[str]]:
    """Read one package.json -> (dict, list of errors on failure)."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {}, [f"{path}: {exc}"]
    if not isinstance(doc, dict):
        return {}, [f"{path}: not a JSON object"]
    return doc, []


def classify_script(cmd: str) -> tuple[str, str]:
    """(severity, reason) for one script body — deterministic."""
    for rx, label in _RE_HIGH:
        if rx.search(cmd):
            return "high", label
    return "low", "lifecycle script npm"


def manifest_findings(manifest_path: Path, doc: dict,
                      pkg_name: str) -> list[dict]:
    """Leads for all lifecycle scripts in one manifest."""
    scripts = doc.get("scripts")
    if not isinstance(scripts, dict):
        return []
    version = str(doc.get("version") or "?")
    out: list[dict] = []
    for phase in LIFECYCLE_SCRIPTS:
        cmd = scripts.get(phase)
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        severity, reason = classify_script(cmd)
        out.append(make_finding(
            tool="npm_script_audit",
            title=f"lifecycle {phase} in {pkg_name}@{version} ({reason})",
            severity=severity,
            description=(f"package.json contains a `{phase}` script that "
                         f"npm runs automatically during installation: "
                         f"`{cmd[:300]}`. This is third-party code execution "
                         "on the developer machine."),
            recommendation=("Review the script content before installing; for controlled "
                            "builds consider `npm ci "
                            "--ignore-scripts` when the build does not need "
                            "script native."),
            target_url=f"file:npm:{pkg_name}@{version}",
            file_path=str(manifest_path),
            evidence_kind="static-analysis",
            finding_class="weakness",
            confidence=1.0,
            status="unconfirmed",
            verdict=0,
            extra={"npm_lifecycle": phase, "npm_script": cmd[:300]},
        ))
    return out


def audit_root(root: Path) -> tuple[list[dict], dict]:
    """Audit a project tree: the root package.json + node_modules/**/package.json.

    Fail-closed: missing root / invalid root manifest -> ValueError.
    Unreadable child manifests are counted in meta (not silently).
    """
    if not root.is_dir():
        raise ValueError(f"root is not a directory: {root}")
    meta: dict = {
        "requests": 0,
        "root": str(root),
        "manifests_scanned": 0,
        "manifests_unreadable": [],
        "packages_without_lifecycle": 0,
        "high_risk": 0,
    }
    manifest_paths: list[Path] = []
    root_manifest = root / "package.json"
    if not root_manifest.is_file():
        raise ValueError(f"package.json not found in root: {root}")
    manifest_paths.append(root_manifest)
    node_modules = root / "node_modules"
    if node_modules.is_dir():
        manifest_paths.extend(sorted(node_modules.glob("*/package.json")))
        manifest_paths.extend(sorted(node_modules.glob("@*/*/package.json")))
        # nested node_modules (dependencies with their own dependencies)
        manifest_paths.extend(
            sorted(p for p in node_modules.glob("*/node_modules/*/"
                                                 "package.json")))
        manifest_paths.extend(
            sorted(p for p in node_modules.glob("@*/*/node_modules/*/"
                                                 "package.json")))
    findings: list[dict] = []
    for mpath in manifest_paths:
        doc, errs = load_manifest(mpath)
        if errs:
            meta["manifests_unreadable"].extend(errs)
            continue
        meta["manifests_scanned"] += 1
        name = str(doc.get("name") or mpath.parent.name)
        f = manifest_findings(mpath, doc, name)
        if f:
            findings.extend(f)
        else:
            meta["packages_without_lifecycle"] += 1
    meta["high_risk"] = sum(1 for x in findings if x["severity"] == "high")
    return findings, meta


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="npm_script_audit — local npm lifecycle-script audit "
                    "(read-only; ZERO requests; L0 OBSERVED leads).")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--root", help="project directory (package.json + node_modules)")
    src.add_argument("--manifest", help="a single package.json file only")
    ap.add_argument("--out", required=True, help="path findings.json output")
    args = ap.parse_args(argv)
    try:
        if args.manifest:
            p = Path(args.manifest)
            if not p.is_file():
                raise ValueError(f"manifest not found: {p}")
            doc, errs = load_manifest(p)
            if errs:
                raise ValueError(errs[0])
            meta: dict = {"requests": 0, "root": str(p),
                          "manifests_scanned": 1,
                          "manifests_unreadable": [],
                          "packages_without_lifecycle": 0, "high_risk": 0}
            findings = manifest_findings(p, doc, str(doc.get("name") or p.stem))
            meta["high_risk"] = sum(1 for x in findings
                                    if x["severity"] == "high")
        else:
            findings, meta = audit_root(Path(args.root))
    except ValueError as exc:
        print(f"[npm-script-audit] denied: {exc}", file=sys.stderr)
        return 2
    write_findings(args.out, findings, meta=meta)
    print(f"[npm-script-audit] manifests={meta['manifests_scanned']} "
          f"-> findings={len(findings)} "
          f"(high-risk {meta['high_risk']}, without-lifecycle "
          f"{meta['packages_without_lifecycle']}, "
          f"unreadable {len(meta['manifests_unreadable'])})")
    if meta["manifests_unreadable"]:
        for err in meta["manifests_unreadable"]:
            print(f"[npm-script-audit] unreadable: {err}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
