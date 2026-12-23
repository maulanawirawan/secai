#!/usr/bin/env python3
"""secai — one front door: modes, each with its own options.

The tools in this repo stand on their own (skills/, tools/, core-rs/). This
file is not a new engine — it is a signboard: one command, several modes, and
each mode has its own --help listing its options. Without arguments, this
signboard is what you see. Installed as a package the command is `secai`,
in a clone it is `python secai.py`.

Usage:
  secai demo                            # ten-second tour, nothing leaves the computer
  secai hunt --log Security.evtx --rules sigma/rules/windows
  secai check --url https://your-host
  secai list saml                       # find a tool by word
  secai run saml_response_audit --help  # run any of them
  python secai.py                       # mode board + examples
  python secai.py <mode> --help         # full options of one mode
  python secai.py scout https://lab.local
  python secai.py contrib sweep --since 2026-11-06T00:00:00
  python secai.py skills --class read-only --text cors

Modes:
  demo      ten-second tour on this computer
  hunt      Sigma rules on Windows event logs (.evtx, XML, JSON)
  check     own declarative web checks against one authorised host
  list      find a tool or skill by word
  run       run any tool or skill by name
  scan      tier0 scan via the native core (needs the Rust build; prints help)
  validate  check findings.json against the contract (native core, Python fallback)
  scout     cheap 2-GET recon -> SOFT/GUARDED/UNREACHABLE tier per target
  night     daily night run per program + drift + PDF
  intel     sync KEV/NVD/OSV/CWE intel
  fresh     detection coverage age vs TTL
  contrib   contribution pipeline (submodes: sweep | antidup)
  ledger    three-layer session memory (facts/intent/recall)
  report    package findings into a report
  mcp       run the MCP server (Claude Code / Cursor)
  skills    list the registered skills + their safety class
  lab       run the local lab target for practice

The rules are the same as the repo's: authorised targets only, fail-closed,
no proof no report. The scan mode and lab-class skills never bypass the
gates from here.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CORE_BIN = ROOT / "core-rs" / "target" / "release"
CORE_NAME = "secai.exe" if sys.platform == "win32" else "secai"
REGISTRY = ROOT / "skills" / "registry.json"
TIER0_CLASSES = ("read-only", "1-request", "bounded-requests")

# mode -> (one-line description, script to execute, stderr when the
# tool needs a build step). None as script = special mode.
MODES: dict[str, dict] = {
    "demo": {
        "desc": "ten-second tour on this computer (start here)",
        "script": "tools/_demo.py",
    },
    "hunt": {
        "desc": "Sigma rules on Windows event logs (.evtx, XML, JSON)",
        "script": "tools/sigma_hunt.py",
    },
    "check": {
        "desc": "own web checks against one authorised host",
        "script": "skills/check_engine.py",
    },
    "list": {
        "desc": "find a tool or skill by word",
        "script": None, "special": "list",
    },
    "run": {
        "desc": "run any tool or skill by name",
        "script": None, "special": "run",
    },
    "scan": {
        "desc": "tier0 scan via the native core (needs the Rust build)",
        "script": None, "special": "core",
        "core_args": ["scan"],
        "hint": "cargo build --release --manifest-path core-rs/Cargo.toml",
    },
    "validate": {
        "desc": "check findings.json against the evidence contract",
        "script": None, "special": "validate",
        "hint": "cargo build --release --manifest-path core-rs/Cargo.toml",
    },
    "scout": {
        "desc": "cheap 2-GET recon -> effort tier per target",
        "script": "tools/target_scout.py",
    },
    "night": {
        "desc": "daily night run per program + drift + PDF",
        "script": "tools/nightrun.py",
    },
    "intel": {
        "desc": "sync KEV/NVD/OSV/CWE intel",
        "script": "tools/intel_sync.py",
    },
    "fresh": {
        "desc": "detection coverage age vs TTL",
        "script": "tools/detection_freshness.py",
    },
    "contrib": {
        "desc": "contribution pipeline — submodes: sweep | antidup",
        "script": None, "special": "contrib",
    },
    "ledger": {
        "desc": "three-layer session memory (facts/intent/recall)",
        "script": "tools/session_ledger.py",
    },
    "report": {
        "desc": "package findings into a report",
        "script": "tools/report_pack.py",
    },
    "mcp": {
        "desc": "run the MCP server (Claude Code / Cursor)",
        "script": "tools/mcp_server.py",
    },
    "guard": {
        "desc": "flag prompt injection in evidence before it is read",
        "script": "tools/injection_guard.py",
    },
    "shield": {
        "desc": "tamper evidence for agent guidance files (pin/verify/scan)",
        "script": "tools/agent_shield.py",
    },
    "gate": {
        "desc": "verify gate — status claims need fresh evidence (fail-closed)",
        "script": "tools/verify_gate.py",
    },
    "skills": {
        "desc": "list the registered skills + their safety class",
        "script": None, "special": "skills",
    },
    "lab": {
        "desc": "local lab target for practice (127.0.0.1)",
        "script": "tools/lab_target.py",
    },
}

CONTRIB_SUBMODES = {
    "sweep": ("NVD sweep + contribution candidate triage", "tools/cve_sweep.py"),
    "antidup": ("5-check anti-duplicate pre-flight", "tools/antidup_check.py"),
}


def core_binary() -> Path | None:
    """Path of the native core binary when it has been built."""
    path = CORE_BIN / CORE_NAME
    return path if path.exists() else None


def run_script(script: str, args: list[str], runner=None) -> int:
    """Execute a script with this interpreter; the runner is injectable (tests)."""
    argv = [sys.executable, str(ROOT / script), *args]
    if runner is not None:
        return runner(argv)
    completed = subprocess.run(argv, check=False)
    return completed.returncode


def run_core(args: list[str], runner=None) -> int:
    """Run the native core; not built yet = help message, exit 2."""
    binary = core_binary()
    if binary is None:
        print(f"native core not built yet: core-rs/target/release/{CORE_NAME}",
              file=sys.stderr)
        print(f"  build it first : {MODES['scan']['hint']}",
              file=sys.stderr)
        print("  or use a pure Python mode: scout | skills | ledger | "
              "contrib | intel | fresh | lab", file=sys.stderr)
        return 2
    argv = [str(binary), *args]
    if runner is not None:
        return runner(argv)
    completed = subprocess.run(argv, check=False)
    return completed.returncode


def validate_python_fallback(args: list[str]) -> int:
    """Validate the contract without a build: core/findings.py validate_finding.

    The same source of rules the test suite uses — enough for a quick check;
    the native core stays the canonical validator for the CI gate.
    """
    if not args:
        print("usage: python secai.py validate findings.json", file=sys.stderr)
        return 2
    sys.path.insert(0, str(ROOT / "core"))
    from findings import validate_finding  # noqa: E402
    bad = 0
    for path in args:
        try:
            document = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"[ERROR   ] {path}: {exc}", file=sys.stderr)
            bad += 1
            continue
        # Canonical skill output = wrapper {"ok": ..., "findings": [...]}
        # (what write_findings emits and core-rs validate accepts). A bare
        # finding object or a list of findings is also accepted.
        if isinstance(document, dict) and isinstance(
                document.get("findings"), list):
            # one summary line per file, like core-rs; only the invalid
            # rows are listed individually
            rows_bad = 0
            for i, finding in enumerate(document["findings"]):
                errors = validate_finding(finding)
                if errors:
                    rows_bad += 1
                    print(f"[INVALID ] {path}[{i}]: {'; '.join(errors)}",
                          file=sys.stderr)
            bad += rows_bad
            if not rows_bad:
                print(f"[OK      ] {path}: {len(document['findings'])} "
                      "findings valid against the contract")
            continue
        items = document if isinstance(document, list) else [document]
        for i, finding in enumerate(items):
            errors = validate_finding(finding)
            label = path if len(items) == 1 else f"{path}[{i}]"
            if errors:
                bad += 1
                print(f"[INVALID ] {label}: {'; '.join(errors)}",
                      file=sys.stderr)
            else:
                print(f"[OK      ] {label}")
    return 1 if bad else 0


def mode_skills(args: list[str]) -> int:
    """List skills from the registry (ALLOWLIST) + safety class + filters."""
    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    skills = registry.get("skills") or []
    text, only_class = None, None
    rest: list[str] = []
    i = 0
    while i < len(args):
        if args[i] == "--class" and i + 1 < len(args):
            only_class = args[i + 1]
            i += 2
        elif args[i] == "--text" and i + 1 < len(args):
            text = args[i + 1].lower()
            i += 2
        else:
            rest.append(args[i])
            i += 1
    if rest:
        print(f"unknown arguments: {rest} (use --class / --text)",
              file=sys.stderr)
        return 2
    rows = []
    for skill in skills:
        if only_class and skill.get("safety_class") != only_class:
            continue
        hay = f"{skill.get('name', '')} {skill.get('desc', '')}".lower()
        if text and text not in hay:
            continue
        rows.append(skill)
    tier0 = sum(1 for s in skills if s.get("safety_class") in TIER0_CLASSES)
    print(f"{len(rows)} skills (of {len(skills)} registered; "
          f"{tier0} tier0-class, MCP-safe)")
    for skill in rows:
        desc = (skill.get("desc") or "").strip().replace("\n", " ")
        print(f"  {skill.get('name', ''):<34} "
              f"{skill.get('safety_class', ''):<20} {desc[:64]}")
    return 0


def catalogue() -> dict[str, tuple[Path, str]]:
    """{module name: (script, one-line description)} of every tool and skill."""
    registered = {Path(e["cmd"][1]).stem: Path(e["cmd"][1]) for e in
                  json.loads(REGISTRY.read_text(encoding="utf-8"))["skills"]}
    paths = {p.stem: p for p in sorted((ROOT / "tools").glob("*.py"))
             if not p.name.startswith("_")}
    paths.update({n: ROOT / p for n, p in registered.items() if n not in paths})
    out = {}
    for name, path in sorted(paths.items()):
        # only the start of the file is read: parsing all of them takes seconds
        with path.open(encoding="utf-8-sig", errors="replace") as fh:
            m = re.search(r'\A(?:#.*\n|\s)*[rRuU]?"""(.*?)(?:\n\s*\n|""")', fh.read(3000), re.S)
        text = " ".join(m.group(1).split()) if m else ""
        text = re.sub(r"^(\[[^\]]*\]\s*)+", "", text)
        head, dash, tail = text.partition(" \u2014 ")
        out[name] = (path, tail if dash and len(head) < 60 else text)
    return out


def mode_list(args: list[str]) -> int:
    """Every tool and skill, or those whose name or description has all the words."""
    if args[:1] in (["-h"], ["--help"]):
        print("usage: secai list [WORD ...]   # then: secai run NAME --help")
        return 0
    items = catalogue()
    words = [a.lower() for a in args]
    hits = {n: d for n, (_, d) in items.items()
            if all(w in f"{n} {d}".lower() for w in words)}
    if not hits:
        print(f"nothing matches {' '.join(args)!r}; try one shorter word",
              file=sys.stderr)
        return 1
    print(f"{len(hits)} of {len(items)} tools and skills; secai run NAME --help "
          "shows the options")
    for name, desc in hits.items():
        print(f"  {name:<32} {desc[:90]}")
    return 0


def mode_run(args: list[str], runner=None) -> int:
    """Run one tool or skill by module name."""
    if not args or args[0] in ("-h", "--help"):
        print("usage: secai run NAME [options]   # names: secai list")
        return 0 if args else 2
    entry = catalogue().get(args[0].replace("-", "_"))
    if entry is None:
        print(f"unknown tool or skill: {args[0]} (names: secai list)",
              file=sys.stderr)
        return 2
    return run_script(str(entry[0].relative_to(ROOT)), args[1:], runner=runner)


def mode_contrib(args: list[str], runner=None) -> int:
    """Contribution pipeline submodes: sweep | antidup."""
    if not args or args[0] in ("-h", "--help"):
        print("mode contrib — pick a submode:")
        for name, (desc, _) in CONTRIB_SUBMODES.items():
            print(f"  python secai.py contrib {name:<8} # {desc}")
        print("each submode has its own --help.")
        return 0
    sub, rest = args[0], args[1:]
    entry = CONTRIB_SUBMODES.get(sub)
    if entry is None:
        print(f"unknown contrib submode: {sub} "
              f"(choices: {', '.join(CONTRIB_SUBMODES)})", file=sys.stderr)
        return 2
    return run_script(entry[1], rest, runner=runner)


def dispatch(argv: list[str], runner=None) -> int:
    """Signboard -> mode. No arguments = menu."""
    if not argv:
        print("secai — proof, not claims. Pick a mode:\n")
        width = max(len(name) for name in MODES)
        for name, entry in MODES.items():
            print(f"  {name:<{width}}  {entry['desc']}")
        print("\nfirst steps (in a clone: python secai.py ...):")
        print("  secai demo                      # ten seconds, this computer only")
        print("  secai hunt --log Security.evtx --rules DIR")
        print("  secai check --url https://your-host")
        print("  secai list WORD                 # then: secai run NAME --help")
        print("  secai <mode> --help             # full options of a mode")
        print("\nrules: authorised targets only · fail-closed · no proof, no report")
        print("\n⭐ like secai? star it: https://github.com/maulanawirawan/secai")
        return 0
    mode, rest = argv[0], argv[1:]
    if mode in ("-h", "--help", "help"):
        return dispatch([])
    entry = MODES.get(mode)
    if entry is None:
        print(f"unknown mode: {mode}", file=sys.stderr)
        print(f"choices: {', '.join(MODES)} (or no arguments for the menu)",
              file=sys.stderr)
        return 2
    special = entry.get("special")
    if special == "core":
        return run_core([*entry.get("core_args", []), *rest], runner=runner)
    if special == "validate":
        binary = core_binary()
        if binary is not None:
            return run_core(["validate", *rest], runner=runner)
        return validate_python_fallback(rest)
    if special == "list":
        return mode_list(rest)
    if special == "run":
        return mode_run(rest, runner=runner)
    if special == "contrib":
        return mode_contrib(rest, runner=runner)
    if special == "skills":
        return mode_skills(rest)
    return run_script(entry["script"], rest, runner=runner)


def safe_console() -> None:
    """A console that cannot show a character gets an escape, not a crash."""
    for stream in (sys.stdout, sys.stderr):
        change = getattr(stream, "reconfigure", None)
        if change is not None:
            change(errors="backslashreplace")


def main(argv: list[str] | None = None) -> int:
    safe_console()
    return dispatch(list(sys.argv[1:] if argv is None else argv))


if __name__ == "__main__":
    sys.exit(main())
