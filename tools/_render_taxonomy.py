"""Render docs/TAXONOMY.md and docs/SKILL-ROADMAP.md from docs/taxonomy.json.

docs/taxonomy.json is the source of truth: edit it, then run this helper.
tests/test_taxonomy_map.py runs the same check, so the documents cannot
drift away from the data.

Usage:
  python tools/_render_taxonomy.py            # write both documents
  python tools/_render_taxonomy.py --check    # exit 1 when they are stale

Exit: 0 done / in sync; 1 stale (--check); 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "docs" / "taxonomy.json"
TARGETS = {"taxonomy": ROOT / "docs" / "TAXONOMY.md",
           "roadmap": ROOT / "docs" / "SKILL-ROADMAP.md"}
REASONS = {
    "third-party-tool": "Named a third-party tool, product or library",
    "not-a-skill": "Not something a skill can check (process, law, "
                   "certification, community, concept)",
    "duplicate": "Same meaning as another entry",
    "against-secai-rules": "Offensive work that secai refuses to build",
    "needs-hardware": "Needs lab hardware or physical presence",
    "filler": "Generated filler without a real technique behind it",
    "unverified": "No evidence that it exists",
    "mislabelled": "Wrong label",
    "variant": "A mode of another skill, not a skill of its own",
}


def anchor(title: str) -> str:
    """GitHub-style heading anchor."""
    return re.sub(r"[^a-z0-9 _-]", "", title.lower()).replace(" ", "-")


def areas(doc: dict) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for skill in doc["skills"]:
        out.setdefault(skill["area"], []).append(skill)
    return out


def tally(skill: dict) -> str:
    return (f"{skill['covered']} covered, {skill['partial']} partial, "
            f"{skill['missing']} missing")


def entry_line(item: dict) -> str:
    box = "x" if item["coverage"] == "covered" else " "
    line = f"- [{box}] `{item['id']}` {item['name']}"
    if item.get("needs_external"):
        line += " *(partial: depends on an external tool)*"
    elif item["coverage"] == "partial":
        line += " *(partial)*"
    if item["underrated"]:
        line += " **(U)**"
    if item.get("note"):
        tag = {"legacy": "*Legacy.* ",
               "discontinued": "*Discontinued.* "}.get(item.get("status"), "")
        source = (f" ([source]({item['evidence']}))"
                  if item.get("evidence") else "")
        line += f"<br>{tag}{item['note']}{source}"
    return line


def render_taxonomy(doc: dict) -> str:
    count = doc["counts"]
    grouped = areas(doc)
    items: dict[str, list[dict]] = {}
    for item in doc["items"]:
        items.setdefault(item["skill"], []).append(item)
    out = [
        "# secai taxonomy", "",
        "What secai can check today and what it still has to build. Every",
        "entry belongs to one skill and has a coverage status. **Names only,",
        "no procedures or payloads.** Last reviewed: December 2026.", "",
        "Data: [`taxonomy.json`](taxonomy.json) (same IDs). Build order:",
        "[SKILL-ROADMAP.md](SKILL-ROADMAP.md).", "",
        "## How to read it", "",
        "- `[x]` covered: a secai module checks this today.",
        "- `[ ]` with *(partial)*: a module checks part of it, or only gives",
        "  a lead. `[ ]` alone: not built yet.",
        "- *Modules* are the files in `skills/` and `tools/` behind the",
        "  coverage. The status follows the checks each module implements;",
        "  it is not a promise that a module finds every case. Lab playbooks",
        "  (`exploit_playbooks`) count, but only run on targets you own.",
        "- **(U)** marks an underrated entry: rarely discussed, often decisive.",
        "- IDs are stable and never reused. `taxonomy.json` lists every",
        "  removed ID under `retired` with the reason.", "",
        "## What belongs here", "",
        "- Only capabilities that secai can implement with its own code. No",
        "  third-party tool is listed. A product is named only when it is the",
        "  thing being examined: a target, a log source or a file format.",
        "- Not listed: certifications, communities, laws, office processes,",
        "  physical work, and offensive work that secai refuses (implants,",
        "  evasion, denial of service, weaponised exploits).", "",
        "## Coverage", "",
        "| Area | Skills | Covered | Partial | Missing |",
        "|---|---:|---:|---:|---:|",
    ]
    for area, skills in grouped.items():
        sums = [sum(s[k] for s in skills)
                for k in ("covered", "partial", "missing")]
        out.append(f"| [{area}](#{anchor(area)}) | {len(skills)} | "
                   + " | ".join(f"{n:,}" for n in sums) + " |")
    out += [
        f"| **Total** | **{count['skills']}** | **{count['covered']:,}** | "
        f"**{count['partial']:,}** | **{count['missing']:,}** |", "",
        "A missing entry is often one test case of a skill, not a skill of",
        "its own. Count skills, not entries, when you plan work.", "",
        "## Removed entries", "",
        "| Reason | Entries |", "|---|---:|",
    ]
    reasons: dict[str, int] = {}
    for gone in doc["retired"]:
        reasons[gone["reason"]] = reasons.get(gone["reason"], 0) + 1
    for reason, number in sorted(reasons.items(), key=lambda r: -r[1]):
        out.append(f"| {REASONS[reason]} | {number:,} |")
    out.append("")
    for area, skills in grouped.items():
        out += [f"## {area}", ""]
        for skill in skills:
            out += [f"### {skill['title']}", "",
                    f"{tally(skill)}. Input: {skill['input']}."]
            if skill["modules"]:
                out.append("Modules: " + ", ".join(
                    f"`{m}`" for m in skill["modules"]) + ".")
            out.append("")
            out += [entry_line(i) for i in items[skill["key"]]]
            out.append("")
    return "\n".join(out).rstrip() + "\n"


def render_roadmap(doc: dict) -> str:
    skills = {s["key"]: s for s in doc["skills"]}
    out = [
        "# Skill roadmap", "",
        "Which skills to build next, based on the coverage in",
        "[TAXONOMY.md](TAXONOMY.md). The order is a judgement, not a formula:",
        "value for bug bounty and defence first, then the size of the gap, then",
        "effort. Everything here can be built with the Python standard library",
        "and tested on one laptop.", "",
        "## Rules for every new skill", "",
        "1. Check the skill's section in the taxonomy first. When a module",
        "   already covers part of it, extend that module.",
        "2. Own code only: no third-party tool, wrapper or bundled binary.",
        "3. Ship a control that must stay silent, and a test for it.",
        "4. Active checks need an authorised target, a request budget and the",
        "   lab gate. Offline checks come first where both are possible.",
        "5. After merging, set the entries to `covered` or `partial` in",
        "   `taxonomy.json` and run `python tools/_render_taxonomy.py`.", "",
    ]
    titles = {1: "Wave 1: bug bounty and supply chain",
              2: "Wave 2: detection, forensics and hygiene"}
    for wave, title in titles.items():
        out += [f"## {title}", "",
                "| # | Build | What it does | Must stay silent on | Gap | "
                "Effort |", "|---:|---|---|---|---:|---|"]
        for step in doc["roadmap"]:
            if step["wave"] != wave:
                continue
            skill = skills[step["skill"]]
            out.append(
                f"| {step['order']} | `{step['build']}`<br>"
                f"[{skill['title']}](TAXONOMY.md#{anchor(skill['title'])}) | "
                f"{step['does']} | {step['control']} | "
                f"{skill['missing'] + skill['partial']} | {skill['effort']} |")
        out.append("")
    out += [
        "*Gap* counts the missing and partial entries of the skill.", "",
        "## Parts of secai that still depend on third-party tools", "",
        "These modules read another tool's output or run one, so they do not",
        "count as coverage on their own.", "",
        "| Module | Why | Replace with |", "|---|---|---|",
    ]
    for dep in doc["external_dependencies"]:
        out.append(f"| `{dep['module']}` | {dep['why']} | "
                   f"{dep['replace_with']} |")
    out += [
        "", "## All skills", "",
        "| Skill | Area | Value | Effort | Covered | Partial | Missing |",
        "|---|---|---:|---|---:|---:|---:|",
    ]
    rank = {"small": 0, "medium": 1, "large": 2}
    for skill in sorted(doc["skills"], key=lambda s: (
            -s["value"], rank[s["effort"]],
            -(s["missing"] + s["partial"]), s["title"])):
        out.append(
            f"| [{skill['title']}](TAXONOMY.md#{anchor(skill['title'])}) | "
            f"{skill['area']} | {skill['value']} | {skill['effort']} | "
            f"{skill['covered']} | {skill['partial']} | {skill['missing']} |")
    out += ["", "*Value* runs from 1 to 5. *Effort* is for the open part of",
            "the skill.", ""]
    return "\n".join(out).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true",
                    help="write nothing; exit 1 when a document is stale")
    args = ap.parse_args(argv)
    try:
        doc = json.loads(SOURCE.read_text(encoding="utf-8"))
        texts = {"taxonomy": render_taxonomy(doc),
                 "roadmap": render_roadmap(doc)}
    except (OSError, ValueError, KeyError) as exc:
        print(f"render-taxonomy: cannot read {SOURCE.name}: {exc!r}",
              file=sys.stderr)
        return 2
    stale = []
    for key, path in TARGETS.items():
        current = path.read_text(encoding="utf-8") if path.exists() else ""
        if current == texts[key]:
            continue
        stale.append(path.name)
        if not args.check:
            path.write_text(texts[key], encoding="utf-8", newline="\n")
    if args.check:
        print("stale: " + ", ".join(stale) if stale else "in sync")
        return 1 if stale else 0
    print("wrote " + ", ".join(stale) if stale else "already up to date")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
