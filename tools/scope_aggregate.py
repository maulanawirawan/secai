"""[SAFETY: read-only] scope_aggregate — merge multi-program policy
multi-program.

Question answered: "which consolidated cross-program asset list is
SAFE to work on, and which assets CONFLICT and must be clarified
first?" One asset allowed by program A but forbidden by program B (or a
contradiction inside one program) = do not test it until it is clear.

Concept from awarexone/Agentic-Bug-Hunter (MIT) — a cross-platform bug bounty
scope aggregator. Built from scratch WITHOUT copying code: the ABH version
pulls platform dumps over the network (bbscope/bounty-targets-data); here it is
ZERO network — the input is JSON policy exports the operator already
owns (same shape as tools/scope_gate.py), processed purely locally.

Read-only, ZERO network. The canonical parser is reused from scope_gate
(ONE parser for every scope decision — there is no second parser that
could diverge).

What it does:
  - dedups assets across programs (canonical key from rule components: wildcard/
    base/port/path, or IP network) + records claims per program;
  - detects CONFLICTS (MEDIUM finding, needs clarification):
      * intra : the SAME CANONICAL KEY in-scope AND out-of-scope in the
                SAME program (contradictory policy). A normal carve-out
                (wildcard in-scope + subdomain exclusion in the same
                program) is NOT a conflict — that is a reasonable policy structure
                (deny-evaluated-first in the gate), not a contradiction.
      * cross : asset in-scope in program A but out-of-scope in program B
                (colliding claims across programs) — detected SEMANTICALLY,
                not by exact string: wildcard in-scope "*.target.com"
                against out-of-scope "staging.target.com" is still caught
                (contested subdomain), overlapping CIDRs are caught too.
    The contested sets follow gate semantics: an exact out-of-scope
    forbids the host AND its subdomains; a wildcard (either side) does not
    cover the apex; an exact in-scope is only that host. Limiting ports/paths
    are ignored during detection (conflicts are reported more broadly — safe, not
    narrower). In-scope keys contested across programs are NOT
    dropped from the clean list (their own program's policy stays valid);
    the disputed asset still goes into the conflict list and is removed
    from the clean list.
  - per-program summary (number of unique in/out rules) + note on double claims
    (same asset in-scope in >= 2 programs = info, not a finding).

Usage:
  python tools/scope_aggregate.py --policy a.json --policy b.json --out agg.json
  python tools/scope_aggregate.py --policy a.json --policy b.json --list clean.txt
Exit: 0 = clean consolidation; 1 = there are conflicts (unless --fail-on none);
2 = a policy/input cannot be assessed (fail-closed — a partial consolidation
must not be used silently).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import scope_gate as sg  # noqa: E402  (canonical parser reused)

SCHEMA = "secai.scope-aggregate/1"
TOOL = "scope_aggregate"


def _rule_key(rule: sg.Rule) -> str:
    """Canonical asset key from rule components (not the raw string).

    "TARGET.com" and "target.com" fall under the same key; "target.com" vs
    "target.com:8443" vs "target.com/api/" stay different (different scope).
    """
    if rule["kind"] == "ip":
        return str(rule["network"])
    key = ("*." + rule["base"]) if rule["wild"] else rule["base"]
    if rule["port"] is not None:
        key += f":{rule['port']}"
    if rule["path"] is not None and rule["path"] != "/":
        key += rule["path"]
    return key


def _domain_conflict(in_rule: sg.Rule, out_rule: sg.Rule) -> bool:
    """True when the asset set ALLOWED by in_rule overlaps the
    set FORBIDDEN by out_rule.

    Sets (following gate semantics):
      in exact  H  -> {H}
      in wild  *.B  -> sub(B)          (apex NOT included)
      out exact  H -> {H} U sub(H)     (forbidding it forbids its branches)
      out wild  *.B -> sub(B)          (apex NOT included)
    """
    if in_rule["wild"]:
        bi = in_rule["base"]
        if out_rule["wild"]:
            bo = out_rule["base"]
            return bi == bo or bi.endswith("." + bo) or bo.endswith("." + bi)
        ho = out_rule["base"]
        return ho == bi or ho.endswith("." + bi)
    hi = in_rule["base"]
    if out_rule["wild"]:
        return hi.endswith("." + out_rule["base"])
    return hi == out_rule["base"]


def _rules_conflict(in_rule: sg.Rule, out_rule: sg.Rule) -> bool:
    """In-scope vs out-of-scope conflict for every rule kind."""
    if in_rule["kind"] == "ip" or out_rule["kind"] == "ip":
        if in_rule["kind"] != out_rule["kind"]:
            return False  # IPv4 vs IPv6 never overlap
        return in_rule["network"].overlaps(out_rule["network"])
    return _domain_conflict(in_rule, out_rule)


def _more_specific_key(a: sg.Rule, b: sg.Rule) -> str:
    """The MORE SPECIFIC asset key of two conflicting rules —
    exact over wildcard; single IP over CIDR; narrow CIDR over
    wide. The conflict report points at the concrete disputed asset."""
    if a["kind"] == "ip":
        if a["network"].prefixlen != b["network"].prefixlen:
            return _rule_key(a if a["network"].prefixlen > b["network"].prefixlen
                             else b)
        return _rule_key(a)
    if a["wild"] != b["wild"]:
        return _rule_key(b if a["wild"] else a)  # the exact one wins
    return _rule_key(a)  # two wildcards/exacts alike — pick deterministically


def _own_oos_denies(in_policy: sg.ParsedPolicy, probe_host: str) -> bool:
    """True when the in-side policy ITSELF already denies probe_host.

    Used to drop false cross conflicts: when program A also
    excludes the disputed asset (the SAME carve-out across
    programs), A does not really allow it — there is no
    contradiction to clarify."""
    target = {"kind": "domain", "host": probe_host, "port": None,
              "path": "/", "scheme": "https"}
    for rule in in_policy.out_rules:
        if rule["kind"] == "domain" and sg._exclusion_matches(rule, target):
            return True
    return False


def consolidate(policies: list) -> dict:
    """Merge parsed policies into consolidation + conflicts + summary.

    policies: list[(ParsedPolicy, program_name)]. All must be valid —
    a partial consolidation is never produced (fail-closed in the caller).
    """
    assets: dict = {}

    def _record(rule: sg.Rule, program: str, side: str) -> None:
        key = _rule_key(rule)
        rec = assets.setdefault(key, {
            "asset": key,
            "kind": rule["kind"],
            "in_programs": [],
            "out_programs": [],
            "in_rules": [],
            "out_rules": [],
        })
        pool = rec["in_programs"] if side == "in" else rec["out_programs"]
        rpool = rec["in_rules"] if side == "in" else rec["out_rules"]
        if program not in pool:
            pool.append(program)
        rpool.append({"rule": rule["raw"], "program": program})

    for policy, program in policies:
        for rule in policy.in_rules:
            _record(rule, program, "in")
        for rule in policy.out_rules:
            _record(rule, program, "out")

    # --- conflict detection: every (in-rule, out-rule) pair ---------------
    seen: set = set()
    conflicts: list = []
    conflicted_keys: set = set()  # disputed assets — not eligible for the clean list
    for in_policy, in_program in policies:
        for in_rule in in_policy.in_rules:
            for out_policy, out_program in policies:
                for out_rule in out_policy.out_rules:
                    same_program = in_program == out_program
                    exact_key = _rule_key(in_rule) == _rule_key(out_rule)
                    if same_program:
                        # A carve-out (wildcard in-scope vs an exclusion
                        # of its own subdomain) = normal policy structure,
                        # not a contradiction — the gate evaluates deny
                        # first by design. Only an exact
                        # key collision makes one
                        # policy forbid what it allows.
                        if not exact_key:
                            continue
                    elif not _rules_conflict(in_rule, out_rule):
                        continue
                    kind = "intra" if same_program else "cross"
                    sig = (in_program, out_program,
                           _rule_key(in_rule), _rule_key(out_rule), kind)
                    if sig in seen:
                        continue
                    disputed = _more_specific_key(in_rule, out_rule)
                    if kind == "cross" and in_rule["kind"] == "domain" \
                            and out_rule["kind"] == "domain":
                        # drop false conflicts: the in-side policy itself
                        # already denies the disputed asset (same carve-out
                        # across programs) -> no contradiction.
                        # (IP rule pairs are skipped — CIDR claims are
                        # assessed from the network overlap alone.)
                        key_rule = (in_rule
                                    if disputed == _rule_key(in_rule)
                                    else out_rule)
                        probe = (("x." if key_rule["wild"] else "")
                                 + key_rule["base"])
                        if _own_oos_denies(in_policy, probe):
                            continue
                    seen.add(sig)
                    conflicted_keys.add(disputed)
                    if kind == "intra":
                        conflicted_keys.add(_rule_key(in_rule))
                        reason = (
                            f"policy {in_program!r} is contradictory: "
                            f"{_rule_key(in_rule)} in-scope but "
                            f"{_rule_key(out_rule)} out-of-scope — "
                            f"needs clarification with the program")
                    else:
                        reason = (
                            f"{_rule_key(in_rule)} in-scope in program "
                            f"{in_program!r} but out-of-scope in program "
                            f"{out_program!r} ({_rule_key(out_rule)}) — "
                            f"needs clarification before testing")
                    conflicts.append({
                        "asset": disputed,
                        "kind": out_rule["kind"],
                        "conflict": kind,
                        "in_rule": in_rule["raw"],
                        "in_program": in_program,
                        "out_rule": out_rule["raw"],
                        "out_program": out_program,
                        "severity": "medium",
                        "reason": reason,
                    })
    conflicts.sort(key=lambda c: (c["conflict"], c["asset"],
                                  c["in_program"], c["out_program"]))

    for key, rec in assets.items():
        rec["in_programs"] = sorted(set(rec["in_programs"]))
        rec["out_programs"] = sorted(set(rec["out_programs"]))
        rec["conflict"] = key in conflicted_keys
        if len(rec["in_programs"]) > 1:
            rec["note"] = ("claimed in-scope by >= 2 programs: "
                           + ", ".join(rec["in_programs"]))
        elif rec["conflict"]:
            rec["note"] = "conflict — clarification required before testing"
        else:
            rec["note"] = None

    summary = {
        "programs": len(policies),
        "unique_assets": len(assets),
        "conflicts": len(conflicts),
        "multi_program_in_scope": sum(
            1 for r in assets.values() if len(r["in_programs"]) > 1),
        "clean_in_scope": sum(
            1 for r in assets.values()
            if r["in_programs"] and not r["conflict"]),
    }
    return {"assets": list(assets.values()), "conflicts": conflicts,
            "summary": summary}


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(
        description=("Consolidate multi-program scope policy exports: "
                     "dedup, conflict detection, per-program summary. "
                     "ZERO network. ZERO network."))
    parser.add_argument("--policy", action="append", required=True,
                        metavar="FILE",
                        help="JSON policy export (repeatable)")
    parser.add_argument("--out", metavar="FILE",
                        help="write the consolidation JSON evidence to a file")
    parser.add_argument("--list", metavar="FILE",
                        help="write the list of clean in-scope assets "
                             "(no conflicts), one per line")
    parser.add_argument("--json", action="store_true",
                        help="print JSON to stdout")
    parser.add_argument("--fail-on", choices=("any", "none"), default="any",
                        help="exit-1 threshold: any = conflict -> exit 1 "
                             "(default), none = report only")
    args = parser.parse_args(argv)

    # Parse ALL policies first; a single failure = total failure (exit 2) —
    # a consolidation from partial understanding must not be used.
    policies: list = []
    errors: list = []
    for path in args.policy:
        try:
            parsed = sg.parse_policy_file(path)
        except sg.PolicyError as exc:
            errors.append(str(exc))
            continue
        policies.append((parsed, parsed.program))
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"ERROR: {len(errors)} of {len(args.policy)} policies "
              f"could not be assessed — fail-closed, consolidation cancelled",
              file=sys.stderr)
        return 2

    result = consolidate(policies)
    conflicts = result["conflicts"]
    exit_code = 1 if (conflicts and args.fail_on == "any") else 0

    evidence = {
        "schema": SCHEMA,
        "tool": TOOL,
        "policies": [
            {
                "program": program,
                "source": policy.path,
                "in_scope": len(policy.in_rules),
                "out_of_scope": len(policy.out_rules),
                "skipped_non_network": sum(
                    1 for s in policy.skipped if s["reason"] == "non_network"),
                "skipped_unparseable": sum(
                    1 for s in policy.skipped if s["reason"] == "unparseable"),
            }
            for policy, program in policies
        ],
        "fail_on": args.fail_on,
        "assets": result["assets"],
        "conflicts": conflicts,
        "summary": result["summary"],
        "exit": exit_code,
    }

    if args.out:
        try:
            Path(args.out).write_text(
                json.dumps(evidence, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8")
        except OSError as exc:
            print(f"ERROR: evidence could not be written {args.out!r}: {exc}",
                  file=sys.stderr)
            return 2
    if args.list:
        clean = sorted(
            r["asset"] for r in result["assets"]
            if r["in_programs"] and not r["conflict"])
        try:
            Path(args.list).write_text(
                "".join(a + "\n" for a in clean), encoding="utf-8")
        except OSError as exc:
            print(f"ERROR: list could not be written {args.list!r}: {exc}",
                  file=sys.stderr)
            return 2
    if args.json:
        print(json.dumps(evidence, indent=2, ensure_ascii=False))
    else:
        for pol in evidence["policies"]:
            skipped = ""
            if pol["skipped_non_network"] or pol["skipped_unparseable"]:
                skipped = (f", skipped: {pol['skipped_non_network']} "
                           f"non-network + {pol['skipped_unparseable']} "
                           f"unparsable")
            print(f"[{pol['program']}] in={pol['in_scope']} "
                  f"out={pol['out_of_scope']}{skipped} ({pol['source']})")
        for c in conflicts:
            print(f"CONFLICT-{c['conflict'].upper()} (medium): {c['asset']} "
                  f"— {c['reason']}")
        s = result["summary"]
        print(f"Summary: {s['programs']} programs, {s['unique_assets']} "
              f"unique assets, {s['conflicts']} conflicts, "
              f"{s['clean_in_scope']} clean in-scope assets -> exit {exit_code}")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
