r"""[SAFETY: read-only] applocker_policy_audit — OFFLINE audit of AppLocker
policies (policy XML) + audit-mode results (event CSV) for application
whitelisting gaps. NO network.

Input -> mechanism -> output:
  - Input : (a) AppLocker policy XML (one/more <RuleCollection>) and/or
            (b) an audit-mode event export CSV with columns (headers
            case-insensitive): User/FilePath/FileHash (+ optional EventID,
            optional TimeCreated column). At least one input.
  - Mechanism: parse RuleCollections -> evaluate policy checks -> parse CSV ->
            aggregate block candidates per path/directory.
  - Output: findings {check, severity, subject, message} + summary + notes.

Policy checks (all verdicts = LEAD — lab context may be legitimate):
  policy-audit-mode     (medium): EnforcementMode != Enforced (AuditOnly/
                                  NotConfigured) — the policy does not
                                  enforce (an audit phase is legitimate;
                                  record it as a status, not an exploit).
  exe-collection-absent (high)  : no RuleCollection Type="Exe" —
                                  no application control for EXE.
  ruleset-empty         (medium): a RuleCollection exists but has 0 rules — the mode
                                  is written in the message (Enforce with 0 Exe
                                  rules = blocks EVERYTHING, AuditOnly = is
                                  useless).
  allow-user-writable   (high)  : a FilePathRule Action="Allow" that
                                  allows user-writable directories
                                  (%TEMP%, %APPDATA%, %LOCALAPPDATA%,
                                  Downloads, %USERPROFILE%, C:\Users\*,
                                  Desktop) — a classic T1505/T1059 gap.
  lolbin-deny-missing   (medium): binaries in the list of commonly
                                  abused ones (mshta/wscript/cscript/
                                  regsvr32/certutil/msbuild/installutil/
                                  rundll32) have no Deny rule for
                                  groups other than admins — a gap candidate.

Event checks (audit mode; when a CSV is given):
  audit-userwritable-exec (high): a file executed (would-be blocked) from a
                                  user-writable directory — real evidence
                                  of an execution path outside control.
  audit-hot-dir           (medium): a parent directory appears >= --hot times
                                  (default 5) — a repeated execution location
                                  that needs a rule/allowlist decision.
  audit-block-candidate   (info)  : refinement candidates (aggregated per unique
                                  FilePath, >= --min-repeat, default 2).

Fail-closed:
  - no input at all / XML without <RuleCollection> / CSV without a
    FilePath column -> exit 2 (nothing can be concluded).
  - CSV rows without a FilePath are counted in summary.csv_rows_skipped, not
    hidden.
  - the deny-LOLBin filter is recorded in notes (the names searched for), not
    silently.

Exit: 0 clean; 1 findings >= --fail-on (default info, following
yara_rule_lint/ids_rule_lint); 2 invalid input.

Usage:
  python tools/applocker_policy_audit.py --policy policy.xml
  python tools/applocker_policy_audit.py --csv audit_blocked_exes.csv
  python tools/applocker_policy_audit.py --policy policy.xml \
      --csv audit.csv --json result.json --fail-on medium
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import windows_text  # noqa: E402

SEV_ORDER = {"info": 0, "medium": 1, "high": 2}

# LOLBins commonly denied for standard users
LOLBIN_DENY_CANDIDATES = ("mshta.exe", "wscript.exe", "cscript.exe",
                          "regsvr32.exe", "certutil.exe", "msbuild.exe",
                          "installutil.exe", "rundll32.exe")

# user-writable directory markers (case-insensitive, in path/lower)
USER_WRITABLE_TOKENS = ("%temp%", "%tmp%", "%appdata%", "%localappdata%",
                        "%userprofile%", "\\downloads", "c:\\users\\",
                        "\\desktop\\", "\\appdata\\", "\\temp\\",
                        "programdata\\")

VALID_TYPES = ("Exe", "Dll", "Script", "WindowsInstaller", "Packaged app-Installation")


def _is_user_writable(path: str) -> bool:
    low = (path or "").lower()
    return any(tok in low for tok in USER_WRITABLE_TOKENS)


def _rule_names_in_policy(xml_text: str, binary: str) -> bool:
    """Whether any FilePathRule mentions the binary name (path/attribute)."""
    pat = re.compile(re.escape(binary), re.IGNORECASE)
    return bool(pat.search(xml_text))


def audit_policy(xml_text: str,
                 findings: list[dict], notes: list[str]) -> dict:
    """Parse AppLocker policy XML -> policy-side checks. Fail-closed: raises
    ValueError when there is no RuleCollection."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError(f"policy XML cannot be parsed: {exc}") from exc
    # find RuleCollections at any depth (the AppLockerPolicy root
    # holds <RuleCollection> directly; merged exports may nest them)
    collections = [el for el in root.iter() if isinstance(el.tag, str)
                   and el.tag.lower().endswith("rulecollection")]
    if not collections:
        raise ValueError("no <RuleCollection> in the policy XML — not "
                         "a valid AppLocker policy")

    summary = {"collections": len(collections), "rules": 0,
               "modes": {}, "types": {}}
    has_exe = False
    for coll in collections:
        ctype = str(coll.get("Type") or "?")
        mode = str(coll.get("EnforcementMode") or "NotConfigured")
        summary["types"][ctype] = summary["types"].get(ctype, 0) + 1
        summary["modes"][mode] = summary["modes"].get(mode, 0) + 1
        rules = [r for r in coll if isinstance(r.tag, str)
                 and r.tag.lower().endswith("rule")]
        summary["rules"] += len(rules)

        if ctype == "Exe":
            has_exe = True
        if mode != "Enforced":
            findings.append({
                "check": "policy-audit-mode", "severity": "medium",
                "subject": f"{ctype}:{mode}",
                "message": f"RuleCollection {ctype} in {mode} mode — "
                           "the policy does not enforce (an audit phase is legitimate; "
                           "record the status before claiming active control)",
            })
        if not rules:
            findings.append({
                "check": "ruleset-empty", "severity": "medium",
                "subject": ctype,
                "message": f"RuleCollection {ctype} without a single rule "
                           f"(mode {mode}) — Enforce with 0 Exe rules "
                           "blocks EVERY exe; AuditOnly = the emptiest "
                           "control",
            })

        # allow rules for user-writable directories
        for rule in rules:
            action = str(rule.get("Action") or "").lower()
            rname = str(rule.get("Name") or "?")
            if action != "allow":
                continue
            paths: list[str] = []
            for cond in rule.iter():
                tag = cond.tag.lower()
                if tag.endswith("filepathcondition") \
                        or tag.endswith("pathcondition"):
                    p = cond.get("Path")
                    if p:
                        paths.append(str(p))
            for p in paths:
                if _is_user_writable(p):
                    findings.append({
                        "check": "allow-user-writable", "severity": "high",
                        "subject": f"{ctype}:{rname}",
                        "message": f"Allow rule '{rname}' allows the user-writable "
                                   f"path {p} — an attacker only needs to "
                                   "drop a payload there",
                    })

    if not has_exe:
        findings.append({
            "check": "exe-collection-absent", "severity": "high",
            "subject": "Exe",
            "message": "no RuleCollection Type=\"Exe\" — EXE execution "
                       "control is not declared",
        })

    # deny LOLBins: the binary name is searched across the WHOLE XML text (deny
    # FilePathRules that write the path %SYSTEM32%\mshta.exe etc.)
    for binary in LOLBIN_DENY_CANDIDATES:
        if not _rule_names_in_policy(xml_text, binary):
            findings.append({
                "check": "lolbin-deny-missing", "severity": "medium",
                "subject": binary,
                "message": f"no rule mentions {binary} — "
                           "a commonly abused LOLBin without a deny "
                           "for standard users",
            })
    notes.append("deny-LOLBin searched for: "
                 + ", ".join(LOLBIN_DENY_CANDIDATES)
                 + " (the existence of a rule mentioning the name; policies that "
                   "deliberately allow it for legitimate admins = record manually)")
    return summary


def audit_events(csv_path: Path, findings: list[dict], notes: list[str],
                 hot: int, min_repeat: int) -> dict:
    """Parse an audit-mode event CSV -> aggregate block candidates."""
    with io.StringIO(windows_text(csv_path)) as fh:
        reader = csv.reader(fh)
        try:
            header = next(reader)
        except StopIteration:
            raise ValueError(f"{csv_path}: empty CSV") from None
        cols = {c.strip().lower(): i for i, c in enumerate(header)}
        idx_file = cols.get("filepath", cols.get("file path",
                                                cols.get("path", -1)))
        idx_user = cols.get("user", cols.get("username", -1))
        idx_hash = cols.get("filehash", cols.get("hash", -1))
        idx_eid = cols.get("eventid", cols.get("event id", -1))
        if idx_file < 0:
            raise ValueError(f"{csv_path}: FilePath column not found "
                             f"(header: {header}) — cannot be analysed")

    path_counter: Counter = Counter()
    dir_counter: Counter = Counter()
    userwritable_rows: list[dict] = []
    seen: set[str] = set()
    eid_counter: Counter = Counter()
    skipped = 0
    with io.StringIO(windows_text(csv_path)) as fh:
        reader = csv.reader(fh)
        next(reader)  # header
        for row in reader:
            if not row or not [c for c in row if c.strip()]:
                skipped += 1
                continue
            fpath = row[idx_file].strip() if idx_file < len(row) else ""
            if not fpath:
                skipped += 1
                continue
            path_counter[fpath] += 1
            parent = os.path.dirname(fpath).lower()
            dir_counter[parent] += 1
            if idx_eid >= 0 and idx_eid < len(row) and row[idx_eid].strip():
                eid_counter[row[idx_eid].strip()] += 1
            if _is_user_writable(fpath):
                userwritable_rows.append({
                    "file": fpath,
                    "user": row[idx_user].strip() if 0 <= idx_user < len(row)
                    else "",
                    "hash": row[idx_hash].strip() if 0 <= idx_hash < len(row)
                    else "",
                })

    if userwritable_rows:
        for u in userwritable_rows:
            if u["file"] in seen:
                continue
            seen.add(u["file"])
            findings.append({
                "check": "audit-userwritable-exec", "severity": "high",
                "subject": u["file"],
                "message": f"execution from a user-writable directory "
                           f"prevented by audit mode: {u['file']} "
                           f"(user={u['user'] or '?'}, hash={u['hash'][:16]})"
                           " — a real path outside the policy",
            })
    for parent, cnt in dir_counter.most_common():
        if cnt >= hot:
            findings.append({
                "check": "audit-hot-dir", "severity": "medium",
                "subject": parent,
                "message": f"{cnt} would-be-blocked events from the same "
                           f"directory ({parent}) — needs a new rule decision "
                           "or a documented allowlist",
            })
    for fpath, cnt in path_counter.most_common():
        if cnt >= min_repeat:
            findings.append({
                "check": "audit-block-candidate", "severity": "info",
                "subject": fpath,
                "message": f"{cnt}x would be blocked — a publisher/path "
                           "rule candidate if the application is legitimate",
            })
    return {"csv_rows": sum(path_counter.values()) + skipped,
            "csv_rows_skipped": skipped,
            "unique_files": len(path_counter),
            "unique_dirs": len(dir_counter),
            "userwritable_files": len(seen) if userwritable_rows else 0,
            "event_ids": dict(eid_counter)}


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="applocker_policy_audit — OFFLINE audit of AppLocker "
                    "AppLocker (XML) + CSV event audit-mode (fail-closed; "
                    "LEAD, not proof of exploitation).")
    ap.add_argument("--policy", default=None, help="policy XML AppLocker")
    ap.add_argument("--csv", default=None,
                    help="audit-mode event export CSV (FilePath column "
                         "+ optional User/FileHash/EventID)")
    ap.add_argument("--json", default=None,
                    help="write the JSON report to this path (in addition to stdout)")
    ap.add_argument("--hot", type=int, default=5,
                    help="events-per-directory threshold for audit-hot-dir "
                         "(default 5)")
    ap.add_argument("--min-repeat", type=int, default=2,
                    help="file repetition threshold for audit-block-candidate "
                         "(default 2)")
    ap.add_argument("--fail-on", choices=sorted(SEV_ORDER), default="info",
                    help="minimum severity that triggers exit 1 "
                         "(default info)")
    args = ap.parse_args(argv)

    if not args.policy and not args.csv:
        print("error: at least one input is required (--policy / --csv)",
              file=sys.stderr)
        return 2

    findings: list[dict] = []
    notes: list[str] = []
    summary: dict = {"policy": None, "events": None}
    if args.policy:
        p = Path(args.policy)
        if not p.is_file():
            print(f"error: file not found: {p}", file=sys.stderr)
            return 2
        try:
            summary["policy"] = audit_policy(windows_text(p),
                                             findings, notes)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        notes.append("policy XML not given — policy-side checks "
                     "explicitly skipped (not concluded as clean)")

    if args.csv:
        c = Path(args.csv)
        if not c.is_file():
            print(f"error: file not found: {c}", file=sys.stderr)
            return 2
        try:
            summary["events"] = audit_events(c, findings, notes,
                                             args.hot, args.min_repeat)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        notes.append("event CSV not given — audit-side checks explicitly "
                     "skipped (not concluded as clean)")

    report = {
        "kind": "applocker-policy-audit",
        "findings": findings,
        "summary": summary,
        "notes": notes,
    }
    text_out = json.dumps(report, ensure_ascii=False, indent=2)
    if args.json:
        Path(args.json).write_text(text_out + "\n", encoding="utf-8")
    else:
        print(text_out)
    threshold = SEV_ORDER[args.fail_on]
    counted = [f for f in findings
               if SEV_ORDER[f["severity"]] >= threshold]
    if counted:
        print(f"-- {len(counted)} findings >= {args.fail_on} "
              f"(high={sum(1 for f in findings if f['severity'] == 'high')} "
              f"medium={sum(1 for f in findings if f['severity'] == 'medium')} "
              f"info={sum(1 for f in findings if f['severity'] == 'info')})",
              file=sys.stderr)
    else:
        print(f"-- clean: no findings >= {args.fail_on}",
              file=sys.stderr)
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    return 1 if counted else 0


if __name__ == "__main__":
    sys.exit(main())
