r"""[SAFETY: read-only] hidden_account_triage — wave-5 OFFLINE detection of
registry exports (.reg), `reg query` output, or PowerShell commands
that hide local accounts from the Windows logon screen via the
`HKLM\...\Winlogon\SpecialAccounts\UserList` key (technique reference "Hiding
the local admin account" from a reference library; code built from
scratch, pure stdlib, no network).

Mechanism: section-aware — .reg files are split per `[HKEY_...]` section
and reg query dumps per `HKEY_...` header; only entries under the
UserList/SpecialAccounts section are scored, so DWORD 0 values of other
keys are NOT counted.

Signals per file (all deterministic from the data):
  - userlist-hidden-entry : DWORD 0 value under [...\UserList] —
                            a named account hidden from the Welcome
                            screen (dword:00000000 entry).
  - hidden-admin-name     : one of the hidden account names has an
                            admin-ish (admin/svc/support/backup/
                            helpdesk/tech/it/ghost/remote).
  - hide-action           : commands that hide (reg add ... /
                            d 0, New-ItemProperty/Set-ItemProperty
                            -Value 0 on the UserList path).
  - specialaccounts-key   : the UserList/SpecialAccounts path is present WITHOUT
                            a single parsed value entry (key
                            just created / dump only enumerates keys).
Score = number of signals; >= 3 high, == 2 medium, == 1 low, 0 info (dump
UserList in which every entry is dword:1 — accounts made VISIBLE — is NOT
counted; zero-FP).

Fail-closed: file without any UserList/SpecialAccounts context
-> exit 2; missing file -> exit 2. Findings = LEAD (hiding
accounts is also a legitimate OEM/personalisation tweak — caveat in the note).

Usage:
  python tools/hidden_account_triage.py --file dump.reg --out result.json
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import windows_text  # noqa: E402

SCHEMA = "secai.hidden-account-triage/1"

_RE_CTX = re.compile(r"(SpecialAccounts|UserList)", re.I)
_RE_SECTION = re.compile(r"^\[([^\]]+)\]", re.M)
_RE_HKEY_LINE = re.compile(r"^\s*(HKEY_[^\r\n]+?)\s*$", re.M)
_RE_REG_ENTRY = re.compile(r'"([^"]+)"\s*=\s*dword:([0-9a-fA-F]{8})')
_RE_QUERY_ENTRY = re.compile(r"^\s{2,}(\S+)\s+REG_DWORD\s+0x([0-9a-fA-F]+)",
                             re.M)
_RE_HIDE_ACTION = re.compile(
    r"(reg\s+add[^;\n]{0,180}UserList[^;\n]{0,80}/d\s+0\b|"
    r"New-ItemProperty[^;\n]{0,180}(SpecialAccounts|UserList)"
    r"[^;\n]{0,160}-Value\s+0\b|"
    r"Set-ItemProperty[^;\n]{0,180}(SpecialAccounts|UserList)"
    r"[^;\n]{0,80}-Value\s+0\b)", re.I)
_RE_ADMINISH = re.compile(
    r"(admin|svc\b|support|backup|helpdesk|it[_\-\d]|tech|service|"
    r"remote|ghost)", re.I)


def _is_userlist_path(path: str) -> bool:
    return bool(re.search(r"(SpecialAccounts[\\/]+UserList|UserList)",
                          path, re.I))


def _sections(text: str) -> "list[tuple[str, str]]":
    """(path, body) per [HKEY_...] section; body = text up to the next
    header. reg-query fallback: one HKEY_... header per line."""
    out: "list[tuple[str, str]]" = []
    heads = list(_RE_SECTION.finditer(text))
    if heads:
        for i, m in enumerate(heads):
            end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
            out.append((m.group(1), text[m.end():end]))
        return out
    qheads = list(_RE_HKEY_LINE.finditer(text))
    for i, m in enumerate(qheads):
        end = qheads[i + 1].start() if i + 1 < len(qheads) else len(text)
        out.append((m.group(1), text[m.end():end]))
    return out


def triage_text(text: str) -> dict:
    """Triage a dump -> result dict. Raises ValueError when there is no context."""
    if not _RE_CTX.search(text):
        raise ValueError("dump contains no UserList/"
                         "SpecialAccounts context — not a relevant artefact")

    signals: "list[str]" = []
    evidence: dict[str, str] = {}
    hidden: "list[str]" = []
    has_userlist_path = False
    parsed_entries = 0

    for path, body in _sections(text):
        if not _is_userlist_path(path):
            continue
        has_userlist_path = True
        entries = _RE_REG_ENTRY.findall(body)
        if not entries:
            for name, hexv in _RE_QUERY_ENTRY.findall(body):
                entries.append((name, hexv))
        parsed_entries += len(entries)
        for name, hexv in entries:
            if int(hexv, 16) == 0:
                if name not in hidden:
                    hidden.append(name)

    if hidden:
        signals.append("userlist-hidden-entry")
        evidence["hidden-accounts"] = ", ".join(hidden[:8])
        for name in hidden:
            if _RE_ADMINISH.search(name):
                signals.append("hidden-admin-name")
                evidence["adminish"] = name
                break

    if _RE_HIDE_ACTION.search(text):
        signals.append("hide-action")
        m = _RE_HIDE_ACTION.search(text)
        if m:
            evidence["action"] = m.group(0)[:140]

    if has_userlist_path and parsed_entries == 0 and "hide-action" not in signals:
        signals.append("specialaccounts-key")
        evidence["key"] = "UserList/SpecialAccounts path present without " \
                          "parsed value entries"

    seen: set[str] = set()
    signals = [s for s in signals if not (s in seen or seen.add(s))]

    score = len(signals)
    severity = ("high" if score >= 3 else
                "medium" if score == 2 else
                "low" if score == 1 else "info")
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    counts[severity] = 1
    return {
        "schema": SCHEMA,
        "score": score,
        "severity": severity,
        "signals": signals,
        "evidence": evidence,
        "hidden_accounts": hidden,
        "severity_counts": counts,
        "finding_count": 1 if score > 0 else 0,
        "findings": ([{"type": "hidden-local-account", "severity": severity,
                       "signals": signals,
                       "evidence": evidence}] if score > 0 else []),
        "clean_count": 0 if score > 0 else 1,
        "note": "hiding accounts from the Welcome screen is also a legitimate tweak "
                "(OEM/personalisation) — confirm with the host owner before "
                "acting; check Administrators group members on the live host",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True,
                    help=".reg export / reg query output / command text")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    path = Path(args.file)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    text = windows_text(path)
    try:
        result = triage_text(text)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    line = json.dumps(result, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(line, encoding="utf-8")
    else:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
