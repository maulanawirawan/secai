r"""[SAFETY: read-only] whoami_priv_triage — wave-7 OFFLINE triage of
`whoami /priv` (+ optional `whoami /groups`) Windows output: identifies
high-value privileges available in the token context and their
Enabled/Disabled status (standard privesc enumeration pattern in
Windows; parser built from scratch, pure stdlib, no network).

Supported formats: the default `whoami /priv` table, `/fo csv` output, and
the `GROUPS INFORMATION` section from `whoami /groups`.

Signals per artefact (all deterministic from the data):
  - priv-dangerous-enabled : dangerous privileges with State Enabled.
    Dangerous list: SeImpersonate, SeAssignPrimaryToken, SeDebug,
    SeBackup, SeRestore, SeLoadDriver, SeTakeOwnership, SeManageVolume,
    SeEnableDelegation, SeCreateSymbolicLink, SeTrustedCredManAccess.
  - priv-dangerous-disabled: dangerous privileges present but Disabled
    (can be re-enabled via certain mechanisms — a lead, not proof).
  - group-admin-enabled    : the GROUPS INFORMATION section contains the
    BUILTIN\Administrators group (or SID S-1-5-32-544) with status "Enabled
    group" — the token context is a local admin.
Score = number of signals; >= 3 high, == 2 medium, == 1 low, 0 info. Output
of a standard user (SeChangeNotify/SeUndock/SeShutdown etc.) is NOT counted
(zero-FP) — the list in evidence is still reported as an inventory.

Fail-closed: text without any PRIVILEGES INFORMATION / Privilege Name
/ Se*Privilege -> exit 2; missing file -> exit 2.
Findings = LEAD (the token state can be legitimate; confirm the host context).

Usage:
  python tools/whoami_priv_triage.py --file priv.txt --out result.json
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

SCHEMA = "secai.whoami-priv-triage/1"

# dangerous privileges (names without the Privilege suffix) -> short description
DANGEROUS = {
    "SeImpersonate": "impersonate client (potato-family privesc)",
    "SeAssignPrimaryToken": "assign primary token (potato-family)",
    "SeDebug": "debug arbitrary process (inject into SYSTEM)",
    "SeBackup": "backup (read any file via backup semantics)",
    "SeRestore": "restore (write any file via backup semantics)",
    "SeLoadDriver": "load kernel driver",
    "SeTakeOwnership": "take ownership of arbitrary objects",
    "SeManageVolume": "manage volume (setzero/erase primitives)",
    "SeEnableDelegation": "enable delegation (AD privilege escalation)",
    "SeCreateSymbolicLink": "create symlinks (arbitrary read paths)",
    "SeTrustedCredManAccess": "credential manager access",
}

_RE_CTX = re.compile(
    r"PRIVILEGES INFORMATION|Privilege Name|GROUPS INFORMATION|"
    r"\bSe[A-Za-z]+Privilege\b", re.I)
# table: "SeImpersonatePrivilege   Impersonate a client...   Enabled"
_RE_TABLE = re.compile(
    r"^\s*(Se[A-Za-z]+?Privilege)\s{2,}.*?\s(Enabled|Disabled)\s*$", re.M)
# csv: "SeImpersonatePrivilege","...","Enabled"
_RE_CSV = re.compile(r'"(Se[A-Za-z]+?Privilege)","[^"]*","(Enabled|Disabled)"')
# priv section header with a State column for table validation
_RE_PRIV_HEADER = re.compile(r"Privilege Name.*State", re.S)
# groups: "BUILTIN\Administrators  ...  Enabled group  Local Group"
_RE_GROUP = re.compile(
    r"^\s*(BUILTIN\\Administrators|NT AUTHORITY\\.*?|.*?)\s{2,}.*?"
    r"\s(Enabled group|Disabled group|Enabled for delegation group)\s+.*$",
    re.M)
_RE_ADMIN_GROUP = re.compile(
    r"BUILTIN\\Administrators|S-1-5-32-544", re.I)


def _enabled_admin_group(text: str) -> bool:
    """True when the GROUPS INFORMATION section contains an Administrators row
    with an enabled group status."""
    m = re.search(r"GROUPS INFORMATION(.*?)(?:PRIVILEGES INFORMATION|\Z)",
                  text, re.S)
    if not m:
        return False
    body = m.group(1)
    for line in body.splitlines():
        if _RE_ADMIN_GROUP.search(line) and re.search(
                r"\bEnabled group\b", line, re.I):
            return True
    return False


def triage_text(text: str) -> dict:
    """Triage whoami output -> result dict. Raises ValueError when there is no
    context."""
    if not _RE_CTX.search(text):
        raise ValueError("text contains no whoami output "
                         "(PRIVILEGES INFORMATION / Se*Privilege)")

    signals: "list[str]" = []
    evidence: dict[str, str] = {}

    pairs = _RE_CSV.findall(text)
    if pairs:
        fmt = "csv"
    elif _RE_PRIV_HEADER.search(text) or _RE_TABLE.search(text):
        pairs = _RE_TABLE.findall(text)
        fmt = "table"
    else:
        pairs = []

    priv_state: dict[str, str] = {}
    for name, state in pairs:
        priv_state[name] = state

    if not priv_state and "PRIVILEGES INFORMATION" not in text:
        raise ValueError("no privileges parsed — not valid "
                         "whoami /priv output")

    enabled_dangerous: "list[str]" = []
    disabled_dangerous: "list[str]" = []
    for name, state in priv_state.items():
        base = name[:-len("Privilege")] if name.endswith("Privilege") else name
        if base in DANGEROUS:
            (enabled_dangerous if state.lower() == "enabled"
             else disabled_dangerous).append(name)

    if enabled_dangerous:
        signals.append("priv-dangerous-enabled")
        evidence["enabled"] = ", ".join(enabled_dangerous)[:200]
        evidence["enabled-detail"] = "; ".join(
            "%s=%s" % (n, DANGEROUS[n[:-len("Privilege")]])
            for n in enabled_dangerous)[:300]
    if disabled_dangerous:
        signals.append("priv-dangerous-disabled")
        evidence["disabled"] = ", ".join(disabled_dangerous)[:200]
    if _enabled_admin_group(text):
        signals.append("group-admin-enabled")
        evidence["group"] = "BUILTIN\\Administrators enabled"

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
        "format": fmt,
        "privileges": priv_state,
        "severity_counts": counts,
        "finding_count": 1 if score > 0 else 0,
        "findings": ([{"type": "dangerous-privilege", "severity": severity,
                       "signals": signals,
                       "evidence": evidence}] if score > 0 else []),
        "clean_count": 0 if score > 0 else 1,
        "note": "privilege state can be legitimate per host/role — SeImpersonate "
                "is standard for IIS/service accounts, SeDebug needs the SeDebug "
                "privilege policy; disabled is still a lead because it can be "
                "re-enabled",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True,
                    help="whoami /priv and/or /groups output")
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
