r"""[SAFETY: read-only] win_audit_coverage — checks the coverage of Windows log sources
for detection: audit policy (auditpol) + event log channel configuration
(wevtutil). Offline, zero network, no command execution — the tool
only PARSES text saved by the operator.

Input -> mechanism -> output:
  - Input : (a) `auditpol /get /category:* /r` (CSV) output and/or
            (b) `wevtutil gl <channel> /f:text` output (several
            channels may be in one file). Files, not commands — the tool does NOT
            run anything (fully read-only).
  - Mechanism: checks 15 detection-critical audit subcategories (Credential
            Validation, Logon, Process Creation, Sensitive Privilege Use,
            File Share, Removable Storage, etc.) and channel configuration
            (enabled/maxSize/autoBackup) -> deterministic leads.
  - Output: JSON {findings, summary} per source.

auditpol checks:
  audit-off         (high)  : a critical subcategory is "No Auditing".
  audit-success-only (medium): S+F recommended but only Success.
  audit-undefined   (medium): a critical subcategory is not mentioned in the file
            (probably the OS default) — a lead, not a certainty.
wevtutil checks:
  channel-off       (high)  : enabled: false on a critical channel.
  size-small        (medium): Security < 1 GB / PowerShell Operational
            < 512 MB (the 20 MB default fills up within minutes).
  no-autobackup     (info)  : autoBackup: false — logs are lost on rotation.
  channel-not-found (info)  : Security is missing from the wevtutil source.

Localisation anti-FP: auditpol outputs subcategory names according to the locale.
When the CSV is valid (GUID rows present) BUT ZERO English subcategories match,
the tool emits ONE info "unrecognised subcategories (non-English locale)"
and does NOT spew per-subcategory findings (never an FP storm).

Fail-closed: auditpol without a single GUID row = a high "file-unparsed" lead;
a wevtutil file without channel blocks = a high "file-unparsed" lead. Exit: 0
clean; 1 leads >= --fail-on (default high); 2 input error.

Usage (collect the text first, on an authorised target machine):
  auditpol /get /category:* /r > auditpol.csv
  wevtutil gl Security /f:text > wevt.txt
  wevtutil gl Microsoft-Windows-PowerShell/Operational /f:text >> wevt.txt
  python tools/win_audit_coverage.py --auditpol auditpol.csv --wevtutil wevt.txt
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import windows_text  # noqa: E402
from typing import Any

SCHEMA = "secai.win-audit-coverage/1"

SEV_ORDER = {"info": 0, "medium": 1, "high": 2}
SEV_HIGH = "high"
SEV_MED = "medium"
SEV_INFO = "info"

# detection-critical subcategories (EN auditpol names) -> need Success+Failure?
CRITICAL_SUBCATS: dict[str, bool] = {
    "credential validation": True,
    "kerberos authentication service": True,
    "kerberos service ticket operations": True,
    "logon": True,
    "logoff": False,
    "special logon": False,
    "other logon/logoff events": True,
    "security group management": False,
    "user account management": True,
    "process creation": False,
    "sensitive privilege use": True,
    "file share": True,
    "removable storage": True,
    "audit policy change": True,
    "authentication policy change": False,
    "dpapi activity": True,
}

GUID_RE = re.compile(r"\{[0-9a-fA-F-]{36}\}")
MIN_LOG_SIZE = {"security": 1073741824, "microsoft-windows-powershell/operational": 536870912}

WEVT_KV_RE = re.compile(r"^\s*(name|enabled|maxSize|retention|autoBackup):\s*(.*)$")


def _finding(check: str, sev: str, msg: str, source: str, item: str = "") -> dict[str, str]:
    return {"check": check, "severity": sev, "message": msg, "source": source,
            "item": item}


def parse_auditpol(text: str, source_label: str) -> tuple[dict[str, str], list[dict[str, str]]]:
    """auditpol CSV -> {subcategory_lower: setting}; (None, lead) on failure."""
    rows = 0
    result: dict[str, str] = {}
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 4:
            continue
        # column 3 = Subcategory GUID (stable across locales)
        if not GUID_RE.search(row[3]):
            continue
        rows += 1
        if len(row) >= 5:
            subcat = row[2].strip()
            if subcat:
                result[subcat.lower()] = row[4].strip()
    if rows == 0:
        return {}, [_finding("file-unparsed", SEV_HIGH,
                             "no valid auditpol rows (GUID column not found)",
                             source_label)]
    return result, []


def audit_policy(subcats: dict[str, str], source_label: str) -> list[dict[str, str]]:
    """Check critical subcategory coverage. CSV names may have an 'Audit ' prefix."""
    out: list[dict[str, str]] = []
    norm: dict[str, str] = {}
    for k, v in subcats.items():
        kl = k.lower().strip()
        norm[kl] = v
        if kl.startswith("audit "):
            norm[kl[len("audit "):]] = v
    matched = [s for s in CRITICAL_SUBCATS if s in norm]
    if not matched:
        # valid CSV (GUID present) but unrecognised names -> non-English locale
        out.append(_finding("subcategory-unrecognised", SEV_INFO,
                            f"{len(subcats)} subcategories read but no English "
                            "names match — probably localised non-English auditpol "
                            "output; check manually (anti-FP, per-"
                            "subcategory checks skipped)", source_label))
        return out
    for sub, need_fail in CRITICAL_SUBCATS.items():
        val = norm.get(sub)
        if val is None:
            out.append(_finding("audit-undefined", SEV_MED,
                                f"'{sub}' is not mentioned in the policy — "
                                "probably still the OS default", source_label, sub))
        elif val.lower() == "no auditing":
            out.append(_finding("audit-off", SEV_HIGH,
                                f"'{sub}' = No Auditing", source_label, sub))
        elif need_fail and val.lower() == "success":
            out.append(_finding("audit-success-only", SEV_MED,
                                f"'{sub}' only Success — failures (e.g. 4625) "
                                "are not recorded", source_label, sub))
    return out


def parse_wevtutil(text: str, source_label: str) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """`wevtutil gl X /f:text` text -> a list of channels {name: {kv}}."""
    channels: list[dict[str, str]] = []
    leads: list[dict[str, str]] = []
    cur: dict[str, str] | None = None
    for line in text.splitlines():
        m = WEVT_KV_RE.match(line)
        if not m:
            continue
        key, val = m.group(1).lower(), m.group(2).strip()
        if key == "name":
            cur = {"name": val, "enabled": "", "maxsize": "", "autobackup": ""}
            channels.append(cur)
        elif cur is not None:
            cur[key] = val
    if not channels:
        return [], [_finding("file-unparsed", SEV_HIGH,
                             "no wevtutil channel blocks (name: not found)",
                             source_label)]
    return channels, leads


def audit_channels(channels: list[dict[str, str]], source_label: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    names = {c["name"].lower(): c for c in channels if c.get("name")}
    if "security" not in names:
        out.append(_finding("channel-not-found", SEV_INFO,
                            "the Security channel is missing from the wevtutil source — "
                            "the dump may be partial", source_label))
    for ch, min_size in MIN_LOG_SIZE.items():
        c = names.get(ch)
        if c is None:
            continue
        if c.get("enabled", "").lower() == "false":
            out.append(_finding("channel-off", SEV_HIGH,
                                f"channel {ch} = enabled: false", source_label, ch))
        size_raw = c.get("maxsize", "")
        try:
            size = int(size_raw)
        except ValueError:
            size = None
        if size is None:
            out.append(_finding("file-unparsed", SEV_HIGH,
                                f"maxSize of channel {ch} cannot be read "
                                f"({size_raw!r})", source_label, ch))
        elif size < min_size:
            out.append(_finding("size-small", SEV_MED,
                                f"maxSize {ch} = {size} bytes < {min_size} "
                                f"(the 20 MB default fills up quickly)", source_label, ch))
        if c.get("autobackup", "").lower() == "false":
            out.append(_finding("no-autobackup", SEV_INFO,
                                f"autoBackup {ch} = false — old logs are lost when "
                                "overwritten", source_label, ch))
    return out


def lint_sources(auditpol_files: list[Path], wevt_files: list[Path]) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    findings: list[dict[str, str]] = []
    metas: list[dict[str, Any]] = []
    for f in auditpol_files:
        label = f.name
        subcats, leads = parse_auditpol(windows_text(f), label)
        findings.extend(leads)
        if not leads and subcats is not None:
            findings.extend(audit_policy(subcats, label))
        metas.append({"source": label, "type": "auditpol", "subcategories": len(subcats)})
    for f in wevt_files:
        label = f.name
        channels, leads = parse_wevtutil(windows_text(f), label)
        findings.extend(leads)
        if not leads:
            findings.extend(audit_channels(channels, label))
        metas.append({"source": label, "type": "wevtutil", "channels": [c.get("name") for c in channels]})
    return findings, metas


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="win_audit_coverage — checks audit policy coverage + Windows "
                    "log sizes from files (read-only, zero network; #0355)")
    ap.add_argument("--auditpol", action="append", default=[],
                    help="'auditpol /get /category:* /r' output file (repeatable)")
    ap.add_argument("--wevtutil", action="append", default=[],
                    help="'wevtutil gl <channel> /f:text' output file (repeatable)")
    ap.add_argument("--json", dest="json_out", help="write the JSON result to a file")
    ap.add_argument("--fail-on", choices=sorted(SEV_ORDER), default="high",
                    help="threshold exit 1 (default high)")
    args = ap.parse_args(argv)

    if not args.auditpol and not args.wevtutil:
        print("ERROR need --auditpol and/or --wevtutil", file=sys.stderr)
        return 2
    ap_files: list[Path] = []
    wv_files: list[Path] = []
    for spec in args.auditpol:
        p = Path(spec)
        if not p.is_file():
            print(f"ERROR file not found: {p}", file=sys.stderr)
            return 2
        ap_files.append(p)
    for spec in args.wevtutil:
        p = Path(spec)
        if not p.is_file():
            print(f"ERROR file not found: {p}", file=sys.stderr)
            return 2
        wv_files.append(p)

    findings, metas = lint_sources(ap_files, wv_files)
    result = {
        "schema": SCHEMA,
        "sources": metas,
        "findings": findings,
        "summary": {
            "high": sum(1 for x in findings if x["severity"] == "high"),
            "medium": sum(1 for x in findings if x["severity"] == "medium"),
            "info": sum(1 for x in findings if x["severity"] == "info"),
        },
    }
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.json_out:
        Path(args.json_out).write_text(text, encoding="utf-8")
    else:
        print(text)
    thr = SEV_ORDER[args.fail_on]
    hit = any(SEV_ORDER[f["severity"]] >= thr for f in findings)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
