r"""[SAFETY: read-only] systeminfo_triage — wave-7 OFFLINE triage of Windows
`systeminfo` output: host class, VM platform, patch density
(hotfixes), and uptime (standard privesc enumeration pattern; parser built
from scratch, pure stdlib, no network).

Signals per artefact (all deterministic from the data):
  - sys-is-dc        : OS Configuration mentions a Domain Controller
                       (Primary/Backup) — high-value host.
  - sys-vm-platform  : System Manufacturer/Model matches the list of VM
                       VM (VMware/VirtualBox/KVM/QEMU/Xen/Hyper-V/
                       Bochs/Parallels/Anolis/Virtual Machine).
  - sys-hotfix-absent: the Hotfix(s) section reports 0 patches (or the
                       section is missing in a full output) — very thin
                       patch surface (classic privesc lead).
  - sys-hotfix-thin  : hotfix count <= --min-hotfix (default 3).
  - sys-uptime-long  : System Boot Time older than
                       --max-uptime-days (default 30) counted from
                       --now (default: today) — not rebooted since
                       that date.
  - sys-domain-joined: Domain is not WORKGROUP (context, low).
Score = number of signals; >= 3 high, == 2 medium, == 1 low, 0 info.
Stock systeminfo (workgroup, enough hotfixes, recent boot, physical hardware)
-> 0 signals (zero-FP).

Fail-closed: text without any key systeminfo fields (Host Name + OS Name/
Hotfix) -> exit 2; missing file -> exit 2.
Findings = LEAD (VM/uptime/thin patching can be legitimate — lab, embedded, isolated
hosts).

Usage:
  python tools/systeminfo_triage.py --file sysinfo.txt --out result.json
  python tools/systeminfo_triage.py --file sysinfo.txt --now 2026-11-18
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import windows_text  # noqa: E402

SCHEMA = "secai.systeminfo-triage/1"

_RE_VM = re.compile(
    r"VMware|VirtualBox|KVM|QEMU|Xen|Hyper-V|Bochs|Parallels|Anolis|"
    r"Virtual Machine", re.I)

_RE_FIELDS = {
    "hostname": re.compile(r"^Host Name:\s*(.+)$", re.M),
    "os_name": re.compile(r"^OS Name:\s*(.+)$", re.M),
    "os_version": re.compile(r"^OS Version:\s*(.+)$", re.M),
    "os_config": re.compile(r"^OS Configuration:\s*(.+)$", re.M),
    "sys_manufacturer": re.compile(r"^System Manufacturer:\s*(.+)$", re.M),
    "sys_model": re.compile(r"^System Model:\s*(.+)$", re.M),
    "domain": re.compile(r"^Domain:\s*(.+)$", re.M),
    "boot_time": re.compile(r"^System Boot Time:\s*(.+)$", re.M),
}
_RE_HOTFIX_COUNT = re.compile(r"^Hotfix\(s\):\s*(\d+)\s+Hotfix", re.M)
_RE_HOTFIX_LIST = re.compile(r"^\[(\d+)\]:\s*(KB\d+)", re.M)
_RE_HOTFIX_HEADER = re.compile(r"Hotfix", re.I)


def _parse_boot(text: str) -> "datetime.datetime | None":
    raw = _RE_FIELDS["boot_time"]
    m = raw.search(text)
    if not m:
        return None
    val = m.group(1).strip()
    for fmt in ("%d/%m/%Y, %H:%M:%S", "%m/%d/%Y, %H:%M:%S",
                "%Y-%m-%d, %H:%M:%S", "%d/%m/%Y %H:%M:%S",
                "%m/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.datetime.strptime(val, fmt)
        except ValueError:
            continue
    return None


def triage_text(text: str, *, now: "datetime.datetime | None" = None,
                min_hotfix: int = 3, max_uptime_days: int = 30) -> dict:
    """Triage systeminfo output -> result dict. Raises ValueError when there is
    no context."""
    has_host = bool(_RE_FIELDS["hostname"].search(text))
    has_os = bool(_RE_FIELDS["os_name"].search(text) or
                  _RE_FIELDS["os_version"].search(text))
    if not (has_host and (has_os or _RE_HOTFIX_HEADER.search(text))):
        raise ValueError("text contains no key systeminfo fields "
                         "(Host Name + OS/Hotfix)")

    signals: "list[str]" = []
    evidence: dict[str, str] = {}
    fields: dict[str, str] = {}
    for k, rx in _RE_FIELDS.items():
        m = rx.search(text)
        if m:
            fields[k] = m.group(1).strip()

    os_config = fields.get("os_config", "")
    if "Domain Controller" in os_config:
        signals.append("sys-is-dc")
        evidence["os-config"] = os_config[:120]

    hw = " ".join([fields.get("sys_manufacturer", ""),
                   fields.get("sys_model", "")])
    vm = _RE_VM.search(hw)
    if vm:
        signals.append("sys-vm-platform")
        evidence["vm-marker"] = vm.group(0)

    m = _RE_HOTFIX_COUNT.search(text)
    kb_list = _RE_HOTFIX_LIST.findall(text)
    if m:
        n = int(m.group(1))
        if n == 0:
            signals.append("sys-hotfix-absent")
            evidence["hotfix-count"] = "0"
        elif n <= min_hotfix:
            signals.append("sys-hotfix-thin")
            evidence["hotfix-count"] = str(n)
        if kb_list:
            evidence["hotfix-list"] = ", ".join(k[1] for k in kb_list[:12])
    elif has_host and has_os and "Hotfix" not in text:
        signals.append("sys-hotfix-absent")
        evidence["hotfix-count"] = "section missing"

    if fields.get("domain", "") and "WORKGROUP" not in fields["domain"]:
        signals.append("sys-domain-joined")
        evidence["domain"] = fields["domain"][:80]

    boot = _parse_boot(text)
    now = now or datetime.datetime.now()
    if boot:
        age_days = (now - boot).total_seconds() / 86400.0
        fields["boot_age_days"] = str(int(max(age_days, 0)))
        if age_days > max_uptime_days:
            signals.append("sys-uptime-long")
            evidence["boot-time"] = boot.isoformat(sep=" ")
            evidence["uptime-days"] = str(int(age_days))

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
        "fields": fields,
        "severity_counts": counts,
        "finding_count": 1 if score > 0 else 0,
        "findings": ([{"type": "host-posture", "severity": severity,
                       "signals": signals,
                       "evidence": evidence}] if score > 0 else []),
        "clean_count": 0 if score > 0 else 1,
        "note": "VM/long uptime/thin patching can be legitimate (lab, embedded, "
                "isolated hosts) — confirm with the host owner; a low "
                "hotfix count on a fresh Windows install is also normal",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True, help="output systeminfo")
    ap.add_argument("--now", help="ISO reference date for uptime "
                                  "(default: now)")
    ap.add_argument("--min-hotfix", type=int, default=3,
                    help="sys-hotfix-thin threshold (default 3)")
    ap.add_argument("--max-uptime-days", type=int, default=30,
                    help="sys-uptime-long threshold in days (default 30)")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    path = Path(args.file)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    text = windows_text(path)
    now = None
    if args.now:
        try:
            now = datetime.datetime.strptime(args.now, "%Y-%m-%d")
        except ValueError:
            print(f"ERROR: --now is not in YYYY-MM-DD format: {args.now}",
                  file=sys.stderr)
            return 2
    try:
        result = triage_text(text, now=now, min_hotfix=args.min_hotfix,
                             max_uptime_days=args.max_uptime_days)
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
