"""[SAFETY: read-only] lolbin_scan — OFFLINE triage of Sysmon (XML) Event
ID 1 (Process Create) + 11 (File Create) logs for signs of LOLBin abuse,
scheduled task persistence, and parent-child anomalies.

Scope split with other secai tools (anti-duplication):
  - EID 8/10/25 (injection/lsass/tampering), EID 7, dump-cmdline
    (comsvcs MiniDump/procdump/reg save/mimikatz), WMI 19/20/21,
    UAC-hijack EID 12/13 -> tools/sysmon_triage.py (#0466 #0467 #0468
    #0471, B16) — NOT repeated here.
  - Deep PowerShell obfuscation -> tools/ps_obf_scan (B13); here only
    rough cmdline markers (-enc / -w hidden).
  - Pure LOLBin cmdlines + task XML + parent-child = this tool's scope.

Input -> mechanism -> output:
  - Input : a Sysmon XML file with many <Event> elements (or --dir),
            plus optional --allow-parent (legitimate parents to suppress
            office-spawn FPs) and --allow-path (legitimate binary path prefixes to
            suppress LOLBin FPs in dev environments).
  - Mechanism: parse EID 1/11 -> ProcessGuid index -> (image, cmdline)
            -> deterministic cmdline checks + task XML creator correlation.
  - Output: findings {check, severity, host, proc, detail} + stats +
            notes (deterministic JSON). ALL findings = LEADs — LOLBins
            are legitimate tools; detection scores the CONTEXT (arguments, parent,
            path), not the binary's presence.

Checks:
  lolbin-cmdline  (high/medium): certutil -urlcache/-decode (T1105/
                    T1132), mshta http/UNC/javascript (T1218.005),
                    rundll32 javascript/url.dll (T1218.011), regsvr32
                    scrobj/http (T1218.010), bitsadmin /transfer
                    (T1197), msiexec /i http (T1218.007), wmic /node:
                    process call create (T1047), schtasks /create with
                    encoded/hidden/http payloads or /s remote
                    (T1053.005), msbuild with a suspicious csproj path
                    (T1127).
  ps-encoded      (high/medium): powershell -enc/-encodedcommand
                    (high); -w hidden (medium) (T1059.001).
  office-spawn    (high)  : parent Word/Excel/PowerPoint/Outlook/script
                    host -> child cmd/powershell/mshta/rundll32/
                    certutil/bitsadmin dst (T1566.001 -> T1059).
  task-xml-write  (medium/high): EID 11 writes to
                    \\Windows\\System32\\Tasks\\ — the creator is looked up in the
                    EID 1 index; a creator with a payload pattern = high.

Fail-closed: invalid XML / zero relevant events (EID 1/11) -> exit 2.
The allowlist reduces FPs but the filtered count is recorded EXPLICITLY in
notes — never silently counted as clean.

Exit: 0 done (findings still exit 0); 2 input error.

Usage:
  python tools/lolbin_scan.py --log sysmon-events.xml
  python tools/lolbin_scan.py --dir ev/ \\
      --allow-parent winword.exe taskmgr.exe \\
      --allow-path "C:\\Windows\\System32\\"
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import windows_text  # noqa: E402

SCHEMA = "secai.lolbin-scan/1"
MAX_FILE_BYTES = 64 * 1024 * 1024
RELEVANT_EIDS = frozenset({1, 11})

OFFICE_PARENTS = frozenset({
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "wscript.exe", "cscript.exe", "msaccess.exe",
})
RISKY_CHILDREN = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe",
    "cscript.exe", "rundll32.exe", "certutil.exe", "bitsadmin.exe",
    "regsvr32.exe", "msiexec.exe", "wmic.exe",
})
_TASKS_DIR = "\\windows\\system32\\tasks\\"

# (check, regex, severity, explanation) — deterministic cmdline patterns,
# tested against the lowercased "image + cmdline" (order = match priority)
LOLBIN_PATTERNS: "list[tuple[str, str, str, str]]" = [
    ("certutil-download", r"certutil\.exe.*(-urlcache|-decode|-split)",
     "high", "certutil download/decode (T1105/T1132)"),
    ("mshta-remote", r"mshta\.exe.*(https?:|\\\\|javascript:|vbscript:)",
     "high", "mshta running a remote/script URL (T1218.005)"),
    ("rundll32-js", r"rundll32\.exe.*(javascript:|url\.dll)",
     "high", "rundll32 JavaScript proxy (T1218.011)"),
    ("regsvr32-remote", r"regsvr32\.exe.*(scrobj|https?:|\\\\)",
     "high", "regsvr32 script object remote (T1218.010)"),
    ("bitsadmin-transfer",
     r"bitsadmin(\.exe)?.*(/transfer|/create|/addfile)",
     "medium", "bitsadmin transfer (T1197)"),
    ("msiexec-remote", r"msiexec(\.exe)?.*/i.*https?:",
     "high", "msiexec install from a URL (T1218.007)"),
    ("wmic-remote-exec", r"wmic(\.exe)?.*/node:.*process call create",
     "high", "wmic remote exec (T1047 lateral)"),
    ("schtasks-payload",
     r"schtasks(\.exe)?.*/create.*(/tr\s+.*("
     r"-enc|-encodedcommand|-w hidden|-windowstyle hidden|https?:))",
     "high", "schtasks /create with an encoded/hidden/http payload "
             "(T1053.005)"),
    ("schtasks-remote", r"schtasks(\.exe)?.*/create.*/s\s",
     "medium", "schtasks /create remote (T1053.005 + T1021)"),
    ("msbuild-suspicious",
     r"msbuild(\.exe)?.*(\.csproj|\.xml).*("
     r"\\temp\\|\\appdata\\|\\public\\|\\programdata\\|https?:)",
     "high", "msbuild project from a suspicious path (T1127)"),
]
PS_ENC_RE = r"powershell(\.exe)?\s+[^\r\n]*\s(-enc\s|-encodedcommand\s)"
PS_HIDDEN_RE = (r"powershell(\.exe)?\s+[^\r\n]*\s"
                r"(-w\s+hidden|-windowstyle\s+hidden)")
CREATOR_RISK_RE = r"(-enc|-encodedcommand|-w hidden|https?:|mshta|certutil)"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _basename(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1].strip().lower()


def _check_allow(path: str, allow: "tuple[str, ...]") -> bool:
    p = path.lower()
    return any(a.lower() in p for a in allow if a)


def parse_events(xml_text: str, src: str) -> "tuple[list[dict], int]":
    """Parse Sysmon XML -> (EID 1/11 events sorted by time, total Events)."""
    wrapped = xml_text
    if not wrapped.lstrip().startswith("<?xml") and "<Event" in wrapped \
            and "<Events" not in wrapped and "<root" not in wrapped:
        wrapped = f"<root>{xml_text}</root>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError as exc:
        raise ValueError(f"{src}: invalid XML ({exc})") from None
    events: list[dict] = []
    total = 0
    for ev in root.iter():
        if _local(ev.tag) != "Event":
            continue
        total += 1
        eid = 0
        time_s = ""
        computer = ""
        data: dict[str, str] = {}
        for child in ev.iter():
            loc = _local(child.tag)
            if loc == "EventID" and child.text:
                try:
                    eid = int(child.text.strip())
                except ValueError:
                    eid = 0
            elif loc == "TimeCreated":
                time_s = child.get("SystemTime", "")
            elif loc == "Computer" and child.text:
                computer = child.text.strip()
            elif loc == "Data" and child.get("Name"):
                data[child.get("Name")] = (child.text or "").strip()
        if eid not in RELEVANT_EIDS:
            continue
        d = {k.lower(): v for k, v in data.items()}  # Sysmon GUID vs Guid
        events.append({
            "eid": eid, "time": time_s, "host": computer, "data": d,
            "image": d.get("image", ""),
            "cmdline": d.get("commandline", ""),
            "parent_image": d.get("parentimage", ""),
            "guid": d.get("processguid", ""),
            "target_file": d.get("targetfilename", ""),
        })
    events.sort(key=lambda e: e["time"])
    return events, total


def triage(events: "list[dict]", *, allow_parent: "tuple[str, ...]",
           allow_path: "tuple[str, ...]") -> dict:
    notes: list[str] = []
    stats = {f"eid_{e}": 0 for e in sorted(RELEVANT_EIDS)}
    findings: list[dict] = []
    filtered = {"lolbin": 0, "office-spawn": 0}

    # ProcessGuid index -> EID 1 event (for EID 11 creator correlation)
    by_guid: dict[str, dict] = {}
    for ev in events:
        stats[f"eid_{ev['eid']}"] += 1
        if ev["eid"] == 1 and ev["guid"]:
            by_guid[ev["guid"]] = ev

    for ev in events:
        if ev["eid"] == 1:
            img, cmd = ev["image"], ev["cmdline"]
            blob = f"{img} {cmd}".lower()
            if not _check_allow(img, allow_path):
                for name, pat, sev, why in LOLBIN_PATTERNS:
                    if re.search(pat, blob, re.IGNORECASE):
                        findings.append({
                            "check": name, "severity": sev,
                            "host": ev["host"], "proc": _basename(img),
                            "detail": f"{why} — cmdline: {cmd[:140]}",
                        })
                        break  # one pattern per event (first match)
                if re.search(PS_ENC_RE, blob, re.IGNORECASE):
                    findings.append({
                        "check": "ps-encoded", "severity": "high",
                        "host": ev["host"], "proc": _basename(img),
                        "detail": "PowerShell -enc/-encodedcommand "
                                  "(T1059.001) — cmdline: "
                                  f"{cmd[:140]}",
                    })
                elif re.search(PS_HIDDEN_RE, blob, re.IGNORECASE):
                    findings.append({
                        "check": "ps-hidden", "severity": "medium",
                        "host": ev["host"], "proc": _basename(img),
                        "detail": f"PowerShell -w hidden — cmdline: "
                                  f"{cmd[:140]}",
                    })
            else:
                filtered["lolbin"] += 1
            parent = _basename(ev["parent_image"])
            child = _basename(img)
            if parent in OFFICE_PARENTS and child in RISKY_CHILDREN:
                if _check_allow(ev["parent_image"], allow_parent):
                    filtered["office-spawn"] += 1
                else:
                    findings.append({
                        "check": "office-spawn", "severity": "high",
                        "host": ev["host"], "proc": child,
                        "detail": f"{parent} spawns {child} — "
                                  "macro/fileless (T1566.001->T1059) — "
                                  f"cmdline: {cmd[:120]}",
                    })
        elif ev["eid"] == 11:
            if _TASKS_DIR not in ev["target_file"].lower():
                continue
            creator = by_guid.get(ev["guid"], {})
            cr_cmd = creator["cmdline"] if creator else ""
            risky = bool(re.search(CREATOR_RISK_RE, cr_cmd,
                                   re.IGNORECASE)) if cr_cmd else False
            findings.append({
                "check": "task-xml-write",
                "severity": "high" if risky else "medium",
                "host": ev["host"], "proc": _basename(ev["image"]),
                "detail": "task XML persistence write (T1053.005): "
                          f"{ev['target_file'][:120]}"
                          + (f" — creator: {cr_cmd[:120]}" if cr_cmd
                             else " — creator not present in this EID 1 "
                                  "log"),
            })

    order = {"high": 0, "medium": 1, "info": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["check"],
                                 f["host"], f["proc"]))
    if stats["eid_1"] == 0:
        notes.append("no EID 1 (Process Create) — cmdline/"
                     "parent checks do not run on this telemetry")
    if stats["eid_11"] == 0:
        notes.append("no EID 11 (File Create) — the task-xml-"
                     "write check is skipped (not proof of no persistence)")
    if any(filtered.values()):
        notes.append(f"{sum(filtered.values())} events filtered "
                     f"by the allowlist ({filtered['lolbin']} legitimate binary paths, "
                     f"{filtered['office-spawn']} legitimate parents) — recorded "
                     "explicitly, not silently counted as clean")
    return {
        "schema": SCHEMA, "stats": stats, "notes": notes,
        "findings": findings,
        "verdict": ("INDICATORS_FOUND" if findings
                    else "CLEAN_NO_LOLBIN_LEAD"),
    }


def _parse_pairs(vals: "list[str] | None") -> "tuple[str, ...]":
    """'winword.exe:x.exe' / ['a', 'b'] -> tuple of items (':' separator)."""
    if not vals:
        return ()
    return tuple(v for v in ":".join(vals).split(":") if v)


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline Sysmon XML log triage: LOLBins, scheduled "
                    "task, parent-child anomaly (LEAD).")
    ap.add_argument("--log", help="file XML Sysmon")
    ap.add_argument("--dir", help="directory containing XML files (alt to --log)")
    ap.add_argument("--allow-parent", nargs="*", metavar="IMG",
                    help="legitimate parents (space/':' separated) to suppress "
                         "office-spawn")
    ap.add_argument("--allow-path", nargs="*", metavar="PREFIX",
                    help="legitimate binary path prefixes to suppress LOLBin FPs")
    ap.add_argument("--out", help="write JSON to a file (in addition to stdout)")
    args = ap.parse_args(argv)

    files: list[Path] = []
    if args.dir:
        d = Path(args.dir)
        if not d.is_dir():
            print(f"[lolbin-scan] input error: not a directory: {d}",
                  file=sys.stderr)
            return 2
        files = sorted(d.glob("*.xml"))
        if not files:
            print(f"[lolbin-scan] input error: zero XML files in {d}",
                  file=sys.stderr)
            return 2
    elif args.log:
        files = [Path(args.log)]
    else:
        print("[lolbin-scan] input error: --log or --dir is required",
              file=sys.stderr)
        return 2

    events: list[dict] = []
    total_events = 0
    try:
        for f in files:
            if f.stat().st_size > MAX_FILE_BYTES:
                raise ValueError(f"{f} exceeds {MAX_FILE_BYTES} bytes")
            parsed, total = parse_events(
                windows_text(f), f.name)
            events.extend(parsed)
            total_events += total
        if not events:
            raise ValueError("zero relevant Sysmon events (EID 1/11) "
                             "parsed — make sure this is a Sysmon XML export")
    except (OSError, ValueError) as exc:
        print(f"[lolbin-scan] input error: {exc}", file=sys.stderr)
        return 2

    result = triage(events,
                    allow_parent=_parse_pairs(args.allow_parent),
                    allow_path=_parse_pairs(args.allow_path))
    result["stats"]["files"] = len(files)
    result["stats"]["events_total"] = total_events
    result["stats"]["relevant_events"] = len(events)
    rendered = json.dumps(result, ensure_ascii=False, indent=2,
                          sort_keys=True)
    print(rendered)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
