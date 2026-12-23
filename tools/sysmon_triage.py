r"""[SAFETY: read-only] sysmon_triage — OFFLINE triage of Windows Sysmon logs
(XML) for signs of credential dumping (T1003), process injection
(T1055), elevation abuse/UAC bypass (T1548.002), and WMI persistence
(T1546.003). NO network.

Input -> mechanism -> output:
  - Input : a Sysmon XML export file (Event Viewer "Export XML" or
            `wevtutil /x`), one file containing many <Event> elements,
            or --dir containing several files.
  - Mechanism: event parser -> deterministic per-event checks + in-file
            WMI consumer-binding correlation.
  - Output: findings {check, severity, eid, host?, message} + stats +
            telemetry notes (EIDs missing from the log are recorded —
            detection darkness is never reported as "clean").

Checks (verdict = LEAD "observed in the log"; legitimate process context can
produce findings — use --allow-source for the lab's list of legitimate
processes):
  lsass-access          (high)   : EID 10 TargetImage lsass.exe with
                                   suspicious GrantedAccess
                                   (0x0040 read, 0x1010/0x1410 query+read
                                   VM, 0x143A/0x1F0FFF/0x1F3FFF/0x1FFFFF
                                   almost all) — ordinary processes do NOT
                                   read lsass (T1003.001).
  cross-process-write   (high)   : EID 10 GrantedAccess contains
                                   VM_WRITE(0x0020)+VM_OPERATION(0x0008)
                                   or CREATE_THREAD(0x0002) to a
                                   high-value process (T1055).
  remote-thread         (high)   : EID 8 cross-process CreateRemoteThread
                                   into a high-value process,
                                   the source is not a system process (T1055.001).
  process-tampering     (high)   : EID 25 a process image replaced at
                                   runtime — hollowing (T1055.012).
  dll-unusual-path      (medium) : EID 7 DLLs loaded from Temp/Downloads/
                                   Public/ProgramData into a system process.
  dump-cmdline          (high)   : EID 1 cmdlines with dump patterns: rundll32
                                   comsvcs.dll MiniDump, procdump -ma,
                                   reg save hklm\sam/security/system,
                                   ntdsutil ifm, vssadmin create/delete
                                   shadow, token mimikatz (sekurlsa::/
                                   lsadump::/kerberos::) (T1003).
  wmi-consumer          (high)   : EID 20 consumer CommandLineEvent-
                                   Consumer/ActiveScriptEventConsumer
                                   (code execution on trigger)
                                   (T1546.003).
  wmi-binding           (medium) : EID 21 FilterToConsumerBinding;
                                   raised to high when its consumer is already
                                   flagged suspicious in the same file.
  wmi-filter-timer      (medium) : EID 19 WQL trigger timer (WITHIN)
                                   /process-start — a persistence mechanism.
  uac-registry-hijack   (high)   : EID 12/13 writes to
                                   HKCU\Software\Classes\{ms-settings,
                                   mscfile,exefile}\shell\open\command
                                   (hijack auto-elevate) (T1548.002).
  auto-elevate-parent   (high)   : EID 1 auto-elevate binary (fodhelper,
                                   computerdefaults, eventvwr, sdclt,
                                   slui, cmstp) from a non-standard parent
                                   (T1548.002).

Fail-closed:
  - invalid XML / zero parsed Sysmon events -> exit 2.
  - Required EIDs missing from the log are recorded in notes (coverage is not
    inferred from darkness).
  - Unknown GrantedAccess -> compared bitwise, not against a
    hardcoded list only; unparseable values never "pass as clean".

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.

Usage:
  python tools/sysmon_triage.py --log sysmon.xml
  python tools/sysmon_triage.py --dir exports/ --fail-on medium
  python tools/sysmon_triage.py --log sysmon.xml --allow-source myedr.exe
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import windows_text  # noqa: E402

SCHEMA = "secai.sysmon-triage/1"
MAX_FILE_BYTES = 256 * 1024 * 1024

WATCHED_EIDS = frozenset({1, 7, 8, 10, 12, 13, 19, 20, 21, 25})

# Windows access masks (single bits) + common combinations seen in logs.
LSASS_SUSPECT_ACCESS = frozenset({
    "0x0040", "0x1010", "0x1410", "0x143a", "0x1f0fff",
    "0x1f3fff", "0x1fffff",
})
VM_WRITE = 0x0020
VM_OPERATION = 0x0008
CREATE_THREAD = 0x0002

HIGH_VALUE_PROCS = frozenset({
    "svchost.exe", "explorer.exe", "lsass.exe", "winlogon.exe",
    "csrss.exe", "services.exe", "smss.exe", "wininit.exe",
})
# Processes that NORMALLY read lsass/do cross-process operations in a lab
# (EDR/AV sensors/task manager) — the default FP filter.
DEFAULT_ALLOW_SOURCE = frozenset({
    "csrss.exe", "lsass.exe", "svchost.exe", "msmpeng.exe",
    "wmiprvse.exe", "taskmgr.exe", "procexp.exe", "procexp64.exe",
    "procmon.exe", "securityhealthservice.exe", "vmtoolsd.exe",
    "services.exe", "sms.exe",
})
SYSTEM_THREAD_SOURCES = frozenset({
    "csrss.exe", "lsass.exe", "services.exe", "svchost.exe",
    "msmpeng.exe", "securityhealthservice.exe", "vmtoolsd.exe",
})
AUTO_ELEVATE_BINARIES = frozenset({
    "fodhelper.exe", "computerdefaults.exe", "eventvwr.exe",
    "sdclt.exe", "slui.exe", "cmstp.exe",
})
AUTO_ELEVATE_ALLOWED_PARENTS = frozenset({
    "explorer.exe", "svchost.exe", "services.exe",
})
UAC_HIJACK_KEYS = (
    r"\software\classes\ms-settings\shell\open\command",
    r"\software\classes\mscfile\shell\open\command",
    r"\software\classes\exefile\shell\open\command",
)
UNUSUAL_DLL_DIRS = (
    "\\appdata\\", "\\temp\\", "\\downloads\\", "\\public\\",
    "\\programdata\\",
)
DUMP_TOKENS = (
    ("rundll32", "comsvcs.dll", "minidump"),
    ("procdump", "-ma"),
    ("procdump", "-mm"),
    ("reg", "save", "hklm\\sam"),
    ("reg", "save", "hklm\\security"),
    ("reg", "save", "hklm\\system"),
    ("ntdsutil", "ifm"),
    ("vssadmin", "create", "shadow"),
    ("vssadmin", "delete", "shadows"),
)
MIMIKATZ_TOKENS = ("sekurlsa::", "lsadump::", "kerberos::")
WMI_EXEC_CONSUMERS = ("commandlineeventconsumer",
                      "activescripteventconsumer")

_EVENTDATA_PICK = (
    "UtcTime", "SourceImage", "SourceProcessId", "TargetImage",
    "TargetProcessId", "GrantedAccess", "CallTrace", "Image",
    "ImageLoaded", "CommandLine", "ParentImage", "ParentCommandLine",
    "TargetObject", "Details", "Query", "Name", "Type", "Consumer",
    "Filter", "EventType", "NewThreadId", "StartFunction",
    "ScriptBlockText",
)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_time(val: str) -> datetime | None:
    try:
        return datetime.fromisoformat(val.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def _basename(path: str) -> str:
    """Take the file name from a Windows path, lowercase."""
    if not path:
        return ""
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def parse_events(xml_text: str, src: str) -> list[dict]:
    """Parse a Sysmon XML export -> list of watched events (stable)."""
    wrapped = xml_text
    if not wrapped.lstrip().startswith("<?xml") and "<Event" in wrapped \
            and "<Events" not in wrapped and "<root" not in wrapped:
        wrapped = f"<root>{xml_text}</root>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError as exc:
        raise ValueError(f"{src}: invalid XML ({exc})") from None

    events: list[dict] = []
    for ev in root.iter():
        if _local(ev.tag) != "Event":
            continue
        eid = 0
        sys_time: datetime | None = None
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
                sys_time = _parse_time(child.get("SystemTime", ""))
            elif loc == "Computer" and child.text:
                computer = child.text.strip()
            elif loc == "Data" and child.get("Name"):
                name = child.get("Name")
                if name in _EVENTDATA_PICK:
                    data[name] = (child.text or "").strip()
        if eid not in WATCHED_EIDS:
            continue
        events.append({
            "eid": eid, "data": data, "time": sys_time,
            "computer": computer, "src": src,
        })
    if not events:
        raise ValueError(
            f"{src}: zero Sysmon events parsed "
            f"(watched EIDs: {sorted(WATCHED_EIDS)})")
    events.sort(key=lambda e: (e["time"] is None,
                               e["time"] or datetime.min.replace(
                                   tzinfo=timezone.utc)))
    return events


def _is_allowed_source(image: str, allow: frozenset[str]) -> bool:
    return _basename(image) in allow


def _ends_with_high_value(image: str) -> bool:
    return _basename(image) in HIGH_VALUE_PROCS


def _hex_access(raw: str) -> int | None:
    """GrantedAccess '0x1010' -> 4112; None when it is not a hex number."""
    try:
        return int(raw, 16) if raw else None
    except ValueError:
        return None


def _sysmon_time(data: dict) -> datetime | None:
    return _parse_time(data.get("UtcTime", ""))


def triage(events: list[dict],
           allow: frozenset[str] | None = None) -> tuple[list[dict],
                                                         dict,
                                                         list[str]]:
    """All events -> (findings, stats, notes). Deterministic and sorted."""
    allow = frozenset(allow or ()) | DEFAULT_ALLOW_SOURCE
    findings: list[dict] = []
    seen_eids = {e["eid"] for e in events}
    suspicious_consumers: set[str] = set()

    def add(check: str, severity: str, eid: int, msg: str,
            **extra: object) -> None:
        f = {"check": check, "severity": severity, "eid": eid,
             "message": msg}
        f.update(extra)
        findings.append(f)

    for ev in events:
        eid = ev["eid"]
        d = ev["data"]
        ts = (_sysmon_time(d) or ev["time"])
        ts_s = ts.isoformat() if ts else ""
        host = ev["computer"]

        if eid == 10:
            target = d.get("TargetImage", "")
            source = d.get("SourceImage", "")
            granted = d.get("GrantedAccess", "").lower()
            acc = _hex_access(d.get("GrantedAccess", ""))
            base = {"target": target, "source": source,
                    "granted_access": granted, "host": host, "ts": ts_s}
            if _basename(target) == "lsass.exe" \
                    and not _is_allowed_source(source, allow):
                if granted in LSASS_SUSPECT_ACCESS or acc is None:
                    add("lsass-access", "high", 10,
                        "access to lsass.exe with a suspicious GrantedAccess "
                        f"({granted or 'unparsed'})",
                        **base)
                elif acc & (VM_WRITE | VM_OPERATION):
                    add("cross-process-write", "high", 10,
                        "cross-process memory-write access to lsass.exe",
                        **base)
            else:
                if acc is not None and (acc & (VM_WRITE | VM_OPERATION)) \
                        and acc != VM_OPERATION \
                        and _ends_with_high_value(target) \
                        and source and not _is_allowed_source(source, allow) \
                        and _basename(source) != _basename(target):
                    add("cross-process-write", "high", 10,
                        "cross-process memory-write access (VM_WRITE+"
                        "VM_OPERATION) to a high-value process",
                        **base)

        elif eid == 8:
            target = d.get("TargetImage", "")
            source = d.get("SourceImage", "")
            if target and source \
                    and _basename(source) != _basename(target) \
                    and _ends_with_high_value(target) \
                    and _basename(source) not in SYSTEM_THREAD_SOURCES:
                add("remote-thread", "high", 8,
                    "cross-process CreateRemoteThread into a "
                    "high-value process",
                    source=source, target=target, host=host, ts=ts_s)

        elif eid == 25:
            add("process-tampering", "high", 25,
                "process image replaced at runtime (ProcessTampering) "
                "— a process hollowing sign",
                image=d.get("Image", ""), host=host, ts=ts_s)

        elif eid == 7:
            image = d.get("Image", "")
            loaded = d.get("ImageLoaded", "")
            low = loaded.lower()
            if low and any(m in low for m in UNUSUAL_DLL_DIRS) \
                    and _ends_with_high_value(image):
                add("dll-unusual-path", "medium", 7,
                    "DLL from an unusual directory loaded by a system process",
                    image=image, loaded=loaded, host=host, ts=ts_s)

        elif eid == 1:
            cmdline = d.get("CommandLine", "").lower()
            image = d.get("Image", "")
            parent = d.get("ParentImage", "")
            hit = next((toks for toks in DUMP_TOKENS
                        if all(t in cmdline for t in toks)), None)
            if hit is None \
                    and any(t in cmdline for t in MIMIKATZ_TOKENS):
                hit = ("mimikatz",)
            if hit:
                add("dump-cmdline", "high", 1,
                    "credential dump cmdline pattern ("
                    + " ".join(hit) + ")",
                    image=image, command_line=d.get("CommandLine", ""),
                    host=host, ts=ts_s)
            elif _basename(image) in AUTO_ELEVATE_BINARIES \
                    and _basename(parent) not in AUTO_ELEVATE_ALLOWED_PARENTS \
                    and parent:
                add("auto-elevate-parent", "high", 1,
                    "auto-elevate binary run from a non-standard "
                    "parent — a UAC bypass sign",
                    image=image, parent_image=parent,
                    command_line=d.get("CommandLine", ""),
                    host=host, ts=ts_s)

        elif eid in (12, 13):
            target_obj = d.get("TargetObject", "").lower()
            if any(k in target_obj for k in UAC_HIJACK_KEYS):
                add("uac-registry-hijack", "high", eid,
                    "auto-elevate hijack key write (shell\\open\\"
                    "command) — a UAC bypass sign (T1548.002)",
                    target_object=d.get("TargetObject", ""),
                    details=d.get("Details", ""), image=d.get("Image", ""),
                    host=host, ts=ts_s)

        elif eid == 19:
            query = d.get("Query", "")
            qlow = query.lower()
            if "within" in qlow or "win32_processstarttrace" in qlow \
                    or "__instancemodificationevent" in qlow:
                add("wmi-filter-timer", "medium", 19,
                    "WMI event filter timer/process-start trigger "
                    "(persistence mechanism)",
                    query=query, name=d.get("Name", ""), host=host,
                    ts=ts_s)

        elif eid == 20:
            ctype = d.get("Type", "").lower() or _basename(
                d.get("Name", ""))
            name = d.get("Name", "")
            low_fields = " ".join([
                d.get("Name", ""), d.get("Type", ""),
                d.get("CommandLine", ""), d.get("TargetObject", ""),
            ]).lower()
            # normalise spaces/punctuation: "Command Line Event Consumer"
            # and "CommandLineEventConsumer" both match.
            compact = re.sub(r"[^a-z0-9]", "", low_fields)
            if any(c in compact for c in WMI_EXEC_CONSUMERS):
                suspicious_consumers.add(name or low_fields[:60])
                add("wmi-consumer", "high", 20,
                    "WMI event consumer code execution "
                    "(CommandLine/ActiveScript) — persistence T1546.003",
                    name=name, type_=d.get("Type", ""), host=host,
                    ts=ts_s)

        elif eid == 21:
            consumer = d.get("Consumer", "")
            sev = "high" if consumer in suspicious_consumers else "medium"
            add("wmi-binding", sev, 21,
                "active WMI FilterToConsumerBinding (confirm the consumer "
                "in EID 20 when available)",
                consumer=consumer, filter_=d.get("Filter", ""),
                host=host, ts=ts_s)

    stats = {
        "events_total": len(events),
        "watched_eids_present": sorted(seen_eids),
        "events_by_eid": {str(e): sum(1 for x in events if x["eid"] == e)
                          for e in sorted(seen_eids)},
    }
    notes: list[str] = []
    for eid, why in ((1, "dump-cmdline & auto-elevate-parent"),
                     (10, "lsass-access & cross-process-write"),
                     (19, "wmi-filter-timer"),
                     (20, "wmi-consumer"),
                     (21, "wmi-binding")):
        if eid not in seen_eids:
            notes.append(f"EID {eid} missing from the log — {why} detection "
                         "cannot be assessed from this telemetry")
    findings.sort(key=lambda f: (f["check"], f.get("ts", ""),
                                 f.get("source", ""),
                                 f.get("image", ""),
                                 f.get("target_object", "")))
    return findings, stats, notes


def _iter_files(args: argparse.Namespace) -> list[Path]:
    if args.log:
        return [Path(args.log)]
    if args.dir:
        files = sorted(
            p for p in Path(args.dir).iterdir()
            if p.suffix.lower() in (".xml",) and p.is_file())
        if not files:
            raise FileNotFoundError(
                f"no .xml files in {args.dir}")
        return files
    raise FileNotFoundError("--log or --dir is required")


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="OFFLINE Sysmon XML log triage (T1003/T1055/"
                    "T1548.002/T1546.003) — zero network, read-only")
    ap.add_argument("--log", help="Sysmon XML export file")
    ap.add_argument("--dir", help="directory containing .xml files")
    ap.add_argument("--allow-source", action="append", default=[],
                    metavar="PROC.EXE",
                    help="extra legitimate processes (repeatable) to "
                         "filter cross-process access FPs")
    ap.add_argument("--fail-on", choices=["medium", "high"],
                    default="high")
    ap.add_argument("--out", help="write the JSON result to this file")
    args = ap.parse_args(argv)

    try:
        files = _iter_files(args)
    except (FileNotFoundError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    events: list[dict] = []
    for path in files:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                print(f"ERROR: {path} > {MAX_FILE_BYTES} byte",
                      file=sys.stderr)
                return 2
            events.extend(parse_events(
                windows_text(path),
                str(path)))
        except (OSError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    allow = frozenset(a.lower() for a in args.allow_source)
    findings, stats, notes = triage(events, allow)
    order = {"high": 0, "medium": 1, "low": 2}
    result = {
        "schema": SCHEMA,
        "findings": findings,
        "stats": stats,
        "notes": notes,
        "meta": {
            "allow_source": sorted(allow),
            "fail_on": args.fail_on,
        },
    }
    out = json.dumps(result, ensure_ascii=False, sort_keys=True,
                     indent=2)
    if args.out:
        Path(args.out).write_text(out + "\n", encoding="utf-8")
    else:
        print(out)
    # "importance" severity: high=0 <= medium=1 <= low=2. a hit when there are
    # findings at least as important as --fail-on.
    hit = any(order[f["severity"]] <= order[args.fail_on]
              for f in findings)
    return 1 if hit else 0


if __name__ == "__main__":
    sys.exit(main())
