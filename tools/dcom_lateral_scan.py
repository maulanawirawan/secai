r"""[SAFETY: read-only] dcom_lateral_scan — OFFLINE triage of Sysmon logs (XML,
EID 1 ProcessCreate + EID 3 NetworkConnect) for signs of lateral
movement via DCOM (T1021.003): remote instantiation of MMC20.Application /
ShellBrowserWindow / ShellWindows that executes processes without
dropping files. NO network.

Input -> mechanism -> output:
  - Input : a Sysmon XML export file (Event Viewer "Export XML" or
            wevtutil /x), or --dir with several files.
  - Mechanism: parse events -> per-event checks + per-host correlation
            (an observed DCOM process + its RPC connection in the same file
            = a chain, not two separate signals).
  - Output: findings {check, severity, eid, host?, message} + stats +
            telemetry notes (missing EIDs recorded; without EID 1 telemetry
            'no findings' does NOT mean clean).

Checks:
  dcom-mmc-child      (high)  : EID 1 mmc.exe spawned by svchost
                                (DcomLaunch) — remote instantiation of
                                MMC20.Application.
  dcom-dllhost-child  (high)  : EID 1 cmd/powershell spawned by
                                dllhost.exe — execution via a COM surrogate.
  dcom-explorer-shell (medium) : EID 1 cmd/powershell spawned by
                                explorer.exe (ShellWindows/
                                ShellBrowserWindow) — ALSO normal when
                                a user opens a terminal; filter with
                                --allow-explorer-child.
  dcom-rpc-egress     (medium) : EID 3 from mmc.exe/dllhost.exe to
                                port 135 / dynamic RPC (>49151).
  dcom-lateral-chain  (high)  : in-file correlation: a DCOM process
                                spawned on host X AND an RPC connection
                                from the same process on host X — two
                                chained signals (higher confidence).

Fail-closed:
  - invalid XML / zero parsed Sysmon events -> exit 2.
  - Missing EID 1/3 in the evidence is recorded in notes (coverage is not
    inferred from darkness).
  - dcom-explorer-shell always includes a "can be legitimate" note — medium,
    not a confirmed compromise.

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.

Usage:
  python tools/dcom_lateral_scan.py --log sysmon.xml
  python tools/dcom_lateral_scan.py --dir exports/ --fail-on medium
  python tools/dcom_lateral_scan.py --log s.xml \
      --allow-explorer-child cmd.exe
"""
from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

SCHEMA = "secai.dcom-lateral-scan/1"
MAX_FILE_BYTES = 256 * 1024 * 1024
WATCHED_EIDS = frozenset({1, 3})

SHELLS = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
    "cscript.exe", "mshta.exe",
})
RPC_DYNAMIC_MIN = 49152


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _basename(path: str) -> str:
    if not path:
        return ""
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def parse_events(path: Path) -> "list[dict]":
    """Parse a Sysmon XML export -> watched EID 1/3 events."""
    try:
        tree = ET.parse(path)
    except ET.ParseError as exc:
        raise ValueError(f"invalid XML: {path}: {exc}") from exc
    root = tree.getroot()
    events: "list[dict]" = []
    for ev in root.iter():
        if _local(ev.tag) != "Event":
            continue
        eid = None
        computer = ""
        data: "dict[str, str]" = {}
        for child in ev.iter():
            tag = _local(child.tag)
            if tag == "System":
                for sub in child.iter():
                    stag = _local(sub.tag)
                    if stag == "EventID" and sub.text and \
                            sub.text.strip().isdigit():
                        eid = int(sub.text.strip())
                    elif stag == "Computer" and sub.text:
                        computer = sub.text
            elif tag == "EventData":
                for d in child.iter():
                    if _local(d.tag) == "Data":
                        data[d.get("Name") or ""] = (d.text or "")
        if eid is None or eid not in WATCHED_EIDS:
            continue
        events.append({"eid": eid, "computer": computer, "data": data})
    return events


def scan(events: "list[dict]",
         allow_explorer_child: "frozenset[str]") -> "tuple[list[dict], list[str]]":
    findings: "list[dict]" = []
    notes: "list[str]" = []

    n1 = sum(1 for e in events if e["eid"] == 1)
    n3 = sum(1 for e in events if e["eid"] == 3)

    com_proc_hosts: "dict[str, set[str]]" = {}   # host -> {mmc,dllhost}
    explorer_hits: "list[str]" = []

    for ev in events:
        d = ev["data"]
        host = ev["computer"] or "?"
        eid = ev["eid"]
        image = _basename(d.get("Image"))
        parent = _basename(d.get("ParentImage"))
        pcmd = (d.get("ParentCommandLine") or "")

        if eid == 1:
            if image == "mmc.exe" and parent == "svchost.exe" \
                    and "dcomlaunch" in pcmd.lower():
                findings.append({
                    "check": "dcom-mmc-child", "severity": "high",
                    "eid": 1, "host": host,
                    "message": (
                        "mmc.exe spawned by svchost (DcomLaunch) — "
                        "remote instantiation of MMC20.Application "
                        "(T1021.003); verify its shell command in "
                        "CommandLine."),
                })
            if parent == "dllhost.exe" and image in SHELLS:
                findings.append({
                    "check": "dcom-dllhost-child", "severity": "high",
                    "eid": 1, "host": host,
                    "message": (
                        f"{image} spawned by dllhost.exe (COM "
                        "surrogate) — fileless execution via COM "
                        "(T1021.003)."),
                })
            if parent == "explorer.exe" and image in SHELLS:
                if image not in allow_explorer_child:
                    explorer_hits.append(f"{host}: {image}")
            if image in ("mmc.exe", "dllhost.exe"):
                com_proc_hosts.setdefault(host, set()).add(image)

        if eid == 3:
            try:
                dport = int(d.get("DestinationPort") or "0")
            except ValueError:
                dport = 0
            if image in ("mmc.exe", "dllhost.exe") and (
                    dport == 135 or dport >= RPC_DYNAMIC_MIN):
                com_proc_hosts.setdefault(host, set()).add(image)
                findings.append({
                    "check": "dcom-rpc-egress", "severity": "medium",
                    "eid": 3, "host": host,
                    "message": (
                        f"{image} opens a connection to port {dport} "
                        "(RPC endpoint mapper / dynamic RPC) — normal "
                        "for legitimate COM operations; compare with the "
                        "baseline host."),
                })

    if explorer_hits:
        findings.append({
            "check": "dcom-explorer-shell", "severity": "medium",
            "eid": 1, "host": explorer_hits[0].split(":")[0],
            "message": (
                "Shell spawned by explorer.exe (ShellWindows/"
                "ShellBrowserWindow; T1021.003 when it comes from "
                "remote activation) — CAN BE LEGITIMATE (a user opening a "
                "terminal); review the hosts: " + "; ".join(explorer_hits[:8])
                + " — allowlist legitimate lab processes via "
                "--allow-explorer-child."),
        })

    # Correlation: hosts that have a DCOM child process AND its RPC connection.
    # DCOM child processes are marked by the mmc/dllhost findings above;
    # the connection signal is marked by dcom-rpc-egress. A chain when both
    # exist on the same host.
    hosts_with_child = {f["host"] for f in findings
                        if f["check"] in ("dcom-mmc-child",
                                          "dcom-dllhost-child")}
    hosts_with_rpc = {f["host"] for f in findings
                      if f["check"] == "dcom-rpc-egress"}
    for host in sorted(hosts_with_child & hosts_with_rpc):
        findings.append({
            "check": "dcom-lateral-chain", "severity": "high",
            "eid": None, "host": host,
            "message": (
                "Chain observed on this host: a spawned DCOM process AND "
                "an RPC connection from a similar process (two chained "
                "signals) — treat it as a weighted T1021.003 lateral "
                "movement candidate, not noise."),
        })

    if not n1:
        notes.append("EID 1 (ProcessCreate) missing from the evidence — the process "
                     "chain cannot be assessed from darkness.")
    if not n3:
        notes.append("EID 3 (NetworkConnect) missing from the evidence — the RPC "
                     "connection side cannot be assessed from darkness.")
    notes.append(
        "scope: the EID 1/3 DCOM chain. EID 8/10/25/7 + dump/WMI/UAC = "
        "sysmon_triage; LOLBin/schtasks EID 1/11 = lolbin_scan.")
    notes.append(
        "legitimate DCOM instantiation (RSAT, remote admin consoles) can trigger "
        "dcom-mmc-child — confirm via a baseline & CommandLine; one "
        "signal = a lead, not a conclusion.")
    return findings, notes


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Sysmon XML EID 1/3 triage for DCOM lateral movement "
                    "(offline, zero network).")
    grp = ap.add_mutually_exclusive_group(required=True)
    grp.add_argument("--log", help="one Sysmon XML export file")
    grp.add_argument("--dir", help="directory of XML files (recursive)")
    ap.add_argument("--allow-explorer-child", default="",
                    help="list of legitimate processes spawned by explorer.exe "
                         "(comma, e.g. cmd.exe,pwsh.exe)")
    ap.add_argument("--fail-on", default="high",
                    choices=["medium", "high"],
                    help="minimum severity that triggers exit 1 (default high)")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    root = Path(args.log or args.dir)
    files = ([root] if root.is_file()
             else sorted(p for p in root.rglob("*.xml") if p.is_file()))
    if not files or not root.exists():
        print(json.dumps({"schema": SCHEMA,
                          "error": f"no XML files: {root}"}),
              file=sys.stderr)
        return 2

    events: "list[dict]" = []
    total_sysmon = 0
    try:
        for f in files:
            if f.stat().st_size > MAX_FILE_BYTES:
                continue
            parsed = parse_events(f)
            total_sysmon += len(parsed)
            events += parsed
    except ValueError as exc:
        print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
              file=sys.stderr)
        return 2
    if not events:
        print(json.dumps({
            "schema": SCHEMA,
            "error": "zero Sysmon EID 1/3 events parsed from the evidence",
        }), file=sys.stderr)
        return 2

    allow = frozenset(
        x.strip().lower() for x in args.allow_explorer_child.split(",")
        if x.strip())
    findings, notes = scan(events, allow)
    threshold = SEVERITY_ORDER[args.fail_on]
    hit = [f for f in findings
           if SEVERITY_ORDER.get(f["severity"], 0) >= threshold]
    report = {
        "schema": SCHEMA,
        "files": len(files),
        "events_eid1": sum(1 for e in events if e["eid"] == 1),
        "events_eid3": sum(1 for e in events if e["eid"] == 3),
        "findings": findings,
        "notes": notes,
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
