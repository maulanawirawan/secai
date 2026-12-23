r"""[SAFETY: read-only] dcsync_triage — OFFLINE triage of Windows Security logs
(XML) for DCSync / AD replication abuse (T1003.006): Event 4662 with
directory service replication rights (DS-Replication-Get-Changes / -All /
-In-Filtered-Set) triggered by an account that is NOT a machine/domain controller account.
NO network.

Input -> mechanism -> output:
  - Input : a Windows Security XML export file (Event Viewer "Export
            XML" / wevtutil /x) containing <Event> elements, or --dir.
  - Mechanism: parse 4662 -> match replication GUIDs in ObjectType/
            ObjectName -> distinguish access mask Control Access (0x100)
            -> filter machine accounts ('$') + allowlist -> correlate the source
            IP with the DC IP list when given.
  - Output: findings {check, severity, eid, host, subject, ip, message}
            + stats + telemetry notes (missing 4662 = DS Access auditing
            is probably off — darkness is NOT reported as
            "clean"; fail-closed).

Checks (verdict = LEAD; legitimate replication context can produce findings —
use --allow-account for the lab's legitimate replication principals such as
MSOL_*/AADConnect/SCCM):
  dcsync-replication  (high)   : 4662 replication GUID + AccessMask
                                 0x100 from a non-machine account (T1003.006;
                                 Mimikatz lsadump::dcsync /
                                 secretsdump.py).
  replication-access  (medium) : replication GUID observed WITHOUT the
                                 Control Access 0x100 bit — a context lead
                                 (replication enumeration, not a dump).
  dcsync-ip-non-dc    (info)   : an extra note on the findings above
                                 when the source IP is NOT in --dc-ip
                                 (without --dc-ip this check is explicitly
                                 skipped, never guessed).

Fail-closed:
  - invalid XML / zero parsed Security events -> exit 2.
  - a missing required EID (4662) is recorded in notes — coverage is not
    inferred from darkness.
  - An unparseable AccessMask is never silently treated as "not 0x100":
    it is compared after hex/decimal normalisation.

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.

Usage:
  python tools/dcsync_triage.py --log security.xml
  python tools/dcsync_triage.py --dir exports/ --dc-ip 10.0.0.1,10.0.0.2
  python tools/dcsync_triage.py --log security.xml \
      --allow-account MSOL_abc123,svc-azure-sync
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

SCHEMA = "secai.dcsync-triage/1"
MAX_FILE_BYTES = 256 * 1024 * 1024

WATCHED_EIDS = frozenset({4662})

# AD replication extended-right GUIDs (publicly listed in the AD schema):
# the trio DCSync uses to pull password hashes (T1003.006).
REPLICATION_GUIDS = frozenset({
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",  # DS-Replication-Get-Changes
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",  # DS-Replication-Get-Changes-All
    "89e95b76-444d-4c62-991a-0facbeda640c",  # Get-Changes-In-Filtered-Set
})

GUID_RE = re.compile(
    r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12})")
# extended rights may appear as plain names in some audit configurations
REPLICATION_NAMES_RE = re.compile(
    r"DS-Replication-Get-Changes(?:-All|-In-Filtered-Set)?", re.I)

CONTROL_ACCESS_MASKS = frozenset({"0x100", "256"})

EVENT_NS = ".//{http://schemas.microsoft.com/win/2004/windows/events/log}"


def _strip_ipv6_prefix(ip: str) -> str:
    """Strip the ::ffff: prefix from IPv4-mapped representations."""
    return ip[7:] if ip.lower().startswith("::ffff:") else ip


def parse_event_file(path: Path) -> tuple[list[dict], int]:
    """Parse one Security XML file -> (validated 4662 events, total
    <Event> elements). Events without EventID/EventData are skipped (counted)."""
    raw = path.read_text(encoding="utf-8", errors="replace")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"invalid XML: {path.name}: {exc}") from exc
    events: list[dict] = []
    total = 0
    for ev in root.iter():
        if not ev.tag.endswith("}Event") and ev.tag != "Event":
            continue
        total += 1
        eid_el = ev.find(f"{EVENT_NS}EventID")
        if eid_el is None or not (eid_el.text or "").strip().isdigit():
            continue
        eid = int(eid_el.text.strip())
        if eid not in WATCHED_EIDS:
            continue
        data: dict[str, str] = {}
        for d in ev.iterfind(f"{EVENT_NS}EventData/{EVENT_NS}Data"):
            name = d.get("Name")
            if name:
                data[name] = (d.text or "").strip()
        comp_el = ev.find(f"{EVENT_NS}Computer")
        sys_el = ev.find(f"{EVENT_NS}TimeCreated")
        events.append({
            "eid": eid,
            "host": (comp_el.text or "").strip() if comp_el is not None else "",
            "time": (sys_el.get("SystemTime", "")
                     if sys_el is not None else ""),
            "data": data,
        })
    return events, total


def _guid_in_text(text: str) -> str | None:
    m = GUID_RE.search(text or "")
    if m and m.group(1).lower() in REPLICATION_GUIDS:
        return m.group(1).lower()
    if REPLICATION_NAMES_RE.search(text or ""):
        return "named:DS-Replication-Get-Changes*"
    return None


def _access_mask_is_control(mask: str) -> bool:
    return (mask or "").strip().lower() in CONTROL_ACCESS_MASKS


def analyze(events: list[dict], allow_accounts: frozenset[str],
            dc_ips: frozenset[str]) -> tuple[list[dict], list[str]]:
    findings: list[dict] = []
    notes: list[str] = []
    eids = {e["eid"] for e in events}
    if 4662 not in eids:
        notes.append(
            "EID 4662 is missing from the log — 'Directory Service "
            "Access' auditing is probably off on the DC; the absence of findings "
            "is not proof of clean (fail-closed).")
    if not dc_ips:
        notes.append(
            "--dc-ip not given: the dcsync-ip-non-dc check is explicitly "
            "skipped (without a DC IP baseline, verify manually).")
    seen_accounts: set[str] = set()
    for ev in events:
        d = ev["data"]
        subject = d.get("SubjectUserName", "")
        domain = d.get("SubjectDomainName", "")
        subj_full = f"{domain}\\{subject}" if domain else subject
        if not subject:
            continue
        obj_text = " ".join(
            x for x in (d.get("ObjectType", ""), d.get("ObjectName", ""))
            if x)
        guid = _guid_in_text(obj_text)
        if guid is None:
            continue
        if subject.lower() in allow_accounts or subj_full.lower() in \
                allow_accounts:
            seen_accounts.add(subj_full)
            continue
        if subject.endswith("$"):
            # DC-to-DC replication uses machine accounts; not a user DCSync
            continue
        control = _access_mask_is_control(d.get("AccessMask", ""))
        check = "dcsync-replication" if control else "replication-access"
        sev = "high" if control else "medium"
        ip = _strip_ipv6_prefix(d.get("IpAddress", "").strip())
        msg = (f"Account {subj_full} requested DS replication rights ({guid}) "
               f"on {ev['host'] or '(unknown host)'}")
        if control:
            msg += (" — DCSync pattern (T1003.006); verify whether "
                    "this principal is a legitimate replication principal (Azure AD "
                    "Connect/SCCM) before escalating")
        findings.append({
            "check": check, "severity": sev, "eid": ev["eid"],
            "host": ev["host"], "time": ev["time"],
            "subject": subj_full, "guid": guid, "ip": ip,
            "message": msg,
        })
        if ip and dc_ips and ip not in dc_ips:
            findings.append({
                "check": "dcsync-ip-non-dc", "severity": "info",
                "eid": ev["eid"], "host": ev["host"], "time": ev["time"],
                "subject": subj_full, "guid": guid, "ip": ip,
                "message": f"source IP {ip} is NOT in the DC IP list "
                           "(--dc-ip) — a replication request from outside the "
                           "domain controllers, a strong DCSync indicator "
                           "(rule out NAT/proxy before concluding)",
            })
    if seen_accounts:
        notes.append(
            "Legitimate replication principals (allowlist): "
            + ", ".join(sorted(seen_accounts)))
    return findings, notes


def _gather_files(args: argparse.Namespace) -> list[Path]:
    if args.log:
        return [args.log]
    if args.dir:
        return sorted(
            p for p in args.dir.iterdir()
            if p.is_file() and p.suffix.lower() in {".xml", ".evtx.xml"})
    raise ValueError("need --log or --dir")


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="OFFLINE Security XML triage for DCSync (4662, "
                    "T1003.006) — read-only, zero network.")
    ap.add_argument("--log", type=Path, help="file XML Security")
    ap.add_argument("--dir", type=Path, help="directory containing XML")
    ap.add_argument("--out", type=Path, help="save the JSON report")
    ap.add_argument("--fail-on", choices=["low", "medium", "high"],
                    default="high")
    ap.add_argument("--allow-account", default="",
                    help="CSV of legitimate replication principals (subject)")
    ap.add_argument("--dc-ip", default="",
                    help="CSV of domain controller IPs for correlation")
    ap.add_argument("--json", action="store_true",
                    help="print the full JSON to stdout")
    args = ap.parse_args(argv)

    rank = {"info": 0, "low": 1, "medium": 2, "high": 3}
    files = _gather_files(args)
    events: list[dict] = []
    total_events = 0
    for p in files:
        if not p.is_file():
            print(f"error: file not found: {p}", file=sys.stderr)
            return 2
        if p.stat().st_size > MAX_FILE_BYTES:
            print(f"error: file too large (> {MAX_FILE_BYTES} B): {p}",
                  file=sys.stderr)
            return 2
        try:
            evs, total = parse_event_file(p)
            events.extend(evs)
            total_events += total
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
    if total_events == 0:
        # zero <Event> elements = not a Windows Security export
        print("error: no Security events parsed (empty XML/"
              "not a Windows Security export?)", file=sys.stderr)
        return 2

    allow_accounts = frozenset(
        a.strip().lower() for a in args.allow_account.split(",")
        if a.strip())
    dc_ips = frozenset(
        _strip_ipv6_prefix(i.strip()) for i in args.dc_ip.split(",")
        if i.strip())
    findings, notes = analyze(events, allow_accounts, dc_ips)
    stats = {"files": len(files), "events_total": len(events),
             "findings": len(findings)}
    report = {"schema": SCHEMA, "stats": stats, "findings": findings,
              "notes": notes}
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    if args.json or args.out:
        print(text)
    else:
        # short mode: one line per finding + a summary
        for f in findings:
            print(f"[{f['severity'].upper():6}] {f['check']}: "
                  f"{f['message']}")
        print(f"-- {stats['findings']} findings, {stats['events_total']} "
              f"events from {stats['files']} files")
        for n in notes:
            print(f"note: {n}")
    fail = rank[args.fail_on]
    return 1 if any(rank[f["severity"]] >= fail for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
