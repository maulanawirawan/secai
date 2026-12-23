"""[SAFETY: read-only] win_auth_triage — OFFLINE triage of Windows
Security (XML) logs for signs of LATERAL MOVEMENT / NTLM abuse: pass-the-
hash spray, NTLMv1 downgrade, workstation-IP mismatch (relay), RDP
chains, PsExec services, interactive service accounts, explicit credential
reuse.

Scope split with other secai tools (anti-duplication):
  - Event Kerberos 4768/4769/4771  -> tools/kerberos_log_triage.py (B14)
  - Brute force 4625 / password-spray / success-after-fail
    -> tools/win_logon_triage.py (#0452, B16) — NOT repeated here;
       4625 is still counted in stats only.
  - Sysmon processes (LOLBin/dump/injection) -> tools/lolbin_scan.py +
    tools/sysmon_triage.py.

Input -> mechanism -> output:
  - Input : a Windows Security XML file with many <Event> elements (or
            a --dir directory with several files), plus an optional
            --inventory CSV (hostname,ip) for the relay mismatch check.
  - Mechanism: parse events 4624/4625/4648/4776/7045 -> index per
            user/source -> deterministic checks.
  - Output: findings {check, severity, host/user/src, detail} + stats +
            notes (deterministic sorted JSON). ALL findings = LEADs
            "observed in the log", not compromise claims.

Checks (verdict LEAD; thresholds are echoed in meta):
  pth-spray          (high)  : 4624 LogonType=3 NTLM, one user logging on to
                               >= --min-hosts unique DESTINATION hosts (pass-the-
                               hash sweeping many hosts with the same
                               credentials; machine accounts `*$` are excluded).
  ntlm-v1            (high)  : 4624 NTLM with LmPackageName "NTLM V1" —
                               a downgrade from NTLMv2 = a relay/
                               offensive tool indicator.
  relay-mismatch     (high)  : 4624 LogonType=3 NTLM with a recorded WorkstationName
                               but IpAddress != the inventory IP for
                               that hostname — ONLY when --inventory
                               is given; without an inventory = an explicit
                               note (never guessed).
  rdp-chain          (medium): 4624 LogonType=10, one source IP to
                               >= --rdp-hosts unique hosts (RDP pivot).
  psexec-service     (high)  : 7045 with a ServiceName/ImagePath matching
                               PSEXESVC (T1569.002).
  suspicious-service (medium): 7045 ImagePath from UNC (\\\\...) or a
                               user-writable directory (Temp/Public/
                               AppData/ProgramData).
  svc-interactive    (medium): 4624 LogonType 2/10 for accounts starting with
                               --svc-prefix (default "svc").
  expl-cred-burst    (medium): 4648 >= --expl-count per (user, server
                               target) — explicit credential reuse.

Fail-closed: invalid XML / zero relevant events (4624/4625/4648/4776/
7045) -> exit 2. Machine accounts (`$`) & ANONYMOUS LOGON are excluded from
per-user.

Exit: 0 done (findings still exit 0); 2 input error.

Usage:
  python tools/win_auth_triage.py --log security-events.xml
  python tools/win_auth_triage.py --dir ev/ --inventory dns_inv.csv
  python tools/win_auth_triage.py --log ev.xml --min-hosts 5 --out t.json
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import windows_text  # noqa: E402

SCHEMA = "secai.win-auth-triage/1"
MAX_FILE_BYTES = 64 * 1024 * 1024
RELEVANT_EIDS = frozenset({4624, 4625, 4648, 4776, 7045})
MAX_BAD_SAMPLES = 10

_WRITABLE_DIRS = ("\\temp\\", "\\public\\", "\\appdata\\",
                  "\\programdata\\", "/tmp/")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _bare(user: str) -> str:
    """'CORP\\alice' -> 'alice'; machine accounts unchanged (called with a $ check)."""
    return user.rsplit("\\", 1)[-1].strip().lower()


def _ip(val: str) -> str:
    return (val or "").replace("::ffff:", "").strip()


def _is_machine(user: str) -> bool:
    u = (user or "").strip()
    return not u or u.endswith("$") or u.lower() == "anonymous logon"


def _has_prefix(name: str, prefix: str) -> bool:
    """'svc_backup'/'svc-backup'/'svc.backup' match the prefix 'svc'."""
    p = prefix.rstrip("-_.").lower()
    return (name.startswith(p) and len(name) > len(p)
            and name[len(p)] in "-_.") or name == p


def parse_events(xml_text: str, src: str) -> "tuple[list[dict], int]":
    """Parse XML -> (relevant events sorted by time, total <Event> count)."""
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
        events.append({
            "eid": eid, "time": time_s, "host": computer, "data": data,
            "user": data.get("TargetUserName", ""),
            "ip": _ip(data.get("IpAddress", "")),
            "ws": data.get("WorkstationName", ""),
            "logon_type": data.get("LogonType", ""),
            "auth_pkg": data.get("AuthenticationPackageName", ""),
            "lm_pkg": data.get("LmPackageName", ""),
            "svc": data.get("ServiceName", ""),
            "img": data.get("ImagePath", ""),
            "target_server": data.get("TargetServerName", ""),
        })
    events.sort(key=lambda e: e["time"])
    return events, total


def _load_inventory(path: Path) -> dict[str, str]:
    """CSV (hostname,ip) -> {hostname-lower: ip}. Fail-closed in the caller."""
    with io.StringIO(windows_text(path)) as fh:
        reader = csv.DictReader(fh)
        cols = [c.lower() for c in (reader.fieldnames or [])]
        hn = next((c for c in ("hostname", "host", "name", "computer")
                   if c in cols), None)
        ipc = next((c for c in ("ip", "ipaddress", "ip_address", "address")
                    if c in cols), None)
        if hn is None or ipc is None:
            raise ValueError("the inventory needs hostname+ip columns")
        inv: dict[str, str] = {}
        for rec in reader:
            host = (rec.get(reader.fieldnames[cols.index(hn)]) or "").strip().lower()
            ip = (rec.get(reader.fieldnames[cols.index(ipc)]) or "").strip()
            if host and ip:
                inv[host] = _ip(ip)
        return inv


def triage(events: "list[dict]", *, min_hosts: int, rdp_hosts: int,
           svc_prefix: str, expl_count: int,
           inventory: "dict[str, str] | None") -> dict:
    notes: list[str] = []
    stats = {f"eid_{e}": 0 for e in sorted(RELEVANT_EIDS)}
    findings: list[dict] = []

    # indexes
    pth: dict[str, set[str]] = defaultdict(set)      # user -> destination hosts
    rdp: dict[str, set[str]] = defaultdict(set)      # source ip -> hosts
    expl_pairs: Counter[tuple[str, str]] = Counter()
    svc_inter: list[dict] = []
    mismatches: list[dict] = []

    for ev in events:
        stats[f"eid_{ev['eid']}"] += 1
        eid = ev["eid"]
        user_bare = _bare(ev["user"])
        if eid == 4624:
            if not _is_machine(ev["user"]):
                if ev["logon_type"] == "3" and \
                        ev["auth_pkg"].lower() == "ntlm" and ev["ip"]:
                    pth[user_bare].add(ev["host"])
                    if "NTLM V1" in ev["lm_pkg"].upper():
                        findings.append({
                            "check": "ntlm-v1", "severity": "high",
                            "host": ev["host"], "user": user_bare,
                            "src": ev["ip"],
                            "detail": "network logon using NTLMv1 "
                                      "(LmPackageName "
                                      f"'{ev['lm_pkg']}') — downgrade "
                                      "from NTLMv2, a relay/"
                                      "offensive tool indicator",
                        })
                    if ev["ws"] and inventory is not None:
                        expected = inventory.get(ev["ws"].lower())
                        if expected and expected != ev["ip"]:
                            mismatches.append({
                                "check": "relay-mismatch",
                                "severity": "high",
                                "host": ev["host"],
                                "user": user_bare, "src": ev["ip"],
                                "detail": f"4624 LogonType 3 NTLM for "
                                          f"workstation '{ev['ws']}' "
                                          f"should come from {expected} "
                                          f"(inventory), but came from "
                                          f"{ev['ip']} — relay pattern "
                                          "T1557.001",
                                "expected_ip": expected,
                            })
                if ev["logon_type"] == "10" and ev["ip"]:
                    rdp[ev["ip"]].add(ev["host"])
                if ev["logon_type"] in ("2", "10") and \
                        _has_prefix(user_bare, svc_prefix):
                    svc_inter.append({
                        "check": "svc-interactive", "severity": "medium",
                        "host": ev["host"], "user": user_bare,
                        "src": ev["ip"] or "-",
                        "detail": f"service account '{ev['user']}' logged on "
                                  f"interactively (LogonType "
                                  f"{ev['logon_type']}) — service accounts "
                                  "should be network-only",
                    })
        elif eid == 4625:
            pass  # brute force/spray is handled by win_logon_triage (#0452, B16)
        elif eid == 4648:
            if not _is_machine(ev["user"]):
                expl_pairs[(user_bare,
                            ev["target_server"] or ev["host"])] += 1
        elif eid == 7045:
            blob = f"{ev['svc']} {ev['img']}".lower()
            if "psexesvc" in blob:
                findings.append({
                    "check": "psexec-service", "severity": "high",
                    "host": ev["host"], "user": _bare(
                        ev["data"].get("AccountName", "")),
                    "src": "",
                    "detail": f"service '{ev['svc']}' (PsExec pattern, "
                              f"T1569.002) — ImagePath: {ev['img'][:120]}",
                })
            elif ev["img"].lower().startswith("\\\\") or any(
                    d in ev["img"].lower() for d in _WRITABLE_DIRS):
                findings.append({
                    "check": "suspicious-service", "severity": "medium",
                    "host": ev["host"], "user": _bare(
                        ev["data"].get("AccountName", "")),
                    "src": "",
                    "detail": f"new service '{ev['svc']}' from a suspicious "
                              f"path: {ev['img'][:120]}",
                })

    for u in sorted(pth):
        if len(pth[u]) >= min_hosts:
            findings.append({
                "check": "pth-spray", "severity": "high",
                "host": "", "user": u, "src": "",
                "detail": f"{len(pth[u])} unique destination hosts for network "
                          f"NTLM logons (>= {min_hosts}) — "
                          "pass-the-hash T1550.002 / lateral spray",
                "unique_hosts": len(pth[u]),
            })
    for src in sorted(rdp):
        if len(rdp[src]) >= rdp_hosts:
            findings.append({
                "check": "rdp-chain", "severity": "medium",
                "host": "", "user": "", "src": src,
                "detail": f"{len(rdp[src])} hosts RDP'd into from this source "
                          f"IP (>= {rdp_hosts}) — chained RDP pivot",
                "unique_hosts": len(rdp[src]),
            })
    for (u, srv), cnt in sorted(expl_pairs.items()):
        if cnt >= expl_count:
            findings.append({
                "check": "expl-cred-burst", "severity": "medium",
                "host": "", "user": u, "src": srv,
                "detail": f"{cnt} 4648 events (explicit credentials) to the "
                          f"same server (>= {expl_count})",
            })
    findings.extend(mismatches)
    findings.extend(svc_inter)

    order = {"high": 0, "medium": 1, "info": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["check"],
                                 f["host"], f["user"], f["src"]))

    if stats["eid_4624"] == 0:
        notes.append("no Event 4624 in the log — the pth/rdp/svc checks "
                     "cannot be concluded from this telemetry")
    if inventory is None:
        notes.append("no --inventory (hostname,ip): relay-mismatch "
                     "detection SKIPPED — needs an IP->"
                     "hostname mapping (DHCP/DNS/CMDB), not guessed")
    if stats["eid_4625"]:
        notes.append(f"{stats['eid_4625']} 4625 events in the log — "
                     "brute force/spray is handled by win_logon_triage "
                     "(#0452), not repeated here")
    return {
        "schema": SCHEMA, "stats": stats, "notes": notes,
        "inventory_size": len(inventory or {}),
        "findings": findings,
        "verdict": ("INDICATORS_FOUND" if findings
                    else "CLEAN_NO_LATERAL_LEAD"),
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline Windows Security XML log triage for lateral "
                    "movement / NTLM abuse (LEAD).")
    ap.add_argument("--log", help="file XML Windows Security")
    ap.add_argument("--dir", help="directory containing XML files (alt to --log)")
    ap.add_argument("--inventory", help="hostname,ip CSV for "
                                        "relay-mismatch")
    ap.add_argument("--min-hosts", type=int, default=5,
                    help="min unique destination hosts for pth-spray (default 5)")
    ap.add_argument("--rdp-hosts", type=int, default=3,
                    help="min unique hosts for rdp-chain (default 3)")
    ap.add_argument("--svc-prefix", default="svc",
                    help="service account prefix (default svc; matches "
                         "svc-*/svc_*/svc.*)")
    ap.add_argument("--expl-count", type=int, default=20,
                    help="min 4648 per (user,server) (default 20)")
    ap.add_argument("--out", help="write JSON to a file (in addition to stdout)")
    args = ap.parse_args(argv)

    files: list[Path] = []
    if args.dir:
        d = Path(args.dir)
        if not d.is_dir():
            print(f"[win-auth-triage] input error: not a directory: {d}",
                  file=sys.stderr)
            return 2
        files = sorted(d.glob("*.xml")) + sorted(d.glob("*.evtx.xml"))
        if not files:
            print("[win-auth-triage] input error: zero XML files in "
                  f"directory: {d}", file=sys.stderr)
            return 2
    elif args.log:
        files = [Path(args.log)]
    else:
        print("[win-auth-triage] input error: --log or --dir is required",
              file=sys.stderr)
        return 2

    inventory = None
    if args.inventory:
        try:
            inventory = _load_inventory(Path(args.inventory))
        except ValueError as exc:
            print(f"[win-auth-triage] input error: inventory {exc}",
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
            raise ValueError(
                f"zero relevant events ({', '.join(map(str, sorted(RELEVANT_EIDS)))}) "
                "parsed — make sure this is a Windows Security XML export")
    except (OSError, ValueError) as exc:
        print(f"[win-auth-triage] input error: {exc}", file=sys.stderr)
        return 2

    result = triage(
        events, min_hosts=args.min_hosts, rdp_hosts=args.rdp_hosts,
        svc_prefix=args.svc_prefix, expl_count=args.expl_count,
        inventory=inventory)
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
