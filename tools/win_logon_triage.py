r"""[SAFETY: read-only] win_logon_triage — OFFLINE triage of Windows
Security (XML) logs for logon brute force patterns (RDP/NLA/network): Event
4625 (failure) + Event 4624 (success), T1110.001/T1110.003. NO network.

Input -> mechanism -> output:
  - Input : a Windows Security XML export file containing Events 4625/4624,
            or --dir containing several files.
  - Mechanism: collect failures (4625) & successes (4624) with in-scope
            LogonTypes (default RDP/NLA/network: 10/3/7) -> deterministic
            sliding window per source IP.
  - Output: findings {check, severity, ip, ...} + stats + notes.

Checks (verdict = LEAD "observed in the log"; a compromise suspicion needs
additional evidence):
  brute-force       (high)   : >= --threshold failures from one IP
                               within a --window seconds window (sliding).
  username-spray    (high)   : >= --spray-accounts DIFFERENT accounts from
                               one IP within the window (password spray).
  success-after-fail(high)   : a successful 4624 from the same IP AFTER
                               >= --threshold failures (compromise
                               candidate — the account is recorded too).
  account-not-found (low)    : substatus 0xC0000064 dominates for an IP
                               that failed (account name enumeration).
  failed-logon      (info)   : failures below the threshold are recorded
                               as an inventory of IPs per failure
                               count (no high severity).

Telemetry notes (fail-closed): when the log contains no 4625 at all,
brute force detection cannot be assessed — recorded, not concluded as
"clean". A log without 4624 = success-after-fail detection cannot be
assessed.

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error
(missing file, invalid XML, zero 4625/4624 events parsed).

Usage:
  python tools/win_logon_triage.py --log security.xml
  python tools/win_logon_triage.py --dir exports/ --threshold 20
  python tools/win_logon_triage.py --log security.xml --logon-types 10
Exit: see above.
"""
from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import windows_text  # noqa: E402

SCHEMA = "secai.win-logon-triage/1"
MAX_FILE_BYTES = 256 * 1024 * 1024

EID_FAILED = 4625
EID_SUCCESS = 4624
DEFAULT_LOGON_TYPES = frozenset({10, 3, 7})
SUBSTATUS_USER_NOT_FOUND = "0xc0000064"

_EVENTDATA_PICK = (
    "TargetUserName", "IpAddress", "IpPort", "LogonType", "SubStatus",
    "Status", "WorkstationName", "ProcessName", "AuthenticationPackageName",
)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_time(val: str) -> datetime | None:
    try:
        return datetime.fromisoformat(val.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def _norm_ip(val: str) -> str:
    return (val or "").replace("::ffff:", "").strip()


def _norm_sub(val: str) -> str:
    """SubStatus to a normal lowercase 0x form; decimal values are not
    converted (left as-is, never treated as equivalent)."""
    v = (val or "").strip().lower()
    if v.startswith("0x"):
        return v
    return v


def parse_events(xml_text: str, src: str) -> list[dict]:
    """Parse XML -> list of 4624/4625 events sorted by time (stable)."""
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
            elif loc == "Data" and child.get("Name"):
                name = child.get("Name")
                if name in _EVENTDATA_PICK:
                    data[name] = (child.text or "").strip()
        if eid not in (EID_FAILED, EID_SUCCESS):
            continue
        try:
            logon_type = int(data.get("LogonType", "0") or 0)
        except ValueError:
            logon_type = 0
        events.append({
            "eid": eid, "data": data, "time": sys_time,
            "user": data.get("TargetUserName", ""),
            "ip": _norm_ip(data.get("IpAddress", "")),
            "logon_type": logon_type,
            "substatus": _norm_sub(data.get("SubStatus", "")),
        })
    if not events:
        raise ValueError(f"{src}: zero logon events (4624/4625) "
                         "parsed")
    events.sort(key=lambda e: (e["time"] is None,
                               e["time"] or datetime.min.replace(
                                   tzinfo=timezone.utc)))
    return events


def _max_failures_in_window(times: list[datetime],
                            window: timedelta) -> int:
    """Deterministic sliding window: max failures by one IP within
    window W. O(n) two-pointer; times must be sorted."""
    best = 0
    left = 0
    for right in range(len(times)):
        while times[right] - times[left] > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def triage(events: list[dict], logon_types: frozenset[int],
           threshold: int, spray_accounts: int, window_s: float,
           ) -> tuple[list[dict], dict, list[str]]:
    findings: list[dict] = []
    in_scope = [e for e in events if e["logon_type"] in logon_types]

    fails: dict[str, list[dict]] = {}
    for ev in in_scope:
        if ev["eid"] == EID_FAILED and ev["ip"]:
            fails.setdefault(ev["ip"], []).append(ev)

    wins = timedelta(seconds=window_s)

    # aggregate per IP
    ip_stats: dict[str, dict] = {}
    for ip, evs in fails.items():
        times = [e["time"] for e in evs if e["time"]]
        burst = _max_failures_in_window(times, wins) if times else 0
        users = {e["user"] for e in evs}
        not_found = sum(1 for e in evs
                        if e["substatus"] == SUBSTATUS_USER_NOT_FOUND)
        ip_stats[ip] = {
            "failures": len(evs),
            "burst": burst,
            "accounts": sorted(users),
            "account_not_found": not_found,
        }

    for ip, s in sorted(ip_stats.items()):
        base = {"ip": ip, "failures": s["failures"],
                "burst": s["burst"], "accounts": s["accounts"]}
        if s["burst"] >= threshold:
            findings.append({
                "check": "brute-force", "severity": "high", "ip": ip,
                "message": f"{s['burst']} logon failures within "
                           f"{int(window_s)}s (>= threshold {threshold})",
                **base,
            })
        if len(s["accounts"]) >= spray_accounts:
            findings.append({
                "check": "username-spray", "severity": "high", "ip": ip,
                "message": f"{len(s['accounts'])} different accounts from "
                           f"one IP (>= threshold {spray_accounts})",
                **base,
            })
        if s["failures"] >= threshold and \
                s["account_not_found"] * 2 >= s["failures"]:
            findings.append({
                "check": "account-not-found", "severity": "low", "ip": ip,
                "message": "most failures are 0xC0000064 (account does not "
                           "exist) — account name enumeration",
                **base,
            })
        elif 0 < s["failures"] < threshold:
            findings.append({
                "check": "failed-logon", "severity": "info", "ip": ip,
                "message": f"{s['failures']} failures (below "
                           f"the {threshold} threshold)",
                **base,
            })

    # success after failures from the same IP
    has_success = any(e["eid"] == EID_SUCCESS for e in in_scope)
    succ_after: set[str] = set()
    if has_success:
        for ip, evs in fails.items():
            if len(evs) < threshold:
                continue
            first_fail = next((e["time"] for e in evs if e["time"]), None)
            if first_fail is None:
                continue
            for ev in in_scope:
                if ev["eid"] == EID_SUCCESS and ev["ip"] == ip \
                        and ev["time"] and ev["time"] >= first_fail:
                    succ_after.add(ip)
                    findings.append({
                        "check": "success-after-fail", "severity": "high",
                        "ip": ip,
                        "message": "SUCCESSFUL logon from an IP with >= "
                                   f"{threshold} prior failures — "
                                   "account compromise candidate "
                                   f"({ev['user']})",
                        "account": ev["user"],
                        "failures": len(evs), "burst": ip_stats[ip]["burst"],
                        "accounts": ip_stats[ip]["accounts"],
                    })

    stats = {
        "events_total": len(events),
        "events_in_scope": len(in_scope),
        "failed_4625": sum(1 for e in in_scope
                           if e["eid"] == EID_FAILED),
        "success_4624": sum(1 for e in in_scope
                            if e["eid"] == EID_SUCCESS),
        "source_ips": len(ip_stats),
    }
    notes: list[str] = []
    if stats["failed_4625"] == 0:
        notes.append("no Event 4625 in the log — brute "
                     "force detection cannot be assessed from this telemetry")
    if stats["failed_4625"] > 0 and not has_success:
        notes.append("no Event 4624 in the log — "
                     "success-after-fail detection cannot be assessed")
    findings.sort(key=lambda f: (f["check"], f["ip"]))
    return findings, stats, notes


def _iter_files(args: argparse.Namespace) -> list[Path]:
    if args.log:
        return [Path(args.log)]
    if args.dir:
        files = sorted(p for p in Path(args.dir).iterdir()
                       if p.suffix.lower() == ".xml" and p.is_file())
        if not files:
            raise FileNotFoundError(f"no .xml files in {args.dir}")
        return files
    raise FileNotFoundError("--log or --dir is required")


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="OFFLINE Windows Security XML log triage for RDP/NLA "
                    "logon brute force (4625/4624) — zero network")
    ap.add_argument("--log", help="Windows Security XML export file")
    ap.add_argument("--dir", help="directory containing .xml files")
    ap.add_argument("--logon-types", default="10,3,7",
                    help="in-scope LogonTypes, comma-separated "
                         "(default 10=RemoteInteractive,3=Network,7="
                         "Unlock)")
    ap.add_argument("--threshold", type=int, default=10,
                    help="failure threshold per IP within the window "
                         "(default 10)")
    ap.add_argument("--spray-accounts", type=int, default=5,
                    help="different-accounts threshold per IP for spray "
                         "(default 5)")
    ap.add_argument("--window", type=float, default=600.0,
                    help="sliding window in seconds (default 600)")
    ap.add_argument("--fail-on", choices=["medium", "high"],
                    default="high")
    ap.add_argument("--out", help="write the JSON result to this file")
    args = ap.parse_args(argv)

    try:
        logon_types = frozenset(
            int(x) for x in args.logon_types.split(",") if x.strip())
        assert logon_types
    except (ValueError, AssertionError):
        print("ERROR: invalid --logon-types", file=sys.stderr)
        return 2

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

    findings, stats, notes = triage(events, logon_types,
                                    args.threshold, args.spray_accounts,
                                    args.window)
    order = {"high": 0, "medium": 1, "info": 2, "low": 3}
    result = {
        "schema": SCHEMA,
        "findings": findings,
        "stats": stats,
        "notes": notes,
        "meta": {"logon_types": sorted(logon_types),
                 "threshold": args.threshold,
                 "spray_accounts": args.spray_accounts,
                 "window_s": args.window,
                 "fail_on": args.fail_on},
    }
    out = json.dumps(result, ensure_ascii=False, sort_keys=True,
                     indent=2)
    if args.out:
        Path(args.out).write_text(out + "\n", encoding="utf-8")
    else:
        print(out)
    gate = order[args.fail_on]
    hit = any(order[f["severity"]] <= gate for f in findings)
    return 1 if hit else 0


if __name__ == "__main__":
    sys.exit(main())
