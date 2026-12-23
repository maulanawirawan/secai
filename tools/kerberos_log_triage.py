"""[SAFETY: read-only] kerberos_log_triage — OFFLINE triage of Windows security
logs (XML) for signs of Golden Tickets / Kerberos anomalies.

Input: a Windows Security XML export (Event Viewer "Export XML"
or `wevtutil /x`), one file containing many <Event> elements. Parser
stdlib xml.etree; the MS namespace is stripped. NO network.

Findings (all = LEADs "observed in the log", not compromise claims):
  rc4-downgrade     RC4 etype (0x17/0x18) on 4768/4769 — severity
                    high with --enforce-aes, medium otherwise
  legacy-encryption DES etype (0x1/0x3) — low lead
  tgs-without-tgt   4769 without a preceding 4768 for the same (user, ip)
                    in the file; an explicit NOTE when the file contains
                    no 4768 at all (incomplete telemetry)
  lifetime-anomaly  ticket duration (TicketStartTime->TicketEndTime when
                    present) > --max-lifetime-h (default 10)

Fail-closed: zero parsed events / invalid XML -> exit 2. Output
is deterministic, sorted JSON.

Usage:
  python tools/kerberos_log_triage.py --log security-events.xml
  python tools/kerberos_log_triage.py --log ev.xml --enforce-aes --out triage.json
Exit: 0 done (findings still exit 0); 2 input error.
"""
from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import windows_text  # noqa: E402

SCHEMA = "secai.kerberos-log-triage/1"
MAX_FILE_BYTES = 64 * 1024 * 1024

ETYPE_MAP = {
    "0x1": "DES-CBC-CRC", "0x3": "DES-CBC-MD5",
    "0x11": "AES128-CTS-HMAC", "0x12": "AES256-CTS-HMAC",
    "0x17": "RC4-HMAC", "0x18": "RC4-HMAC-EXP",
}
RC4_ETYPOS = frozenset({"0x17", "0x18"})
DES_ETYPOS = frozenset({"0x1", "0x3"})

_EVENT_IDS = {4768: "tgt", 4769: "tgs", 4771: "preauth-failed"}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_time(val: str) -> datetime | None:
    try:
        return datetime.fromisoformat(val.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def parse_events(xml_text: str, src: str) -> list[dict]:
    """Parse XML -> list of Kerberos events sorted by time (stable)."""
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
        data: dict[str, str] = {}
        sys_time: datetime | None = None
        eid = 0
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
                data[child.get("Name")] = (child.text or "").strip()
        if eid not in _EVENT_IDS:
            continue
        events.append({
            "eid": eid, "data": data, "time": sys_time,
            "user": data.get("TargetUserName", ""),
            "ip": data.get("IpAddress", "").replace("::ffff:", ""),
            "etype": data.get("TicketEncryptionType", "").lower(),
        })
    if not events:
        raise ValueError(f"{src}: zero Kerberos events (4768/4769/4771) "
                         "parsed")
    events.sort(key=lambda e: (e["time"] is None,
                               e["time"] or datetime.min.replace(
                                   tzinfo=timezone.utc)))
    return events


def triage(events: list[dict], enforce_aes: bool,
           max_lifetime_h: float) -> dict:
    findings: list[dict] = []
    rc4_by_user: dict[str, int] = {}
    has_tgt = False

    # index (user, ip) -> TGT order
    tgt_seen: set[tuple[str, str]] = set()
    for ev in events:
        if ev["eid"] == 4768:
            tgt_seen.add((ev["user"], ev["ip"]))

    for idx, ev in enumerate(events):
        etype = ev["etype"]
        label = ETYPE_MAP.get(etype, etype or "unknown")
        if etype in RC4_ETYPOS and ev["eid"] in (4768, 4769):
            rc4_by_user[ev["user"]] = rc4_by_user.get(ev["user"], 0) + 1
            findings.append({
                "type": "rc4-downgrade",
                "severity": "high" if enforce_aes else "medium",
                "event": ev["eid"], "user": ev["user"],
                "ip": ev["ip"], "etype": etype, "etype_name": label,
                "detail": "RC4 etype on a ticket request"
                          + (" although policy enforces AES"
                             if enforce_aes else ""),
            })
        elif etype in DES_ETYPOS:
            findings.append({
                "type": "legacy-encryption", "severity": "low",
                "event": ev["eid"], "user": ev["user"], "ip": ev["ip"],
                "etype": etype, "etype_name": label,
                "detail": "legacy DES etype on a ticket request",
            })

        # lifetime (when ticket time fields are available)
        try:
            st = _parse_time(ev["data"].get("TicketStartTime", ""))
            et = _parse_time(ev["data"].get("TicketEndTime", ""))
        except Exception:
            st = et = None
        if st and et:
            hours = (et - st).total_seconds() / 3600.0
            if hours > max_lifetime_h:
                findings.append({
                    "type": "lifetime-anomaly",
                    "severity": "high",
                    "event": ev["eid"], "user": ev["user"],
                    "ip": ev["ip"], "etime": round(hours, 2),
                    "detail": f"ticket duration {hours:.1f} hours > "
                              f"policy {max_lifetime_h} hours",
                })

        # TGS without a preceding TGT for (user, ip)
        if ev["eid"] == 4769 and (ev["user"], ev["ip"]) not in tgt_seen:
            findings.append({
                "type": "tgs-without-tgt", "severity": "high",
                "event": 4769, "user": ev["user"], "ip": ev["ip"],
                "detail": "TGS without a preceding TGT (4768) from "
                          "the same user+IP combination — golden ticket "
                          "indicator (needs complete DC logs to "
                          "confirm)",
            })

    findings.sort(key=lambda f: (f["type"], f["user"], f["ip"],
                                 f.get("event", 0)))
    stats = {
        "events_total": len(events),
        "tgt_4768": sum(1 for e in events if e["eid"] == 4768),
        "tgs_4769": sum(1 for e in events if e["eid"] == 4769),
        "preauth_failed_4771": sum(1 for e in events
                                   if e["eid"] == 4771),
    }
    notes: list[str] = []
    if stats["tgt_4768"] == 0:
        notes.append("no Event 4768 in the log — "
                     "tgs-without-tgt detection cannot be concluded from "
                     "this telemetry (check whether the DC log is complete)")
    if not any("TicketStartTime" in e["data"] for e in events):
        notes.append("TicketStartTime/TicketEndTime fields are not "
                     "available — lifetime-anomaly detection skipped")
    return {
        "schema": SCHEMA, "stats": stats,
        "rc4_by_user": dict(sorted(rc4_by_user.items())),
        "notes": notes,
        "findings": findings,
    }


# ------------------------------------------------------------- cli
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline triage of Windows XML logs for signs of "
                    "Golden Tickets / Kerberos anomalies (LEAD).")
    ap.add_argument("--log", required=True, help="file XML Windows "
                    "Security events (4768/4769/4771)")
    ap.add_argument("--enforce-aes", action="store_true",
                    help="AES-only domain policy (RC4 = high)")
    ap.add_argument("--max-lifetime-h", type=float, default=10.0,
                    help="maximum ticket lifetime policy (hours)")
    ap.add_argument("--out", help="write JSON to a file (in addition to stdout)")
    args = ap.parse_args(argv)

    p = Path(args.log)
    try:
        if not p.is_file():
            raise ValueError(f"file not found: {p}")
        if p.stat().st_size > MAX_FILE_BYTES:
            raise ValueError(f"file exceeds {MAX_FILE_BYTES} bytes")
        text = windows_text(p)
        events = parse_events(text, p.name)
    except ValueError as exc:
        print(f"[kerberos-log-triage] input error: {exc}",
              file=sys.stderr)
        return 2

    result = triage(events, args.enforce_aes, args.max_lifetime_h)
    rendered = json.dumps(result, ensure_ascii=False, indent=2,
                          sort_keys=True)
    print(rendered)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
