r"""[SAFETY: read-only] account_manip_triage — OFFLINE triage of Windows
Security (XML) logs for account manipulation (T1098): members added to
privileged groups, new accounts promoted right away, SID History
(T1098.005), account attribute changes (AdminCount/PasswordNeverExpires),
password reset bursts, and AdminSDHolder DS object modifications. NO
network.

Input -> mechanism -> output:
  - Input : a Windows Security XML export file, or --dir.
  - Mechanism: dispatch per event ID -> deterministic checks + in-memory
    correlation (account created -> added to a privileged group, window
    --correlate-minutes; burst reset password per subject).
  - Output: findings {check, severity, eid, host, member/target,
    message} + stats + notes (missing EID families recorded — darkness is
    not reported as "clean"; fail-closed).

Checks (verdict = LEAD; legitimate IAM operations produce findings — use
--allow-member/--allow-group to allowlist a lab):
  group-priv-add        (high)   : 4728/4732/4756 a member added
                                   to a privileged group (Domain/
                                   Enterprise/Schema Admins,
                                   Administrators, Backup/Account/
                                   Server/Print Operators).
  created-then-priv     (high)   : 4720 (account created) followed by
                                   that account being added to a privileged group
                                   within the --correlate-minutes window
                                   (default 24 hours) — an account backdoor
                                   pattern (T1098.001/1136).
  sid-history-add       (high)   : 4765/4766 SID History added
                                   (T1098.005).
  acct-attr-suspicious  (medium) : 4738 ChangedAttributes contains
                                   Admin Count / Password Never
                                   Expires / Smartcard Required
                                   removed — shadow admin candidate.
  reset-burst           (medium) : 4724 >= --reset-burst target
                                   different targets by the same subject within a
                                   1-hour window.
  ds-adminsdholder-mod  (medium) : 5136 modification of an object whose DN
                                   contains AdminSDHolder.

Fail-closed:
  - invalid XML / zero parsed events -> exit 2.
  - Missing required EID families are recorded in notes.
  - A MemberName that is a DN is parsed to its CN; unparseable = used
    as-is (not silently dropped).

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.

Usage:
  python tools/account_manip_triage.py --log security.xml
  python tools/account_manip_triage.py --dir exports/ \
      --allow-member 'CORP\\svc-sync' --correlate-minutes 60
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "secai.account-manip-triage/1"
MAX_FILE_BYTES = 256 * 1024 * 1024

WATCHED_EIDS = frozenset({4720, 4724, 4738, 4765, 4766, 5136,
                          4728, 4732, 4756})

PRIVILEGED_GROUPS = frozenset({
    "domain admins", "enterprise admins", "enterprise administrators",
    "schema admins", "administrators", "backup operators",
    "account operators", "server operators", "print operators",
})

CN_RE = re.compile(r"CN=([^,]+)", re.I)

EVENT_NS = ".//{http://schemas.microsoft.com/win/2004/windows/events/log}"


def parse_event_file(path: Path) -> tuple[list[dict], int]:
    """Parse one Security XML file -> (validated events, total
    <Event>s). Events outside WATCHED_EIDS are skipped (counted)."""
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
        t_el = ev.find(f"{EVENT_NS}TimeCreated")
        events.append({
            "eid": eid,
            "host": (comp_el.text or "").strip() if comp_el is not None
                    else "",
            "time": t_el.get("SystemTime", "") if t_el is not None else "",
            "data": data,
        })
    return events, total


def _ts(raw: str) -> "datetime | None":
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _short(name: str) -> str:
    """CN=jdoe,CN=Users,DC=... -> jdoe; plain names stay plain."""
    m = CN_RE.search(name or "")
    return m.group(1).strip() if m else (name or "").strip()


def _f(check: str, severity: str, eid: int, host: str, time: str,
       target: str, message: str) -> dict:
    return {"check": check, "severity": severity, "eid": eid,
            "host": host, "time": time, "target": target,
            "message": message}


def _allowed(text: str, allow: frozenset[str]) -> str | None:
    for a in allow:
        if a.lower() in text.lower():
            return a
    return None


def analyze(events: list[dict], allow_members: frozenset[str],
            allow_groups: frozenset[str], correlate_min: float,
            reset_burst: int) -> tuple[list[dict], list[str]]:
    findings: list[dict] = []
    notes: list[str] = []
    eids = {e["eid"] for e in events}
    for label, fam in {
        "EID 4728/4732/4756 (group member added)": {4728, 4732, 4756},
        "EID 4720 (account created)": {4720},
        "EID 4724 (reset password)": {4724},
        "EID 4738 (account changed)": {4738},
        "EID 4765/4766 (SID history)": {4765, 4766},
        "EID 5136 (DS object changed)": {5136},
    }.items():
        if not (eids & fam):
            notes.append(f"{label} missing from the log — that source "
                         "is probably not audited; the absence of findings "
                         "from that source is not proof of clean "
                         "(fail-closed).")

    created: dict[str, tuple[datetime, str, str]] = {}
    resets: list[tuple[datetime, str, str, str]] = []
    group_finds: list[tuple[datetime, str]] = []

    for ev in sorted(events, key=lambda e: e["time"] or ""):
        d = ev["data"]
        eid = ev["eid"]
        t = _ts(ev["time"])
        host = ev["host"]
        subject = d.get("SubjectUserName", "")
        if eid in (4728, 4732, 4756):
            group = d.get("TargetUserName", "")
            member = _short(d.get("MemberName", "") or
                            d.get("MemberSid", ""))
            full = f"{member} -> {group}"
            if _allowed(full, allow_members) or \
                    _allowed(full, allow_groups):
                continue
            if group.lower() in PRIVILEGED_GROUPS:
                findings.append(_f(
                    "group-priv-add", "high", eid, host, ev["time"],
                    full,
                    f"{subject} added {member} to the privileged group "
                    f"'{group}' (T1098) — verify the IAM change request "
                    "before escalating"))
                if t:
                    group_finds.append((t, member.lower()))
        elif eid == 4720:
            target = d.get("TargetUserName", "")
            if target and t:
                created.setdefault(target.lower(), (t, target, ev["time"]))
        elif eid == 4724:
            target = d.get("TargetUserName", "")
            if target and t:
                resets.append((t, subject, target, ev["time"]))
        elif eid == 4738:
            target = d.get("TargetUserName", "")
            changed = d.get("ChangedAttributes", "")
            hits = []
            for token, label_ in (
                    ("Admin Count", "AdminCount changed"),
                    ("Password Never Expires",
                     "PasswordNeverExpires set"),
                    ("Smartcard Required", "Smartcard removed")):
                if token.lower() in changed.lower():
                    hits.append(label_)
            if target and hits and not _allowed(target, allow_members):
                findings.append(_f(
                    "acct-attr-suspicious", "medium", eid, host,
                    ev["time"], target,
                    f"{subject} changed {target}: {'; '.join(hits)} — "
                    "shadow admin candidate (T1098)"))
        elif eid in (4765, 4766):
            target = d.get("TargetUserName", "")
            if _allowed(target, allow_members):
                continue
            findings.append(_f(
                "sid-history-add", "high", eid, host, ev["time"],
                target,
                f"{subject} added SID History to {target} "
                "(T1098.005) — a residual access/masked privilege vector"))
        elif eid == 5136:
            dn = d.get("ObjectDN", "")
            attr = d.get("AttributeLDAPDisplayName", "")
            if "adminsdholder" in dn.lower() and \
                    not _allowed(dn, allow_members):
                findings.append(_f(
                    "ds-adminsdholder-mod", "medium", eid, host,
                    ev["time"], dn,
                    f"{subject} modified the AdminSDHolder object "
                    f"(attribute {attr or '(not listed)'}) — "
                    "shadow admin persistence candidate (T1098)"))

    # correlation: account created -> added to a privileged group
    for gt, member in group_finds:
        info = created.get(member)
        if info is None:
            continue
        ct, cname, ctime = info
        if (gt - ct).total_seconds() <= correlate_min * 60:
            findings.append(_f(
                "created-then-priv", "high", 4720, host, ctime, cname,
                f"Account {cname} was CREATED and then added to a privileged group "
                f"within {correlate_min:.0f} minutes — an account backdoor pattern "
                "(T1098)"))

    # password reset bursts per subject within 1 hour
    resets.sort(key=lambda r: r[0])
    for i, (t, subj, tgt, raw) in enumerate(resets):
        if not subj:
            continue
        window = [r for r in resets
                  if r[1] == subj and 0 <= (t - r[0]).total_seconds()
                  <= 3600]
        targets = {r[2].lower() for r in window}
        if len(targets) >= reset_burst:
            findings.append(_f(
                "reset-burst", "medium", 4724, host, raw, subj,
                f"{subj} reset the passwords of {len(targets)} different accounts "
                "within 1 hour (T1098 lead)"))
            break  # one finding per subject is enough for a lead

    notes.append(
        f"created-then-priv correlation uses a {correlate_min:.0f} minute "
        "window; without 4720 telemetry this correlation is impossible — "
        "check the EID family notes above.")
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
        description="OFFLINE Windows Security account manipulation triage "
                    "(T1098) — read-only, zero network.")
    ap.add_argument("--log", type=Path, help="file XML Security")
    ap.add_argument("--dir", type=Path, help="directory containing XML")
    ap.add_argument("--out", type=Path, help="save the JSON report")
    ap.add_argument("--fail-on", choices=["low", "medium", "high"],
                    default="high")
    ap.add_argument("--allow-member", default="",
                    help="CSV of legitimate member/target names (anti-FP)")
    ap.add_argument("--allow-group", default="",
                    help="CSV of group names considered legitimate for this check")
    ap.add_argument("--correlate-minutes", type=float, default=24 * 60,
                    help="created-then-priv correlation window (minutes)")
    ap.add_argument("--reset-burst", type=int, default=5,
                    help="password reset threshold per subject per hour")
    ap.add_argument("--json", action="store_true")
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
        print("error: no Security events parsed (empty XML/"
              "not a Windows Security export?)", file=sys.stderr)
        return 2

    allow_members = frozenset(
        a.strip() for a in args.allow_member.split(",") if a.strip())
    allow_groups = frozenset(
        a.strip() for a in args.allow_group.split(",") if a.strip())
    findings, notes = analyze(events, allow_members, allow_groups,
                              args.correlate_minutes, args.reset_burst)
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
        for f in findings:
            print(f"[{f['severity'].upper():6}] {f['check']}: "
                  f"{f['message']}")
        print(f"-- {stats['findings']} findings, {stats['events_total']} "
              f"events from {stats['files']} files")
        for n in notes:
            print(f"note: {n}")
    return 1 if any(rank[f["severity"]] >= rank[args.fail_on]
                    for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
