r"""[SAFETY: read-only] linux_auth_triage — OFFLINE triage of Linux authentication
logs (classic syslog-style auth.log / secure OR ISO-8601 journal
exports): SSH sessions (accepted/failed), sudo, su, pam failures, account
changes (useradd/usermod/userdel), CRON — session reconstruction + brute
force detection from log text. NO network.

Scope split (NOT duplicated):
  - Windows log triage (4624/4625/4688/Sysmon) -> win_logon_triage,
    sysmon_triage, win_auth_triage
  - the Linux persistence configuration side (cron/systemd/authorized_keys)
    -> linux_persist_scan (this block, #0849)
  - file integrity -> aide_change_triage
  - here: Linux authentication log text.

Input -> mechanism -> output:
  - Input : one or more text log files (classic "syslog" lines:
            "Nov  8 14:23:01 host proc[pid]: message", OR the
            journal/rsyslog ISO-8601 style: "2026-11-08T14:23:01.123+00:00
            host proc[pid]: message"). Read-only.
  - Mechanism: parse the header (2 timestamp styles, host, proc[pid]) then
            sshd/sudo/su/pam/useradd/usermod/CRON message patterns; aggregate
            failures per source IP -> brute force; >= 3 failures on an
            (IP,user) pair that THEN succeeds (file order) = a classic
            compromise signal.
  - Output: JSON {schema, stats, events, findings, notes}; finding =
            {check, severity, message, evidence, (+user/source_ip)}.

Checks:
  bruteforce-source    (high/medium): >= --min-fail failures from the same
                       IP (high when >= 2x the threshold or >= 5 unique users).
  bruteforce-success   (high): >= 3 failures then Accepted on the
                       same (ip,user) pair (file order) —
                       compromise candidate.
  root-password-login  (high): Accepted password for root via SSH.
  sudo-group-add       (high): usermod adds a user to sudo/wheel/admin.
  new-account          (medium): useradd of a new account with an interactive shell
                       (nologin = info).
  account-removal      (info): userdel removes an account.
  su-failure           (medium): FAILED su / authentication failure su.
  publickey-root-login (info): Accepted publickey for root.
  line-unparsed        (high): lines from known security procs
                       (sshd/sudo/su/useradd/usermod/userdel/groupadd/
                       passwd/CRON) whose pattern is not recognised —
                       fail-closed, NOT treated as clean.

Fail-closed:
  - missing / unreadable file -> exit 2.
  - not a single line with a syslog/ISO header parsed ->
    exit 2 (not an authentication log).
  - unparsed security proc lines -> line-unparsed (still
    reported; never silently dropped).
  - the classic format without a year = a limitation recorded in notes (not
    cleanliness).

Anti-FP: --allow-ip IP/PREFIX (repeatable) filters legitimate sources
(jumphosts, internal scanners); the filtered count is recorded in
stats.allowed_filtered — not hidden.

Exit: 0 clean; 1 findings >= --fail-on (default medium); 2 input error.

Usage:
  python tools/linux_auth_triage.py --log auth.log --out triage.json
  python tools/linux_auth_triage.py --log secure-1 --log secure-2 \
      --min-fail 5 --allow-ip 10.0.0.0/8
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.linux-auth-triage/1"
MAX_FILE_BYTES = 64 * 1024 * 1024

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# procs whose messages MUST be recognised (fail-closed when they slip through the patterns)
SECURITY_PROCS = {
    "sshd", "sshd-session", "sudo", "sudo-i", "su", "su-l",
    "useradd", "adduser", "usermod", "userdel", "groupadd",
    "passwd", "CRON", "CROND", "cron",
}
# known sshd messages that are not signals (not unparsed)
SSHD_NOISE = (
    "received disconnect", "disconnected from", "connection closed",
    "connection reset", "connection from", "banner exchange",
    "subsystem request", "error: kex", "error: maximum",
    "unable to negotiate", "server listening", "starting session",
    "closing connection", "pam_unix(sshd:session)", "pam_unix(sshd:auth)",
    "possible break-in", "refused connect", "set /proc/self/oom_score_adj",
)
# cross-proc pam noise (sessions) — checked globally before the proc branches
PAM_NOISE = (
    "pam_unix(sshd:session)", "pam_unix(su:session)",
    "pam_unix(sudo:session)", "pam_unix(cron:session)",
    "pam_unix(crond:session)", "pam_unix(systemd-user:session)",
    "session opened for user", "session closed for user",
    "new session ", "removed session ",
)

RE_SYSLOG = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2})\s(\d{2}:\d{2}:\d{2})\s+(\S+)\s+"
    r"([\w./-]+)(?:\[(\d+)\])?:\s(.*)$")
RE_ISO = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:[+-]\d{2}:?\d{2}|Z)?)\s+(\S+)\s+([\w./-]+)(?:\[(\d+)\])?:\s(.*)$")

RE_ACCEPT = re.compile(
    r"^Accepted\s+(\S+)\s+for\s+(?:invalid user\s+)?(\S+)\s+"
    r"from\s+(\S+)\s+port\s+(\d+)")
RE_FAILED = re.compile(
    r"^Failed\s+(\S+)\s+for\s+(?:invalid user\s+)?(\S+)\s+"
    r"from\s+(\S+)\s+port\s+(\d+)")
RE_INVALID = re.compile(r"^Invalid user\s+(\S+)\s+from\s+(\S+)")
RE_TOO_MANY = re.compile(
    r"^Too many authentication failures for (?:invalid user\s+)?(\S+)"
    r"\s+from\s+(\S+)")
RE_SUDO = re.compile(r"^(\S+)\s*:\s*TTY=\S+.*?COMMAND=(.*)$")
RE_SUDO_FAILS = re.compile(r"^(\S+)\s*:\s*(\d+)\s+incorrect password")
RE_SU_TO = re.compile(r"^\(to (\S+)\)\s+(\S+) on ")
RE_SU_FAIL = re.compile(r"^FAILED su for (\S+) by (\S+)")
RE_PAM_FAIL = re.compile(
    r"^(?:\(pam_unix\)|pam_unix\([^)]*\)):?\s*authentication failure;.*?"
    r"rhost=(\S*)\s.*?user=(\S*)\s*$")
RE_USERADD = re.compile(r"^new user: name=(\S+),.*shell=(\S+)")
RE_GROUPADD = re.compile(r"^new group: name=(\S+)")
RE_USERMOD_ADD = re.compile(r"^add '(\S+)' to group '(\S+)'")
RE_USERMOD_SHELL = re.compile(r"^change user '(\S+)' shell")
RE_USERDEL = re.compile(r"^delete user '(\S+)'")
RE_CRON = re.compile(r"^\((\S+)\)\s+CMD\s+\((.*)\)\s*$")

PRIV_GROUPS = {"sudo", "wheel", "admin", "root"}


def _parse_header(line: str) -> "tuple[str, str, str] | None":
    """(proc, ts, message) from the two syslog header styles."""
    m = RE_ISO.match(line)
    if m:
        return m.group(3), m.group(1), m.group(5)
    m = RE_SYSLOG.match(line)
    if m:
        return m.group(5), f"{m.group(1)} {m.group(2)} {m.group(3)}", m.group(7)
    return None


def _scan_lines(lines: "list[str]") -> "tuple[list[dict], list[dict], dict]":
    """Parse log lines -> (events, findings, stats)."""
    events: "list[dict]" = []
    findings: "list[dict]" = []
    stats = {
        "lines_total": 0, "lines_parsed_header": 0,
        "lines_ignored_noise": 0, "lines_other_proc": 0,
        "line_unparsed": 0,
        "accepted": 0, "failed": 0, "invalid_user": 0,
        "sudo_commands": 0, "su_sessions": 0, "auth_failures": 0,
        "account_changes": 0, "cron_execs": 0,
    }

    def add(check: str, severity: str, message: str, *,
            ts: str = "", proc: str = "", user: str = "",
            source_ip: str = "", extra: "dict | None" = None) -> None:
        f = {"check": check, "severity": severity, "message": message,
             "evidence": f"{ts} {proc}: {message[:160]}".strip()}
        if user:
            f["user"] = user
        if source_ip:
            f["source_ip"] = source_ip
        if extra:
            f.update(extra)
        findings.append(f)

    for raw in lines:
        stats["lines_total"] += 1
        line = raw.rstrip("\n")
        if not line.strip():
            continue
        head = _parse_header(line)
        if head is None:
            continue  # not a syslog header (banner/continuation) — only counted
        proc, ts, msg = head
        stats["lines_parsed_header"] += 1
        low = msg.strip().lower()
        base = {"ts": ts, "proc": proc}

        if low.startswith(PAM_NOISE):
            stats["lines_ignored_noise"] += 1
            continue

        if proc in ("sshd", "sshd-session"):
            m = RE_ACCEPT.match(msg.strip())
            if m:
                method, user, ip, port = m.groups()
                stats["accepted"] += 1
                events.append({**base, "kind": "accepted", "method": method,
                               "user": user, "ip": ip, "port": port})
                if user == "root" and method == "password":
                    add("root-password-login", "high",
                        "root SSH login SUCCEEDED with a password — "
                        "forbid direct root SSH; verify the actor.",
                        ts=ts, proc=proc, user=user, source_ip=ip)
                elif user == "root":
                    add("publickey-root-login", "info",
                        "root SSH login via publickey — legitimate in a lab, "
                        "record it for the baseline.", ts=ts, proc=proc,
                        user=user, source_ip=ip)
                continue
            m = RE_FAILED.match(msg.strip())
            if m:
                method, user, ip, port = m.groups()
                stats["failed"] += 1
                events.append({**base, "kind": "failed", "method": method,
                               "user": user, "ip": ip, "port": port})
                continue
            m = RE_INVALID.match(msg.strip())
            if m:
                stats["invalid_user"] += 1
                events.append({**base, "kind": "invalid_user",
                               "user": m.group(1), "ip": m.group(2)})
                continue
            m = RE_TOO_MANY.match(msg.strip())
            if m:
                stats["failed"] += 1
                events.append({**base, "kind": "failed",
                               "method": "too-many", "user": m.group(1),
                               "ip": m.group(2), "port": ""})
                continue
            if low.startswith(SSHD_NOISE):
                stats["lines_ignored_noise"] += 1
                continue
            add("line-unparsed", "high",
                f"{proc} line pattern not recognised (fail-closed) — "
                "check the OpenSSH format/version.", ts=ts, proc=proc)
            stats["line_unparsed"] += 1
            continue

        if proc in ("sudo", "sudo-i"):
            m = RE_SUDO.match(msg.strip())
            if m:
                stats["sudo_commands"] += 1
                events.append({**base, "kind": "sudo_cmd",
                               "user": m.group(1), "command": m.group(2)})
                continue
            m = RE_SUDO_FAILS.match(msg.strip())
            if m:
                stats["auth_failures"] += 1
                events.append({**base, "kind": "sudo_auth_fail",
                               "user": m.group(1), "attempts": m.group(2)})
                continue
            if low.startswith("pam_unix("):
                stats["lines_ignored_noise"] += 1
                continue
            add("line-unparsed", "high",
                "sudo line pattern not recognised (fail-closed).",
                ts=ts, proc=proc)
            stats["line_unparsed"] += 1
            continue

        if proc in ("su", "su-l"):
            m = RE_SU_TO.match(msg.strip())
            if m:
                stats["su_sessions"] += 1
                events.append({**base, "kind": "su_session",
                               "to": m.group(1), "user": m.group(2)})
                continue
            m = RE_SU_FAIL.match(msg.strip())
            if m:
                add("su-failure", "medium",
                    f"su FAILED to '{m.group(1)}' by '{m.group(2)}' — "
                    "escalation attempt recorded.", ts=ts, proc=proc,
                    user=m.group(2))
                continue
            m = RE_PAM_FAIL.match(msg.strip())
            if m:
                stats["auth_failures"] += 1
                events.append({**base, "kind": "auth_failure",
                               "user": m.group(2),
                               "rhost": m.group(1)})
                add("su-failure", "medium",
                    "su authentication FAILED (pam) for "
                    f"'{m.group(2) or '?'}' — escalation attempt "
                    "recorded.", ts=ts, proc=proc,
                    user=m.group(2) or "")
                continue
            add("line-unparsed", "high",
                "su line pattern not recognised (fail-closed).",
                ts=ts, proc=proc)
            stats["line_unparsed"] += 1
            continue

        if proc in ("useradd", "adduser"):
            m = RE_USERADD.match(msg.strip())
            if m:
                stats["account_changes"] += 1
                sev = "info" if "nologin" in m.group(2) else "medium"
                add("new-account", sev,
                    f"new account '{m.group(1)}' (shell={m.group(2)}) — "
                    "verify the creator & the need.", ts=ts, proc=proc,
                    user=m.group(1), extra={"shell": m.group(2)})
                continue
            add("line-unparsed", "high",
                "useradd line pattern not recognised (fail-closed).",
                ts=ts, proc=proc)
            stats["line_unparsed"] += 1
            continue

        if proc == "groupadd":
            m = RE_GROUPADD.match(msg.strip())
            if m:
                stats["account_changes"] += 1
                events.append({**base, "kind": "group_add",
                               "group": m.group(1)})
                continue
            add("line-unparsed", "high",
                "groupadd line not recognised (fail-closed).",
                ts=ts, proc=proc)
            stats["line_unparsed"] += 1
            continue

        if proc == "usermod":
            m = RE_USERMOD_ADD.match(msg.strip())
            if m:
                user, group = m.groups()
                stats["account_changes"] += 1
                if group.lower() in PRIV_GROUPS:
                    add("sudo-group-add", "high",
                        f"'{user}' added to group '{group}' — an escalation "
                        "path to root; verify the approval.",
                        ts=ts, proc=proc, user=user,
                        extra={"group": group})
                else:
                    events.append({**base, "kind": "group_member_add",
                                   "user": user, "group": group})
                continue
            if RE_USERMOD_SHELL.match(msg.strip()) or low.startswith(
                    ("change user '", "lock '", "unlock '")):
                stats["account_changes"] += 1
                continue
            add("line-unparsed", "high",
                "usermod line pattern not recognised (fail-closed).",
                ts=ts, proc=proc)
            stats["line_unparsed"] += 1
            continue

        if proc == "userdel":
            m = RE_USERDEL.match(msg.strip())
            if m:
                add("account-removal", "info",
                    f"account '{m.group(1)}' deleted — audit trail recorded.",
                    ts=ts, proc=proc, user=m.group(1))
                continue
            if low.startswith(("remove group", "delete shadow group")):
                stats["lines_ignored_noise"] += 1
                continue
            add("line-unparsed", "high",
                "userdel line not recognised (fail-closed).",
                ts=ts, proc=proc)
            stats["line_unparsed"] += 1
            continue

        if proc == "passwd":
            if "password changed" in low or "changed password" in low:
                stats["account_changes"] += 1
                continue
            add("line-unparsed", "high",
                "passwd line not recognised (fail-closed).",
                ts=ts, proc=proc)
            stats["line_unparsed"] += 1
            continue

        if proc in ("CRON", "CROND", "cron"):
            m = RE_CRON.match(msg.strip())
            if m:
                stats["cron_execs"] += 1
                events.append({**base, "kind": "cron_exec",
                               "user": m.group(1), "command": m.group(2)})
                continue
            add("line-unparsed", "high",
                "CRON line pattern not recognised (fail-closed).",
                ts=ts, proc=proc)
            stats["line_unparsed"] += 1
            continue

        stats["lines_other_proc"] += 1
    return events, findings, stats


def detect(events: "list[dict]", min_fail: int) -> "list[dict]":
    """Aggregate file-order detection: brute force per source + fail->ok."""
    findings: "list[dict]" = []
    fails_by_ip: "dict[str, list[dict]]" = {}
    fail_seq: "dict[tuple[str, str], int]" = {}

    for ev in events:
        kind = ev.get("kind")
        if kind == "failed":
            fails_by_ip.setdefault(ev["ip"], []).append(ev)
            key = (ev["ip"], ev.get("user", ""))
            fail_seq[key] = fail_seq.get(key, 0) + 1
        elif kind == "accepted":
            key = (ev["ip"], ev.get("user", ""))
            n = fail_seq.get(key, 0)
            if n >= 3:
                findings.append({
                    "check": "bruteforce-success", "severity": "high",
                    "source_ip": ev["ip"], "user": ev.get("user", ""),
                    "message": f"{n} failures then a SUCCESSFUL LOGIN for "
                               f"'{ev.get('user', '')}' from {ev['ip']} — "
                               "compromise candidate; follow up on the session & "
                               "its commands.",
                    "evidence": f"fails={n} then accepted "
                                f"({ev.get('method', '')})",
                })
            fail_seq[key] = 0

    for ip, evs in sorted(fails_by_ip.items()):
        if len(evs) < min_fail:
            continue
        users = sorted({e.get("user", "") for e in evs if e.get("user")})
        sev = "high" if (len(evs) >= 2 * min_fail
                         or len(users) >= 5) else "medium"
        findings.append({
            "check": "bruteforce-source", "severity": sev, "source_ip": ip,
            "message": f"{len(evs)} authentication failures from {ip} "
                       f"(>= {min_fail}); {len(users)} unique users "
                       f"{users[:5]}",
            "evidence": f"failed={len(evs)} users={len(users)}",
        })
    return findings


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline Linux authentication log triage, zero network.")
    ap.add_argument("--log", action="append", required=True,
                    metavar="FILE",
                    help="auth.log/secure file (repeatable)")
    ap.add_argument("--min-fail", type=int, default=10,
                    help="failure threshold per source for bruteforce "
                         "(default 10)")
    ap.add_argument("--allow-ip", action="append", default=[],
                    metavar="IP/PREFIX",
                    help="ignore findings from this source (repeatable)")
    ap.add_argument("--fail-on", default="medium",
                    choices=["info", "low", "medium", "high", "critical"])
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    lines: "list[str]" = []
    for f in args.log:
        p = Path(f)
        try:
            if not p.is_file():
                raise ValueError(f"file not found: {p}")
            if p.stat().st_size > MAX_FILE_BYTES:
                raise ValueError(f"file too large: {p}")
            lines.extend(p.read_text(encoding="utf-8",
                                     errors="replace").splitlines())
        except ValueError as exc:
            print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
                  file=sys.stderr)
            return 2

    events, findings, stats = _scan_lines(lines)
    if stats["lines_parsed_header"] == 0:
        print(json.dumps({
            "schema": SCHEMA,
            "error": "no line with a syslog/ISO header was "
                     "parsed — probably not a Linux authentication log "
                     "Linux (fail-closed)",
        }), file=sys.stderr)
        return 2
    stats["events"] = {k: stats[k] for k in
                       ("accepted", "failed", "invalid_user",
                        "sudo_commands", "su_sessions", "auth_failures",
                        "account_changes", "cron_execs")}

    findings.extend(detect(events, max(1, args.min_fail)))

    allow = tuple(a.strip() for a in args.allow_ip if a.strip())
    if allow:
        kept = []
        for f in findings:
            ip = str(f.get("source_ip", ""))
            if ip and any(ip == a or ip.startswith(a)
                          for a in allow):
                stats["allowed_filtered"] = \
                    stats.get("allowed_filtered", 0) + 1
                continue
            kept.append(f)
        findings = kept

    threshold = SEV_ORDER[args.fail_on]
    hit = [f for f in findings
           if SEV_ORDER.get(f["severity"], 0) >= threshold]

    notes = [
        "classic syslog format WITHOUT a year — a format limitation, not "
        "cleanliness; combine with log rotation context.",
        "the LOG-side view; the Linux persistence configuration side "
        "(cron/systemd/authorized_keys/ld.so.preload) = "
        "linux_persist_scan.",
        "sudo commands & CRON executions are recorded in events (not findings) "
        "— review manually for lolbins/payloads.",
        "unparsed security proc lines are reported as "
        "line-unparsed (fail-closed), never silently dropped.",
    ]
    if stats.get("allowed_filtered"):
        notes.append(f"{stats['allowed_filtered']} findings filtered via "
                     "--allow-ip — the filter is recorded, not hidden.")

    report = {
        "schema": SCHEMA,
        "stats": stats,
        "events": events[-500:],
        "findings": sorted(
            findings,
            key=lambda f: (-SEV_ORDER.get(f["severity"], 0),
                           f["check"], f.get("source_ip", ""),
                           f.get("user", ""))),
        "notes": notes,
    }
    text_out = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text_out + "\n", encoding="utf-8")
    else:
        print(text_out)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
