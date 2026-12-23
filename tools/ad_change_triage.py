r"""[SAFETY: read-only] ad_change_triage — OFFLINE triage of domain controller
Security logs for directory changes and ticket attacks. NO network.

Niche vs existing code: dcsync_triage (replication), kerberos_log_triage
(golden ticket and etype anomalies) and account_manip_triage (groups, SID
history, password resets) stay as they are. This tool covers the changes
that hand over control without touching a group.

Input: --log FILE (event XML or JSON export; repeatable) or --dir DIR.

Checks (event):
  shadow-credentials (5136), delegation-to-computer (5136, resource-based
  constrained delegation), domain-permissions-changed (5136 on the domain
  root), group-policy-changed / group-policy-linked (5136),
  managed-account-created / managed-account-takeover (5137, 5136: delegated
  managed service accounts), rogue-domain-controller (5137, 4742), trust-changed
  (4706, 4707, 4716), machine-renamed-to-dc-style (4781, CVE-2021-42278),
  machine-password-reset-anonymously (4742, CVE-2020-1472),
  machine-account-created-by-user (4741), asrep-roasting (4768 without
  pre-authentication, RC4), kerberoasting (4769, RC4 tickets for 5 or more
  services by one user within 10 minutes), coercion-attempt (5145 on named
  pipes used to force a server to log in elsewhere)

Planned work produces the same events: name the accounts that do it with
--allow-account. A log without event 5136 usually means the audit policy
"Directory Service Changes" is off; that is noted, never called clean.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import re
import sys
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, load_win_events, run  # noqa: E402
from idp_signin_triage import parse_time  # noqa: E402

SCHEMA = "secai.ad-change-triage/1"
VALUE_ADDED = {"%%14674", "value added", ""}
ROAST_SERVICES, ROAST_WINDOW = 5, timedelta(minutes=10)
RC4 = {"0x17", "0x18"}
ATTRIBUTES = {
    "msds-keycredentiallink": ("shadow-credentials", "high", "a key that can log on as this account was added to"),
    "msds-allowedtoactonbehalfofotheridentity": ("delegation-to-computer", "high", "another account may now act as any user on"),
    "msds-managedaccountprecededbylink": ("managed-account-takeover", "critical", "a managed account now inherits the rights of the account linked in"),
    "msds-delegatedmsastate": ("managed-account-takeover", "high", "the migration state was set on"),
    "gpcmachineextensionnames": ("group-policy-changed", "high", "machine settings (scripts, tasks, software) changed in policy"),
    "gpcuserextensionnames": ("group-policy-changed", "high", "user settings (scripts, tasks) changed in policy"),
    "gplink": ("group-policy-linked", "medium", "policy links changed on"),
}
PIPES = {"efsrpc": "high", "netdfs": "high", "fssagentrpc": "high", "spoolss": "medium"}
DC_SPN = re.compile(r"\bGC/|E3514235-4B06-11D1-AB04-00C04FC2DCD2", re.I)


def _is_machine(name: str) -> bool:
    return name.endswith("$")


def analyze(events: list[dict], allow: "set[str] | None" = None) -> list[dict]:
    allow = {a.lower() for a in allow or set()}
    out, seen = [], set()
    tickets = defaultdict(list)

    def add(check, sev, e, msg, key=""):
        if (check, key or msg) not in seen:
            seen.add((check, key or msg))
            out.append(finding(check, sev, msg, event=e["eid"], host=e["host"], time=e["time"]))
    for e in events:
        d, eid = e["data"], e["eid"]
        who = d.get("SubjectUserName", "")
        if who.lower() in allow:
            continue
        target = d.get("TargetUserName", "")
        if eid == 5136 and d.get("OperationType", "").lower() in VALUE_ADDED:
            attr, dn, cls = d.get("AttributeLDAPDisplayName", ""), d.get("ObjectDN", "?"), d.get("ObjectClass", "").lower()
            hit = ATTRIBUTES.get(attr.lower())
            own = _is_machine(who) and re.match(r"CN=" + re.escape(who[:-1]) + r"(,|$)", dn, re.I)
            if hit and not (own and hit[0] == "shadow-credentials"):
                add(hit[0], hit[1], e, f"{who}: {hit[2]} {dn}")
            elif attr.lower() == "ntsecuritydescriptor" and cls == "domaindns":
                add("domain-permissions-changed", "critical", e, f"{who} changed the permissions of the domain root {dn}")
        elif eid == 5137:
            cls, dn = d.get("ObjectClass", "").lower(), d.get("ObjectDN", "?")
            if cls == "msds-delegatedmanagedserviceaccount":
                add("managed-account-created", "medium", e, f"{who} created the delegated managed service account {dn}")
            elif cls == "ntdsdsa":
                add("rogue-domain-controller", "critical", e, f"{who} registered a domain controller object {dn}; expected only during a promotion")
        elif eid == 4742:
            if DC_SPN.search(d.get("ServicePrincipalNames", "")) and who.lower() != target.lower():
                add("rogue-domain-controller", "critical", e, f"{who} gave {target} the service names of a domain controller")
            elif who.upper() == "ANONYMOUS LOGON" and d.get("PasswordLastSet", "-") not in ("-", ""):
                add("machine-password-reset-anonymously", "critical", e, f"the password of {target} was reset without a login (CVE-2020-1472)")
        elif eid in (4706, 4707, 4716):
            verb = {4706: "created", 4707: "removed", 4716: "changed"}[eid]
            add("trust-changed", "high" if eid != 4707 else "medium", e, f"{who} {verb} the trust with {d.get('DomainName') or d.get('TargetDomainName') or '?'}")
        elif eid == 4781:
            old, new = d.get("OldTargetUserName", ""), d.get("NewTargetUserName", "")
            if _is_machine(old) and new and not _is_machine(new):
                add("machine-renamed-to-dc-style", "critical", e, f"{who} renamed the machine account {old} to {new} (CVE-2021-42278)")
        elif eid == 4741 and who and not _is_machine(who) and who.upper() != "SYSTEM":
            add("machine-account-created-by-user", "medium", e, f"{who} created the machine account {target}")
        elif eid == 4768:
            if d.get("PreAuthType") == "0" and d.get("Status", "").lower() in ("0x0", "0") and d.get("TicketEncryptionType", "").lower() in RC4:
                add("asrep-roasting", "high", e, f"ticket for {target} issued without pre-authentication, RC4, to {d.get('IpAddress', '?')}", target)
        elif eid == 4769:
            svc = d.get("ServiceName", "")
            t = parse_time(e["time"])
            if t and d.get("TicketEncryptionType", "").lower() in RC4 and svc and not _is_machine(svc) and svc.lower() != "krbtgt" \
                    and d.get("Status", "0x0").lower() in ("0x0", "0") and target.split("@")[0].lower() not in allow:
                tickets[target.lower()].append((t, svc.lower(), e))
        elif eid == 5145:
            pipe = d.get("RelativeTargetName", "").lower().lstrip("\\")
            if pipe in PIPES and d.get("ShareName", "").upper().endswith("IPC$") and not _is_machine(who):
                add("coercion-attempt", PIPES[pipe], e, f"{who} from {d.get('IpAddress', '?')} opened the pipe {pipe} on {e['host']}",
                    f"{who}|{pipe}|{e['host']}")
    for user, rows in sorted(tickets.items()):
        rows.sort(key=lambda x: x[0])
        i = 0
        for j in range(len(rows)):
            while rows[j][0] - rows[i][0] > ROAST_WINDOW:
                i += 1
            svcs = {r[1] for r in rows[i:j + 1]}
            if len(svcs) >= ROAST_SERVICES:
                n = len({r[1] for r in rows})
                add("kerberoasting", "high", rows[i][2], f"{user} requested RC4 tickets for {n} services within minutes, from "
                    f"{rows[i][2]['data'].get('IpAddress', '?')}", user)
                break
    return out


def collect(args):
    files = [Path(p) for p in args.log]
    if args.dir:
        files += sorted(p for p in Path(args.dir).glob("*") if p.suffix.lower() in (".xml", ".json", ".jsonl"))
    if not files:
        raise InputError("need --log or --dir with event exports")
    events = [e for f in files for e in load_win_events(f)]
    have = {e["eid"] for e in events}
    notes = []
    for eid, what in ((5136, "Directory Service Changes"), (4742, "Computer Account Management"), (4768, "Kerberos Authentication Service"),
                      (4769, "Kerberos Service Ticket Operations"), (5145, "Detailed File Share")):
        if eid not in have:
            notes.append(f"no event {eid}: the audit policy '{what}' may be off, so those checks are unknown, not clean")
    return analyze(events, set(args.allow_account)), {"events": len(events), "files": len(files)}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--log", action="append", default=[], help="Security log export, XML or JSON (repeatable)")
        ap.add_argument("--dir", help="directory with exports")
        ap.add_argument("--allow-account", action="append", default=[], help="account that does planned changes (repeatable)")
    return run(argv, doc="Offline triage of directory changes and ticket attacks.", schema=SCHEMA, configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
