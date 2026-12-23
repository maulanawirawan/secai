"""[SAFETY: read-only] entitlement_review — OFFLINE review of an access
export: who can do what, and who should not any more. NO network.

Niche vs existing code: iam_escalation_scan and iam_assume_chain follow
cloud policies, k8s_rbac_audit cluster roles. This tool works on the plain
list every system can export: one row per user and role.

Input: --access FILE (CSV or JSON). Column names are matched loosely: user,
role (or group, entitlement, permission), status, last_login, manager (or
owner), expires, type (employee, contractor, service ...), system.
  --conflicts FILE  role pairs one person must not hold together
                    (role_a, role_b, reason)
  --privileged RX   what counts as privileged (default: admin, root, owner ...)

Checks: disabled-user-keeps-access (high), conflicting-roles (high),
dormant-privileged-account (high; no login for 90 days, see --days),
never-used (medium; privileged, no login recorded), privileged-without-owner
(medium), access-expired-but-active (medium), external-access-never-ends
(medium).

A check whose column is missing is not evaluated, and the report says so.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import re
import sys
from collections import defaultdict
from datetime import date, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, load_records, run  # noqa: E402

SCHEMA = "secai.entitlement-review/1"
PRIVILEGED = r"admin|root|owner|superuser|sudo|dba|privileged|security|global|break.?glass|operator"
COLUMNS = {"user": ("user", "username", "account", "login", "userprincipalname", "email", "samaccountname"),
           "role": ("role", "group", "entitlement", "permission", "access", "rolename", "groupname"),
           "status": ("status", "state", "enabled", "accountstatus"), "last_login": ("lastlogin", "lastlogon", "lastused", "lastsignin", "lastactivity"),
           "manager": ("manager", "owner", "sponsor", "responsible"), "expires": ("expires", "expiry", "enddate", "validuntil", "expirationdate"),
           "type": ("type", "usertype", "accounttype", "employment", "kind"), "system": ("system", "application", "app", "resource")}
GONE = {"disabled", "inactive", "terminated", "suspended", "deleted", "false", "locked", "left", "no", "0"}
EXTERNAL = re.compile(r"contract|extern|vendor|guest|partner|consult|temp", re.I)


def _day(v) -> "date | None":
    s = str(v or "").strip()
    for fmt in (None, "%d.%m.%Y", "%m/%d/%Y", "%d-%m-%Y"):
        try:
            return datetime.fromisoformat(s.replace("Z", "+00:00")).date() if fmt is None else datetime.strptime(s[:10], fmt).date()
        except ValueError:
            continue
    return None


def _map(rows: list[dict]) -> dict:
    have = {re.sub(r"[^a-z]", "", str(k).lower()): k for r in rows[:50] for k in r}
    return {name: next((have[a] for a in alts if a in have), None) for name, alts in COLUMNS.items()}


def collect(args):
    rows, _ = load_records(args.access)
    cols = _map(rows)
    if not cols["user"] or not cols["role"]:
        raise InputError("the export needs a user column and a role (or group) column")
    try:
        priv = re.compile(args.privileged, re.I)
    except re.error as exc:
        raise InputError(f"--privileged: {exc}") from exc
    today = _day(args.today) if args.today else date.today()
    if not today:
        raise InputError("--today must be a date, YYYY-MM-DD")
    out, held = [], defaultdict(set)

    def get(r, name) -> str:
        return str(r.get(cols[name]) or "").strip() if cols[name] else ""
    bad_dates = 0
    for r in rows:
        user, role = get(r, "user"), get(r, "role")
        if not user or not role:
            continue
        who = f"{user}: {role}" + (f" on {get(r, 'system')}" if get(r, "system") else "")
        gone = get(r, "status").lower() in GONE
        if gone:
            out.append(finding("disabled-user-keeps-access", "high", f"{who}, account is {get(r, 'status')}", user=user))
            continue
        held[user.lower()].add(role)
        exp = _day(get(r, "expires"))
        if get(r, "expires") and not exp:
            bad_dates += 1
        if exp and exp < today:
            out.append(finding("access-expired-but-active", "medium", f"{who}, should have ended on {exp}", user=user))
        elif cols["expires"] and not get(r, "expires") and EXTERNAL.search(get(r, "type")):
            out.append(finding("external-access-never-ends", "medium", f"{who}, {get(r, 'type')} without an end date", user=user))
        if priv.search(role):
            if cols["last_login"]:
                last = _day(get(r, "last_login"))
                if not get(r, "last_login"):
                    out.append(finding("never-used", "medium", f"{who}, privileged and no login recorded", user=user))
                elif not last:
                    bad_dates += 1
                elif (today - last).days > args.days:
                    out.append(finding("dormant-privileged-account", "high", f"{who}, last login {(today - last).days} days ago", user=user))
            if cols["manager"] and not get(r, "manager"):
                out.append(finding("privileged-without-owner", "medium", f"{who}, nobody is responsible", user=user))
    if not held and not out:
        raise InputError("no usable rows in the export")
    for f in args.conflicts:
        pairs, _ = load_records(f)
        for p in pairs:
            low = {re.sub(r"[^a-z]", "", str(k).lower()): str(v or "").strip() for k, v in p.items()}
            a, b = low.get("rolea", ""), low.get("roleb", "")
            if not a or not b:
                raise InputError(f"{f}: needs the columns role_a and role_b")
            for user, roles in sorted(held.items()):
                names = {x.lower() for x in roles}
                if a.lower() in names and b.lower() in names:
                    out.append(finding("conflicting-roles", "high", f"{user} holds {a} and {b}" + (f": {low['reason']}" if low.get("reason") else ""),
                                       user=user))
    notes = []
    missing = [n for n in ("status", "last_login", "manager", "expires", "type") if not cols[n]]
    if missing:
        notes.append(f"no column for {', '.join(missing)}: the checks that need it were not evaluated")
    if bad_dates:
        notes.append(f"{bad_dates} date(s) could not be read and were not judged")
    return out, {"rows": len(rows), "users": len(held)}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--access", required=True, help="access export, CSV or JSON, one row per user and role")
        ap.add_argument("--conflicts", action="append", default=[], help="role pairs that must not meet (CSV or JSON, repeatable)")
        ap.add_argument("--privileged", default=PRIVILEGED, help="pattern for privileged roles")
        ap.add_argument("--days", type=int, default=90, help="days without login that count as dormant (default: 90)")
        ap.add_argument("--today", help="reference date (default: today)")
    return run(argv, doc="Offline review of user access exports.", schema=SCHEMA, configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
