"""[SAFETY: read-only] idp_signin_triage — OFFLINE triage of identity
provider sign-in logs for account takeover patterns. NO network.

Niche vs existing code: oauth_grant_audit judges stored permissions,
skills/entra_posture and okta_posture look from outside. This tool reads
what actually signed in.

Input: --log FILE (JSON, JSON lines or CSV; repeatable). Understood:
Entra ID sign-in logs (Graph export), Okta System Log, and generic rows
with time, user, ip, result and optionally country, lat, lon, session,
user_agent, protocol.

Checks:
  impossible-travel   (high)  two successful sign-ins of one user, more than
                              500 km apart, faster than 900 km/h
  mfa-fatigue         (medium; high when a success follows within 15 min)
                              5 or more refused or unanswered prompts in 15 min
  device-code-signin  (medium; high from an address new for that user)
  password-spray      (high; critical when one of the accounts then signs in
                              from that address) wrong passwords for 10 or more
                              users from one address within an hour
  session-in-two-places (high) one session ID in two countries within an hour,
                              the trace of a stolen session cookie
  legacy-protocol-signin (medium) a protocol that cannot do MFA
  break-glass-used    (high)  any sign-in of an account named with --break-glass
  risk-flagged-by-provider (medium) the provider itself rated it high

Company VPN and proxy exits look like travel: list them with --trusted-ip.
Findings are leads; a mobile network can also move a user on the map.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import ipaddress
import math
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, load_records, run  # noqa: E402

SCHEMA = "secai.idp-signin-triage/1"
KM_MIN, KMH_MAX = 500, 900
PROMPTS, PROMPT_WINDOW = 5, timedelta(minutes=15)
SPRAY_USERS, SPRAY_WINDOW = 10, timedelta(hours=1)
BAD_PASSWORD = {"50126", "50053", "50034", "50055", "INVALID_CREDENTIALS", "LOCKED_OUT"}
MFA_REFUSED = {"500121"}
LEGACY = ("imap", "pop", "smtp", "activesync", "mapi", "other clients", "exchange web services", "autodiscover", "basic")


def parse_time(v) -> "datetime | None":
    s = str(v or "").strip().replace("Z", "+00:00")
    if "." in s:  # more than six fraction digits are common in exports
        head, _, tail = s.partition(".")
        digits = "".join(c for c in tail if c.isdigit() or c in "+-:")
        frac = tail[:len(tail) - len(tail.lstrip("0123456789"))]
        s = f"{head}.{(frac + '000000')[:6]}{digits[len(frac):]}"
    try:
        t = datetime.fromisoformat(s)
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _num(v) -> "float | None":
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def normalise(r: dict) -> "dict | None":
    """One export row -> common shape, or None when it is no sign-in record."""
    if "createdDateTime" in r and "status" in r:
        loc = r.get("location") or {}
        geo = loc.get("geoCoordinates") or {}
        code = str((r.get("status") or {}).get("errorCode", ""))
        return {"time": parse_time(r["createdDateTime"]), "user": str(r.get("userPrincipalName") or r.get("userId") or ""),
                "ip": str(r.get("ipAddress") or ""), "country": str(loc.get("countryOrRegion") or ""),
                "lat": _num(geo.get("latitude")), "lon": _num(geo.get("longitude")), "ok": code == "0",
                "bad_password": code in BAD_PASSWORD, "mfa_refused": code in MFA_REFUSED,
                "device_code": str(r.get("authenticationProtocol") or "").lower() == "devicecode",
                "client": str(r.get("clientAppUsed") or ""), "session": str(r.get("sessionId") or ""),
                "risk": str(r.get("riskLevelDuringSignIn") or "").lower()}
    if "eventType" in r and "actor" in r:
        c = r.get("client") or {}
        g = c.get("geographicalContext") or {}
        p = g.get("geolocation") or {}
        out = r.get("outcome") or {}
        ev, res, why = str(r["eventType"]), str(out.get("result") or ""), str(out.get("reason") or "").upper()
        mfa_no = "deny_push" in ev or (ev == "user.authentication.auth_via_mfa" and res == "FAILURE")
        return {"time": parse_time(r.get("published")), "user": str((r.get("actor") or {}).get("alternateId") or ""),
                "ip": str(c.get("ipAddress") or ""), "country": str(g.get("country") or ""),
                "lat": _num(p.get("lat")), "lon": _num(p.get("lon")),
                "ok": res == "SUCCESS" and ev in ("user.session.start", "user.authentication.sso"),
                "bad_password": ev == "user.session.start" and why in BAD_PASSWORD, "mfa_refused": mfa_no,
                "device_code": "device_code" in str(r.get("debugContext") or "").lower(), "client": "",
                "session": str((r.get("authenticationContext") or {}).get("externalSessionId") or ""), "risk": ""}
    low = {str(k).lower(): v for k, v in r.items()}
    if {"time", "user", "ip", "result"} <= set(low):
        res = str(low["result"]).lower()
        return {"time": parse_time(low["time"]), "user": str(low["user"]), "ip": str(low["ip"]),
                "country": str(low.get("country") or ""), "lat": _num(low.get("lat")), "lon": _num(low.get("lon")),
                "ok": res in ("success", "ok", "0", "true"), "bad_password": "password" in res or "credential" in res,
                "mfa_refused": "mfa" in res, "device_code": str(low.get("protocol") or "").lower() == "devicecode",
                "client": str(low.get("protocol") or ""), "session": str(low.get("session") or ""), "risk": ""}
    return None


def km(a: dict, b: dict) -> "float | None":
    if None in (a["lat"], a["lon"], b["lat"], b["lon"]):
        return None
    p1, p2 = math.radians(a["lat"]), math.radians(b["lat"])
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(b["lon"] - a["lon"]) / 2) ** 2
    return 12742 * math.asin(min(1.0, math.sqrt(h)))


def analyze(rows: list[dict], trusted=(), break_glass: "set[str] | None" = None) -> list[dict]:
    out: list[dict] = []
    rows = sorted(rows, key=lambda r: r["time"])
    by_user, by_ip, by_session = defaultdict(list), defaultdict(list), defaultdict(list)
    for r in rows:
        by_user[r["user"].lower()].append(r)
        by_ip[r["ip"]].append(r)
        if r["session"]:
            by_session[r["session"]].append(r)

    def is_trusted(ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a.version == n.version and a in n for n in trusted)
    for user, ev in sorted(by_user.items()):
        good = [r for r in ev if r["ok"] and not is_trusted(r["ip"])]
        for a, b in zip(good, good[1:]):
            d = km(a, b)
            hours = max((b["time"] - a["time"]).total_seconds() / 3600, 1 / 60)
            if d and d > KM_MIN and d / hours > KMH_MAX and a["ip"] != b["ip"]:
                out.append(finding("impossible-travel", "high", f"{user}: {a['country']} ({a['ip']}) to {b['country']} ({b['ip']}), "
                                   f"{d:.0f} km in {hours * 60:.0f} min", user=user, time=b["time"].isoformat()))
                break
        no = [r for r in ev if r["mfa_refused"]]
        for i in range(len(no) - PROMPTS + 1):
            last = no[i + PROMPTS - 1]
            if last["time"] - no[i]["time"] <= PROMPT_WINDOW:
                won = next((r for r in ev if r["ok"] and last["time"] <= r["time"] <= last["time"] + PROMPT_WINDOW), None)
                out.append(finding("mfa-fatigue", "high" if won else "medium", f"{user}: {PROMPTS} or more refused prompts within "
                                   f"{PROMPT_WINDOW.seconds // 60} min" + (f", then a sign-in from {won['ip']}" if won else ""),
                                   user=user, time=last["time"].isoformat()))
                break
        for r in ev:
            if r["ok"] and r["device_code"]:
                new = r["ip"] not in {x["ip"] for x in ev if x["ok"] and x["time"] < r["time"]}
                out.append(finding("device-code-signin", "high" if new else "medium", f"{user}: device code sign-in from {r['ip']}"
                                   + (", an address not seen before for this user" if new else ""), user=user,
                                   time=r["time"].isoformat()))
        legacy = [r for r in ev if r["ok"] and any(x in r["client"].lower() for x in LEGACY)]
        if legacy:
            out.append(finding("legacy-protocol-signin", "medium", f"{user}: {len(legacy)} sign-in(s) with {legacy[0]['client']}, "
                               "which cannot ask for a second factor", user=user))
        if break_glass and user in break_glass:
            out.append(finding("break-glass-used", "high", f"{user}: emergency account used {len(ev)} time(s), first from {ev[0]['ip']}",
                               user=user, time=ev[0]["time"].isoformat()))
        risky = [r for r in ev if r["risk"] == "high"]
        if risky:
            out.append(finding("risk-flagged-by-provider", "medium", f"{user}: {len(risky)} sign-in(s) rated high risk by the provider",
                               user=user))
    for ip, ev in sorted(by_ip.items()):
        bad = [r for r in ev if r["bad_password"]]
        i = 0
        for j in range(len(bad)):
            while bad[j]["time"] - bad[i]["time"] > SPRAY_WINDOW:
                i += 1
            users = {r["user"].lower() for r in bad[i:j + 1]}
            if len(users) >= SPRAY_USERS:
                all_bad = {r["user"].lower() for r in bad}
                hit = sorted({r["user"].lower() for r in ev if r["ok"] and r["user"].lower() in all_bad and r["time"] >= bad[i]["time"]})
                out.append(finding("password-spray", "critical" if hit else "high", f"{ip}: wrong passwords for {len(all_bad)} users"
                                   + (f"; signed in afterwards: {', '.join(hit[:5])}" if hit else ""), ip=ip,
                                   time=bad[i]["time"].isoformat()))
                break
    for sid, ev in sorted(by_session.items()):
        ev = [r for r in ev if r["country"] and not is_trusted(r["ip"])]
        for a, b in zip(ev, ev[1:]):
            if a["country"] != b["country"] and b["time"] - a["time"] <= timedelta(hours=1):
                out.append(finding("session-in-two-places", "high", f"{b['user']}: one session used from {a['country']} ({a['ip']}) and "
                                   f"{b['country']} ({b['ip']}) within an hour", user=b["user"], time=b["time"].isoformat()))
                break
    return out


def collect(args):
    if not args.log:
        raise InputError("need --log")
    rows, skipped = [], 0
    for p in args.log:
        recs, bad = load_records(p)
        skipped += bad
        for r in recs:
            n = normalise(r)
            if n and n["time"] and n["user"]:
                rows.append(n)
            else:
                skipped += 1
    if not rows:
        raise InputError("no sign-in records recognised (Entra, Okta or time/user/ip/result rows)")
    try:
        nets = [ipaddress.ip_network(x, strict=False) for x in args.trusted_ip]
    except ValueError as exc:
        raise InputError(f"--trusted-ip: {exc}") from exc
    findings = analyze(rows, nets, {u.lower() for u in args.break_glass})
    notes = []
    if skipped:
        notes.append(f"{skipped} record(s) were not readable as sign-ins; their content is unknown")
    if not any(r["lat"] is not None for r in rows):
        notes.append("no location data: impossible-travel was not evaluated")
    if not any(r["session"] for r in rows):
        notes.append("no session IDs: session-in-two-places was not evaluated")
    return findings, {"signins": len(rows), "users": len({r["user"].lower() for r in rows}), "skipped": skipped}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--log", action="append", default=[], help="sign-in log export (repeatable)")
        ap.add_argument("--trusted-ip", action="append", default=[], help="own VPN or proxy exit, CIDR (repeatable)")
        ap.add_argument("--break-glass", action="append", default=[], help="emergency account name (repeatable)")
    return run(argv, doc="Offline triage of identity provider sign-in logs.", schema=SCHEMA, configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
