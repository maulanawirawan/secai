"""[SAFETY: read-only] cloud_audit_triage — OFFLINE triage of Entra ID audit
logs, the Azure Activity Log and Google Cloud audit logs. NO network.

Niche vs existing code: cloudtrail_scan does this for AWS CloudTrail;
idp_signin_triage reads sign-ins. This tool reads what was changed.

Input: --log FILE (JSON, wrapped JSON or JSON lines; repeatable). The three
formats are recognised per record and may be mixed.

Checks: privileged-role-assigned, application-credential-added,
application-permission-granted, federation-changed, access-policy-weakened,
mfa-disabled, tenant-access-elevated, logging-impaired, remote-command-on-vm,
storage-keys-read, disk-export, service-account-key-created,
public-access-granted, open-to-the-world, key-destroyed, denied-burst
(10 or more refusals for one identity), mass-delete (50 or more deletions by
one identity).

Only successful operations count, except for denied-burst. Deployment
accounts do the same things every day: name them with --allow.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, load_records, run  # noqa: E402

SCHEMA = "secai.cloud-audit-triage/1"
DENIED, DELETES = 10, 50
STRONG_ROLE = re.compile(
    r"global admin|privileged role|privileged authentication|application admin|cloud application|exchange admin|"
    r"security admin|conditional access admin|hybrid identity|user admin|authentication admin|intune admin|"
    r"roles/(owner|editor|iam\.\w*admin|iam\.serviceAccountTokenCreator|iam\.serviceAccountUser|resourcemanager\.\w+admin)", re.I)
# (pattern on the operation, check, severity, text)
ENTRA = [
    (r"^add service principal credentials|certificates and secrets management", "application-credential-added", "high",
     "a new secret or certificate lets its holder sign in as the application"),
    (r"^add app role assignment to service principal|^consent to application|^add delegated permission grant", "application-permission-granted",
     "medium", "an application received permissions"),
    (r"^set (federation settings on|domain authentication)|^set company.*federat", "federation-changed", "critical",
     "whoever controls the new federation can sign in as any user of the domain"),
    (r"^(delete|update) conditional access policy|^delete named location|^delete policy", "access-policy-weakened", "high",
     "a sign-in condition was removed or changed"),
    (r"^disable strong authentication", "mfa-disabled", "high", "the second factor was turned off"),
    (r"^add (eligible |scoped )?member to role", "privileged-role-assigned", "medium", "a directory role was assigned"),
    (r"^add owner to (application|service principal)", "application-permission-granted", "medium", "a new owner can add credentials"),
]
AZURE = [
    (r"^microsoft\.authorization/elevateaccess/action$", "tenant-access-elevated", "critical", "a directory administrator took control of all subscriptions"),
    (r"^microsoft\.authorization/roleassignments/write$", "privileged-role-assigned", "high", "a resource role was assigned"),
    (r"^microsoft\.insights/(diagnosticsettings|logprofiles)/delete$|^microsoft\.operationalinsights/workspaces/delete$|"
     r"^microsoft\.network/networkwatchers/flowlogs/delete$", "logging-impaired", "high", "logging was removed"),
    (r"^microsoft\.compute/virtualmachines/(runcommands?/(action|write)|extensions/write)$", "remote-command-on-vm", "high",
     "code can be run on the machine with this operation"),
    (r"/listkeys/action$|/listaccountsas/action$|/listservicesas/action$", "storage-keys-read", "medium", "access keys were read"),
    (r"^microsoft\.compute/(disks|snapshots)/begingetaccess/action$", "disk-export", "high", "a download link for a disk was created"),
    (r"^microsoft\.keyvault/(vaults/accesspolicies/write|vaults/delete)$", "access-policy-weakened", "high", "access to a key vault changed"),
    (r"^microsoft\.security/(pricings/write|securitycontacts/delete|autoprovisioningsettings/write)$", "logging-impaired", "medium",
     "the protection plan changed"),
]
GCP = [
    (r"createserviceaccountkey$|uploadserviceaccountkey$", "service-account-key-created", "high", "a long-lived key for a service account was created"),
    (r"configservicev2\.(deletesink|updatesink|deletebucket|createexclusion|updateexclusion)$|loggingservicev2\.deletelog$", "logging-impaired",
     "high", "log export or retention changed"),
    (r"destroycryptokeyversion$", "key-destroyed", "high", "a key version was scheduled for destruction"),
    (r"compute\.instances\.setmetadata$|compute\.projects\.setcommoninstancemetadata$", "remote-command-on-vm", "medium",
     "startup scripts and login keys are set this way"),
    (r"cloudsql\.instances\.export$|compute\.images\.(insert|setiampolicy)$|compute\.snapshots\.setiampolicy$", "disk-export", "medium",
     "data can leave the project this way"),
]


def _text(x) -> str:
    return json.dumps(x, ensure_ascii=False, default=str)


def normalise(r: dict) -> "dict | None":
    """-> {src, op, ok, denied, who, ip, time, target, raw} or None."""
    p = r.get("protoPayload")
    if isinstance(p, dict) and p.get("methodName"):
        st = p.get("status") if isinstance(p.get("status"), dict) else {}
        code = st.get("code") or 0
        return {"src": "gcp", "op": p["methodName"], "ok": not code, "denied": code == 7,
                "who": str((p.get("authenticationInfo") or {}).get("principalEmail") or "?"),
                "ip": str((p.get("requestMetadata") or {}).get("callerIp") or ""), "time": str(r.get("timestamp") or ""),
                "target": str(p.get("resourceName") or ""), "raw": p}
    if "activityDisplayName" in r:
        by = r.get("initiatedBy") or {}
        u, a = by.get("user") or {}, by.get("app") or {}
        res = str(r.get("result") or "").lower()
        return {"src": "entra", "op": str(r["activityDisplayName"]).strip(), "ok": res in ("success", ""), "denied": False,
                "who": str(u.get("userPrincipalName") or a.get("displayName") or a.get("servicePrincipalId") or "?"),
                "ip": str(u.get("ipAddress") or ""), "time": str(r.get("activityDateTime") or ""),
                "target": ", ".join(str(t.get("displayName") or t.get("userPrincipalName") or t.get("id") or "")
                                    for t in r.get("targetResources") or [] if isinstance(t, dict)), "raw": r}
    op = r.get("operationName")
    op = op.get("value") if isinstance(op, dict) else op or r.get("OperationNameValue")
    if isinstance(op, str) and "/" in op:
        st = r.get("status")
        st = st.get("value") if isinstance(st, dict) else st or r.get("resultType") or r.get("ActivityStatusValue") or ""
        st = str(st).lower()
        return {"src": "azure", "op": op, "ok": st in ("succeeded", "success", "accepted", ""),
                "denied": "forbidden" in _text(r).lower() or "authorizationfailed" in _text(r).lower(),
                "who": str(r.get("caller") or r.get("Caller") or "?"), "ip": str(r.get("callerIpAddress") or r.get("CallerIpAddress") or ""),
                "time": str(r.get("eventTimestamp") or r.get("time") or r.get("TimeGenerated") or ""),
                "target": str(r.get("resourceId") or r.get("ResourceId") or ""), "raw": r}
    return None


def judge(e: dict) -> "tuple[str, str, str] | None":
    low, raw = e["op"].lower(), e["raw"]
    if e["src"] == "gcp" and re.search(r"setiampolic(y|ies)$|setiampermissions$", low):
        deltas = re.findall(r"\{[^{}]*\"member\"[^{}]*\}", _text(raw))
        added = [json.loads(x) for x in deltas if '"ADD"' in x]
        if any(x.get("member") in ("allUsers", "allAuthenticatedUsers") for x in added):
            return "public-access-granted", "critical", "everyone on the internet received access"
        if any(STRONG_ROLE.search(str(x.get("role"))) for x in added):
            return "privileged-role-assigned", "high", "a powerful role was granted: " + ", ".join(sorted({x["role"] for x in added}))
        return None
    if e["src"] == "gcp" and re.search(r"compute\.firewalls\.(insert|patch|update)$", low):
        return ("open-to-the-world", "high", "a firewall rule accepts any source") if '"0.0.0.0/0"' in _text(raw) else None
    if e["src"] == "azure" and "/securityrules/write" in low or e["src"] == "azure" and low.endswith("networksecuritygroups/write"):
        t = _text(raw).replace("\\", "")
        if re.search(r'"sourceAddressPrefix"\s*:\s*"(\*|0\.0\.0\.0/0|Internet)"', t) and re.search(r'"access"\s*:\s*"Allow"', t):
            return "open-to-the-world", "high", "a network rule accepts any source"
        return None
    for rx, check, sev, text in {"entra": ENTRA, "azure": AZURE, "gcp": GCP}[e["src"]]:
        if re.search(rx, low):
            if check == "privileged-role-assigned" and e["src"] == "entra" and STRONG_ROLE.search(_text(raw)):
                sev, text = "high", "a powerful directory role was assigned"
            return check, sev, text
    return None


def analyze(events: list[dict], allow: "set[str] | None" = None) -> list[dict]:
    allow = {a.lower() for a in allow or set()}
    out, denied, deletes, seen = [], Counter(), Counter(), Counter()
    for e in events:
        if e["who"].lower() in allow:
            continue
        if e["denied"] and not e["ok"]:
            denied[e["who"]] += 1
        if not e["ok"]:
            continue
        if re.search(r"(?:^|[./])delete\w*$", e["op"], re.I) or e["op"].lower().endswith("/delete"):
            deletes[e["who"]] += 1
        hit = judge(e)
        if hit:
            key = (hit[0], e["who"], e["op"], e["target"])
            seen[key] += 1
            if seen[key] == 1:
                out.append(finding(hit[0], hit[1], f"{e['who']}: {e['op']}" + (f" on {e['target'][:120]}" if e["target"] else "") + f"; {hit[2]}",
                                   who=e["who"], ip=e["ip"], time=e["time"], source=e["src"]))
    for who, n in sorted(denied.items()):
        if n >= DENIED:
            out.append(finding("denied-burst", "medium", f"{who}: {n} refused operations", who=who))
    for who, n in sorted(deletes.items()):
        if n >= DELETES:
            out.append(finding("mass-delete", "high", f"{who}: {n} deletions", who=who))
    return out


def collect(args):
    if not args.log:
        raise InputError("need --log")
    events, skipped = [], 0
    for p in args.log:
        recs, bad = load_records(p)
        skipped += bad
        for r in recs:
            e = normalise(r)
            if e:
                events.append(e)
            else:
                skipped += 1
    if not events:
        raise InputError("no Entra audit, Azure Activity or Google Cloud audit records recognised")
    notes = [f"{skipped} record(s) were not recognised; their content is unknown"] if skipped else []
    return analyze(events, set(args.allow)), {"events": len(events), "skipped": skipped,
                                              "by_source": dict(sorted(Counter(e["src"] for e in events).items()))}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--log", action="append", default=[], help="audit log export (repeatable)")
        ap.add_argument("--allow", action="append", default=[], help="identity that does planned changes (repeatable)")
    return run(argv, doc="Offline triage of Entra, Azure and Google Cloud audit logs.", schema=SCHEMA, configure=configure,
               collect=collect)


if __name__ == "__main__":
    sys.exit(main())
