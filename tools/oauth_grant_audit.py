r"""[SAFETY: read-only] oauth_grant_audit — OFFLINE audit of third-party OAuth
grant/scope inventories (Microsoft Graph oauth2PermissionGrants exports
/ generic grant lists): scope risk classification, tenant admin consent,
application (all-user) permissions, comparison with an approved catalogue -> findings on
over-permission. NO network.

Input -> mechanism -> output:
  - Input : --grants JSON, two shapes recognised per entry:
            (a) Graph export: {"value":[{clientId, scope:"A B",
                consentType:"Principal"|"AllPrincipals", ...}]}
            (b) generic: [{"app_name"| "app_id", "permission_type":
                "delegated"|"application", "scope": "A B",
                "consent": "user"|"admin"}]
            Optional: --principals Graph JSON (id->displayName),
            --catalog JSON {app: {"approved_scopes":[...]}} or
            [{"app":..., "approved_scopes":[...]}]. Read-only.
  - Mechanism: each grant -> split scopes (whitespace) -> risk
            classification (Graph seed table + .ReadWrite.All/
            .Read.All/.FullControl.* suffix patterns; UNKNOWN = high + unknown flag,
            fail-closed) -> per-application aggregate (weights 40/20/10/2 +
            15 per application permission + 10 per admin consent) ->
            findings: tenant admin consent with critical scopes, critical application
            permissions, unregistered apps, scopes exceeding the
            catalogue, available ReadWrite->Read downgrades.
  - Output: JSON {schema, stats, apps, findings, notes}.

Checks:
  admin-consent-critical (high): tenant-wide consent (AllPrincipals/
                         admin) + a critical scope.
  app-permission-critical (high): permission_type application + scope
                         (access to all users without context).
  unapproved-app         (high): app not in the catalogue (needs
                         --catalog).
  excessive-scope        (high/medium): scopes outside approved_scopes
                         (severity = the highest risk of its scopes).
  over-broad-scope       (medium): X.ReadWrite granted while the
                         catalogue only approves X.Read — a downgrade
                         downgrade.
  app-aggregate-critical (high): aggregate score >= 100 (CRITICAL).
  scope-unknown          (high): scopes outside the table & patterns — need
                         manual classification (fail-closed, not silent).

Fail-closed:
  - broken --grants/--catalog/--principals JSON -> exit 2.
  - zero recognised grants (all shapes unknown) -> exit 2.
  - unknown scopes = a high finding + unknown flag (never
    assumed clear).
  - STALE GRANT detection (unused for 90 days) needs sign-in logs that
    are NOT in the inventory — reported as a limitation in notes,
    not a false finding.

Anti-FP: scope matching is case-insensitive exact tokens; suffix patterns
only for standard Graph forms; --fail-on default medium.

Exit: 0 clean; 1 findings >= --fail-on (default medium); 2 input error.

Usage:
  python tools/oauth_grant_audit.py --grants grants.json --out audit.json
  python tools/oauth_grant_audit.py --grants grants.json \
      --principals sp.json --catalog approved.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCHEMA = "secai.oauth-grant-audit/1"
MAX_FILE_BYTES = 64 * 1024 * 1024

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
RISK_WEIGHT = {"critical": 40, "high": 20, "medium": 10, "low": 2}

CRITICAL_SCOPES = {
    "Directory.ReadWrite.All", "RoleManagement.ReadWrite.Directory",
    "Application.ReadWrite.All", "AppRoleAssignment.ReadWrite.All",
    "Mail.ReadWrite", "Mail.Send", "Files.ReadWrite.All",
    "Sites.FullControl.All", "User.ReadWrite.All", "Group.ReadWrite.All",
    "MailboxSettings.ReadWrite", "full_access_as_app",
}
HIGH_SCOPES = {
    "Mail.Read", "Mail.Read.Shared", "Calendars.ReadWrite",
    "Contacts.ReadWrite", "Files.Read.All", "Sites.Read.All",
    "User.Read.All", "Group.Read.All", "Directory.Read.All",
    "AuditLog.Read.All", "SecurityEvents.ReadWrite.All",
    "TeamSettings.ReadWrite.All",
}
MEDIUM_SCOPES = {
    "Calendars.Read", "Contacts.Read", "Files.ReadWrite",
    "Sites.ReadWrite.All", "Tasks.ReadWrite", "Notes.ReadWrite.All",
    "Chat.ReadWrite", "ChannelMessage.Send", "Team.ReadBasic.All",
}
LOW_SCOPES = {
    "User.Read", "openid", "profile", "email", "offline_access",
    "Calendars.Read.Shared", "People.Read", "User.ReadBasic.All",
}

READWRITE_PATTERNS = (".ReadWrite.All", ".FullControl.All",
                      ".FullControl")
READ_ALL_PATTERN = ".Read.All"


def classify_scope(scope: str) -> "tuple[str, bool]":
    """(risk, unknown) — case-insensitive; standard Graph suffix patterns."""
    s = scope.strip()
    if not s:
        return "low", False
    low = s.lower()
    if s in CRITICAL_SCOPES or low == "*" or low == "all":
        return "critical", False
    if s in HIGH_SCOPES:
        return "high", False
    if s in MEDIUM_SCOPES:
        return "medium", False
    if s in LOW_SCOPES:
        return "low", False
    if low.endswith(tuple(p.lower() for p in READWRITE_PATTERNS)):
        return "critical", False
    if low.endswith(READ_ALL_PATTERN.lower()):
        return "high", False
    if low.endswith(".readwrite"):
        return "medium", False
    if low.endswith(".read"):
        return "medium", False
    return "high", True  # unknown = fail-closed, not clear


def _norm_consent(consent: str) -> str:
    c = (consent or "").strip().lower()
    if c in ("allprincipals", "admin", "adminconsent"):
        return "admin"
    return "user"


def _norm_type(ptype: str) -> str:
    t = (ptype or "").strip().lower()
    if t in ("application", "approle", "role", "app"):
        return "application"
    return "delegated"


def _parse_grants(doc: "dict | list") -> "tuple[list[dict], int]":
    """Return (normalised grants, number of foreign-shaped entries)."""
    if isinstance(doc, dict):
        raw = doc.get("value", [])
        shape = "graph"
    elif isinstance(doc, list):
        raw = doc
        shape = "flat"
    else:
        return [], 1
    grants: "list[dict]" = []
    foreign = 0
    for ent in raw:
        if not isinstance(ent, dict):
            foreign += 1
            continue
        if shape == "graph":
            app = ent.get("clientId") or ""
            scopes = (ent.get("scope") or "")
            consent = _norm_consent(ent.get("consentType", ""))
            ptype = "delegated"
        else:
            app = ent.get("app_name") or ent.get("app") or \
                ent.get("app_id") or ent.get("clientId") or ""
            scopes = (ent.get("scope") or "")
            consent = _norm_consent(ent.get("consent", ""))
            ptype = _norm_type(ent.get("permission_type", ""))
        if not app or not str(scopes).strip():
            foreign += 1
            continue
        grants.append({"app": str(app), "ptype": ptype,
                       "scopes": str(scopes).split(),
                       "consent": consent})
    return grants, foreign


def _parse_catalog(doc: "object") -> "dict[str, set[str]]":
    cat: "dict[str, set[str]]" = {}
    if isinstance(doc, dict):
        if isinstance(doc.get("apps"), dict):
            doc = doc["apps"]
        for name, val in doc.items():
            if isinstance(val, dict):
                scopes = val.get("approved_scopes", [])
            else:
                scopes = val or []
            cat[str(name)] = {str(s) for s in scopes}
    elif isinstance(doc, list):
        for ent in doc:
            if isinstance(ent, dict):
                name = ent.get("app") or ent.get("name") or ""
                cat[str(name)] = {str(s) for s in
                                  ent.get("approved_scopes", [])}
    return cat


def audit(grants: "list[dict]", cat: "dict[str, set[str]]",
          principals: "dict[str, str] | None") -> \
        "tuple[list[dict], list[dict], dict]":
    findings: "list[dict]" = []
    apps: "dict[str, dict]" = {}
    stats: "dict[str, int]" = {"critical": 0, "high": 0, "medium": 0,
                               "low": 0, "unknown": 0, "grants": 0,
                               "foreign_entries": 0}

    def app_rec(name: str) -> dict:
        return apps.setdefault(name, {
            "app": name, "scopes": {}, "score": 0, "aggregate": "LOW",
            "application_permissions": 0, "admin_consents": 0})

    for g in grants:
        stats["grants"] += 1
        display = (principals or {}).get(g["app"], g["app"])
        rec = app_rec(display)
        for scope in g["scopes"]:
            risk, unknown = classify_scope(scope)
            stats[risk] += 1
            if unknown:
                stats["unknown"] += 1
            cur = rec["scopes"].get(scope)
            if cur is None or SEV_ORDER[risk] > SEV_ORDER[cur["risk"]]:
                rec["scopes"][scope] = {"risk": risk,
                                        "unknown": unknown,
                                        "ptype": g["ptype"],
                                        "consent": g["consent"]}
            if g["ptype"] == "application":
                rec["application_permissions"] += 1
            if g["consent"] == "admin":
                rec["admin_consents"] += 1
            # findings per scope
            if g["consent"] == "admin" and risk == "critical":
                findings.append({
                    "check": "admin-consent-critical", "severity": "high",
                    "app": display, "scope": scope,
                    "message": f"CRITICAL scope '{scope}' approved "
                               "tenant-wide (AllPrincipals) — every "
                               "user is affected; verify the need & the "
                               "publisher.",
                })
            if g["ptype"] == "application" and risk == "critical":
                findings.append({
                    "check": "app-permission-critical", "severity": "high",
                    "app": display, "scope": scope,
                    "message": f"critical APPLICATION permission '{scope}' "
                               "— access to ALL users' data without user "
                               "context; review it every quarter.",
                })
            if unknown:
                findings.append({
                    "check": "scope-unknown", "severity": "high",
                    "app": display, "scope": scope,
                    "message": f"scope '{scope}' is not in the table & "
                               "patterns — needs manual classification "
                               "(fail-closed, not assumed clear).",
                })
        # catalogue diff
        if cat:
            approved = cat.get(display) or cat.get(g["app"])
            if approved is None:
                findings.append({
                    "check": "unapproved-app", "severity": "high",
                    "app": display,
                    "message": f"app '{display}' is not in the "
                               "approved catalogue — review & revoke or "
                               "register it officially.",
                })
            else:
                actual = set(g["scopes"])
                excess = actual - approved
                if excess:
                    worst = max(
                        (classify_scope(s)[0] for s in excess),
                        key=lambda r: SEV_ORDER[r])
                    findings.append({
                        "check": "excessive-scope",
                        "severity": "high"
                        if SEV_ORDER[worst] >= SEV_ORDER["high"]
                        else "medium",
                        "app": display,
                        "message": f"{len(excess)} scopes outside the approved "
                                   f"approved: {sorted(excess)[:8]} — "
                                   "remove them or update the catalogue.",
                    })
                for s in actual & approved:
                    low_s = s.lower()
                    if low_s.endswith(".readwrite"):
                        twin = s[:-len(".ReadWrite")] + ".Read"
                        if twin in approved:
                            findings.append({
                                "check": "over-broad-scope",
                                "severity": "medium", "app": display,
                                "message": f"'{s}' granted although the "
                                           f"catalogue approves '{twin}' "
                                           "— downgrade to minimise scope.",
                            })

    # score aggregation per application
    for rec in apps.values():
        score = 0
        for info in rec["scopes"].values():
            score += RISK_WEIGHT.get(info["risk"], 10)
        score += rec["application_permissions"] * 15
        score += rec["admin_consents"] * 10
        rec["score"] = score
        rec["aggregate"] = ("CRITICAL" if score >= 100
                            else "HIGH" if score >= 60
                            else "MEDIUM" if score >= 30 else "LOW")
        if rec["aggregate"] == "CRITICAL":
            findings.append({
                "check": "app-aggregate-critical", "severity": "high",
                "app": rec["app"],
                "message": f"aggregate score {score} (CRITICAL) — the most dangerous "
                           "scope/permission combination; prioritise "
                           "reviewing this app.",
            })
    findings_out = sorted(
        findings,
        key=lambda f: (-SEV_ORDER.get(f["severity"], 0),
                       f["check"], f.get("app", "")))
    apps_out = sorted(apps.values(), key=lambda r: -r["score"])
    for rec in apps_out:
        rec["scopes"] = [
            {"scope": s, **info}
            for s, info in sorted(rec["scopes"].items(),
                                  key=lambda kv:
                                  (-SEV_ORDER[kv[1]["risk"]], kv[0]))]
    return findings_out, apps_out, stats


def _load_json(path: str, label: str) -> "object":
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"{label} file not found: {p}")
    if p.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"{label} file too large")
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"corrupt JSON {label}: {exc}") from exc


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline OAuth grant/scope inventory audit, zero "
                    "network.")
    ap.add_argument("--grants", required=True,
                    help="Graph oauth2PermissionGrants export JSON OR "
                         "a generic grant array")
    ap.add_argument("--principals", default=None,
                    help="Graph servicePrincipals JSON (id->name, "
                         "optional)")
    ap.add_argument("--catalog", default=None,
                    help="approved app catalogue JSON (optional)")
    ap.add_argument("--fail-on", default="medium",
                    choices=["info", "low", "medium", "high", "critical"])
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    try:
        grants_doc = _load_json(args.grants, "grants")
        principals: "dict[str, str] | None" = None
        if args.principals:
            sp = _load_json(args.principals, "principals")
            if isinstance(sp, dict):
                principals = {
                    str(s.get("id", "")): str(s.get("displayName", ""))
                    for s in sp.get("value", []) if isinstance(s, dict)
                    and s.get("id")}
        cat: "dict[str, set[str]]" = {}
        if args.catalog:
            cat = _parse_catalog(_load_json(args.catalog, "catalog"))
    except ValueError as exc:
        print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
              file=sys.stderr)
        return 2

    grants, foreign = _parse_grants(grants_doc)
    if not grants:
        print(json.dumps({
            "schema": SCHEMA,
            "error": "zero recognised grants (shape does not match: Graph "
                     "{\"value\": [...]} or a generic array) — "
                     "fail-closed",
        }), file=sys.stderr)
        return 2

    findings, apps_out, stats = audit(grants, cat, principals)
    stats["foreign_entries"] = foreign
    stats["apps"] = len(apps_out)

    threshold = SEV_ORDER[args.fail_on]
    hit = [f for f in findings
           if SEV_ORDER.get(f["severity"], 0) >= threshold]

    notes = [
        "analysis of an ALREADY exported inventory — LIVE enumeration via the Graph "
        "API is not ported (the network side of the internal reference); export first in "
        "the lab, audit here.",
        "STALE GRANT detection (no API activity for 90 days) needs "
        "servicePrincipal sign-in logs that are not in this inventory — "
        "a limitation, not cleanliness.",
        "unknown scopes are reported as scope-unknown (high) — never "
        "assumed clear; extend the table when there are new vendor "
        "scopes.",
        "revoking critical business integrations without coordination = service "
        "disruption — a remediation plan needs an owner (cf. METHODS).",
    ]
    if stats.get("unknown"):
        notes.append(f"{stats['unknown']} unknown scopes need manual "
                     "classification before a final verdict.")

    report = {
        "schema": SCHEMA,
        "stats": stats,
        "apps": apps_out,
        "findings": findings,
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
