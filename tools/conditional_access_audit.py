"""[SAFETY: read-only] conditional_access_audit — OFFLINE audit of Entra ID
sign-in policy exports. NO network.

Niche vs existing code: skills/entra_posture looks from outside,
oauth_grant_audit reads granted permissions, idp_signin_triage reads what
signed in. This tool reads the rules themselves and looks for the gap.

Inputs, JSON as Microsoft Graph returns them:
  --policies       /identity/conditionalAccess/policies   (required)
  --federation     /domains/{id}/federationConfiguration  (repeatable)
  --cross-tenant   /policies/crossTenantAccessPolicy/partners
  --authorization  /policies/authorizationPolicy

Checks on the policies: mfa-not-for-everyone (critical),
legacy-protocols-allowed (high), device-code-allowed (medium),
no-risk-based-policy (low), policy-only-reports (medium),
application-excluded-from-mfa (medium), trusted-location-skips-mfa (medium),
many-users-excluded (low), no-emergency-account (medium).
On the other exports: federated-mfa-trusted (medium), cross-tenant-sync-allowed
(high), anyone-can-invite-guests (medium), users-can-consent-to-apps (high),
users-can-create-apps (low).

Only enabled policies count as protection. Group members and named locations
are not in these exports, so an excluded group is reported by number, not
judged. Security defaults replace these policies in small tenants; when they
are on, the policy checks do not apply.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, load_json, run  # noqa: E402

SCHEMA = "secai.conditional-access-audit/1"
MAX_EXCLUDED = 5
LEGACY = {"exchangeActiveSync", "other"}


def _rows(path: str) -> list[dict]:
    d = load_json(path)
    d = d.get("value", [d]) if isinstance(d, dict) else d
    return [x for x in d if isinstance(x, dict)] if isinstance(d, list) else []


def _c(p: dict, *keys) -> list:
    node = p.get("conditions") or {}
    for k in keys:
        node = (node or {}).get(k) if isinstance(node, dict) else None
    return node if isinstance(node, list) else [] if node in (None, "") else [node]


def _grants(p: dict) -> set[str]:
    g = p.get("grantControls") or {}
    out = set(g.get("builtInControls") or [])
    if g.get("authenticationStrength"):
        out.add("mfa")
    return out


def _everyone(p: dict) -> bool:
    return "All" in _c(p, "users", "includeUsers")


def _all_apps(p: dict) -> bool:
    return "All" in _c(p, "applications", "includeApplications")


def _limited(p: dict) -> bool:
    """The policy applies only to some platforms, risks, networks or flows."""
    loc = _c(p, "locations", "includeLocations")
    return bool(_c(p, "platforms", "includePlatforms") and "all" not in _c(p, "platforms", "includePlatforms")) or \
        bool(_c(p, "signInRiskLevels") or _c(p, "userRiskLevels") or _c(p, "authenticationFlows", "transferMethods")) or \
        bool(loc and "All" not in loc)


def audit_policies(pols: list[dict]) -> list[dict]:
    out = []
    on = [p for p in pols if p.get("state") == "enabled"]
    for p in pols:
        if p.get("state") == "enabledForReportingButNotEnforced":
            out.append(finding("policy-only-reports", "medium", f"policy {p.get('displayName')!r} only reports; it blocks nothing"))

    def clients(p) -> set:
        return set(_c(p, "clientAppTypes")) or {"all"}
    main = [p for p in on if _everyone(p) and _all_apps(p) and "mfa" in _grants(p) and not _limited(p) and clients(p) & {"all", "browser"}]
    # OR with a weaker control means MFA is optional
    strict = [p for p in main if (p.get("grantControls") or {}).get("operator") != "OR" or _grants(p) == {"mfa"}]
    if not strict:
        why = "no enabled policy asks every user for a second factor in every application"
        if main:
            why = f"policy {main[0].get('displayName')!r} accepts another control instead of a second factor"
        out.append(finding("mfa-not-for-everyone", "critical" if not main else "high", why))
    for p in strict:
        n = p.get("displayName")
        apps = _c(p, "applications", "excludeApplications")
        if apps:
            out.append(finding("application-excluded-from-mfa", "medium", f"policy {n!r} leaves out {len(apps)} application(s); a token for one can "
                               "often be used further"))
        if _c(p, "locations", "excludeLocations"):
            out.append(finding("trusted-location-skips-mfa", "medium", f"policy {n!r} does not apply in {', '.join(map(str, _c(p, 'locations', 'excludeLocations')))}"))
        users = _c(p, "users", "excludeUsers")
        groups = _c(p, "users", "excludeGroups")
        if len(users) > MAX_EXCLUDED:
            out.append(finding("many-users-excluded", "low", f"policy {n!r} leaves out {len(users)} users"))
        if not users and not groups:
            out.append(finding("no-emergency-account", "medium", f"policy {n!r} has no exception at all; a fault in the second factor locks everyone out"))

    def blocks(p) -> bool:
        return "block" in _grants(p) and _everyone(p) and _all_apps(p)
    if not any(blocks(p) and LEGACY <= clients(p) for p in on):
        out.append(finding("legacy-protocols-allowed", "high", "no enabled policy blocks legacy protocols, which cannot ask for a second factor"))
    if not any(blocks(p) and "deviceCodeFlow" in ",".join(map(str, _c(p, "authenticationFlows", "transferMethods"))) for p in on):
        out.append(finding("device-code-allowed", "medium", "no enabled policy blocks the device code flow, which phishing uses to get tokens"))
    if not any(_c(p, "signInRiskLevels") or _c(p, "userRiskLevels") for p in on):
        out.append(finding("no-risk-based-policy", "low", "no enabled policy reacts to a risky user or sign-in (needs the premium licence)"))
    return out


def collect(args):
    pols = [p for p in _rows(args.policies) if "conditions" in p and "state" in p]
    if not pols:
        raise InputError("no conditional access policies found in --policies")
    out = audit_policies(pols)
    for f in args.federation:
        for d in _rows(f):
            if d.get("federatedIdpMfaBehavior") in ("acceptIfMfaDoneByFederatedIdp", None) and ("issuerUri" in d or "federatedIdpMfaBehavior" in d):
                out.append(finding("federated-mfa-trusted", "medium", f"domain {d.get('id') or d.get('displayName')}: a second factor claimed by the "
                                   "federated provider is accepted as it is"))
    for f in args.cross_tenant:
        for t in _rows(f):
            sync = ((t.get("identitySynchronization") or {}).get("userSyncInbound") or {}).get("isSyncAllowed")
            if sync:
                auto = (t.get("automaticUserConsentSettings") or {}).get("inboundAllowed")
                out.append(finding("cross-tenant-sync-allowed", "high", f"tenant {t.get('tenantId')} may create users here"
                                   + (" without their consent" if auto else "")))
    for f in args.authorization:
        for a in _rows(f):
            r = a.get("defaultUserRolePermissions") or {}
            if a.get("allowInvitesFrom") == "everyone":
                out.append(finding("anyone-can-invite-guests", "medium", "every user, guests included, may invite guests"))
            if any("user-default-legacy" in str(x) for x in r.get("permissionGrantPoliciesAssigned") or a.get("permissionGrantPolicyIdsAssignedToDefaultUserRole") or []):
                out.append(finding("users-can-consent-to-apps", "high", "users may grant any application access to their data (consent phishing)"))
            if r.get("allowedToCreateApps"):
                out.append(finding("users-can-create-apps", "low", "every user may register applications"))
    on = sum(p.get("state") == "enabled" for p in pols)
    return out, {"policies": len(pols), "enabled": on}, ["group members, named locations and security defaults are not part of these exports"]


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--policies", required=True, help="conditional access policies (JSON)")
        for flag, text in (("--federation", "federation configuration of a domain"), ("--cross-tenant", "cross-tenant partner settings"),
                           ("--authorization", "authorization policy")):
            ap.add_argument(flag, action="append", default=[], help=text + " (JSON, repeatable)")
    return run(argv, doc="Offline audit of Entra ID conditional access and related policies.", schema=SCHEMA, configure=configure,
               collect=collect)


if __name__ == "__main__":
    sys.exit(main())
