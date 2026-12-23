"""conditional_access_audit — policy exports with one gap at a time."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import conditional_access_audit as m  # noqa: E402


def pol(name, state="enabled", users=None, apps=("All",), clients=("all",), grant=("mfa",), **cond):
    return {"displayName": name, "state": state, "conditions": {
        "users": {"includeUsers": ["All"], "excludeUsers": ["breakglass"], **(users or {})},
        "applications": {"includeApplications": list(apps)}, "clientAppTypes": list(clients), **cond},
        "grantControls": {"operator": "OR", "builtInControls": list(grant)}}


GOOD = [pol("MFA for all"), pol("Block legacy", clients=("exchangeActiveSync", "other"), grant=("block",)),
        pol("Block device code", grant=("block",), authenticationFlows={"transferMethods": "deviceCodeFlow"}),
        pol("Risky sign-ins", signInRiskLevels=["high"])]


def _run(tmp_path, pols, *extra):
    p, o = tmp_path / "p.json", tmp_path / "o.json"
    p.write_text(json.dumps({"value": pols}), encoding="utf-8")
    o.unlink(missing_ok=True)
    code = m.main(["--policies", str(p), "--out", str(o), *extra])
    return code, {f["check"] for f in json.loads(o.read_text(encoding="utf-8"))["findings"]} if o.exists() else set()


def test_complete_baseline_is_clean(tmp_path):
    assert _run(tmp_path, GOOD) == (0, set())


def test_gaps(tmp_path):
    assert "mfa-not-for-everyone" in _run(tmp_path, GOOD[1:])[1]
    assert "legacy-protocols-allowed" in _run(tmp_path, [GOOD[0], *GOOD[2:]])[1]
    assert "device-code-allowed" in _run(tmp_path, GOOD[:2] + GOOD[3:])[1]
    r = [{**GOOD[0], "state": "enabledForReportingButNotEnforced"}, *GOOD[1:]]
    assert {"mfa-not-for-everyone", "policy-only-reports"} <= _run(tmp_path, r)[1]


def test_holes_inside_the_main_policy(tmp_path):
    def main_with(**kw):
        p = copy.deepcopy(GOOD[0])
        for k, v in kw.items():
            p["conditions"][k].update(v) if isinstance(p["conditions"].get(k), dict) else p["conditions"].__setitem__(k, v)
        return _run(tmp_path, [p, *GOOD[1:]])[1]
    assert "application-excluded-from-mfa" in main_with(applications={"excludeApplications": ["app-1"]})
    assert "trusted-location-skips-mfa" in main_with(locations={"includeLocations": ["All"], "excludeLocations": ["AllTrusted"]})
    assert "many-users-excluded" in main_with(users={"excludeUsers": [str(i) for i in range(9)]})
    assert "no-emergency-account" in main_with(users={"excludeUsers": []})


def test_other_exports(tmp_path):
    d, c, a = tmp_path / "d.json", tmp_path / "c.json", tmp_path / "a.json"
    d.write_text(json.dumps({"value": [{"id": "own.test", "federatedIdpMfaBehavior": "acceptIfMfaDoneByFederatedIdp"}]}))
    c.write_text(json.dumps({"value": [{"tenantId": "t", "identitySynchronization": {"userSyncInbound": {"isSyncAllowed": True}},
                                        "automaticUserConsentSettings": {"inboundAllowed": True}}]}))
    a.write_text(json.dumps({"allowInvitesFrom": "everyone", "defaultUserRolePermissions": {
        "allowedToCreateApps": True, "permissionGrantPoliciesAssigned": ["ManagePermissionGrantsForSelf.microsoft-user-default-legacy"]}}))
    _, checks = _run(tmp_path, GOOD, "--federation", str(d), "--cross-tenant", str(c), "--authorization", str(a))
    assert checks == {"federated-mfa-trusted", "cross-tenant-sync-allowed", "anyone-can-invite-guests", "users-can-create-apps",
                      "users-can-consent-to-apps"}


def test_input_errors(tmp_path):
    assert _run(tmp_path, [])[0] == 2
    assert _run(tmp_path, [{"x": 1}])[0] == 2
