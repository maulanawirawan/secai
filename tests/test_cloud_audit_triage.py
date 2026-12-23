"""cloud_audit_triage — Entra audit, Azure Activity and Google Cloud logs."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import cloud_audit_triage as m  # noqa: E402


def entra(act, result="success", by="admin@own.test", target="app1", props=()):
    return {"activityDateTime": "2026-12-01T10:00:00Z", "activityDisplayName": act, "result": result,
            "initiatedBy": {"user": {"userPrincipalName": by, "ipAddress": "203.0.113.9"}},
            "targetResources": [{"displayName": target, "modifiedProperties": [{"displayName": k, "newValue": v} for k, v in props]}]}


def azure(op, status="Succeeded", by="admin@own.test", body=None):
    return {"eventTimestamp": "2026-12-01T10:00:00Z", "operationName": {"value": op}, "status": {"value": status}, "caller": by,
            "resourceId": "/subscriptions/1/x", "properties": body or {}}


def gcp(method, by="admin@own.test", code=None, **pp):
    return {"timestamp": "2026-12-01T10:00:00Z", "resource": {"type": "project"},
            "protoPayload": {"@type": "type.googleapis.com/google.cloud.audit.AuditLog", "methodName": method,
                             "authenticationInfo": {"principalEmail": by}, "status": {"code": code} if code else {}, **pp}}


def _run(tmp_path, rows, *extra):
    p, o = tmp_path / "l.jsonl", tmp_path / "o.json"
    p.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
    o.unlink(missing_ok=True)
    code = m.main(["--log", str(p), "--out", str(o), *extra])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": [], "notes": []}
    return code, {(f["check"], f["severity"]) for f in d["findings"]}, d


@pytest.mark.parametrize("want,sev,row", [
    ("privileged-role-assigned", "high", entra("Add member to role", props=[("Role.DisplayName", '"Global Administrator"')])),
    ("privileged-role-assigned", "medium", entra("Add member to role", props=[("Role.DisplayName", '"Reports Reader"')])),
    ("application-credential-added", "high", entra("Add service principal credentials")),
    ("application-credential-added", "high", entra("Update application \u2013 Certificates and secrets management ")),
    ("federation-changed", "critical", entra("Set federation settings on domain")),
    ("access-policy-weakened", "high", entra("Delete conditional access policy")),
    ("mfa-disabled", "high", entra("Disable Strong Authentication")),
    ("privileged-role-assigned", "high", azure("Microsoft.Authorization/roleAssignments/write")),
    ("tenant-access-elevated", "critical", azure("Microsoft.Authorization/elevateAccess/Action")),
    ("logging-impaired", "high", azure("microsoft.insights/diagnosticSettings/delete")),
    ("remote-command-on-vm", "high", azure("Microsoft.Compute/virtualMachines/runCommand/action")),
    ("storage-keys-read", "medium", azure("Microsoft.Storage/storageAccounts/listKeys/action")),
    ("disk-export", "high", azure("Microsoft.Compute/snapshots/beginGetAccess/action")),
    ("service-account-key-created", "high", gcp("google.iam.admin.v1.CreateServiceAccountKey")),
    ("logging-impaired", "high", gcp("google.logging.v2.ConfigServiceV2.DeleteSink")),
    ("public-access-granted", "critical", gcp("storage.setIamPermissions", serviceData={"policyDelta": {"bindingDeltas": [
        {"action": "ADD", "role": "roles/storage.objectViewer", "member": "allUsers"}]}})),
    ("privileged-role-assigned", "high", gcp("SetIamPolicy", serviceData={"policyDelta": {"bindingDeltas": [
        {"action": "ADD", "role": "roles/owner", "member": "user:x@y"}]}})),
    ("open-to-the-world", "high", gcp("v1.compute.firewalls.insert", request={"sourceRanges": ["0.0.0.0/0"]}))])
def test_each_event(tmp_path, want, sev, row):
    _, checks, _ = _run(tmp_path, [row])
    assert checks == {(want, sev)}


def test_routine_activity_is_silent(tmp_path):
    rows = [entra("Update user"), entra("Add member to group"), azure("Microsoft.Compute/virtualMachines/read"),
            azure("Microsoft.Compute/virtualMachines/start/action"), gcp("storage.objects.get"),
            gcp("SetIamPolicy", serviceData={"policyDelta": {"bindingDeltas": [
                {"action": "REMOVE", "role": "roles/owner", "member": "user:x@y"}]}}),
            gcp("v1.compute.firewalls.insert", request={"sourceRanges": ["10.0.0.0/8"]}),
            entra("Add service principal credentials", result="failure")]
    assert _run(tmp_path, rows)[:2] == (0, set())
    assert _run(tmp_path, [azure("Microsoft.Authorization/roleAssignments/write", by="iac@own.test")],
                "--allow", "iac@own.test")[1] == set()


def test_denied_burst(tmp_path):
    rows = [gcp("storage.buckets.list", code=7, by="x@own.test") for _ in range(12)]
    assert ("denied-burst", "medium") in _run(tmp_path, rows)[1]


def test_mass_delete(tmp_path):
    rows = [gcp("storage.objects.delete", by="x@own.test") for _ in range(60)]
    assert ("mass-delete", "high") in _run(tmp_path, rows)[1]


def test_unknown_records(tmp_path):
    assert _run(tmp_path, [{"a": 1}])[0] == 2
    assert any("1 record" in n for n in _run(tmp_path, [{"a": 1}, azure("x/read")])[2]["notes"])
