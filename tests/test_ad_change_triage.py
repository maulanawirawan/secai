"""ad_change_triage — directory changes and ticket attacks in Security logs."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ad_change_triage as m  # noqa: E402

NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def ev(eid, minute=0, **data):
    rows = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
    return (f'<Event xmlns="{NS}"><System><EventID>{eid}</EventID><TimeCreated SystemTime="2026-12-01T10:{minute:02d}:00.000Z"/>'
            f'<Channel>Security</Channel><Computer>dc1.own.test</Computer></System><EventData>{rows}</EventData></Event>')


def mod(attr, cls="user", who="mallory", dn="CN=x,DC=own,DC=test", value="v", op="%%14674"):
    return ev(5136, SubjectUserName=who, ObjectDN=dn, ObjectClass=cls, AttributeLDAPDisplayName=attr, AttributeValue=value,
              OperationType=op)


def _run(tmp_path, events, *extra):
    p, o = tmp_path / "s.xml", tmp_path / "o.json"
    p.write_text("<Events>" + "".join(events) + "</Events>", encoding="utf-8")
    o.unlink(missing_ok=True)
    code = m.main(["--log", str(p), "--out", str(o), *extra])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": [], "notes": []}
    return code, {f["check"] for f in d["findings"]}, d


CASES = [
    ("shadow-credentials", mod("msDS-KeyCredentialLink")),
    ("delegation-to-computer", mod("msDS-AllowedToActOnBehalfOfOtherIdentity", "computer")),
    ("domain-permissions-changed", mod("nTSecurityDescriptor", "domainDNS")),
    ("group-policy-changed", mod("gPCMachineExtensionNames", "groupPolicyContainer")),
    ("group-policy-linked", mod("gPLink", "organizationalUnit")),
    ("managed-account-takeover", mod("msDS-ManagedAccountPrecededByLink", "msDS-DelegatedManagedServiceAccount")),
    ("managed-account-created", ev(5137, SubjectUserName="mallory", ObjectDN="CN=d", ObjectClass="msDS-DelegatedManagedServiceAccount")),
    ("rogue-domain-controller", ev(5137, SubjectUserName="mallory", ObjectDN="CN=NTDS Settings,CN=X,CN=Sites", ObjectClass="nTDSDSA")),
    ("rogue-domain-controller", ev(4742, SubjectUserName="mallory", TargetUserName="PC7$",
                                   ServicePrincipalNames="GC/pc7.own.test/own.test")),
    ("trust-changed", ev(4706, SubjectUserName="mallory", DomainName="evil.test")),
    ("machine-renamed-to-dc-style", ev(4781, SubjectUserName="mallory", OldTargetUserName="PC7$", NewTargetUserName="DC1")),
    ("machine-password-reset-anonymously", ev(4742, SubjectUserName="ANONYMOUS LOGON", TargetUserName="DC1$", PasswordLastSet="now")),
    ("machine-account-created-by-user", ev(4741, SubjectUserName="mallory", TargetUserName="NEW1$")),
    ("asrep-roasting", ev(4768, TargetUserName="svc", PreAuthType="0", TicketEncryptionType="0x17", Status="0x0", IpAddress="10.0.0.9")),
    ("coercion-attempt", ev(5145, SubjectUserName="mallory", IpAddress="10.0.0.9", ShareName="\\\\*\\IPC$", RelativeTargetName="efsrpc")),
]


@pytest.mark.parametrize("want,event", CASES)
def test_each_change(tmp_path, want, event):
    code, checks, _ = _run(tmp_path, [event])
    assert checks == {want}


def test_kerberoasting_burst(tmp_path):
    t = [ev(4769, i % 5, TargetUserName="mallory@OWN", ServiceName=f"svc{i}", TicketEncryptionType="0x17", IpAddress="10.0.0.9")
         for i in range(8)]
    code, checks, _ = _run(tmp_path, t)
    assert code == 1 and checks == {"kerberoasting"}
    aes = [x.replace("0x17", "0x12") for x in t]
    assert _run(tmp_path, aes)[1] == set()
    assert _run(tmp_path, t[:3])[1] == set()


def test_planned_changes_are_silent(tmp_path):
    routine = [
        mod("msDS-KeyCredentialLink", "computer", who="PC7$", dn="CN=PC7,OU=x"),       # own device key
        mod("description"), mod("msDS-KeyCredentialLink", op="%%14675"),               # value removed
        ev(4768, TargetUserName="a", PreAuthType="2", TicketEncryptionType="0x12", Status="0x0"),
        ev(4768, TargetUserName="ghost", PreAuthType="0", TicketEncryptionType="0x17", Status="0x6"),
        ev(4742, SubjectUserName="PC7$", TargetUserName="PC7$", ServicePrincipalNames="HOST/pc7"),
        ev(4742, SubjectUserName="DC1$", TargetUserName="DC1$", ServicePrincipalNames="GC/dc1.own.test/own.test"),
        ev(5145, SubjectUserName="a", ShareName="\\\\*\\IPC$", RelativeTargetName="srvsvc"),
        ev(4781, SubjectUserName="admin", OldTargetUserName="PC7$", NewTargetUserName="PC8$")]
    assert _run(tmp_path, routine)[:2] == (0, set())
    assert _run(tmp_path, [mod("gPLink", "organizationalUnit", who="gpo-admin")], "--allow-account", "gpo-admin")[1] == set()


def test_missing_audit_policy_is_noted(tmp_path):
    _, _, d = _run(tmp_path, [ev(4624, TargetUserName="a")])
    assert any("5136" in n for n in d["notes"]) and any("4769" in n for n in d["notes"])
    bad = tmp_path / "b.xml"
    bad.write_text("<a", encoding="utf-8")
    assert m.main(["--log", str(bad)]) == 2
