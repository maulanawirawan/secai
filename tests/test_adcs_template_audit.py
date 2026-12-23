"""adcs_template_audit — one export per ESC condition, plus a hardened one."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import adcs_template_audit as m  # noqa: E402

ENROLL = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
ADMINS = "(A;;GA;;;DA)(A;;GA;;;EA)"
USERS_ENROLL = f"D:{ADMINS}(OA;;CR;{ENROLL};;DU)"
ADMIN_ENROLL = f"D:{ADMINS}(OA;;CR;{ENROLL};;DA)"
CLIENT, SERVER = "1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.1"


def tpl(**kw):
    return {"name": "T", "msPKI-Certificate-Name-Flag": 0x02000000, "msPKI-Enrollment-Flag": 0, "msPKI-RA-Signature": 0,
            "pKIExtendedKeyUsage": [CLIENT], "msPKI-Template-Schema-Version": 2, "sddl": USERS_ENROLL, **kw}


BASE = {"templates": [tpl()], "cas": [{"name": "CA1", "templates": ["T"], "EditFlags": 0x11014E, "InterfaceFlags": 0x641,
        "sddl": "D:(A;;CCDC;;;DA)(A;;0x200;;;AU)", "DisableExtensionList": [], "web_enrollment": []}],
        "domain_controllers": [{"name": "DC1", "StrongCertificateBindingEnforcement": 2, "CertificateMappingMethods": 0x18}]}


def _run(tmp_path, doc, *extra):
    p, o = tmp_path / "e.json", tmp_path / "o.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    o.unlink(missing_ok=True)
    code = m.main(["--export", str(p), "--out", str(o), *extra])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": []}
    return code, {f["check"] for f in d["findings"]}, d


def _with(template=None, ca=None, dc=None, **top):
    d = copy.deepcopy(BASE)
    if template:
        d["templates"] = [tpl(**template)]
    d["cas"][0].update(ca or {})
    d["domain_controllers"][0].update(dc or {})
    d.update(top)
    return d


def test_hardened_set_is_clean(tmp_path):
    assert _run(tmp_path, BASE)[:2] == (0, set())


@pytest.mark.parametrize("want,doc", [
    ("esc1", _with({"msPKI-Certificate-Name-Flag": 1})),
    ("esc2", _with({"pKIExtendedKeyUsage": []})), ("esc2", _with({"pKIExtendedKeyUsage": ["2.5.29.37.0"]})),
    ("esc3", _with({"pKIExtendedKeyUsage": ["1.3.6.1.4.1.311.20.2.1"]})),
    ("esc4", _with({"sddl": ADMIN_ENROLL + "(A;;WD;;;AU)"})),
    ("esc4", _with({"sddl": ADMIN_ENROLL + "(A;;GA;;;S-1-5-21-1-2-3-513)"})),
    ("esc5", _with(objects=[{"name": "NTAuthCertificates", "sddl": "D:(A;;GW;;;DU)"}])),
    ("esc6", _with(ca={"EditFlags": 0x15014E})),
    ("esc7", _with(ca={"sddl": "D:(A;;DC;;;AU)"})),
    ("esc8", _with(ca={"web_enrollment": [{"url": "http://ca1/certsrv", "epa": False}]})),
    ("esc9", _with({"msPKI-Enrollment-Flag": 0x80000}, dc={"StrongCertificateBindingEnforcement": 1})),
    ("esc10", _with(dc={"StrongCertificateBindingEnforcement": 0})), ("esc10", _with(dc={"CertificateMappingMethods": 0x1F})),
    ("esc11", _with(ca={"InterfaceFlags": 0x441})),
    ("esc13", _with({"msPKI-Certificate-Policy": ["1.2.3"]}, oids=[{"oid": "1.2.3", "group": "CN=Tier0"}])),
    ("esc14", _with(accounts=[{"name": "svc", "altSecurityIdentities": ["X509:<RFC822>a@own.test"]}])),
    ("esc15", _with({"msPKI-Certificate-Name-Flag": 1, "msPKI-Template-Schema-Version": 1, "pKIExtendedKeyUsage": [SERVER]})),
    ("esc16", _with(ca={"DisableExtensionList": ["1.3.6.1.4.1.311.25.2"]})),
    ("esc17", _with({"msPKI-Certificate-Name-Flag": 1, "pKIExtendedKeyUsage": [SERVER]}))])
def test_each_condition(tmp_path, want, doc):
    code, checks, _ = _run(tmp_path, doc)
    assert want in checks and code == 1


@pytest.mark.parametrize("change", [{"msPKI-Enrollment-Flag": 2}, {"msPKI-RA-Signature": 1}, {"sddl": ADMIN_ENROLL}])
def test_esc1_is_stopped_by_each_mitigation(tmp_path, change):
    assert "esc1" not in _run(tmp_path, _with({"msPKI-Certificate-Name-Flag": 1, **change}))[1]


def test_unpublished_template_is_only_informational(tmp_path):
    code, _, d = _run(tmp_path, _with({"msPKI-Certificate-Name-Flag": 1}, ca={"templates": []}))
    assert code == 0 and all(f["severity"] in ("info", "low") for f in d["findings"])


def test_strong_mapping_is_fine(tmp_path):
    d = _with(accounts=[{"name": "svc", "altSecurityIdentities": ["X509:<I>DC=x<SR>1200000000AC11"]}])
    assert _run(tmp_path, d)[1] == set()


def test_missing_parts_are_unknown_not_clean(tmp_path):
    code, _, d = _run(tmp_path, {"templates": [tpl()]})
    assert any("CA" in n for n in d["notes"]) and any("domain controller" in n for n in d["notes"])
    assert _run(tmp_path, {"foo": 1})[0] == 2
    broken = _with({"sddl": ""})
    assert any("permissions" in n for n in _run(tmp_path, broken)[2]["notes"])
