"""[SAFETY: read-only] adcs_template_audit — OFFLINE check of an Active
Directory Certificate Services export for the ESC1 to ESC17 conditions.
NO network, no certificate is ever requested.

Input: --export FILE, one JSON object. Every part is optional except
`templates`; a missing part is reported as unknown.
  templates: [{name, msPKI-Certificate-Name-Flag, msPKI-Enrollment-Flag,
      msPKI-RA-Signature, pKIExtendedKeyUsage, msPKI-Template-Schema-Version,
      msPKI-Certificate-Policy, sddl}]
  cas: [{name, templates: [published names], EditFlags, InterfaceFlags,
      DisableExtensionList, sddl, web_enrollment: [{url, epa}]}]
  domain_controllers: [{name, StrongCertificateBindingEnforcement,
      CertificateMappingMethods}]
  oids: [{oid, group}]  objects: [{name, sddl}]
  accounts: [{name, altSecurityIdentities}]
Templates can be exported on any domain member with
  Get-ADObject -SearchBase "CN=Certificate Templates,CN=Public Key Services,
    CN=Services,$((Get-ADRootDSE).configurationNamingContext)" -Filter * `
    -Properties * | Select Name, msPKI*, pKIExtendedKeyUsage,
    @{n='sddl';e={$_.nTSecurityDescriptor.Sddl}} | ConvertTo-Json

Low-privileged means Everyone, Authenticated Users, Users, Domain Users,
Domain Computers and Guests. Rights given to other groups are not judged,
because their members are not in the export.

Not covered: ESC12 needs shell access to the CA host. ESC14 covers weak
explicit mappings that already exist, not who may write them.
A template that no CA publishes is reported as low: it can be published later.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, load_json, run  # noqa: E402

SCHEMA = "secai.adcs-template-audit/1"
LOW_ALIAS = {"WD": "Everyone", "AU": "Authenticated Users", "BU": "Users", "DU": "Domain Users", "DC": "Domain Computers",
             "DG": "Domain Guests", "BG": "Guests", "AN": "Anonymous"}
LOW_SID = re.compile(r"^S-1-(1-0|5-11|5-7|5-32-545|5-32-546|5-21-\d+-\d+-\d+-(513|514|515))$")
RIGHTS = {"CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80, "CR": 0x100,
          "SD": 0x10000, "RC": 0x20000, "WD": 0x40000, "WO": 0x80000, "GA": 0x10000000, "GX": 0x20000000,
          "GW": 0x40000000, "GR": 0x80000000}
ENROLL = {"0e10c968-78fb-11d2-90d4-00c04f79dc55", "a05b8cc2-17bc-4802-a710-e7c15ab866a2"}
WRITE = RIGHTS["WD"] | RIGHTS["WO"] | RIGHTS["GA"] | RIGHTS["GW"] | RIGHTS["WP"]
ANY = "2.5.29.37.0"
LOGON_EKU = {"1.3.6.1.5.5.7.3.2", "1.3.6.1.5.2.3.4", "1.3.6.1.4.1.311.20.2.2", ANY}
AGENT_EKU, SERVER_EKU = "1.3.6.1.4.1.311.20.2.1", "1.3.6.1.5.5.7.3.1"
SID_EXTENSION = "1.3.6.1.4.1.311.25.2"
WEAK_MAP = re.compile(r"^X509:(<RFC822>|<S>|<I>[^<]*<S>)", re.I)


def aces(sddl: str) -> list[dict]:
    """DACL entries of an SDDL string: {allow, mask, guid, who} for low-privileged trustees."""
    m = re.search(r"D:([A-Z_]*)((?:\([^)]*\))*)", sddl or "")
    out = []
    for body in re.findall(r"\(([^)]*)\)", m.group(2)) if m else []:
        f = body.split(";")
        if len(f) < 6 or f[0] not in ("A", "OA", "D", "OD") or "IO" in f[1]:
            continue
        who = LOW_ALIAS.get(f[5]) or (f[5] if LOW_SID.match(f[5]) else None)
        if not who:
            continue
        r = f[2]
        mask = int(r, 0) if re.match(r"0x[0-9a-fA-F]+$|\d+$", r) else sum({RIGHTS.get(r[i:i + 2], 0) for i in range(0, len(r), 2)})
        out.append({"allow": f[0] in ("A", "OA"), "mask": mask, "guid": f[3].lower(), "who": who})
    return out


def low_enroll(sddl: str) -> "str | None":
    e = aces(sddl)

    def grants(a):
        return bool(a["mask"] & RIGHTS["GA"]) or (bool(a["mask"] & RIGHTS["CR"]) and (not a["guid"] or a["guid"] in ENROLL))
    denied = {a["who"] for a in e if not a["allow"] and grants(a)}
    return next((a["who"] for a in e if a["allow"] and grants(a) and a["who"] not in denied), None)


def low_write(sddl: str) -> "str | None":
    return next((a["who"] for a in aces(sddl) if a["allow"] and a["mask"] & WRITE and not a["guid"]), None)


def _i(d: dict, key: str) -> "int | None":
    v = d.get(key)
    try:
        return int(str(v), 0) if v not in (None, "") else None
    except ValueError:
        return None


def _list(v) -> list[str]:
    return [str(x) for x in v] if isinstance(v, list) else [str(v)] if v not in (None, "") else []


def audit_template(t: dict, published: "bool | None", dcs: list[dict], oids: dict) -> tuple[list[dict], list[str]]:
    name, out, notes = t.get("name") or t.get("Name") or "?", [], []
    sddl = t.get("sddl") or ""
    if "D:" not in sddl:
        return [], [f"template {name}: no permissions (sddl) in the export; it was not judged"]
    enroll = low_enroll(sddl)
    name_flag, enr = _i(t, "msPKI-Certificate-Name-Flag"), _i(t, "msPKI-Enrollment-Flag")
    if name_flag is None or enr is None:
        return [], [f"template {name}: flags are missing in the export; it was not judged"]
    ekus = set(_list(t.get("pKIExtendedKeyUsage"))) | set(_list(t.get("msPKI-Certificate-Application-Policy")))
    subject = bool(name_flag & 0x1 or name_flag & 0x10000)
    free = enroll and not enr & 0x2 and not _i(t, "msPKI-RA-Signature")
    logon = not ekus or bool(ekus & LOGON_EKU)

    def add(check, sev, msg):
        s = sev if published is not False else "low"
        out.append(finding(check, s, f"template {name}: {msg}" + ("" if published is not False else " (not published by any CA)"),
                           template=name))
    if free and subject and logon:
        add("esc1", "critical", f"{enroll} may enroll, choose the subject and use the certificate to log on")
    if free and (not ekus or ANY in ekus):
        add("esc2", "high", f"{enroll} may enroll for a certificate valid for any purpose")
    if free and AGENT_EKU in ekus:
        add("esc3", "high", f"{enroll} may enroll for an enrollment agent certificate and then request for others")
    w = low_write(sddl)
    if w:
        add("esc4", "high", f"{w} may change the template or its permissions")
    if free and enr & 0x80000 and logon:
        weak = [d for d in dcs if (_i(d, "StrongCertificateBindingEnforcement") if _i(d, "StrongCertificateBindingEnforcement")
                                   is not None else 1) < 2]
        if weak or not dcs:
            add("esc9", "high" if weak else "medium", "certificates carry no account SID, and mapping is not fully enforced"
                if weak else "certificates carry no account SID; mapping enforcement on the domain controllers is unknown")
    linked = [oids[o] for o in _list(t.get("msPKI-Certificate-Policy")) if o in oids]
    if free and linked and logon:
        add("esc13", "high", f"{enroll} may enroll and becomes a member of {linked[0]} through the issuance policy")
    if free and subject and _i(t, "msPKI-Template-Schema-Version") == 1:
        add("esc15", "high", "version 1 template with a free subject: on unpatched CAs the requester can add any application policy "
            "(CVE-2024-49019)")
    if free and subject and SERVER_EKU in ekus:
        add("esc17", "high", f"{enroll} may obtain a server certificate for any host name, for example an update server")
    return out, notes


def collect(args):
    doc = load_json(args.export)
    if isinstance(doc, list):
        doc = {"templates": doc}
    tpls = doc.get("templates") if isinstance(doc, dict) else None
    if not isinstance(tpls, list) or not tpls:
        raise InputError("the export has no `templates` list")
    cas, dcs = doc.get("cas") or [], doc.get("domain_controllers") or []
    oids = {str(o.get("oid")): o.get("group") for o in doc.get("oids") or [] if o.get("group")}
    out, notes = [], []
    pub = {str(x).lower() for c in cas for x in c.get("templates") or []}
    for t in tpls:
        f, n = audit_template(t, (str(t.get("name") or t.get("Name")).lower() in pub) if cas else None, dcs, oids)
        out += f
        notes += n
    for c in cas:
        n = f"CA {c.get('name', '?')}"
        ef, itf = _i(c, "EditFlags"), _i(c, "InterfaceFlags")
        if ef is not None and ef & 0x40000:
            out.append(finding("esc6", "critical", f"{n}: every request may add a subject alternative name (EditFlags {ef:#x})"))
        for a in aces(c.get("sddl") or ""):
            if a["allow"] and a["mask"] & 0x3 | a["mask"] & RIGHTS["GA"]:
                out.append(finding("esc7", "high", f"{n}: {a['who']} may {'manage the CA' if a['mask'] & 1 else 'approve requests'}"))
                break
        for w in c.get("web_enrollment") or []:
            if str(w.get("url", "")).lower().startswith("http:") or w.get("epa") is False:
                out.append(finding("esc8", "high", f"{n}: web enrollment at {w.get('url')} accepts relayed logins (no TLS or no channel "
                                   "binding)"))
        if itf is not None and not itf & 0x200:
            out.append(finding("esc11", "high", f"{n}: unencrypted RPC requests are accepted, so logins can be relayed"))
        if SID_EXTENSION in _list(c.get("DisableExtensionList")):
            out.append(finding("esc16", "critical", f"{n}: the account SID extension is turned off for every certificate"))
        missing = [k for k in ("EditFlags", "InterfaceFlags", "sddl", "web_enrollment") if k not in c]
        if missing:
            notes.append(f"{n}: {', '.join(missing)} not in the export, so those conditions are unknown")
    for d in dcs:
        n, e, mm = f"domain controller {d.get('name', '?')}", _i(d, "StrongCertificateBindingEnforcement"), _i(d, "CertificateMappingMethods")
        if e == 0 or (mm is not None and mm & 0x4):
            out.append(finding("esc10", "high", f"{n}: weak certificate mapping is allowed ("
                               + ("binding enforcement is 0" if e == 0 else f"CertificateMappingMethods {mm:#x} includes the user name") + ")"))
    for o in doc.get("objects") or []:
        w = low_write(o.get("sddl") or "")
        if w:
            out.append(finding("esc5", "critical", f"PKI object {o.get('name', '?')}: {w} may change it"))
    for a in doc.get("accounts") or []:
        for v in _list(a.get("altSecurityIdentities")):
            if WEAK_MAP.match(v):
                out.append(finding("esc14", "high", f"account {a.get('name', '?')} is mapped by a value others can also obtain: {v[:80]}"))
                break
    if not cas:
        notes.append("no CA settings in the export: ESC6, ESC7, ESC8, ESC11, ESC16 and publication are unknown")
    if not dcs:
        notes.append("no domain controller settings in the export: ESC10 is unknown")
    return out, {"templates": len(tpls), "cas": len(cas), "domain_controllers": len(dcs)}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--export", required=True, help="JSON export of templates, CAs and domain controllers")
    return run(argv, doc="Offline ESC1 to ESC17 check of a certificate services export.", schema=SCHEMA, configure=configure,
               collect=collect)


if __name__ == "__main__":
    sys.exit(main())
