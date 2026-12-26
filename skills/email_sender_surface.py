"""[SAFETY: 1-request] Email sender surface: the canonical email family skill.

The canonical skill from the F18 consolidation (replaces spf-strictness-checker,
dkim-selector-checker, mta-sts-checker, dnssec-checker, dns-caa-checker:
all of them became sub-checks inside this skill).

Pure DNS via DoH (the dns.google JSON API): ZERO traffic to the target domain
for every sub-check EXCEPT MTA-STS, which needs ONE GET to
mta-sts.<domain>/.well-known/mta-sts.txt (that is the 1-request in the safety
class; if that is not wanted, run --no-mta-sts to go back to
zero requests). Public data the internet sees every day.

What is mapped:
  - SPF (vendor includes, qualifier -all/~all/none) + whether it is strict
  - DMARC (p/sp, org domain inheritance RFC 7489 section 6.6.3)
  - active vendor DKIM selectors + whether they are in sync with SPF
  - MTA-STS (SMTP TLS policy): 1 GET
  - DNSSEC (the DoH AD flag)
  - CAA (type 257: which CAs may issue)

Findings (verdict ladder: see core/findings.py):
  DMARC p=none              -> L1 lead (receivers do not reject spoofing)
  DMARC p=quarantine/reject -> CLEAR L0 (tested baseline)
  DMARC absent              -> L1 lead
  SPF ~all / absent         -> L1 lead; -all -> recorded as CLEAR info
  An active vendor DKIM selector that is NOT in the SPF include -> L1 lead
    (a verified channel outside the SPF inventory: an inconsistency)
  Active channel vendor     -> L0 info (surface inventory)
  MTA-STS valid             -> CLEAR L0; partial/absent -> L1 lead
  DNSSEC AD=true            -> CLEAR L0; AD=false -> SURFACE L0
  CAA absent                -> L1 lead (CWE-306)

Usage:
  python skills/email_sender_surface.py --domain example.go.id \\
      --out findings/tier0-xxx/findings.json
  python skills/email_sender_surface.py --domain example.go.id \\
      --no-mta-sts --out findings.json   # full zero-request mode

All output is STORED LOCALLY (local-only). No data is sent
anywhere apart from public DoH queries + the optional 1 GET for MTA-STS.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import not_assessed  # noqa: E402
from findings import make_finding, write_findings
from ua import user_agent  # noqa: E402  # noqa: E402

DOH = "https://dns.google/resolve?name={name}&type={rtype}"
UA = user_agent()
MAX_RESPONSE_BYTES = 262_144  # 256 KB evidence cap; anything larger = fail-closed
TOOL = "email-sender-surface"

SPF_VENDOR_MAP = [
    ("spf.protection.outlook.com", "Microsoft 365"),
    ("_spf.google.com", "Google Workspace"),
    ("mcsv.net", "MailChimp"),
    ("mlsend.com", "MailerLite"),
    ("mailendo.com", "Mailendo (ESP)"),
    ("_spf.salesforce.com", "Salesforce"),
    ("sendgrid.net", "SendGrid"),
    ("mailgun.org", "Mailgun"),
    ("mailjet.com", "Mailjet"),
    ("sendinblue.com", "Brevo"),
    ("brevo.com", "Brevo"),
    ("amazonses.com", "AWS SES"),
    ("hubspotemail.net", "HubSpot"),
    ("zendesk.com", "Zendesk"),
    ("protonmail", "Proton Mail"),
    ("zohomail", "Zoho Mail"),
]

DKIM_SELECTORS = ["k1", "k2", "k3", "s1", "s2", "selector1", "selector2",
                  "google", "default", "mte1", "mte2", "ml", "ml1",
                  "brevo1", "brevo2", "zoho", "zimbra", "zm", "mail"]

DKIM_VENDOR_HINTS = [
    ("sendgrid.net", "SendGrid"),
    ("mcsv.net", "MailChimp"),
    ("onmicrosoft.com", "Microsoft 365"),
    ("mlsend.com", "MailerLite"),
    ("mailerlite", "MailerLite"),
    ("sendinblue", "Brevo"),
    ("brevo", "Brevo"),
    ("protonmail", "Proton Mail"),
    ("zoho", "Zoho Mail"),
]


def doh(name: str, rtype: str = "TXT",
        timeout: float = 20.0) -> list[tuple[int, str]]:
    """DoH resolve; returns EVERY answer as (type, data): the caller
    filters. CNAME (type 5) is kept because a DKIM selector's CNAME target
    is vendor evidence (e.g. dkim.mcsv.net = MailChimp).
    Network failures are reported as they are (fail-closed, not a silent
    empty result): returned as (0, "__doh_error__ ...")."""
    url = DOH.format(name=urllib.parse.quote(name), rtype=rtype)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return [(0, f"__doh_error__ response over "
                            f"{MAX_RESPONSE_BYTES}-byte cap: fail-closed")]
            doc = json.loads(raw.decode())
        if doc.get("Status", 0) not in (0, 3):  # NOERROR, NXDOMAIN
            return [(0, f"__doh_error__ DNS status {doc['Status']}")]
        return [(a.get("type", 0), a.get("data", ""))
                for a in doc.get("Answer", [])]
    except Exception as exc:
        return [(0, f"__doh_error__ {type(exc).__name__}: {exc}")]


def doh_doc(name: str, rtype: str, extra: str = "",
            timeout: float = 20.0) -> dict | None:
    """DoH resolve: returns the FULL document (the AD flag is needed for DNSSEC)
    or None on failure (fail-closed: the caller must not make a claim)."""
    url = DOH.format(name=urllib.parse.quote(name), rtype=rtype) + extra
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return None
            return json.loads(raw.decode())
    except Exception:
        return None


def txt_records(name: str) -> list[str] | None:
    """TXT records only (type 16): a CNAME at the _dmarc node must not count
    as a 'record' (prevents a 'No DMARC' FP on domains with a CNAME).
    None = the lookup failed, which is not the same as "no record"."""
    answers = doh(name, "TXT")
    if any(str(d).startswith("__doh_error__") for _, d in answers):
        return None
    return [d.replace('"', "") for t, d in answers if t == 16]


def no_answer(domain: str, what: str) -> dict:
    """The row for a failed lookup: neither "no record" nor silence."""
    return not_assessed(
        TOOL, f"No {what} answer for {domain}: lookup failed, inconclusive",
        domain, f"The DNS lookup failed, so it is unknown what {what} policy "
                f"applies to {domain}.", "1-request", evidence_kind="dns")


def parse_spf(record: str) -> dict:
    mechs = record.split()[1:] if record.lower().startswith("v=spf1") else []
    includes, ips, other = [], [], []
    for m in mechs:
        low = m.lower()
        if low.startswith("include:"):
            includes.append(m.split(":", 1)[1])
        elif low.startswith(("ip4:", "ip6:")):
            ips.append(m)
        elif low in ("a", "mx") or low.startswith("a:") or low.startswith("mx:"):
            other.append(m)
    qualifier = "-all" if record.rstrip().endswith("-all") else \
        ("~all" if record.rstrip().endswith("~all") else "none")
    return {"includes": includes, "ips": ips, "other": other,
            "qualifier": qualifier}


def parse_dmarc(record: str) -> dict:
    out = {}
    for tag in record.split(";"):
        if "=" in tag:
            k, v = tag.split("=", 1)
            out[k.strip().lower()] = v.strip().lower()
    return out


def classify_include(host: str) -> str:
    low = host.lower()
    for pat, vendor in SPF_VENDOR_MAP:
        if pat in low:
            return vendor
    return "unmapped"


# Common two-level TLD suffixes (registrable domain = 3 labels). Not the full
# Public Suffix list: enough for .go.id/.co.id/.ac.id etc.; domains outside the
# list fall back to the two-label rule (safe for email DNS tests because the
# query is still fail-closed if the org domain is wrong).
MULTI_LABEL_SUFFIXES = {
    "go.id", "co.id", "or.id", "ac.id", "sch.id", "web.id", "my.id",
    "biz.id", "desa.id", "co.uk", "gov.uk", "ac.uk", "com.au", "net.au",
    "co.nz", "co.jp", "or.jp", "ne.jp", "co.in", "com.sg", "com.my",
}


def suffix_len(domain: str) -> int:
    """Number of public-suffix LABELS (1 or 2): 'go.id' = 2, 'com' = 1."""
    labels = domain.split(".")
    tail2 = ".".join(labels[-2:]).lower()
    return 2 if tail2 in MULTI_LABEL_SUFFIXES else 1


def org_domain(domain: str) -> str | None:
    """Registrable/org domain (for the DMARC fallback, RFC 7489 section 6.6.3):
    mail.example.go.id -> example.go.id;
    example.go.id -> None (already the apex)."""
    labels = domain.split(".")
    reg = suffix_len(domain) + 1  # registrable domain length in labels
    if len(labels) <= reg:
        return None
    return ".".join(labels[-reg:])


def org_dmarc_policy(domain: str) -> tuple[str | None, dict | None]:
    """Find the org domain's DMARC record (DMARC fallback, RFC 7489 section 6.6.3):
    for a subdomain, the org domain policy (including the sp tag) still applies.
    Returns (source_domain, parsed) or (None, None); (source_domain, None)
    when the lookup failed and the org policy is unknown."""
    org = org_domain(domain)
    if org is None:
        return None, None
    records = txt_records(f"_dmarc.{org}")
    if records is None:
        return org, None
    for t in records:
        if t.lower().startswith("v=dmarc1"):
            return org, parse_dmarc(t)
    return None, None


def finding(domain: str, title: str, sev: str, desc: str, rec: str = "",
            cwe: str | None = None, category: str = "MISC",
            verdict: int = 1, fclass: str = "posture",
            **extra_more) -> dict:
    extra = {"category": category, "safety_class": "1-request"}
    extra.update(extra_more)
    return make_finding(
        tool=TOOL, title=title, severity=sev, description=desc,
        recommendation=rec, cwe=cwe, target_url=domain,
        response=json.dumps({"domain": domain})[:200],
        evidence_kind="dns", finding_class=fclass, confidence=1.0,
        status="confirmed", verdict=verdict, extra=extra)


# --- Strict SPF sub-check (formerly spf-strictness-checker) ---------------------

def spf_strictness(domain: str, spf_rec: str | None) -> list[dict]:
    rows: list[dict] = []
    if spf_rec is None:
        return rows  # the "No SPF" case is already reported by the caller
    if spf_rec.rstrip().endswith("-all"):
        rows.append(finding(domain, f"SPF strict on {domain}: -all", "info",
                            f"SPF hard-fail (-all): {spf_rec[:200]}: unregistered "
                            "senders are rejected. CLEAR.",
                            category="CLEAR", verdict=0))
    elif spf_rec.rstrip().endswith("?all"):
        rows.append(finding(domain, f"SPF neutral (?all) on {domain}", "low",
                            f"SPF ends with ?all: {spf_rec[:200]}: the check "
                            "result is treated as neutral, not a hard-fail.",
                            rec="Change it to -all or ~all.", cwe="CWE-290"))
    return rows


# --- MTA-STS sub-check (formerly mta-sts-checker; 1 GET) -----------------------

def fetch_mta_sts(domain: str, timeout: float = 15.0) -> dict:
    """ONE GET to https://mta-sts.<domain>/.well-known/mta-sts.txt."""
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"status": r.status,
                    "body": r.read(4096).decode(errors="replace")}
    except Exception as exc:
        return {"status": None, "error": f"{type(exc).__name__}: {exc}"}


def mta_sts_posture(domain: str, fetched: dict | None = None
                    ) -> tuple[list[dict], int]:
    """MTA-STS posture: the policy via 1 GET + a DoH TXT fallback when the fetch
    fails. Returns (rows, number_of_gets_to_target)."""
    rows: list[dict] = []
    f = fetched if fetched is not None else fetch_mta_sts(domain)
    st, body = f.get("status"), (f.get("body") or "")
    low = body.lower()
    if st == 200:
        has_version = "version:" in low and "sts" in low
        has_mode = any(k in low for k in ("mode: enforce", "mode: testing",
                                          "mode: none"))
        if has_version and has_mode:
            rows.append(finding(domain, f"MTA-STS valid on {domain}", "info",
                                f"mta-sts.txt valid (version+mode): the SMTP "
                                f"TLS policy is enforced. Preview: {body[:200]}",
                                category="CLEAR", verdict=0))
        elif has_version or "mx:" in low:
            rows.append(finding(domain, f"MTA-STS present on {domain} (partial)",
                                "low",
                                f"mta-sts.txt 200 but incomplete (lead): "
                                f"{body[:200]}",
                                rec="Ensure version: STSv1 + mode: "
                                    "enforce/testing/none + mx:",
                                cwe="CWE-319"))
        else:
            rows.append(finding(domain, f"MTA-STS unexpected body on {domain}",
                                "low",
                                f"mta-sts.txt 200 but the body does not match "
                                f"MTA-STS (lead): {body[:200]}",
                                cwe="CWE-319"))
    elif st is None:
        # zero-FP (apple.com wildcard DNS lesson): a subdomain can be
        # answered by a WILDCARD record that is not MTA-STS: "TXT exists" is only
        # valid when the record matches the official scheme (v=STSv1, RFC 8460)
        raw_txts = txt_records(f"_mta-sts.{domain}")
        if raw_txts is None:
            return [no_answer(domain, "MTA-STS")], 1
        has_txt = any(x.lower().startswith("v=stsv1") for x in raw_txts)
        if not has_txt and raw_txts:
            rows.append(make_finding(
                tool=TOOL, title=f"MTA-STS not determinable on {domain} "
                                 f"(wildcard DNS)",
                severity="info",
                description=f"_mta-sts.{domain} answers with a wildcard TXT "
                            f"({raw_txts[0][:60]}...) that is NOT the "
                            "MTA-STS scheme: the MTA-STS status cannot be judged "
                            "from DNS (no claim, fail-closed).",
                target_url=domain,
                evidence_kind="dns", finding_class="posture",
                confidence=1.0, status="unconfirmed", verdict=1,
                extra={"category": "MISC", "safety_class": "1-request"}))
        elif has_txt:
            rows.append(finding(
                domain, f"MTA-STS TXT exists but mta-sts.txt fetch failed "
                        f"on {domain}", "low",
                f"_mta-sts TXT exists but mta-sts.txt could not be fetched: "
                f"{str(f.get('error', ''))[:200]} (lead).",
                rec="Make sure mta-sts.txt is reachable over HTTPS.",
                cwe="CWE-319"))
        else:
            rows.append(finding(domain, f"No MTA-STS on {domain}", "low",
                                "No MTA-STS (lead): SMTP without a "
                                "TLS policy: a STARTTLS downgrade "
                                "is possible.",
                                rec="Publish MTA-STS + TLSRPT.",
                                cwe="CWE-319"))
    else:
        rows.append(finding(domain, f"MTA-STS not found on {domain}: {st}",
                            "info",
                            f"GET {st}: no MTA-STS (SURFACE).",
                            category="SURFACE", verdict=0))
    return rows, 1


# --- DNSSEC sub-check (formerly dnssec-checker) --------------------------------

def dnssec_posture(domain: str) -> list[dict]:
    """DNSSEC posture via the AD flag on DoH (type A, do=1)."""
    doc = doh_doc(domain, "A", extra="&do=1")
    if doc is None:
        return [not_assessed(TOOL, f"DNSSEC check inconclusive on {domain}",
                             domain, "DoH failed: no claim (fail-closed).",
                             "1-request", evidence_kind="dns")]
    if doc.get("AD"):
        return [finding(domain, f"DNSSEC validated on {domain} (AD=true)",
                        "info",
                        "DoH AD flag true: the DNSSEC chain is valid (CLEAR).",
                        category="CLEAR", verdict=0)]
    return [finding(domain, f"DNSSEC not validated on {domain} (AD=false)",
                    "info",
                    "DoH AD flag false: no DNSSEC validation "
                    "(SURFACE, not a vulnerability claim).",
                    category="SURFACE", verdict=0)]


# --- CAA sub-check (formerly dns-caa-checker) ----------------------------------

def caa_posture(domain: str) -> list[dict]:
    """CAA posture (type 257): which CAs may issue certificates."""
    answers = doh(domain, "257")
    if answers and str(answers[0][1]).startswith("__doh_error__"):
        return [not_assessed(TOOL, f"CAA check inconclusive on {domain}",
                             domain, f"DoH failed: {answers[0][1][:200]}: no "
                                     "claim (fail-closed).",
                             "1-request", evidence_kind="dns")]
    caa = [d for t, d in answers
           if t == 257 and not str(d).startswith("__doh_error__")]
    if caa:
        txt = " ".join(caa)
        return [finding(domain, f"CAA present on {domain}: {txt[:80]}",
                        "info",
                        f"CAA record present: {txt[:200]}: certificate "
                        "issuance is limited to the listed CAs. CLEAR.",
                        category="CLEAR", verdict=0)]
    return [finding(domain, f"No CAA on {domain}", "low",
                    "No CAA: any CA can issue "
                    "certificates for this domain (lead).",
                    rec='Add CAA: 0 issue "letsencrypt.org"',
                    cwe="CWE-306")]


def audit(domain: str, mta_sts: bool = True) -> tuple[list[dict], int]:
    rows: list[dict] = []
    target_gets = 0

    # Org domain inheritance (anti-FP): "No DMARC/No SPF on a subdomain" must
    # NOT be reported as a risk when the org domain policy (the sp= tag,
    # or a p= inherited by the subdomain) still rejects spoofing from this
    # subdomain (RFC 7489 section 6.6.3). Computed ONCE up front, used by every section.
    org_src, org_d = org_dmarc_policy(domain)
    org_policy = None
    if org_d:
        org_policy = org_d.get("sp") or org_d.get("p") or "<absent>"
    org_unknown = org_src is not None and org_d is None

    # --- SPF
    spf_txts = txt_records(domain)
    spf_rec = None
    for t in spf_txts or []:
        if t.lower().startswith("v=spf1"):
            spf_rec = t
            break
    vendors = {}
    if spf_txts is None:
        rows.append(no_answer(domain, "SPF"))
    elif spf_rec is None:
        mitigation = ""
        sev_nosspf = "medium"
        if org_policy in ("quarantine", "reject"):
            mitigation = (f" DMARC org domain ({org_src}) p={org_policy} "
                        "still rejects spoofing of this From domain because "
                        "alignment fails: the risk is mitigated.")
            sev_nosspf = "low"
        rows.append(finding(domain, f"No SPF record on {domain}", sev_nosspf,
                            "A domain without SPF: any server can send "
                            "email with this From domain without breaking SPF "
                            "(DMARC can still close it with p=reject)."
                            + mitigation,
                            rec="Publish SPF with the inventory of official "
                                "senders.",
                            cwe="CWE-290"))
    else:
        spf = parse_spf(spf_rec)
        for inc in spf["includes"]:
            vendor = classify_include(inc)
            vendors.setdefault(vendor, []).append(inc)
            rows.append(finding(domain, f"SPF authorizes third-party sender "
                                       f"on {domain}: {vendor} ({inc})",
                                "info",
                                "An official email sending channel via a third party: "
                                "every channel is an account that can send "
                                "email that passes alignment on behalf of the "
                                "domain.",
                                verdict=0))
        if spf["qualifier"] == "~all":
            rows.append(finding(domain, f"SPF soft-fail (~all) on {domain}",
                                "low",
                                "SPF ends with ~all: unregistered senders "
                                "only soft-fail: receivers tend not to "
                                "reject.",
                                rec="Consider -all once the sender inventory "
                                    "is complete and DMARC is enforced.",
                                cwe="CWE-290"))
        elif spf["qualifier"] == "none":
            rows.append(finding(domain,
                                f"SPF without an all qualifier on {domain}", "low",
                                "SPF does not end with an all mechanism: the "
                                "default behaviour is neutral, not a "
                                "hard-fail.",
                                cwe="CWE-290"))
    rows.extend(spf_strictness(domain, spf_rec))

    # --- DMARC
    dmarc_txts = txt_records(f"_dmarc.{domain}")
    dmarc_rec = None
    for t in dmarc_txts or []:
        if t.lower().startswith("v=dmarc1"):
            dmarc_rec = t
            break
    if dmarc_txts is None or (dmarc_rec is None and org_unknown):
        # without the org policy a missing subdomain record proves nothing
        rows.append(no_answer(domain, "DMARC"))
    elif dmarc_rec is None:
        if org_policy in ("quarantine", "reject"):
            tag_src = (f"sp={org_policy}" if "sp" in (org_d or {})
                       else f"p={org_policy} (inherited by the subdomain)")
            rows.append(finding(domain, f"No DMARC record on {domain} "
                                        f"(covered by org domain {org_src}: "
                                        f"{tag_src})", "info",
                                f"Subdomain {domain} has no DMARC record "
                                f"of its own, but DMARC evaluation falls to the org "
                                f"domain {org_src}, which sets {tag_src}: "
                                "spoofing of this From domain is STILL rejected by "
                                "receivers that honour DMARC. Not an "
                                "active risk.",
                                rec="Optional: publish an explicit DMARC "
                                    "per subdomain if you want separate rua "
                                    "reports.",
                                category="CLEAR", verdict=0))
        else:
            rows.append(finding(domain, f"No DMARC record on {domain}",
                                "medium",
                                "A domain without DMARC: receivers that honour "
                                "DMARC have no instruction at all for "
                                "email that fails SPF/DKIM: brand spoofing "
                                "is not rejected.",
                                rec="Publish DMARC starting at p=none + rua, "
                                    "then raise it step by step to quarantine/"
                                    "reject.",
                                cwe="CWE-290"))
    else:
        d = parse_dmarc(dmarc_rec)
        policy = d.get("p", "<absent>")
        if policy == "none":
            rows.append(finding(domain, f"DMARC policy p=none on {domain}",
                                "medium",
                                f"DMARC {dmarc_rec[:80]}: a monitor-only "
                                "policy: spoofed email that fails SPF/"
                                "DKIM is NOT rejected by receivers that honour "
                                "DMARC. Brand spoofing runs freely.",
                                rec="Enforcement roadmap: p=quarantine, then "
                                    "p=reject after the sender inventory + "
                                    "monitoring rua.",
                                cwe="CWE-290"))
        elif policy in ("quarantine", "reject"):
            rows.append(finding(domain, f"DMARC enforcement active on "
                                        f"{domain}: p={policy}", "info",
                                f"DMARC {dmarc_rec[:80]}: spoofing that fails "
                                "alignment is rejected/quarantined by receivers that "
                                "honour DMARC.",
                                category="CLEAR", verdict=0))
        if "sp" not in d:
            rows.append(finding(domain, f"DMARC without an sp tag (subdomains follow "
                                        f"p={policy}) on {domain}", "info",
                                "Subdomains inherit the apex policy: the subdomain "
                                "sender inventory needs the same coverage.",
                                verdict=0))

    # --- Common vendor DKIM selectors (evidence of an active sender)
    # a selector record can be a TXT directly OR a CNAME to a vendor host
    dkim_active = []
    for sel in DKIM_SELECTORS:
        answers = doh(f"{sel}._domainkey.{domain}", "TXT")
        answers = [a for a in answers if not str(a[1]).startswith("__doh_error__")]
        if not answers:
            continue
        cname = [d for t, d in answers if t == 5]
        txts = [d for t, d in answers if t == 16]
        # Fp6: a REVOKED DKIM key (empty p=) is not an active sender:
        # only a p= with non-trivial key material counts
        valid_txt = [d for d in txts if re.search(r"p=[A-Za-z0-9+/]{8,}", d, re.I)]
        if not cname and not valid_txt:
            continue
        hint_text = " ".join(cname + valid_txt).lower()
        vendor = next((v for pat, v in DKIM_VENDOR_HINTS if pat in hint_text),
                      f"selector:{sel}")
        sample = (cname[0] if cname else (valid_txt[0] if valid_txt else ""))[:60]
        dkim_active.append((sel, vendor, sample))
    for sel, vendor, sample in dkim_active:
        rows.append(finding(domain, f"Active DKIM sender on {domain}: {vendor} "
                                    f"({sel}._domainkey)", "info",
                            f"DKIM selector installed ({sample}...): this vendor "
                            "is/can be sending on behalf of the "
                            "domain.",
                            verdict=0))
        in_spf = any(vendor.lower() in v.lower() for v in vendors)
        if not in_spf and vendor != f"selector:{sel}":
            rows.append(finding(domain, f"DKIM-verified sender NOT in SPF on "
                                        f"{domain}: {vendor} "
                                        f"({sel}._domainkey)", "low",
                                "A vendor is DKIM-verified on this domain "
                                "but not listed in SPF: the sender inventory "
                                "is out of sync; the channel can pass DMARC "
                                "via DKIM alignment outside the official list.",
                                rec="Sync the sender inventory (an SPF "
                                    "include, or remove unused "
                                    "verifications).",
                                cwe="CWE-290"))

    # --- Sub-check MTA-STS (1 GET per domain — safety class 1-request)
    if mta_sts:
        sts_rows, gets = mta_sts_posture(domain)
        rows.extend(sts_rows)
        target_gets += gets

    # --- DNSSEC + CAA sub-checks (pure DoH, 0 traffic to the target)
    rows.extend(dnssec_posture(domain))
    rows.extend(caa_posture(domain))

    return rows, target_gets


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--domain", action="append", required=True,
                    help="domain to audit; repeatable")
    ap.add_argument("--out", default="findings.json")
    ap.add_argument("--no-mta-sts", action="store_true",
                    help="skip the MTA-STS sub-check (zero requests to the target)")
    args = ap.parse_args()
    rows: list[dict] = []
    total_gets = 0
    for dom in args.domain:
        dom_rows, gets = audit(dom, mta_sts=not args.no_mta_sts)
        rows.extend(dom_rows)
        total_gets += gets
    write_findings(args.out, rows, {"domains": args.domain, "method": "DoH",
                                    "requests": total_gets,
                                    "safety_class": "1-request"})
    clear = sum(1 for r in rows if r.get("category") in ("CLEAR", "AMAN"))
    mode = "zero-request" if args.no_mta_sts else f"{total_gets} GET MTA-STS"
    print(f"{TOOL}: {len(rows)} findings ({clear} CLEAR, {mode}) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
