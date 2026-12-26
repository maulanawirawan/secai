"""Test suite skill email-sender-surface v2 — DoH mocked, ZERO network.

Main regressions (FP class):
  - F1: "No DMARC on a subdomain" must NOT be medium when the org domain
    sets sp=reject/p=reject (RFC 7489 inheritance) — live case
    apex (p=reject;sp=reject) vs its subdomain
    (multi-label example: mail.example.go.id vs example.go.id).
Contract: single-door findings.json (core/findings.py) — shape, verdict
ladder, deterministic ids, reportable only for verdict >= 3.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

import email_sender_surface as ess  # noqa: E402


def mock_doh(map_by_name):
    """Build a doh() patcher from a dict {name: [(type, data), ...]}."""
    def _doh(name, rtype="TXT", timeout=20.0):
        return list(map_by_name.get(name, []))
    return _doh


APEX = "example.go.id"
SUB = "mail.example.go.id"

DMARC_REJECT_BOTH = ("v=DMARC1;p=reject;rua=mailto:admin@example.go.id;"
                     "ruf=mailto:admin@example.go.id;adkim=s;aspf=s;"
                     "pct=100;rf=afrf;ri=86400;sp=reject")


class OrgDomainTest(unittest.TestCase):
    def test_apex_none(self):
        self.assertIsNone(ess.org_domain("example.id"))

    def test_multi_label(self):
        self.assertEqual(ess.org_domain("mail.example.go.id"), "example.go.id")


class AuditApexTest(unittest.TestCase):
    def test_dmarc_reject_clear(self):
        with patch.object(ess, "doh", mock_doh({
            f"txt.{APEX}": [],
            APEX: [(16, '"v=spf1 include:spf.ess.barracudanetworks.com ~all"')],
            f"_dmarc.{APEX}": [(16, f'"{DMARC_REJECT_BOTH}"')],
        })), \
                patch.object(ess, "doh_doc", lambda *a, **k: None):
            rows, _gets = ess.audit(APEX, mta_sts=False)
        dmarc = [r for r in rows if "DMARC" in r["title"] and "enforcement" in r["title"]]
        self.assertEqual(len(dmarc), 1)
        self.assertEqual(dmarc[0]["category"], "CLEAR")
        self.assertEqual(dmarc[0]["verdict"], 0)
        soft = [r for r in rows if "~all" in r["title"]]
        self.assertEqual(len(soft), 1)
        self.assertEqual(soft[0]["verdict"], 1)
        self.assertEqual(soft[0]["verdict_tag"], "L1 SUSPECTED - LEAD")

    def test_no_record_at_all(self):
        with patch.object(ess, "doh", mock_doh({})), \
                patch.object(ess, "doh_doc", lambda *a, **k: None):
            rows, _gets = ess.audit(APEX, mta_sts=False)
        titles = " ".join(r["title"] for r in rows)
        self.assertIn(f"No SPF record on {APEX}", titles)
        self.assertIn(f"No DMARC record on {APEX}", titles)
        core = [r for r in rows if r["title"].startswith(("No SPF", "No DMARC"))]
        self.assertEqual(len(core), 2)
        for r in core:
            self.assertEqual(r["severity"], "medium")
            self.assertEqual(r["verdict"], 1)
            self.assertFalse(r["reportable"])


class SubdomainInheritanceTest(unittest.TestCase):
    """F1 regression: subdomain without a record but org domain p=reject."""

    def test_no_dmarc_subdomain_covered_by_org(self):
        with patch.object(ess, "doh", mock_doh({
            f"_dmarc.{SUB}": [],
            f"_dmarc.{APEX}": [(16, f'"{DMARC_REJECT_BOTH}"')],
        })), \
                patch.object(ess, "doh_doc", lambda *a, **k: None):
            rows, _gets = ess.audit(SUB, mta_sts=False)
        dmarc = [r for r in rows if r["title"].startswith("No DMARC")]
        self.assertEqual(len(dmarc), 1)
        r = dmarc[0]
        self.assertEqual(r["severity"], "info")     # not medium (F1)
        self.assertEqual(r["verdict"], 0)
        self.assertEqual(r["category"], "CLEAR")
        self.assertIn("sp=reject", r["title"])
        self.assertIn(APEX, r["description"])

    def test_no_dmarc_subdomain_uncovered_when_org_none(self):
        with patch.object(ess, "doh", mock_doh({
            f"_dmarc.{SUB}": [],
            f"_dmarc.{APEX}": [],
        })), \
                patch.object(ess, "doh_doc", lambda *a, **k: None):
            rows, _gets = ess.audit(SUB, mta_sts=False)
        dmarc = [r for r in rows if r["title"].startswith("No DMARC")]
        self.assertEqual(len(dmarc), 1)
        self.assertEqual(dmarc[0]["severity"], "medium")  # still a risk
        self.assertEqual(dmarc[0]["verdict"], 1)

    def test_no_spf_subdomain_annotated_and_downgraded(self):
        with patch.object(ess, "doh", mock_doh({
            SUB: [],
            f"_dmarc.{APEX}": [(16, f'"{DMARC_REJECT_BOTH}"')],
        })), \
                patch.object(ess, "doh_doc", lambda *a, **k: None):
            rows, _gets = ess.audit(SUB, mta_sts=False)
        spf = [r for r in rows if r["title"].startswith("No SPF")]
        self.assertEqual(len(spf), 1)
        self.assertEqual(spf[0]["severity"], "low")  # mitigated by sp=reject
        self.assertIn("mitigated", spf[0]["description"])

    def test_no_spf_subdomain_medium_without_org_reject(self):
        with patch.object(ess, "doh", mock_doh({SUB: []})), \
                patch.object(ess, "doh_doc", lambda *a, **k: None):
            rows, _gets = ess.audit(SUB, mta_sts=False)
        spf = [r for r in rows if r["title"].startswith("No SPF")]
        self.assertEqual(len(spf), 1)
        self.assertEqual(spf[0]["severity"], "medium")


class DkimTest(unittest.TestCase):
    def test_dkim_vendor_not_in_spf(self):
        with patch.object(ess, "doh", mock_doh({
            APEX: [(16, '"v=spf1 -all"')],
            f"_dmarc.{APEX}": [(16, '"v=DMARC1;p=reject"')],
            f"k1._domainkey.{APEX}": [(5, "s1.domainkey.sendgrid.net")],
        })), \
                patch.object(ess, "doh_doc", lambda *a, **k: None):
            rows, _gets = ess.audit(APEX, mta_sts=False)
        vendor = [r for r in rows if "SendGrid" in r["title"]
                  and "Active DKIM" in r["title"]]
        self.assertEqual(len(vendor), 1)
        self.assertEqual(vendor[0]["verdict"], 0)
        inconsistent = [r for r in rows if "NOT in SPF" in r["title"]]
        self.assertEqual(len(inconsistent), 1)
        self.assertEqual(inconsistent[0]["verdict"], 1)

    def test_dkim_vendor_covered_in_spf_no_lead(self):
        with patch.object(ess, "doh", mock_doh({
            APEX: [(16, '"v=spf1 include:sendgrid.net -all"')],
            f"_dmarc.{APEX}": [(16, '"v=DMARC1;p=reject"')],
            f"k1._domainkey.{APEX}": [(16, '"v=DKIM1; p=MIGfMA"')],
        })), \
                patch.object(ess, "doh_doc", lambda *a, **k: None):
            rows, _gets = ess.audit(APEX, mta_sts=False)
        inconsistent = [r for r in rows if "NOT in SPF" in r["title"]]
        self.assertEqual(len(inconsistent), 0)


class DoHFailureTest(unittest.TestCase):
    def test_doh_error_not_silent(self):
        # production doh() never raises (fail-closed with a marker) —
        # the mock follows that contract: every lookup fails => error marker.
        def boom(name, rtype="TXT", timeout=20.0):
            return [(0, "__doh_error__ OSError: network down")]
        with patch.object(ess, "doh", boom), \
                patch.object(ess, "doh_doc", lambda *a, **k: None):
            rows, _gets = ess.audit(APEX, mta_sts=False)
        # every lookup fails -> two fail-closed leads (SPF + DMARC) are still
        # reported, not a false "safe"; the CAA/DNSSEC sub-checks are inconclusive
        # (unconfirmed info), and there are NO false CLEAR findings
        titles = " ".join(r["title"] for r in rows)
        self.assertIn("No SPF", titles)
        self.assertIn("No DMARC", titles)
        self.assertIn("inconclusive", titles)
        self.assertEqual([r for r in rows if r["category"] == "CLEAR"], [])


class MtaStsSubcheckTest(unittest.TestCase):
    """F18 — MTA-STS sub-check (formerly mta-sts-checker): 1 GET per domain."""

    def test_golden_valid_policy_is_clear(self):
        body = "version: STSv1\nmode: enforce\nmx: mail.example.go.id\n"
        with patch.object(ess, "doh", mock_doh({})), \
                patch.object(ess, "doh_doc", lambda *a, **k: None), \
                patch.object(ess, "fetch_mta_sts",
                             lambda d: {"status": 200, "body": body}):
            rows, gets = ess.audit(APEX, mta_sts=True)
        valid = [r for r in rows if "MTA-STS valid" in r["title"]]
        self.assertEqual(len(valid), 1)
        self.assertEqual(valid[0]["category"], "CLEAR")
        self.assertEqual(valid[0]["verdict"], 0)
        self.assertEqual(gets, 1, "one GET to the target per domain")

    def test_fail_closed_no_policy_is_lead(self):
        with patch.object(ess, "doh", mock_doh({})), \
                patch.object(ess, "doh_doc", lambda *a, **k: None), \
                patch.object(ess, "fetch_mta_sts",
                             lambda d: {"status": None, "error": "refused"}):
            rows, gets = ess.audit(APEX, mta_sts=True)
        f = [r for r in rows if r["title"] == f"No MTA-STS on {APEX}"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["verdict"], 1)
        self.assertFalse(f[0]["reportable"])

    def test_wildcard_txt_is_not_mta_sts(self):
        # live-target regression 2026-10-20 (FP found during manual
        # verification): wildcard DNS (real example: apple.com) answers TXT
        # for EVERY subdomain — a record that is NOT the MTA-STS scheme must
        # not become a "TXT exists" lead
        with patch.object(ess, "doh", mock_doh({
                f"_mta-sts.{APEX}": [
                    (16, '"v=spf1 redirect=_spf.apex.example"')],
        })),                 patch.object(ess, "doh_doc", lambda *a, **k: None),                 patch.object(ess, "fetch_mta_sts",
                             lambda d: {"status": None,
                                        "error": "refused"}):
            rows, _ = ess.audit(APEX, mta_sts=True)
        self.assertFalse([r for r in rows if "TXT exists" in r["title"]],
                         "wildcard TXT must not become an MTA-STS lead")
        w = [r for r in rows if "wildcard DNS" in r["title"]]
        self.assertEqual(len(w), 1)
        self.assertEqual(w[0]["status"], "unconfirmed")

    def test_real_stsv1_txt_but_fetch_failed_is_lead(self):
        # comparison: an OFFICIAL MTA-STS scheme record (v=STSv1) + failed fetch
        # = a legitimate lead (the policy exists but cannot be fetched)
        with patch.object(ess, "doh", mock_doh({
                f"_mta-sts.{APEX}": [
                    (16, '"v=STSv1; id=20260101T000000;"')],
        })),                 patch.object(ess, "doh_doc", lambda *a, **k: None),                 patch.object(ess, "fetch_mta_sts",
                             lambda d: {"status": None,
                                        "error": "refused"}):
            rows, _ = ess.audit(APEX, mta_sts=True)
        f = [r for r in rows if "TXT exists" in r["title"]]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["status"], "confirmed")

    def test_no_mta_sts_mode_means_zero_target_requests(self):
        with patch.object(ess, "doh", mock_doh({})), \
                patch.object(ess, "doh_doc", lambda *a, **k: None):
            rows, gets = ess.audit(APEX, mta_sts=False)
        self.assertEqual(gets, 0)
        self.assertEqual([r for r in rows if "MTA-STS" in r["title"]], [])


class DnssecCaaSubcheckTest(unittest.TestCase):
    """F18 — sub-check DNSSEC (flag AD) + CAA (type 257)."""

    def test_golden_dnssec_ad_true_is_clear(self):
        with patch.object(ess, "doh", mock_doh({})), \
                patch.object(ess, "doh_doc", lambda *a, **k: {"AD": True}):
            rows, _ = ess.audit(APEX, mta_sts=False)
        f = [r for r in rows if "DNSSEC validated" in r["title"]]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["category"], "CLEAR")

    def test_dnssec_doh_fail_is_inconclusive_not_claim(self):
        with patch.object(ess, "doh", mock_doh({})), \
                patch.object(ess, "doh_doc", lambda *a, **k: None):
            rows, _ = ess.audit(APEX, mta_sts=False)
        f = [r for r in rows if "DNSSEC check inconclusive" in r["title"]]
        self.assertEqual(len(f), 1)

    def test_golden_caa_absent_is_lead_cwe306(self):
        with patch.object(ess, "doh", mock_doh({})), \
                patch.object(ess, "doh_doc", lambda *a, **k: None):
            rows, _ = ess.audit(APEX, mta_sts=False)
        f = [r for r in rows if r["title"] == f"No CAA on {APEX}"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["cwe"], "CWE-306")
        self.assertEqual(f[0]["verdict"], 1)

    def test_caa_present_is_clear(self):
        with patch.object(ess, "doh", mock_doh({
                APEX: [(257, '0 issue "letsencrypt.org"')]})), \
                patch.object(ess, "doh_doc", lambda *a, **k: None):
            rows, _ = ess.audit(APEX, mta_sts=False)
        f = [r for r in rows if "CAA present" in r["title"]]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["category"], "CLEAR")


class ContractTest(unittest.TestCase):
    def test_write_findings_shape_and_id_determinism(self):
        import json
        import tempfile
        f1 = ess.make_finding(tool="t", title="x", severity="low",
                              description="d", target_url=APEX,
                              evidence_kind="dns", verdict=1)
        f2 = ess.make_finding(tool="t", title="x", severity="low",
                              description="d", target_url=APEX,
                              evidence_kind="dns", verdict=1)
        self.assertEqual(f1["id"], f2["id"])  # deterministic ids
        self.assertEqual(len(f1["id"]), 16)
        self.assertFalse(f1["reportable"])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "f.json"
            ess.write_findings(p, [f1], {"domain": APEX})
            doc = json.loads(p.read_text(encoding="utf-8"))
        self.assertEqual(set(doc.keys()), {"ok", "data", "findings", "requests"})
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["requests"], 0)
        row = doc["findings"][0]
        for k in ("tool", "title", "severity", "verdict", "verdict_tag",
                  "evidence_kind", "finding_class", "status", "confidence",
                  "id", "reportable", "lab_only"):
            self.assertIn(k, row)

    def test_verdict_ladder_tags(self):
        from findings import verdict_tag, make_finding
        self.assertEqual(verdict_tag(-1), "L-x REJECTED")
        self.assertEqual(verdict_tag(0), "L0 OBSERVED - LEAD")
        self.assertEqual(verdict_tag(1), "L1 SUSPECTED - LEAD")
        self.assertEqual(verdict_tag(3), "L3 DETERMINISTICALLY VERIFIED")
        # evidence gate: the default status "unconfirmed" is at most L1 even with
        # a strong evidence_kind — L3 needs status confirmed + real evidence
        f = make_finding(tool="t", title="x", severity="info", description="d",
                         evidence_kind="request-response")
        self.assertEqual(f["verdict"], 1)
        self.assertFalse(f["reportable"])
        f3 = make_finding(tool="t", title="x", severity="info", description="d",
                          evidence_kind="request-response", status="confirmed",
                          request="GET / HTTP/1.1", response="HTTP/1.1 200")
        self.assertEqual(f3["verdict"], 3)
        self.assertTrue(f3["reportable"])

    def test_invalid_severity_rejected(self):
        from findings import make_finding
        with self.assertRaises(ValueError):
            make_finding(tool="t", title="x", severity="catas", description="d")


if __name__ == "__main__":
    unittest.main(verbosity=2)
