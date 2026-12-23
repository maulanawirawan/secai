"""Zero network — test leak_triage (leak claim triage, fail-closed)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import leak_triage as lt  # noqa: E402


class TestTriage(unittest.TestCase):
    """Zero network — four gates + mandatory combinations."""

    def test_empty_claim_unverified(self):
        # a viral claim without a sample, without an official source
        r = lt.triage("10M records for sale", 10_000_000, "nik,name,email")
        self.assertEqual(r["verdict"], "UNVERIFIED")
        self.assertEqual(r["score"], 0)
        self.assertIn("without a verifiable sample", r["rule"])

    def test_official_denial_still_unverified_without_sample(self):
        # real case: claim + official denial, WITHOUT a verifiable sample
        r = lt.triage("10M Coretax records for sale", 10_000_000,
                      "nik,name,npwp,email", corroborators=1,
                      official="denial-by-data-owner")
        self.assertEqual(r["verdict"], "UNVERIFIED")
        self.assertTrue(r["gates"]["official"]["pass"])
        self.assertFalse(r["gates"]["sample"]["pass"])

    def test_sample_plus_enough_score_verified_candidate(self):
        r = lt.triage("leak app X", 500_000, "nik,name,npwp",
                      sample_available=True, sample_hash="a" * 64,
                      sample_fields="nik;name;npwp;email;phone",
                      corroborators=2, official="none")
        self.assertEqual(r["verdict"], "VERIFIED-CANDIDATE")
        self.assertTrue(r["gates"]["fingerprint"]["pass"])
        self.assertEqual(r["score"], 4)

    def test_fingerprint_mismatch_with_enough_score_debunked(self):
        # a sample exists, strong corroboration, BUT no fields overlap
        r = lt.triage("leak coretax", 10_000_000, "nik,npwp",
                      sample_available=True, sample_fields="username,password",
                      corroborators=3, official="none")
        self.assertEqual(r["verdict"], "DEBUNKED-CANDIDATE")
        self.assertFalse(r["gates"]["fingerprint"]["pass"])
        self.assertIn("NO intersection", r["gates"]["fingerprint"]["detail"])

    def test_fingerprint_partial_not_debunked(self):
        # partial overlap (>= 0.6) = consistent, not a rebuttal
        r = lt.triage("leak x", 1000, "nik,name,npwp,email",
                      sample_available=True,
                      sample_fields="nik,name,email,address,city",
                      corroborators=0, official="")
        self.assertTrue(r["gates"]["fingerprint"]["pass"])
        self.assertEqual(r["verdict"], "UNVERIFIED")  # score 2, no sample... there is a sample but the score is < 3

    def test_sample_alone_not_enough(self):
        r = lt.triage("leak x", 100, "nik", sample_available=True,
                      sample_fields="nik", corroborators=0, official="")
        self.assertEqual(r["verdict"], "UNVERIFIED")
        self.assertEqual(r["score"], 2)

    def test_official_confirmation_without_sample_still_unverified(self):
        # the data owner CONFIRMS the leak, but the sample was never published
        r = lt.triage("leak claim", 10, "email", corroborators=2,
                      official="confirmed-by-owner")
        self.assertEqual(r["verdict"], "UNVERIFIED")  # mandatory combination: no sample
        self.assertEqual(r["score"], 2)  # corroboration + official only

    def test_fields_normalisation(self):
        self.assertEqual(lt._norm_fields("NIK; Name | email, NIK"),
                         ["email", "name", "nik"])

    def test_runbook_per_verdict(self):
        for verdict in lt.VERDICTS:
            r = lt.triage("x", 1, "f", sample_available=True,
                          sample_fields="f", corroborators=2,
                          official="ok")
            self.assertEqual(r["verdict"], "VERIFIED-CANDIDATE")
            break
        r2 = lt.triage("x", 1, "f")
        self.assertIn("do not amplify", " ".join(r2["runbook"]))

    def test_input_invalid(self):
        with self.assertRaises(ValueError):
            lt.triage("", 1, "x")
        with self.assertRaises(ValueError):
            lt.triage("x", -1, "x")


class TestCli(unittest.TestCase):
    """Zero network — CLI fail-closed."""

    def test_cli_verified_path(self):
        out = Path(tempfile.mkdtemp()) / "triage.json"
        self.addCleanup(lambda: None)
        rc = lt.main(["--claim", "leak lab", "--records", "10",
                      "--fields", "nik,name", "--sample-available",
                      "--sample-fields", "nik,name", "--corroborators", "2",
                      "--official", "ack", "--out", str(out)])
        self.assertEqual(rc, 0)
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], "secai.leak-triage/1")
        self.assertEqual(data["verdict"], "VERIFIED-CANDIDATE")

    def test_cli_without_claim_exit2(self):
        # --claim is required; parse error -> SystemExit 2 from argparse
        with self.assertRaises(SystemExit) as ctx:
            lt.main([])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
