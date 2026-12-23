"""Zero network — tests for cvss_score (fail-closed CVSS v3.1 calculator).

Reference scores = example vectors from the CVSS v3.1 specification
(FIRST) whose final values are publicly verified (e.g. 9.8 for the full
vector AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import cvss_score as cs  # noqa: E402


class TestParse(unittest.TestCase):
    """Zero network — fail-closed vector parser."""

    def test_valid_with_prefix(self):
        m = cs.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(m["AV"], "N")
        self.assertEqual(m["S"], "U")

    def test_valid_without_prefix(self):
        m = cs.parse_vector("AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N")
        self.assertEqual(len(m), 8)

    def test_missing_metric_rejected(self):
        with self.assertRaises(ValueError):
            cs.parse_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")  # A missing

    def test_unknown_metric_rejected(self):
        with self.assertRaises(ValueError):
            cs.parse_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:Q")

    def test_duplicate_rejected(self):
        with self.assertRaises(ValueError):
            cs.parse_vector("AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_invalid_value_rejected(self):
        with self.assertRaises(ValueError):
            cs.parse_vector("AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        with self.assertRaises(ValueError):
            cs.parse_vector("AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H")


class TestScore(unittest.TestCase):
    """Zero network — reference scores from the v3.1 specification."""

    def test_98_critical(self):
        r = cs.score_vector(cs.parse_vector(
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
        self.assertEqual(r["base_score"], 9.8)
        self.assertEqual(r["severity"], "CRITICAL")
        self.assertFalse(r["scope_changed"])

    def test_scope_changed_example(self):
        # classic scope-changed vector (VM host -> guest flaw, etc.)
        r = cs.score_vector(cs.parse_vector(
            "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"))
        # spec: a scope-changed score is capped at <= 10 and scaled by 1.08
        self.assertTrue(8.0 < r["base_score"] <= 10.0)
        self.assertEqual(r["severity"], "CRITICAL")

    def test_low(self):
        r = cs.score_vector(cs.parse_vector(
            "AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"))
        self.assertTrue(1.0 <= r["base_score"] <= 3.9)
        self.assertEqual(r["severity"], "LOW")

    def test_no_impact_zero(self):
        r = cs.score_vector(cs.parse_vector(
            "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"))
        self.assertEqual(r["base_score"], 0.0)
        self.assertEqual(r["severity"], "NONE")

    def test_medium_band(self):
        r = cs.score_vector(cs.parse_vector(
            "AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:L"))
        self.assertTrue(3.9 < r["base_score"] <= 6.9)
        self.assertEqual(r["severity"], "MEDIUM")

    def test_output_order_is_normative(self):
        # the output vector always follows spec order (AV..A), any input order
        r = cs.score_vector(cs.parse_vector(
            "C:H/A:H/I:H/S:U/UI:N/PR:N/AC:L/AV:N"))
        self.assertEqual(r["vector"],
                         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


class TestCli(unittest.TestCase):
    """Zero network — CLI."""

    def test_valid_exit0(self):
        out = Path(tempfile.mkdtemp()) / "cvss.json"
        rc = cs.main(["--vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                      "--out", str(out)])
        self.assertEqual(rc, 0)
        d = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(d["base_score"], 9.8)
        self.assertEqual(d["schema"], "secai.cvss-score/1")

    def test_invalid_exit2(self):
        rc = cs.main(["--vector", "AV:N/AC:L/PR:N/UI:N/S:U/C:H"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
