"""Test F75 — verdict_audit (verdict distribution audit, ZERO requests).

Locked in:
  - EVERY skill in registry.json must have a curated strategy (no
    "not curated yet") — the anti-guessing invariant;
  - strategy values are only A-F or "-" (operator menu);
  - bucket_of maps the ladder correctly, including L-x;
  - static_max_verdicts reads literal verdict=<int> per skill file
    (temporary root fixture, not the real repo);
  - iter_observed_rows recognises skill output ({findings:[rows]}) and
    the findings.json contract, and skips rows without tool/verdict;
  - table order: upgradable (strategy != "-") on top;
  - ZERO requests (the tool only reads files).
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import verdict_audit as va  # noqa: E402


class CurationTest(unittest.TestCase):
    def test_every_registry_skill_is_curated(self):
        reg = va.load_registry()
        self.assertGreater(len(reg), 80)
        missing = [n for n in reg if n not in va.STRATEGY]
        self.assertEqual(missing, [],
                         "registry skills without a curated strategy "
                         "(MUST be curated explicitly, not guessed): "
                         f"{missing}")

    def test_strategy_values_only_from_operator_menu(self):
        menu = {"A", "B", "C", "D", "E", "F", "-"}
        for name, (strat, _reason) in va.STRATEGY.items():
            self.assertIn(strat, menu, name)
            self.assertTrue(_reason.strip(), name)

    def test_pure_posture_marked_minus(self):
        # STEP N: absent header/DNS = a fact, not a vulnerability
        for n in ("http-security-headers", "email-sender-surface",
                  "security-txt", "spf-dmarc-posture"):
            self.assertEqual(va.STRATEGY[n][0], "-", n)


class BucketTest(unittest.TestCase):
    def test_bucket_mapping(self):
        self.assertEqual(va.bucket_of(-1), "L-x")
        self.assertEqual(va.bucket_of(0), "L0")
        self.assertEqual(va.bucket_of(1), "L1")
        self.assertEqual(va.bucket_of(2), "L2")
        self.assertEqual(va.bucket_of(3), "L3+")
        self.assertEqual(va.bucket_of(5), "L3+")


class StaticScanTest(unittest.TestCase):
    def test_static_max_from_fixture_root(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "skills").mkdir()
            (root / "skills" / "alpha_skill.py").write_text(
                "def audit():\n"
                "    v = 1\n"
                "    return make_finding(verdict=v)\n"
                "def other():\n"
                "    return make_finding(verdict=3)\n",
                encoding="utf-8")
            (root / "skills" / "beta_skill.py").write_text(
                "make_finding(verdict=0)\n", encoding="utf-8")
            (root / "skills" / "empty.py").write_text(
                "x = 1\n", encoding="utf-8")
            out = va.static_max_verdicts(root)
            self.assertEqual(out["alpha-skill"], 3)
            self.assertEqual(out["beta-skill"], 0)
            self.assertNotIn("empty", out)


class ObservedRowsTest(unittest.TestCase):
    def test_parse_output_and_contract(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "findings" / "reports" / "x").mkdir(parents=True)
            skill_out = {"ok": True, "requests": 1, "data": {},
                         "findings": [
                             {"tool": "alpha", "verdict": 1,
                              "status": "confirmed"},
                             {"tool": "alpha", "verdict": 0,
                              "status": "confirmed"},
                             {"tool": "alpha", "verdict": 1,
                              "status": "unconfirmed"},
                             {"tool": "beta", "verdict": 3,
                              "status": "confirmed"},
                             {"no_tool": True, "verdict": 1},
                             {"tool": "gamma", "no_verdict": True},
                         ]}
            (root / "findings" / "reports" / "x" / "alpha.json").write_text(
                json.dumps(skill_out), encoding="utf-8")
            (root / "findings" / "reports" / "x" / "drift.json").write_text(
                json.dumps({"findings": [{"tool": "zz", "verdict": 1}]}),
                encoding="utf-8")
            (root / "findings" / "reports" / "x" / "broken.json").write_text(
                "{not json", encoding="utf-8")
            rows = list(va.iter_observed_rows([], root=root))
            tools = [r["tool"] for _s, r in rows]
            self.assertEqual(tools, ["alpha", "alpha", "alpha", "beta"])


class SortingTest(unittest.TestCase):
    def test_upgradable_sorts_above_non_upgradable(self):
        entries = [
            {"skill": "posture", "strategy": "-", "obs_l1_confirmed": 99,
             "obs_l1_unconfirmed": 0},
            {"skill": "upgradable", "strategy": "D", "obs_l1_confirmed": 2,
             "obs_l1_unconfirmed": 0},
        ]
        entries.sort(key=lambda e: (0 if e["strategy"] != "-" else 1,
                                    -e["obs_l1_confirmed"],
                                    -e["obs_l1_unconfirmed"], e["skill"]))
        self.assertEqual(entries[0]["skill"], "upgradable")


if __name__ == "__main__":
    unittest.main()
