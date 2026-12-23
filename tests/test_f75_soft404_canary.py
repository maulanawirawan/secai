"""Test F75d — differential soft-404 canary (robots/sitemap/well-known).

Strategy A (differential control): 1 canary GET to a deliberately missing path
ONLY when the resource answers 200. Locked in (same pattern for the 3 skills):
  - canary 200 + identical body = wildcard-200 PROVEN:
      * HTML resource -> stays unconfirmed (deterministic evidence in desc);
      * non-HTML resource -> lead REJECTED L-x (status false-positive,
        verdict -1, category FP-ELIMINATED) — the validate contract passes;
  - canary 4xx -> lead kept + "SPECIFIC" note;
  - canary 4xx on HTML -> stays unconfirmed + a specific note;
  - canary network failure / different content -> no conclusion;
  - no canary (result without the key) -> old behaviour unchanged
    (backward compat, meta.requests = 1);
  - meta.requests = 2 when the canary runs;
  - a different canary path per skill (independent control, no cache clashes).
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills"))
sys.path.insert(0, str(ROOT / "core"))

import robots_txt_surface as rbt       # noqa: E402
import sitemap_disclosure_checker as smc  # noqa: E402
import well_known_exposure_checker as wkc  # noqa: E402
from findings import validate_finding  # noqa: E402

URL = "https://sample.example/robots.txt"
HTML = "<!doctype html><html><body>page</body></html>"
ROBOTS = "User-agent: *\nDisallow: /admin/\n"


def one(rows, needle):
    hits = [r for r in rows if needle in r["title"]]
    return hits[0] if hits else None


class CanaryRobotsTest(unittest.TestCase):
    def test_html_plus_wildcard_proven_deterministic_evidence(self):
        res = {"status": 200, "headers": {"content-type": "text/html"},
               "body": HTML, "canary": {"status": 200, "body": HTML}}
        rows, meta = rbt.audit(URL, res)
        self.assertTrue(all(validate_finding(r) == [] for r in rows))
        f = one(rows, "soft-404 suspicion")
        self.assertEqual(f["verdict"], 1)
        self.assertEqual(f["status"], "unconfirmed")
        self.assertIn("PROVEN", f["description"])
        self.assertIn(".cx-canary-robots-7f3a.txt", f["description"])
        self.assertEqual(meta["canary"], "wildcard-proven")
        self.assertEqual(meta["requests"], 2)

    def test_nonhtml_plus_wildcard_proven_rejected_lx(self):
        res = {"status": 200, "headers": {"content-type": "text/plain"},
               "body": ROBOTS, "canary": {"status": 200, "body": ROBOTS}}
        rows, meta = rbt.audit(URL, res)
        self.assertTrue(all(validate_finding(r) == [] for r in rows))
        f = one(rows, "REJECTED")
        self.assertIsNotNone(f)
        self.assertEqual(f["verdict"], -1)
        self.assertEqual(f["status"], "false-positive")
        self.assertEqual(f["category"], "FP-ELIMINATED")
        self.assertIn("IDENTICAL body", f["description"])
        self.assertEqual(meta["canary"], "wildcard-proven")
        # no leads remain from this skill
        self.assertIsNone(one(rows, "exposes resource: 1 GET"))

    def test_nonhtml_plus_canary_404_strengthens_lead(self):
        res = {"status": 200, "headers": {"content-type": "text/plain"},
               "body": ROBOTS, "canary": {"status": 404, "body": ""}}
        rows, meta = rbt.audit(URL, res)
        f = one(rows, "exposes resource: 1 GET")
        self.assertEqual(f["verdict"], 1)
        self.assertEqual(f["status"], "confirmed")
        self.assertIn("SPECIFIC", f["description"])
        self.assertEqual(meta["canary"], "specific-404")

    def test_html_plus_canary_404_stays_unconfirmed(self):
        res = {"status": 200, "headers": {"content-type": "text/html"},
               "body": HTML, "canary": {"status": 404, "body": ""}}
        rows, meta = rbt.audit(URL, res)
        f = one(rows, "soft-404 suspicion")
        self.assertEqual(f["verdict"], 1)
        self.assertEqual(f["status"], "unconfirmed")
        self.assertIn("SPECIFIC resource response, not", f["description"])

    def test_canary_error_without_conclusion(self):
        res = {"status": 200, "headers": {"content-type": "text/plain"},
               "body": ROBOTS, "canary": {"status": None, "body": "__error__"}}
        rows, meta = rbt.audit(URL, res)
        f = one(rows, "exposes resource: 1 GET")
        self.assertEqual(f["verdict"], 1)
        self.assertIn("no conclusion", f["description"])
        self.assertEqual(meta["canary"], "error")

    def test_canary_different_content_inconclusive(self):
        res = {"status": 200, "headers": {"content-type": "text/plain"},
               "body": ROBOTS, "canary": {"status": 200,
                                          "body": "<html>different</html>"}}
        rows, meta = rbt.audit(URL, res)
        f = one(rows, "exposes resource: 1 GET")
        self.assertEqual(f["verdict"], 1)
        self.assertIn("inconclusive", f["description"])
        self.assertEqual(meta["canary"], "inconclusive")

    def test_without_canary_backward_compat(self):
        res = {"status": 200, "headers": {"content-type": "text/plain"},
               "body": ROBOTS}
        rows, meta = rbt.audit(URL, res)
        f = one(rows, "exposes resource: 1 GET")
        self.assertEqual(f["verdict"], 1)
        self.assertEqual(f["status"], "confirmed")
        self.assertEqual(meta["requests"], 1)
        self.assertEqual(meta["canary"], "none")

    def test_404_without_canary_is_clear(self):
        rows, meta = rbt.audit(URL, {"status": 404, "body": ""})
        self.assertEqual(one(rows, "No resource")["verdict"], 0)
        self.assertEqual(meta["requests"], 1)


class CanaryFamilyTest(unittest.TestCase):
    """Same pattern in sitemap + well-known; a different canary path per skill."""

    def _skills(self):
        return ((smc, "sitemap"), (wkc, "wellknown"))

    def test_reject_lx_same_pattern(self):
        for mod, tag in self._skills():
            res = {"status": 200,
                   "headers": {"content-type": "text/plain"},
                   "body": "data", "canary": {"status": 200,
                                              "body": "data"}}
            rows, meta = mod.audit(f"https://sample.example/{tag}", res)
            f = one(rows, "REJECTED")
            self.assertIsNotNone(f, tag)
            self.assertEqual(f["verdict"], -1, tag)
            self.assertEqual(f["status"], "false-positive", tag)
            self.assertTrue(validate_finding(f) == [], tag)
            self.assertEqual(meta["requests"], 2, tag)

    def test_canary_path_unique_per_skill(self):
        paths = {rbt.CANARY_PATH, smc.CANARY_PATH, wkc.CANARY_PATH}
        self.assertEqual(len(paths), 3,
                         "canary paths must be unique per skill (independent "
                         "control)")
        for pth in paths:
            self.assertTrue(pth.startswith("/.cx-canary-"))
            self.assertTrue(pth.endswith(".txt"))

    def test_safety_class_bounded(self):
        # class = registry contract (not the audit meta — main() fills that in)
        import json
        reg = json.loads((ROOT / "skills" / "registry.json")
                         .read_text(encoding="utf-8"))
        by_name = {s["name"]: s for s in reg["skills"]}
        for name in ("robots-txt-surface", "sitemap-disclosure-checker",
                     "well-known-exposure-checker"):
            self.assertEqual(by_name[name]["safety_class"],
                             "bounded-requests", name)


if __name__ == "__main__":
    unittest.main()
