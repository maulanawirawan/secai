"""Test F75c — STEP N: manual verification steps in the PDF report.

Locked in:
  - EVERY lead (NEEDS CHECKING) gets 3 steps; proven/clean/unassessed
    do not (not the place for them);
  - curated classes contain the exact URL/setting + Pass/Fail criteria
    (absent header, SPF/DMARC/MTA-STS/CAA, security.txt, XML-RPC,
    wp-login, throttling, determinism);
  - an uncurated class = generic fallback from the recommendation (still 3
    steps, still with Pass/Fail);
  - the bottom line mentions the 3 verification steps;
  - the PDF render carries the "How to verify manually" block (typst guard).
This does NOT change verdicts — it is report quality, not an evidence upgrade.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "core"))

import report_pdf as rp  # noqa: E402

sys.path.insert(0, str(ROOT / "tests"))
import test_report_pdf as trp  # noqa: E402

TYPST_OK = trp.TYPST_OK


def lead(title, tool="t", verdict=1, target="https://sample.example"):
    return {"tool": tool, "title": title, "verdict": verdict,
            "status": "confirmed", "severity": "low",
            "target_url": target,
            "recommendation": "Apply the fix.",
            "description": "Finding description."}


class ManualVerificationTest(unittest.TestCase):
    def test_non_lead_is_empty(self):
        self.assertEqual(rp.manual_verification(
            lead("x", verdict=0)), [])
        self.assertEqual(rp.manual_verification(
            lead("x", verdict=3)), [])
        self.assertEqual(rp.manual_verification(
            {"verdict": 1, "status": "unconfirmed"}), [])

    def test_missing_header_banner_posture(self):
        steps = rp.manual_verification(lead(
            "Security header absent on https://sample.example/: HSTS",
            tool="banner-posture"))
        self.assertEqual(len(steps), 3)
        joined = "\n".join(steps)
        self.assertIn("curl -sI", joined)
        self.assertIn("Strict-Transport-Security", joined)
        self.assertIn("Pass:", joined)
        self.assertIn("Fail:", joined)

    def test_all_common_headers_curated(self):
        for h in ("X-Frame-Options", "X-Content-Type-Options",
                  "Content-Security-Policy"):
            steps = rp.manual_verification(lead(
                f"Security header absent on https://sample.example/: {h}"))
            self.assertEqual(len(steps), 3, h)
            self.assertIn("Pass:", "\n".join(steps), h)

    def test_spf_dmarc_mtassts_caa(self):
        for kw, needle in (("No SPF record", "v=spf1"),
                           ("No DMARC record", "v=DMARC1"),
                           ("No MTA-STS", "mta-sts"),
                           ("No CAA", "CAA")):
            steps = rp.manual_verification(lead(
                f"{kw} on sample.example", tool="email-sender-surface"))
            self.assertEqual(len(steps), 3, kw)
            self.assertIn(needle, "\n".join(steps), kw)
            self.assertIn("Pass:", "\n".join(steps), kw)

    def test_security_txt(self):
        steps = rp.manual_verification(lead(
            "No security.txt on sample.example", tool="security-txt"))
        joined = "\n".join(steps)
        self.assertIn(".well-known/security.txt", joined)
        self.assertIn("Contact:", joined)
        self.assertIn("Fail:", joined)

    def test_xmlrpc_wp_login(self):
        steps = rp.manual_verification(lead(
            "WordPress XML-RPC active at https://sample.example",
            tool="wp-posture"))
        joined = "\n".join(steps)
        self.assertIn("/xmlrpc.php", joined)
        self.assertIn("405", joined)
        steps2 = rp.manual_verification(lead(
            "WordPress login page open at https://sample.example",
            tool="wp-posture"))
        joined2 = "\n".join(steps2)
        self.assertIn("/wp-login.php", joined2)
        self.assertIn("Fail:", joined2)

    def test_throttling_and_determinism_antibot(self):
        steps = rp.manual_verification(lead(
            "No throttling across 5 sequential GETs on "
            "https://sample.example", tool="antibot-posture", verdict=2))
        joined = "\n".join(steps)
        self.assertIn("10 quick sequential GETs", joined)
        self.assertIn("429", joined)
        steps2 = rp.manual_verification(lead(
            "Responses deterministic across repeated GETs on "
            "https://sample.example", tool="antibot-posture"))
        self.assertIn("twice", "\n".join(steps2))

    def test_generic_fallback_still_3_steps(self):
        steps = rp.manual_verification(lead(
            "Some uncurated class", tool="tool-unknown"))
        self.assertEqual(len(steps), 3)
        self.assertIn("Pass:", "\n".join(steps))
        self.assertIn("Apply the fix", "\n".join(steps))

    def test_build_data_carries_steps_only_for_check(self):
        doc = {"ok": True, "data": {"run": "x"}, "requests": 0,
               "findings": [
                   {"tool": "banner-posture", "severity": "low",
                    "title": "Security header absent on https://x/: HSTS",
                    "verdict": 1, "verdict_tag": "L1", "id": "1",
                    "status": "confirmed"},
                   {"tool": "t", "severity": "info", "title": "clean",
                    "verdict": 0, "verdict_tag": "L0", "id": "2",
                    "status": "confirmed"},
                   {"tool": "t", "severity": "high", "title": "proven",
                    "verdict": 3, "verdict_tag": "L3", "id": "3",
                    "status": "confirmed"},
               ]}
        data = rp.build_data([doc], None, "J", "S")
        all_f = [f for c in data["categories"] for f in c["findings"]]
        by_title = {f["title"]: f for f in all_f}
        self.assertEqual(len(by_title["proven"]["manual_steps"]), 0)
        self.assertEqual(len(by_title["clean"]["manual_steps"]), 0)
        steps = by_title["Security header absent on https://x/: HSTS"][
            "manual_steps"]
        self.assertEqual(len(steps), 3)
        self.assertTrue(all(s.startswith(("1.", "2.", "3."))
                            for s in steps))

    def test_bottom_line_mentions_3_steps(self):
        counts = {"proven": 1, "check": 2, "clean": 3, "unassessed": 0,
                  "filtered": 0}
        s = rp.plain_bottom_line(counts)
        self.assertIn("3 manual verification steps", s)


@unittest.skipUnless(
    TYPST_OK, "typst not available (SECAI_TYPST / tools/bin / PATH)")
class ManualVerificationRenderTest(trp.RenderTest):
    """End-to-end render: the 'How to verify manually' block appears in the PDF
    (assertion with whitespace normalisation — the F74 lesson: typst breaks
    phrases in the middle when wrapping)."""

    def test_render_manual_verification_block(self):
        import fitz
        f = ROOT / "tests/fixtures/report-fixture.json"
        pdf = self._render([f], title="Verification Steps Test")
        d = fitz.open(stream=pdf, filetype="pdf")
        txt = " ".join(("\n".join(d[i].get_text()
                                  for i in range(d.page_count))).split())
        d.close()
        self.assertIn("How to verify manually", txt)
        self.assertIn("3 steps:", txt)
        self.assertIn("Pass:", txt)


if __name__ == "__main__":
    unittest.main()
