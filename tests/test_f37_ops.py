"""Test F37 — operational tooling: egress preflight + report pack.

ZERO network: probes are mocked; programs are filtered from a dummy
dummy. Locked in:
  - preflight: all OK -> all_ok + empty impact; one blocked path ->
    the capability impact is listed;
  - report_pack.load_programs: only accepted=true gets through, --only
    filters by domain, non-accepted = audit row (fail-closed).
"""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "skills"))

import egress_preflight as ep  # noqa: E402
import report_pack  # noqa: E402


class PreflightTest(unittest.TestCase):
    def test_all_ok(self):
        with unittest_mock_patch_all_ok():
            st = ep.run_preflight()
        self.assertTrue(st["all_ok"])
        self.assertEqual(st["impact"], [])
        self.assertEqual(len(st["checks"]), 3)

    def test_udp_blocked_impacts_dns(self):
        original = ep.check_udp53
        try:
            ep.check_udp53 = (lambda *a, **k:
                              {"check": "udp-53", "ok": False,
                               "detail": "timeout/blocked", "elapsed_s": 0.0})
            st = ep.run_preflight()
        finally:
            ep.check_udp53 = original
        self.assertFalse(st["all_ok"])
        self.assertIn("udp-53", st["blocked"])
        self.assertTrue(any("DNS" in i for i in st["impact"]))

    def test_render_text_marks_blocked(self):
        txt = ep.render_text({"checks": [
            {"check": "udp-53", "ok": False, "detail": "blocked",
             "elapsed_s": 0.0}],
            "all_ok": False, "blocked": ["udp-53"], "impact": []})
        self.assertIn("FAIL", txt)


def unittest_mock_patch_all_ok():
    import unittest.mock
    return unittest.mock.patch.multiple(
        ep, check_doh=lambda *a, **k: {"check": "doh-443", "ok": True,
                                       "detail": "status=0", "elapsed_s": 0.1},
        check_udp53=lambda *a, **k: {"check": "udp-53", "ok": True,
                                     "detail": "rcode=0", "elapsed_s": 0.1},
        check_tcp53=lambda *a, **k: {"check": "tcp-53", "ok": True,
                                     "detail": "answer received",
                                     "elapsed_s": 0.1})


class ReportPackProgramsTest(unittest.TestCase):
    def test_only_accepted_and_domain_filter(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "programs.json"
            cfg.write_text(json.dumps({"programs": [
                {"id": "a", "domain": "a.example", "accepted": True},
                {"id": "b", "domain": "b.example", "accepted": False},
                {"id": "c", "domain": "c.example", "accepted": True},
            ]}), encoding="utf-8")
            progs = report_pack.load_programs(cfg, None)
            self.assertEqual([p["id"] for p in progs], ["a", "c"])
            progs2 = report_pack.load_programs(cfg, ["c.example"])
            self.assertEqual([p["id"] for p in progs2], ["c"])

    def test_empty_selection_exit(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "programs.json"
            cfg.write_text(json.dumps({"programs": [
                {"id": "b", "domain": "b.example", "accepted": False}]}),
                encoding="utf-8")
            # KI-2 (resolved): drive the real path with explicit argv —
            # main() returns 2 (fail-closed); no SystemExit involved.
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    report_pack.main(["--programs", str(cfg), "--out", td]), 2)


if __name__ == "__main__":
    unittest.main()


class MetaConsistencyRegressionTest(unittest.TestCase):
    """F47 live-target regression (meta without 'hits' made main() crash
    with KeyError — the fail-closed orchestrator caught it): EVERY audit()
    path must return a meta that main() can use without
    KeyError."""

    def test_internal_info_leak_error_meta_has_no_crash_key(self):
        import internal_info_leak_checker as iil
        rows, meta = iil.audit(
            "https://example.com/x",
            {"status": None, "error": "URLError: timeout",
             "content_type": "", "body": ""})
        # main() uses meta.get('hits', 0) — the key point: audit runs + meta
        # exists; the fetch-failed row = unconfirmed
        self.assertTrue(any("Fetch failed" in r["title"] for r in rows))
        self.assertIn("error", meta)


class Soft404GuardTest(unittest.TestCase):
    """Live-target regression 2026-10-20 (microsoft /sitemap.xml -> HTML):
    200 with HTML content on a non-HTML resource = soft-404 suspicion,
    NOT an 'exposes resource' lead."""

    def test_sitemap_html_is_soft404_not_lead(self):
        import sitemap_disclosure_checker as sm
        rows, _ = sm.audit(
            "https://microsoft.com/sitemap.xml",
            {"status": 200, "headers": {"content-type": "text/html"},
             "body": "<!DOCTYPE html><html><head>"})
        self.assertFalse([r for r in rows if "exposes resource" in r["title"]])
        soft = [r for r in rows if "soft-404" in r["title"]]
        self.assertEqual(len(soft), 1)
        self.assertEqual(soft[0]["status"], "unconfirmed")

    def test_sitemap_xml_still_lead(self):
        import sitemap_disclosure_checker as sm
        rows, _ = sm.audit(
            "https://example.com/sitemap.xml",
            {"status": 200, "headers": {"content-type": "application/xml"},
             "body": '<?xml version="1.0"?><urlset>'})
        self.assertEqual(len([r for r in rows
                              if "exposes resource" in r["title"]]), 1)

    def test_robots_html_is_soft404(self):
        import robots_txt_surface as rb
        rows, _ = rb.audit(
            "https://example.com/robots.txt",
            {"status": 200, "headers": {"content-type": "text/html"},
             "body": "<!doctype html><html>not found</html>"})
        self.assertFalse([r for r in rows if "exposes resource" in r["title"]])

    def test_wellknown_html_is_soft404(self):
        import well_known_exposure_checker as wk
        rows, _ = wk.audit(
            "https://example.com/.well-known/security.txt",
            {"status": 200, "headers": {"content-type": "text/html"},
             "body": "<!doctype html><html>error</html>"})
        self.assertFalse([r for r in rows if "exposes resource" in r["title"]])
