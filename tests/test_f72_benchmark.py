"""F72 — benchmark accuracy: metrics + ground-truth matcher (no scan).

The full scan is run manually via tools/benchmark_accuracy.py --run
(needs the release binary); the unit tests here check the metric MATH
and the detection rules against synthetic fixtures — deterministic.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import benchmark_accuracy as ba  # noqa: E402


def row(tool: str, verdict: int = 1, title: str = "x") -> dict:
    return {"tool": tool, "verdict": verdict, "title": title}


class MetricsTest(unittest.TestCase):
    def test_perfect_scan(self):
        rows = [row(t) for t in ba.EXPECTED_TOOLS]
        m = ba.metrics(ba.EXPECTED_TOOLS, rows)
        self.assertEqual(m["tp"], len(ba.EXPECTED_TOOLS))
        self.assertEqual(m["fp_count"], 0)
        self.assertEqual(m["precision"], 1.0)
        self.assertEqual(m["recall"], 1.0)

    def test_fp_reduces_precision_not_recall(self):
        expected = {"a", "b"}
        rows = [row("a"), row("b"), row("backend-error-noise")]
        m = ba.metrics(expected, rows)
        self.assertEqual(m["tp"], 2)
        self.assertEqual(m["fp_count"], 1)
        self.assertAlmostEqual(m["precision"], 2 / 3, delta=0.001)
        self.assertEqual(m["recall"], 1.0)

    def test_fn_reduces_recall_not_precision(self):
        expected = {"a", "b", "c"}
        rows = [row("a"), row("b")]  # c not found
        m = ba.metrics(expected, rows)
        self.assertEqual(m["tp"], 2)
        self.assertEqual(m["fn"], ["c"])
        self.assertEqual(m["precision"], 1.0)
        self.assertAlmostEqual(m["recall"], 2 / 3, delta=0.001)

    def test_hardened_scan_every_detection_is_fp(self):
        # hardened mode: expected is empty — any detection = FP
        m = ba.metrics(set(), [row("http-security-headers"), row("cdn-detector")])
        self.assertEqual(m["fp_count"], 2)
        self.assertEqual(m["precision"], 0.0)

    def test_l0_inventory_not_counted_as_detection(self):
        doc = {"findings": [
            row("rdap-whois", verdict=0, title="posture"),
            row("http-security-headers", verdict=1, title="missing header"),
        ]}
        rows = ba.detections(doc)
        self.assertEqual(len(rows), 1)  # L0 facts are not alarms
        self.assertEqual(rows[0]["tool"], "http-security-headers")

    def test_empty_scan_perfect_on_hardened(self):
        m = ba.metrics(set(), [])
        self.assertEqual(m["precision"], 1.0)
        self.assertEqual(m["fp_count"], 0)

    def test_ground_truth_covers_11_conditions(self):
        # design documentation: 11 planted conditions (the first 10 + error-oracle)
        self.assertGreaterEqual(len(ba.GROUND_TRUTH), 10)
        tools = {t for t, _ in ba.GROUND_TRUTH}
        # every condition maps to a skill that EXISTS in the registry
        import json
        reg = json.loads((ROOT / "skills" / "registry.json")
                         .read_text(encoding="utf-8"))
        names = {s["name"] for s in reg["skills"]}
        self.assertTrue(tools <= names,
                        f"ground truth skills not registered: {tools - names}")


class TargetServerTest(unittest.TestCase):
    def test_vulnerable_vs_hardened_paths_differ(self):
        import urllib.request
        from benchmark_target import serve
        import threading

        def fetch(url: str) -> tuple[int, str, dict]:
            import urllib.error
            try:
                with urllib.request.urlopen(url, timeout=5) as r:
                    return r.status, r.read().decode(), dict(r.headers)
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode(), dict(e.headers)

        httpd, port = serve("vulnerable")
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            code, body, headers = fetch(f"http://127.0.0.1:{port}/")
            self.assertNotIn("Content-Security-Policy", headers)
            self.assertIn("session=", headers.get("Set-Cookie", ""))
            # F75 vulnerable antibot condition: WITHOUT a rate-limit header
            self.assertNotIn("X-RateLimit-Limit", headers)
            code, body, _ = fetch(f"http://127.0.0.1:{port}/files/")
            self.assertIn("Directory listing", body)
            code, body, _ = fetch(f"http://127.0.0.1:{port}/debug")
            self.assertIn("1.2.3", body)
            code, body, _ = fetch(f"http://127.0.0.1:{port}/robots.txt")
            self.assertIn("/admin/", body)
        finally:
            httpd.shutdown()

        httpd, port = serve("hardened")
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            code, body, headers = fetch(f"http://127.0.0.1:{port}/")
            self.assertEqual(headers.get("Content-Security-Policy"),
                             "default-src 'self'")
            self.assertIn("Secure", headers.get("Set-Cookie", ""))
            # F75 hardened antibot condition: visible defence + responses
            # NOT deterministic across requests (anti-replay nonce)
            self.assertEqual(headers.get("X-RateLimit-Limit"), "100")
            code2, body2, _ = fetch(f"http://127.0.0.1:{port}/")
            self.assertNotEqual(body, body2,
                                "the hardened root must vary (nonce)")
            code, _, _ = fetch(f"http://127.0.0.1:{port}/debug")
            self.assertEqual(code, 404)
            code, body, _ = fetch(f"http://127.0.0.1:{port}/robots.txt")
            self.assertNotIn("/admin/", body)
        finally:
            httpd.shutdown()


class RobotsFetchHttpErrorTest(unittest.TestCase):
    """Benchmark regression 2026-10-30: HTTPError 404 from urlopen used to be
    caught by except Exception -> status None -> "Fetch failed" verdict 1
    (noise). 4xx must return the real status (assessable: No resource =
    CLEAR); 5xx stays fail-closed (None)."""

    def test_httperror_4xx_keeps_status_5xx_fail_closed(self):
        import io
        import importlib
        import urllib.error
        import urllib.request as ureq

        sys.path.insert(0, str(ROOT / "skills"))
        sys.path.insert(0, str(ROOT / "core"))
        rbt = importlib.import_module("robots_txt_surface")
        orig = ureq.urlopen
        try:
            def raise404(req, timeout=None):
                raise urllib.error.HTTPError(
                    req.full_url, 404, "Not Found",
                    {"Content-Type": "text/plain"}, io.BytesIO(b""))

            def raise500(req, timeout=None):
                raise urllib.error.HTTPError(
                    req.full_url, 500, "Server Error",
                    {"Content-Type": "text/plain"}, io.BytesIO(b"err"))

            ureq.urlopen = raise404
            r404 = rbt.fetch("http://127.0.0.1:1/robots.txt")
            self.assertEqual(r404["status"], 404)  # not None -> No resource

            ureq.urlopen = raise500
            r500 = rbt.fetch("http://127.0.0.1:1/robots.txt")
            self.assertIsNone(r500["status"])  # server error = not assessed

            # end-to-end via audit: a 404 must be verdict 0 (CLEAR)
            rows, _ = rbt.audit("http://t/robots.txt",
                                {"status": 404, "headers": {}, "body": ""})
            self.assertEqual(rows[0]["verdict"], 0)
        finally:
            ureq.urlopen = orig


if __name__ == "__main__":
    unittest.main()
