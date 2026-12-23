"""Zero network — test hpp_differential (fail-closed HPP diagnostics).

The pure classification is tested with synthetic Resp objects; fail-closed URLs
are tested without network requests. The real live-verify cases against the lab
(run manually, not here): python tools/lab_target.py.
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hpp_differential as hp  # noqa: E402


def R(status: int, body: str) -> hp.Resp:
    return hp.Resp(status=status, body=body)


class TestValidateUrl(unittest.TestCase):
    """Zero network — fail-closed URL validation."""

    def test_valid(self):
        self.assertEqual(hp.validate_url("http://127.0.0.1:8000/api/products"),
                         "http://127.0.0.1:8000/api/products")

    def test_not_http_rejected(self):
        for bad in ("ftp://x/y", "file:///etc/passwd", "//host", "", "   "):
            with self.assertRaises(ValueError):
                hp.validate_url(bad)

    def test_query_rejected(self):
        # the tool manages the query; a URL with a query is rejected so the order of
        # duplicates stays under control (measurement integrity)
        with self.assertRaises(ValueError):
            hp.validate_url("http://127.0.0.1/api?q=1")


class TestClassify(unittest.TestCase):
    """Zero network — reflection classification matrix (anti-FP)."""

    A, B = "cafe" + "a" * 12, "beef" + "b" * 12

    def test_first(self):
        # the server (e.g. qs.get(p)[0]) only sees the first value
        v = hp.classify(R(200, f"result {self.A}"), R(200, f"result {self.B}"),
                        R(200, f"result {self.A}"), R(200, "ok"),
                        self.A, self.B)
        self.assertEqual(v["winner"], "FIRST")
        self.assertFalse(v["generic"])

    def test_last(self):
        v = hp.classify(R(200, f"result {self.A}"), R(200, f"result {self.B}"),
                        R(200, f"result {self.B}"), R(200, "ok"),
                        self.A, self.B)
        self.assertEqual(v["winner"], "LAST")

    def test_both(self):
        body = f"result {self.A} and {self.B}"
        v = hp.classify(R(200, f"result {self.A}"), R(200, f"result {self.B}"),
                        R(200, body), R(200, "ok"), self.A, self.B)
        self.assertEqual(v["winner"], "BOTH")

    def test_indifferent_without_reflection(self):
        v = hp.classify(R(200, "ok"), R(200, "ok"), R(200, "ok"),
                        R(200, "ok2"), self.A, self.B)
        self.assertEqual(v["winner"], "INDIFFERENT")

    def test_generic_is_not_a_claim(self):
        # every response is exactly the same -> no signal, NOT FIRST/LAST
        same = "welcome"
        v = hp.classify(R(200, same), R(200, same), R(200, same),
                        R(200, same), self.A, self.B)
        self.assertEqual(v["winner"], "GENERIC")
        self.assertTrue(v["generic"])

    def test_control_canary_catches_mirror(self):
        # the control (without A/B) turns out to reflect the canary param name —
        # a sign that the server copies the raw query -> the reflection cannot be trusted
        v = hp.classify(R(200, f"x {self.A}"), R(200, f"x {self.B}"),
                        R(200, f"x {self.A}{self.B}"),
                        R(200, "echo hppc-dead=0123 & hppd-dead=4567"),
                        self.A, self.B,
                        control_markers=("hppc-dead", "hppd-dead"))
        self.assertEqual(v["winner"], "UNTRUSTWORTHY")


class TestFailClosedCli(unittest.TestCase):
    """Zero network — CLI exit codes without touching the network."""

    def test_url_invalid_exit2(self):
        self.assertEqual(hp.main(["--url", "notaurl"]), 2)

    def test_url_with_query_exit2(self):
        self.assertEqual(
            hp.main(["--url", "http://127.0.0.1/x?a=1"]), 2)

    def test_values_invalid_exit2(self):
        self.assertEqual(
            hp.main(["--url", "http://127.0.0.1/x", "--values", "only1"]), 2)

    def test_probe_network_failure_exit3(self):
        # a port that certainly does not exist on 127.0.0.1 (RFC: reserved, not an external
        # network) -> URLError -> exit 3 without a claim
        rc = hp.main(["--url", "http://127.0.0.1:1/x", "--timeout", "2"])
        self.assertEqual(rc, 3)


class TestOutput(unittest.TestCase):
    """Zero network — JSON result structure."""

    def test_probe_bounded_metadata(self):
        # probe() is not called (network); only check the constants & schema
        self.assertEqual(hp.MAX_REQUESTS, 5)
        self.assertEqual(hp.SCHEMA, "secai.hpp-differential/1")

    def test_result_json_serializable(self):
        # simulate the full classify result the way probe() returns it
        A, B = "aa11", "bb22"
        v = hp.classify(R(200, f"r {A}"), R(200, f"r {B}"), R(200, f"r {A}"),
                        R(200, "ok"), A, B)
        result = {"schema": hp.SCHEMA, "winner": v["winner"],
                  "detail": v}
        json.dumps(result)  # must not raise
        self.assertEqual(result["winner"], "FIRST")


if __name__ == "__main__":
    unittest.main()
