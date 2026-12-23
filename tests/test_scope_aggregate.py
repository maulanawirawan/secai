"""Zero network — test scope_aggregate (multi-program policy consolidation).

Inline policy fixtures (tempfile) — no requests, no sockets.
Semantics under guard: a carve-out within one program is NOT a conflict; an
exact clash within one program = intra; overlap across programs = cross;
intersecting CIDRs across programs = cross.
"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys_tools = str(ROOT / "tools")
if sys_tools not in __import__("sys").path:
    __import__("sys").path.insert(0, sys_tools)

import scope_gate as sg  # noqa: E402
import scope_aggregate as sa  # noqa: E402


def write_policy(tmp: tempfile.TemporaryDirectory, data, name="policy.json"):
    p = Path(tmp.name) / name
    p.write_text(json.dumps(data), encoding="utf-8")
    return str(p)


def load_policies(tmp, *specs):
    """specs: list[(name, dict)] -> list[(ParsedPolicy, program)]"""
    out = []
    for i, (name, data) in enumerate(specs):
        path = write_policy(tmp, data, name)
        parsed = sg.parse_policy_file(path)
        out.append((parsed, parsed.program))
    return out


def run_main(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = sa.main(argv)
    return code, buf.getvalue()


class RuleKeyTest(unittest.TestCase):
    """Canonical key from the rule components — not the raw string."""

    def parse(self, raw):
        return sg._parse_rule(raw, "in_scope", None)

    def test_case_insensitive(self):
        self.assertEqual(sa._rule_key(self.parse("TARGET.com")),
                         sa._rule_key(self.parse("target.com")))

    def test_port_and_path_distinguish(self):
        self.assertNotEqual(sa._rule_key(self.parse("target.com")),
                            sa._rule_key(self.parse("target.com:8443")))
        self.assertNotEqual(sa._rule_key(self.parse("target.com")),
                            sa._rule_key(self.parse("target.com/api/")))

    def test_wildcard_and_ip(self):
        self.assertEqual(sa._rule_key(self.parse("*.dev.io")), "*.dev.io")
        self.assertEqual(sa._rule_key(self.parse("10.0.0.5")), "10.0.0.5/32")
        self.assertEqual(sa._rule_key(self.parse("10.0.0.0/24")),
                         "10.0.0.0/24")


class ConflictTest(unittest.TestCase):
    """Intra/cross conflict detection at the semantic level."""

    def test_cross_exact(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            pols = load_policies(tmp,
                ("a.json", {"program": "alpha",
                            "in_scope": ["dev.target.com"]}),
                ("b.json", {"program": "beta",
                            "in_scope": ["other.io"],
                            "out_of_scope": ["dev.target.com"]}))
            res = sa.consolidate(pols)
            self.assertEqual(len(res["conflicts"]), 1)
            c = res["conflicts"][0]
            self.assertEqual((c["conflict"], c["severity"], c["asset"]),
                             ("cross", "medium", "dev.target.com"))
            self.assertEqual((c["in_program"], c["out_program"]),
                             ("alpha", "beta"))
        finally:
            tmp.cleanup()

    def test_cross_semantic_wildcard_vs_exact(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            pols = load_policies(tmp,
                ("a.json", {"program": "alpha", "in_scope": ["*.target.com"]}),
                ("b.json", {"program": "beta", "out_of_scope":
                            ["dev.target.com"]}))
            res = sa.consolidate(pols)
            kinds = [(c["conflict"], c["asset"]) for c in res["conflicts"]]
            self.assertIn(("cross", "dev.target.com"), kinds)
        finally:
            tmp.cleanup()

    def test_cross_semantic_exact_vs_wildcard(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            pols = load_policies(tmp,
                ("a.json", {"program": "alpha",
                            "in_scope": ["api.staging.target.com"]}),
                ("b.json", {"program": "beta", "out_of_scope":
                            ["*.staging.target.com"]}))
            res = sa.consolidate(pols)
            kinds = [(c["conflict"], c["asset"]) for c in res["conflicts"]]
            # the concrete (exact) asset is reported, not the wildcard covering it
            self.assertIn(("cross", "api.staging.target.com"), kinds)
        finally:
            tmp.cleanup()

    def test_intra_exact_contradiction(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            pols = load_policies(tmp,
                ("g.json", {"program": "gamma",
                            "in_scope": ["shop.example"],
                            "out_of_scope": ["shop.example"]}))
            res = sa.consolidate(pols)
            self.assertEqual(len(res["conflicts"]), 1)
            self.assertEqual(res["conflicts"][0]["conflict"], "intra")
        finally:
            tmp.cleanup()

    def test_single_program_carve_out_not_conflict(self):
        # a reasonable policy structure: in-scope wildcard + exclusion of
        # its own subdomain = not a contradiction (deny is evaluated first)
        tmp = tempfile.TemporaryDirectory()
        try:
            pols = load_policies(tmp,
                ("a.json", {"program": "alpha",
                            "in_scope": ["*.target.com", "10.0.0.0/24"],
                            "out_of_scope": ["staging.target.com",
                                             "10.0.0.200"]}))
            res = sa.consolidate(pols)
            self.assertEqual(res["conflicts"], [])
            recs = {a["asset"]: a for a in res["assets"]}
            self.assertFalse(recs["*.target.com"]["conflict"])
            self.assertFalse(recs["staging.target.com"]["conflict"])
            # canonical key of a single IP = /32
            self.assertFalse(recs["10.0.0.200/32"]["conflict"])
        finally:
            tmp.cleanup()

    def test_exact_oos_apex_vs_other_program_wildcard_is_conflict(self):
        # exact OOS "target.com" in B forbids the host AND its subdomains
        # (exclusion semantics) -> contradicts in-scope "*.target.com"
        # in A, which allows every subdomain -> a real conflict
        tmp = tempfile.TemporaryDirectory()
        try:
            pols = load_policies(tmp,
                ("a.json", {"program": "alpha", "in_scope": ["*.target.com"]}),
                ("b.json", {"program": "beta", "out_of_scope": ["target.com"]}))
            res = sa.consolidate(pols)
            kinds = [(c["conflict"], c["asset"]) for c in res["conflicts"]]
            self.assertIn(("cross", "target.com"), kinds)
        finally:
            tmp.cleanup()

    def test_no_conflict_outside_coverage(self):
        # OOS wildcard "*.staging.target.com" in B vs exact in-scope
        # "target.com" in A: the apex is not covered by the OOS wildcard -> no conflict
        tmp = tempfile.TemporaryDirectory()
        try:
            pols = load_policies(tmp,
                ("a.json", {"program": "alpha", "in_scope": ["target.com"]}),
                ("b.json", {"program": "beta",
                            "out_of_scope": ["*.staging.target.com"]}))
            res = sa.consolidate(pols)
            self.assertEqual(res["conflicts"], [])
        finally:
            tmp.cleanup()

    def test_same_carve_out_across_programs_not_conflict(self):
        # lesson from the robinhood live-verify: both programs EQUALLY
        # exclude affiliates.robinhood.com — the in-side policy already
        # rejects the disputed asset -> there is no contradiction.
        # A subdomain excluded by only ONE program is still a conflict.
        tmp = tempfile.TemporaryDirectory()
        try:
            pols = load_policies(tmp,
                ("a.json", {"program": "robinhood",
                            "in_scope": ["*.robinhood.com"],
                            "out_of_scope": ["affiliates.robinhood.com"]}),
                ("b.json", {"program": "robinhood_markets",
                            "in_scope": ["*.robinhood.com"],
                            "out_of_scope": ["affiliates.robinhood.com",
                                             "partners.robinhood.com"]}))
            res = sa.consolidate(pols)
            kinds = [(c["conflict"], c["asset"]) for c in res["conflicts"]]
            self.assertEqual(kinds, [("cross", "partners.robinhood.com")])
        finally:
            tmp.cleanup()

    def test_cross_cidr_overlapping_and_clean(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            pols = load_policies(tmp,
                ("a.json", {"program": "alpha", "in_scope": ["10.0.0.0/24"]}),
                ("b.json", {"program": "beta",
                            "in_scope": ["10.0.2.0/24"],
                            "out_of_scope": ["10.0.0.55", "10.0.3.0/24"]}))
            res = sa.consolidate(pols)
            kinds = [(c["conflict"], c["asset"], c["kind"])
                     for c in res["conflicts"]]
            self.assertEqual(kinds, [("cross", "10.0.0.55/32", "ip")])
        finally:
            tmp.cleanup()

    def test_ipv4_vs_ipv6_never_conflict(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            pols = load_policies(tmp,
                ("a.json", {"program": "alpha",
                            "in_scope": ["2001:db8::/32"]}),
                ("b.json", {"program": "beta",
                            "out_of_scope": ["10.0.0.0/24"]}))
            res = sa.consolidate(pols)
            self.assertEqual(res["conflicts"], [])
        finally:
            tmp.cleanup()

    def test_different_port_still_broad_conflict(self):
        # in "target.com:8443" (alpha) vs OOS "target.com" (beta):
        # beta's OOS forbids every port including 8443 -> conflict
        tmp = tempfile.TemporaryDirectory()
        try:
            pols = load_policies(tmp,
                ("a.json", {"program": "alpha",
                            "in_scope": ["target.com:8443"]}),
                ("b.json", {"program": "beta",
                            "out_of_scope": ["target.com"]}))
            res = sa.consolidate(pols)
            self.assertEqual(len(res["conflicts"]), 1)
            self.assertEqual(res["conflicts"][0]["conflict"], "cross")
        finally:
            tmp.cleanup()

    def test_dedup_case_insensitive(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            pols = load_policies(tmp,
                ("a.json", {"program": "alpha", "in_scope": ["Target.com"]}),
                ("b.json", {"program": "beta", "in_scope": ["target.com"]}))
            res = sa.consolidate(pols)
            self.assertEqual(res["summary"]["unique_assets"], 1)
            self.assertEqual(res["summary"]["multi_program_in_scope"], 1)
            rec = res["assets"][0]
            self.assertEqual(sorted(rec["in_programs"]), ["alpha", "beta"])
            self.assertIn("claimed in-scope by >= 2 programs", rec["note"])
            self.assertFalse(rec["conflict"])  # double claim = info, not a finding
        finally:
            tmp.cleanup()


class ConsolidateSummaryTest(unittest.TestCase):
    def test_per_program_summary(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            pols = load_policies(tmp,
                ("a.json", {"program": "alpha",
                            "in_scope": ["*.target.com", "10.0.0.0/24"],
                            "out_of_scope": ["staging.target.com"]}),
                ("b.json", {"program": "beta", "in_scope": ["dev.target.com"]}))
            res = sa.consolidate(pols)
            self.assertEqual(res["summary"]["programs"], 2)
            self.assertEqual(res["summary"]["unique_assets"], 4)
            self.assertEqual(res["summary"]["conflicts"], 0)
            # staging.target.com out-only (no in claim) is not counted
            self.assertEqual(res["summary"]["clean_in_scope"], 3)
        finally:
            tmp.cleanup()


class MainExitCodesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, data, name):
        return write_policy(self.tmp, data, name)

    def test_clean_exit_0(self):
        a = self.write({"program": "alpha", "in_scope": ["x.io"],
                        "out_of_scope": ["stg.x.io"]}, "a.json")
        b = self.write({"program": "beta", "in_scope": ["y.io"]}, "b.json")
        out_path = str(Path(self.tmp.name) / "agg.json")
        list_path = str(Path(self.tmp.name) / "clean.txt")
        code, out = run_main(["--policy", a, "--policy", b, "--out", out_path,
                              "--list", list_path])
        self.assertEqual(code, 0)
        ev = json.loads(Path(out_path).read_text(encoding="utf-8"))
        self.assertEqual(ev["schema"], sa.SCHEMA)
        self.assertEqual(ev["tool"], "scope_aggregate")
        self.assertEqual([p["program"] for p in ev["policies"]],
                         ["alpha", "beta"])
        lines = Path(list_path).read_text(encoding="utf-8").splitlines()
        self.assertEqual(sorted(lines), ["x.io", "y.io"])
        # out-of-scope-only assets do not enter the clean list
        self.assertNotIn("stg.x.io", lines)

    def test_conflict_exit_1_and_fail_on_none(self):
        a = self.write({"program": "alpha", "in_scope": ["dev.target.com"]},
                       "a.json")
        b = self.write({"program": "beta",
                        "out_of_scope": ["dev.target.com"]}, "b.json")
        code, out = run_main(["--policy", a, "--policy", b])
        self.assertEqual(code, 1)
        self.assertIn("CONFLICT-CROSS (medium): dev.target.com", out)
        code, _ = run_main(["--policy", a, "--policy", b, "--fail-on", "none"])
        self.assertEqual(code, 0)

    def test_conflict_dropped_from_list(self):
        # dev.target.com is in-scope in beta BUT contradicted by alpha's wildcard
        # -> a disputed asset leaves the clean list even with an in claim
        a = self.write({"program": "alpha", "in_scope": ["*.target.com"]},
                       "a.json")
        b = self.write({"program": "beta", "in_scope": ["dev.target.com",
                                                        "other.io"],
                        "out_of_scope": ["dev.target.com",
                                         "*.staging.beta.io"]}, "b.json")
        list_path = str(Path(self.tmp.name) / "clean.txt")
        code, _ = run_main(["--policy", a, "--policy", b, "--list", list_path])
        self.assertEqual(code, 1)
        lines = Path(list_path).read_text(encoding="utf-8").splitlines()
        self.assertEqual(sorted(lines), ["*.target.com", "other.io"])
        self.assertNotIn("dev.target.com", lines)

    def test_one_policy_fails_all_fail_exit_2(self):
        a = self.write({"program": "alpha", "in_scope": ["x.io"]}, "a.json")
        bad = self.write({"program": "bad", "in_scope": ["*.com"]}, "bad.json")
        code, _ = run_main(["--policy", a, "--policy", bad])
        self.assertEqual(code, 2)
        # a missing policy is exit 2 too
        code, _ = run_main(["--policy", a,
                            "--policy", str(Path(self.tmp.name) / "nope.json")])
        self.assertEqual(code, 2)

    def test_program_falls_back_to_file_name(self):
        a = self.write({"in_scope": ["x.io"]}, "no-program.json")
        code, out = run_main(["--policy", a])
        self.assertEqual(code, 0)
        self.assertIn("[no-program]", out)


if __name__ == "__main__":
    unittest.main()
