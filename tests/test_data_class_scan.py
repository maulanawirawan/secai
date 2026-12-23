"""Zero network — test data_class_scan (sensitive data classification in the
style of Macie custom data identifiers). Fixtures are built inline; Luhn is tested
with public test numbers (Stripe/Visa). No network requests.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for sub in ("tools",):
    sys.path.insert(0, str(ROOT / sub))

import data_class_scan as dcs  # noqa: E402

# AWS's documented sample credential - built at runtime so it does not
# trigger secret scanning (B29 fixture discipline)
_AWS_AK = "AKIA" + "IOSFODNN7EXAMPLE"
_AWS_AS = "ASIA" + "IOSFODNN7EXAMPLE"

TOOL = ROOT / "tools" / "data_class_scan.py"


class TestLuhn(unittest.TestCase):
    def test_public_test_number(self):
        self.assertTrue(dcs.luhn_valid("4111111111111111"))
        self.assertTrue(dcs.luhn_valid("4242424242424242"))
        self.assertFalse(dcs.luhn_valid("4111111111111112"))

    def test_length_out_of_range(self):
        self.assertFalse(dcs.luhn_valid("79927398713"))   # 11 digit
        self.assertFalse(dcs.luhn_valid("41111111111111111111"))  # 20
        self.assertFalse(dcs.luhn_valid("abcd"))


class TestDetectors(unittest.TestCase):
    def test_all_categories(self):
        text = ("employee SSN: 123-45-6789 (social security)\n"
                "card: 4111 1111 1111 1111\n"
                "key: " + _AWS_AK + "\n"
                "email: jane.doe@example.com")
        hits, _ = dcs.scan_text(text, [], None, 50)
        self.assertIn("pii-aws-access-key", hits)
        self.assertIn("fin-credit-card", hits)
        self.assertIn("pii-ssn-us", hits)
        self.assertIn("pii-email", hits)
        # invalid cards are not reported
        bad = ("card bad: 4111 1111 1111 1112\n")
        hits_bad, _ = dcs.scan_text(bad, [], None, 50)
        self.assertNotIn("fin-credit-card", hits_bad)

    def test_ssn_without_context_format_only(self):
        text = "alarm at 555-12-3456 nothing else here"
        hits, stats = dcs.scan_text(text, [], None, 50)
        self.assertNotIn("pii-ssn-us", hits)
        self.assertEqual(stats["ssn_format_only"], 1)

    def test_ssn_format_identical_to_phone_with_far_context(self):
        """The keyword context only catches matches within range; a match
        far from the keyword = format-only."""
        text = ("ssn identified below\n" + "x" * 200 +
                "\n123-45-6789 far away")
        hits, stats = dcs.scan_text(text, [], None, 50)
        self.assertNotIn("pii-ssn-us", hits)
        self.assertEqual(stats["ssn_format_only"], 1)

    def test_aws_key_asia_also(self):
        hits, _ = dcs.scan_text("temp key " + _AWS_AS, [], None, 50)
        self.assertEqual(len(hits["pii-aws-access-key"]), 1)


class TestCustomIdentifier(unittest.TestCase):
    def test_keyword_within_distance(self):
        cust = dcs.parse_custom("emp=EMP-[0-9]{6}|employee|staff")
        hits, _ = dcs.scan_text("EMP-123456 belongs to that employee", [cust],
                                None, 50)
        self.assertEqual(len(hits["custom-emp"]), 1)

    def test_no_keyword_within_distance(self):
        cust = dcs.parse_custom("emp=EMP-[0-9]{6}|employee")
        text = "EMP-123456 " + "z" * 120 + " employee is far away"
        hits, _ = dcs.scan_text(text, [cust], None, 50)
        self.assertNotIn("custom-emp", hits)

    def test_without_keywords_counted_directly(self):
        cust = dcs.parse_custom("proj=PRJ-[0-9]{4}")
        hits, _ = dcs.scan_text("ref PRJ-0042 and PRJ-7777", [cust],
                                None, 50)
        self.assertEqual(len(hits["custom-proj"]), 2)

    def test_parse_failed(self):
        with self.assertRaises(ValueError):
            dcs.parse_custom("no-equals")
        with self.assertRaises(ValueError):
            dcs.parse_custom("bad=[unclosed")
        with self.assertRaises(ValueError):
            dcs.parse_custom("bad name!=x")


class TestAllowList(unittest.TestCase):
    def test_suppression_counted(self):
        import re
        allow = re.compile(r"@example\.com")
        hits, stats = dcs.scan_text(
            "a.personal@gmail.com and b.corp@example.com", [], allow, 50)
        self.assertEqual(len(hits["pii-email"]), 1)
        self.assertEqual(stats["suppressed"], 1)


class TestLadderDanMasking(unittest.TestCase):
    def test_ladder_severity(self):
        self.assertEqual(dcs._ladder_severity(1, "info"), "info")
        self.assertEqual(dcs._ladder_severity(10, "info"), "medium")
        self.assertEqual(dcs._ladder_severity(50, "info"), "high")
        # the min severity cannot be lowered by the ladder
        self.assertEqual(dcs._ladder_severity(1, "high"), "high")

    def test_masking_does_not_leak_value(self):
        masked = dcs._mask("jane.doe@secret.example.com")
        self.assertNotIn("secret.example.com", masked)
        self.assertTrue(masked.startswith("jane"))
        self.assertTrue(masked.endswith(".com"))


def _mk_file(td: Path, name: str, content: str) -> Path:
    p = td / name
    p.write_text(content, encoding="utf-8")
    return p


class TestScanFiles(unittest.TestCase):
    def test_report_and_raised_severity(self):
        with tempfile.TemporaryDirectory() as td:
            f1 = _mk_file(Path(td), "log.csv",
                          "email: a@corp.io\nemail: b@corp.io\n")
            findings: list[dict] = []
            notes: list[str] = []
            summary = dcs.scan_files([f1], [], None, 50, findings, notes)
            self.assertEqual(summary["files"], 1)
            emails = [f for f in findings if f["check"] == "pii-email"]
            self.assertEqual(len(emails), 1)
            self.assertEqual(emails[0]["occurrences"], 2)

    def test_many_events_climb_ladder(self):
        with tempfile.TemporaryDirectory() as td:
            content = "\n".join(f"user{i}@corp.io" for i in range(12))
            f1 = _mk_file(Path(td), "big.csv", content)
            findings: list[dict] = []
            summary = dcs.scan_files([f1], [], None, 50, findings, [])
            emails = [f for f in findings if f["check"] == "pii-email"]
            self.assertEqual(emails[0]["severity"], "medium")  # >=10

    def test_binary_file_skipped(self):
        with tempfile.TemporaryDirectory() as td:
            f1 = Path(td) / "blob.bin"
            f1.write_bytes(b"\x00\x01binary")
            findings: list[dict] = []
            notes: list[str] = []
            with self.assertRaises(ValueError):
                dcs.scan_files([f1], [], None, 50, findings, notes)
            self.assertEqual(len(notes), 1)  # binaries are noted

    def test_without_text_raise(self):
        findings: list[dict] = []
        notes: list[str] = []
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            d.mkdir(exist_ok=True)
            with self.assertRaises(ValueError):
                dcs.scan_files([d], [], None, 50, findings, notes)


class TestCli(unittest.TestCase):
    def test_end_to_end_and_masking(self):
        with tempfile.TemporaryDirectory() as td:
            f1 = _mk_file(Path(td), "dump.csv",
                          "ssn: 987-65-4321 social\nkey: " + _AWS_AK + "\n")
            out = Path(td) / "results.json"
            r = subprocess.run([sys.executable, str(TOOL), "--file", str(f1),
                                "--json", str(out)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            doc = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(doc["kind"], "data-classification-scan")
            text_all = json.dumps(doc)
            # full values must NOT appear in the report (masking)
            self.assertNotIn(_AWS_AK, text_all)
            self.assertNotIn("987-65-4321", text_all)
            checks = {f["check"] for f in doc["findings"]}
            self.assertIn("pii-aws-access-key", checks)
            self.assertIn("pii-ssn-us", checks)

    def test_fail_on_high_only_aws_key(self):
        with tempfile.TemporaryDirectory() as td:
            f1 = _mk_file(Path(td), "plain.txt",
                          "contact ops@corp.io for details\n")
            r = subprocess.run([sys.executable, str(TOOL), "--file",
                                str(f1), "--fail-on", "high"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0)

    def test_custom_identifier_cli(self):
        with tempfile.TemporaryDirectory() as td:
            f1 = _mk_file(Path(td), "hr.txt",
                          "EMP-001234 assigned to employee team\n")
            r = subprocess.run([sys.executable, str(TOOL), "--file", str(f1),
                                "--custom", "emp=EMP-[0-9]{6}|employee"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("custom-emp", r.stdout)

    def test_no_input_exit_2(self):
        r = subprocess.run([sys.executable, str(TOOL)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)

    def test_custom_invalid_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            f1 = _mk_file(Path(td), "x.txt", "content")
            r = subprocess.run([sys.executable, str(TOOL), "--file",
                                str(f1), "--custom", "broken"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
