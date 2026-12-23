"""Zero network — test yara_rule_lint (YARA rule quality linter).
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import yara_rule_lint as yl  # noqa: E402

CLEAN = r'''
import "pe"

rule Mal_LockBit_config_extract
{
    meta:
        author = "lab"
        family = "lockbit"
        reference = "internal-lab-2026"
    strings:
        $mut = "8F4A9C2E1B7D63A5" ascii
        $cfg = { 4C 6F 63 6B 42 69 74 33 }
    condition:
        uint32(0) == 0x464C457F and $mut at pe.rva_to_offset(0) and $cfg
}
'''


def checks(fs):
    return {f["check"] for f in fs}


class TestParse(unittest.TestCase):
    """Zero network — fail-closed parser + comments."""

    def test_clean_no_findings(self):
        fs, meta = yl.lint_source(CLEAN, "clean.yar")
        self.assertEqual(fs, [], msg=str(fs))
        self.assertEqual(meta["rules"], 1)

    def test_unclosed_quote(self):
        with self.assertRaises(yl.ParseError):
            yl.lint_source('rule A { strings: $a = "abc condition: $a }', "x.yar")

    def test_unbalanced_braces(self):
        with self.assertRaises(yl.ParseError):
            yl.lint_source("rule A { strings: $a = \"abcd\" condition: $a", "x.yar")

    def test_comment_skipped(self):
        src = ('// rule Fake_In_Comment { strings: $x = "ab" condition: $x }\n'
               "rule B_Comment_Ok {\n"
               "    meta: note = \"x\"\n"
               "    /* VirtualAlloc in a comment is not a rule string */\n"
               '    strings: $a = "un1qu3" ascii\n'
               "    condition: $a\n}\n")
        fs, meta = yl.lint_source(src, "c.yar")
        self.assertEqual(checks(fs), set(), msg=str(fs))
        self.assertEqual(meta["rules"], 1)

    def test_comment_inside_condition(self):
        src = ('rule C_Condition_Comment {\n'
               '    meta: note = "x"\n'
               '    strings: $a = "un1qu3"\n'
               "    condition: /* } */ filesize < 1MB and $a\n}\n")
        fs, _ = yl.lint_source(src, "c.yar")
        self.assertEqual(checks(fs), set(), msg=str(fs))

    def test_multi_rule_and_tag(self):
        src = CLEAN + '\nprivate rule Mal_Internal_helper : fam1 fam2 {\n' \
            '    meta: note = "x"\n    strings: $s = "ab3d" fullword\n' \
            "    condition: any of them\n}\n"
        _, meta = yl.lint_source(src, "m.yar")
        self.assertEqual(meta["rules"], 2)


class TestChecks(unittest.TestCase):
    """Zero network — every check is deterministic."""

    def lint1(self, body: str, header: str = "rule T_test") -> list[dict]:
        return yl.lint_source(f"{header} {{\n{body}\n}}\n", "t.yar")[0]

    def test_name_syntax(self):
        fs = self.lint1('strings: $a = "abcd" condition: $a', header="rule 2bad")
        self.assertIn("name-syntax", checks(fs))
        self.assertEqual([f["severity"] for f in fs if f["check"] == "name-syntax"],
                         ["high"])

    def test_name_without_underscore(self):
        fs = self.lint1('meta: x = "y"\nstrings: $a = "abcd"\ncondition: $a',
                        header="rule NoUnderscore")
        self.assertIn("name-convention", checks(fs))

    def test_metadata_empty(self):
        fs = self.lint1('strings: $a = "abcd"\ncondition: $a')
        self.assertIn("metadata-missing", checks(fs))

    def test_short_text_string(self):
        fs = self.lint1('strings: $a = "ab"\ncondition: $a')
        self.assertIn("string-short", checks(fs))

    def test_short_hex_string(self):
        fs = self.lint1("strings: $a = { AA BB }\ncondition: $a")
        self.assertIn("string-short", checks(fs))

    def test_hex_repeated(self):
        fs = self.lint1("strings: $a = { DE AD BE EF } \ncondition: $a")
        self.assertNotIn("hex-repeated", checks(fs))
        fs = self.lint1("strings: $a = { DE DE DE DE }\ncondition: $a")
        self.assertIn("hex-repeated", checks(fs))

    def test_common_string(self):
        fs = self.lint1('meta: note = "x"\n'
                        'strings: $a = "VirtualAlloc" ascii\ncondition: $a')
        self.assertIn("string-common", checks(fs))

    def test_overfit_string(self):
        ss = "\n".join(f'$s{i} = "uniq{i}x"' for i in range(7))
        fs = self.lint1(f"strings:\n{ss}\ncondition: 3 of them")
        self.assertIn("overfit-string", checks(fs))
        ss6 = "\n".join(f'$s{i} = "uniq{i}x"' for i in range(6))
        fs = self.lint1(f"strings:\n{ss6}\ncondition: 3 of them")
        self.assertNotIn("overfit-string", checks(fs))

    def test_condition_order(self):
        fs = self.lint1('strings: $a = "abcd"\ncondition: $a and filesize < 1MB')
        self.assertIn("condition-order", checks(fs))
        fs = self.lint1('strings: $a = "abcd"\ncondition: filesize < 1MB and $a')
        self.assertNotIn("condition-order", checks(fs))

    def test_read_past_eof(self):
        fs = self.lint1("strings: $a = \"abcd\"\ncondition: uint32(4) == 0x1 and $a")
        self.assertIn("read-past-eof", checks(fs))
        # with a filesize guard -> safe
        fs = self.lint1(
            'strings: $a = "abcd"\n'
            "condition: filesize > 100 and uint32(4) == 0x1 and $a")
        self.assertNotIn("read-past-eof", checks(fs))
        # offset 0 needs no guard
        fs = self.lint1('strings: $a = "abcd"\ncondition: uint16(0) == 0x5A4D and $a')
        self.assertNotIn("read-past-eof", checks(fs))

    def test_ref_string_empty(self):
        fs = self.lint1('strings: $a = "abcd"\ncondition: $a and $missing')
        self.assertIn("string-ref-undefined", checks(fs))
        self.assertEqual([f["severity"] for f in fs if f["check"] == "string-ref-undefined"],
                         ["high"])

    def test_wildcard_any_of_not_flagged(self):
        fs = self.lint1('strings: $a = "abcd"\ncondition: any of them')
        self.assertNotIn("string-ref-undefined", checks(fs))


class TestMain(unittest.TestCase):
    """Zero network — CLI, exit codes, directory, fail-closed."""

    def write(self, td: Path, name: str, text: str) -> str:
        p = td / name
        p.write_text(text, encoding="utf-8")
        return str(p)

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            clean = self.write(td, "c.yar", CLEAN)
            self.assertEqual(yl.main(["--source", clean]), 0)
            # medium: short string
            bad = self.write(td, "b.yar",
                             'rule T_x { meta: n = "x" strings: $a = "ab" '
                             'condition: $a }\n')
            self.assertEqual(yl.main(["--source", bad]), 1)
            self.assertEqual(
                yl.main(["--source", bad, "--fail-on", "high"]), 0)
            # info only: name without an underscore
            info = self.write(td, "i.yar",
                              'rule NoUnderscore { meta: n = "x" '
                              'strings: $a = "abcd" condition: $a }\n')
            self.assertEqual(yl.main(["--source", info]), 1)
            self.assertEqual(
                yl.main(["--source", info, "--fail-on", "medium"]), 0)
            broken = self.write(td, "r.yar", "rule X_x { strings: $a = ")
            self.assertEqual(yl.main(["--source", broken]), 1)  # unparsed lead
            self.assertEqual(yl.main(["--source", str(td / "missing.yar")]), 2)

    def test_one_line_rule(self):
        """An inline one-line rule is still parsed whole (not unparsed)."""
        fs, meta = yl.lint_source(
            'rule T_inline { meta: n = "x" strings: $a = "abcd" '
            'condition: $a }\n', "one.yar")
        self.assertEqual(checks(fs), set(), msg=str(fs))
        self.assertEqual(meta["rules"], 1)

    def test_directory_unparsed_not_clean(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            self.write(td, "a.yar", CLEAN)
            self.write(td, "z.yar", "rule Z_z { strings: $a = \"ab\"")
            self.assertEqual(yl.main(["--source", str(td)]), 1)  # unparsed = lead

    def test_only_picks_yar(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            self.write(td, "a.txt", "rule A_x { strings: $a = \"ab\" condition: $a }")
            r = yl.main(["--source", str(td)])
            self.assertEqual(r, 2)  # no .yar files -> error

    def test_json_out(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            bad = self.write(td, "b.yar",
                             'rule T_x { strings: $a = "ab" condition: $a }\n')
            out = td / "o.json"
            self.assertEqual(yl.main(["--source", bad, "--json", str(out)]), 1)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], yl.SCHEMA)
            self.assertTrue(any(f["check"] == "string-short"
                                for f in data["findings"]))


if __name__ == "__main__":
    unittest.main()
