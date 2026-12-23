"""Zero network — test ids_rule_lint (Snort/Suricata rule linter).
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ids_rule_lint as il  # noqa: E402

CLEAN = r'''
# header comments are ignored

alert tcp $HOME_NET any -> $EXTERNAL_NET 4444 (msg:"LOCAL Reverse Shell Port 4444"; flow:established,to_server; content:"|2f 62 69 6e 2f|"; sid:9000001; rev:1; classtype:trojan-activity; priority:1;)

alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"LOCAL Large HTTP POST Upload"; flow:to_server,established; http.method; content:"POST"; sid:9000002; rev:2;)
'''


def checks(fs):
    return {f["check"] for f in fs}


def rule(**over) -> str:
    base = ('alert tcp $HOME_NET any -> $EXTERNAL_NET 80 '
            '(msg:"LOCAL test rule"; content:"Eternal"; sid:9000010; rev:1;)')
    return base.replace('content:"Eternal"', f'content:{over.get("content", chr(34) + "Eternal" + chr(34))}')


class TestParse(unittest.TestCase):
    """Zero network — continuation parser, comments, fail-closed."""

    def test_clean_no_findings(self):
        fs, meta = il.lint_source(CLEAN, "local.rules")
        self.assertEqual(fs, [], msg=str(fs))
        self.assertEqual(meta["rules"], 2)

    def test_continuation_joined(self):
        text = ('alert tcp $HOME_NET any -> $EXTERNAL_NET 80 \\\n'
                '  (msg:"LOCAL multi"; \\\n'
                '  content:"abc"; sid:9000003; rev:1;)\n')
        fs, meta = il.lint_source(text, "m.rules")
        self.assertEqual(fs, [], msg=str(fs))
        self.assertEqual(meta["rules"], 1)

    def test_unclosed_brace_eof(self):
        fs, meta = il.lint_source(
            'alert tcp a any -> b 80 (msg:"LOCAL x"; sid:9000004; rev:1;', "x.rules")
        self.assertIn("rule-unparsed", checks(fs))
        self.assertEqual(meta["unparsed_rules"], 1)

    def test_unclosed_brace_eof_block(self):
        # a continuation without any '(' -> file-unparsed
        fs, meta = il.lint_source("alert tcp a any -> b 80 \
", "x.rules")
        self.assertIn("file-unparsed", checks(fs))
        self.assertEqual(meta["unparsed_rules"], 1)

    def test_unclosed_quote(self):
        fs, meta = il.lint_source(
            'alert tcp a any -> b 80 (msg:"LOCAL unclosed; sid:9000005; rev:1;)', "x.rules")
        self.assertIn("rule-unparsed", checks(fs))

    def test_header_too_few_columns(self):
        fs, _ = il.lint_source(
            'alert tcp a any -> b (msg:"LOCAL x"; sid:9000006; rev:1;)', "x.rules")
        self.assertIn("rule-unparsed", checks(fs))

    def test_wrong_direction(self):
        fs, _ = il.lint_source(
            'alert tcp a any -> b 80 => (msg:"LOCAL x"; sid:9000007; rev:1;)', "x.rules")
        self.assertIn("rule-unparsed", checks(fs))


class TestChecks(unittest.TestCase):
    """Zero network — per-rule checks."""

    def test_missing_sid(self):
        fs, _ = il.lint_source(
            'alert tcp a any -> b 80 (msg:"LOCAL x"; rev:1;)', "x.rules")
        self.assertIn("sid-missing", checks(fs))
        self.assertTrue(all(f["severity"] == "high" for f in fs if f["check"] == "sid-missing"))

    def test_sid_not_number(self):
        fs, _ = il.lint_source(
            'alert tcp a any -> b 80 (msg:"LOCAL x"; sid:abc; rev:1;)', "x.rules")
        self.assertIn("sid-missing", checks(fs))

    def test_duplicate_sid(self):
        text = (rule() + "\n" + rule())
        fs, _ = il.lint_source(text, "x.rules")
        self.assertIn("sid-duplicate", checks(fs))

    def test_sid_reserved_info(self):
        text = rule().replace("sid:9000010", "sid:42")
        fs, _ = il.lint_source(text, "x.rules")
        self.assertIn("sid-reserved", checks(fs))
        # sid >= 100 is not flagged
        fs2, _ = il.lint_source(rule(), "x.rules")
        self.assertNotIn("sid-reserved", checks(fs2))

    def test_two_column_header_snort3(self):
        # Snort 3 service protocol header: alert http ( ... )
        fs, meta = il.lint_source(
            'alert http ( msg:"LOCAL UA"; flow:to_server,established; '
            'http_header:field user-agent; content:"HttpBrowser"; '
            'sid:9000030; rev:1;)', "x.rules")
        # the nocase info may appear (mixed-case content without nocase)
        self.assertFalse([f for f in fs if f["severity"] in ("high", "medium")],
                         msg=str(fs))
        self.assertEqual(meta["rules"], 1)
        # the http. buffer is valid on proto http
        fs2, _ = il.lint_source(
            'alert dns ( msg:"LOCAL DNS tunnel"; dns.query; content:"."; '
            'sid:9000031; rev:1;)', "x.rules")
        self.assertEqual(fs2, [], msg=str(fs2))

    def test_missing_and_empty_msg(self):
        fs, _ = il.lint_source(
            'alert tcp a any -> b 80 (content:"x"; sid:9000011; rev:1;)', "x.rules")
        self.assertIn("msg-missing", checks(fs))
        fs2, _ = il.lint_source(
            'alert tcp a any -> b 80 (msg:""; content:"x"; sid:9000012; rev:1;)',
            "x.rules")
        self.assertIn("msg-empty", checks(fs2))

    def test_missing_rev(self):
        text = rule().replace(" rev:1;", "")
        fs, _ = il.lint_source(text, "x.rules")
        self.assertIn("rev-missing", checks(fs))

    def test_unknown_action(self):
        text = rule().replace("alert tcp", "alarm tcp")
        fs, _ = il.lint_source(text, "x.rules")
        self.assertIn("action-unknown", checks(fs))

    def test_no_match(self):
        text = rule().replace('content:"Eternal"; ', "")
        fs, _ = il.lint_source(text, "x.rules")
        self.assertIn("no-match", checks(fs))
        # ja3.hash (Suricata) counts as valid content
        fs2, _ = il.lint_source(
            'alert tcp $HOME_NET any -> $EXTERNAL_NET any '
            '(msg:"LOCAL JA3"; ja3.hash; content:"72a589da"; sid:9000013; rev:1;)',
            "x.rules")
        self.assertNotIn("no-match", checks(fs2))

    def test_buffer_proto_mismatch(self):
        # dns.* on proto icmp -> wrong
        fs, _ = il.lint_source(
            'alert icmp $HOME_NET any -> $EXTERNAL_NET any '
            '(msg:"LOCAL DNSwrong"; dns.query; content:"."; sid:9000014; rev:1;)',
            "x.rules")
        self.assertIn("buffer-proto-mismatch", checks(fs))
        # dns.* on udp is valid
        fs2, _ = il.lint_source(
            'alert udp $HOME_NET any -> $EXTERNAL_NET 53 '
            '(msg:"LOCAL DNSok"; dns.query; content:"."; sid:9000015; rev:1;)',
            "x.rules")
        self.assertNotIn("buffer-proto-mismatch", checks(fs2))
        # http.* on udp -> wrong
        fs3, _ = il.lint_source(
            'alert udp a any -> b 80 (msg:"LOCAL HTTPwrong"; http.uri; '
            'content:"/x"; sid:9000016; rev:1;)', "x.rules")
        self.assertIn("buffer-proto-mismatch", checks(fs3))

    def test_priority_odd(self):
        text = rule().replace("rev:1;", "rev:1; priority:9;")
        fs, _ = il.lint_source(text, "x.rules")
        self.assertIn("priority-odd", checks(fs))

    def test_threshold_without_count(self):
        fs, _ = il.lint_source(
            'alert tcp a any -> b 22 (msg:"LOCAL brf"; flow:to_server; '
            'threshold:type both, track by_src, seconds 60; sid:9000017; rev:1;)',
            "x.rules")
        self.assertIn("threshold-broken", checks(fs))
        self.assertTrue(any(f["severity"] == "high" for f in fs
                            if f["check"] == "threshold-broken"))

    def test_threshold_type_both_without_seconds(self):
        fs, _ = il.lint_source(
            'alert tcp a any -> b 22 (msg:"LOCAL brf"; threshold:type both, '
            'track by_src, count 10; sid:9000018; rev:1;)', "x.rules")
        self.assertIn("threshold-broken", checks(fs))
        # a complete threshold is not flagged
        fs2, _ = il.lint_source(
            'alert tcp a any -> b 22 (msg:"LOCAL brf"; threshold:type both, '
            'track by_src, count 10, seconds 60; sid:9000019; rev:1;)', "x.rules")
        self.assertNotIn("threshold-broken", checks(fs2))

    def test_open_any_any_info(self):
        fs, _ = il.lint_source(
            'alert ip any any -> any any (msg:"LOCAL broad"; content:"x"; '
            'sid:9000020; rev:1;)', "x.rules")
        self.assertIn("any-any-open", checks(fs))

    def test_content_without_nocase(self):
        text = rule()  # "ETERNAL" = mixed case, without nocase
        fs, _ = il.lint_source(text, "x.rules")
        self.assertIn("content-without-nocase", checks(fs))
        # with nocase it is not flagged
        fs2, _ = il.lint_source(
            'alert tcp $HOME_NET any -> $EXTERNAL_NET 80 '
            '(msg:"LOCAL ok"; content:"Eternal"; nocase; sid:9000021; rev:1;)',
            "x.rules")
        self.assertNotIn("content-without-nocase", checks(fs2))
        # all-lowercase content -> not flagged
        fs3, _ = il.lint_source(
            'alert tcp $HOME_NET any -> $EXTERNAL_NET 80 '
            '(msg:"LOCAL ok"; content:"eternal"; sid:9000022; rev:1;)', "x.rules")
        self.assertNotIn("content-without-nocase", checks(fs3))


class TestCLI(unittest.TestCase):
    """Zero network — exit codes + directory + JSON."""

    def _tmp(self, text: str, name: str = "local.rules") -> Path:
        import tempfile
        f = Path(tempfile.mkdtemp()) / name
        f.write_text(text, encoding="utf-8")
        return f

    def test_clean_exit_and_finding(self):
        clean = self._tmp(CLEAN)
        self.assertEqual(il.main(["--source", str(clean)]), 0)
        dirty = self._tmp(
            'alert tcp a any -> b 80 (msg:"LOCAL x"; sid:9000023; rev:1;)\n')
        self.assertEqual(il.main(["--source", str(dirty)]), 1)

    def test_exit_input_error(self):
        self.assertEqual(il.main(["--source", "T:/missing.rules"]), 2)

    def test_json_out(self):
        import tempfile
        jf = Path(tempfile.mkdtemp()) / "out.json"
        dirty = self._tmp(CLEAN + '\nalert tcp a any -> b 80 (msg:"LOCAL x"; rev:1;)\n')
        self.assertEqual(il.main(["--source", str(dirty), "--json", str(jf)]), 1)
        import json
        data = json.loads(jf.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], "secai.ids-rule-lint/1")
        self.assertEqual(data["summary"]["rules"], 3)
        self.assertGreater(data["summary"]["high"], 0)


if __name__ == "__main__":
    unittest.main()
