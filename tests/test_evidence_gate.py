"""Evidence Gate — the L3 contract requires real evidence.

2026-10 audit: unconfirmed findings could carry an L3 verdict + reportable
just by filling in metadata; the validator did not check that evidence exists.
Fix: the status-verdict-evidence rules are in sync findings.py <-> contract.rs.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, validate_finding  # noqa: E402


def _confirmed_l3(**over):
    base = dict(
        tool="t", title="test", severity="high",
        description="d", target_url="http://x",
        request="GET / HTTP/1.1",
        response="HTTP/1.1 200",
        evidence_kind="request-response",
        confidence=0.9, status="confirmed", verdict=3,
    )
    base.update(over)
    return make_finding(**base)


class TestMakeFindingGate(unittest.TestCase):
    def test_unconfirmed_strong_kind_derives_l1_not_l3(self):
        # before: unconfirmed + evidence_kind request-response -> L3 reportable
        f = make_finding(
            tool="t", title="x", severity="high", description="d",
            evidence_kind="request-response", status="unconfirmed",
        )
        self.assertEqual(f["verdict"], 1)
        self.assertFalse(f["reportable"])

    def test_unconfirmed_with_verdict_l3_rejected(self):
        with self.assertRaises(ValueError):
            make_finding(
                tool="t", title="x", severity="high", description="d",
                status="unconfirmed", verdict=3,
            )

    def test_false_positive_must_be_minus_one(self):
        self.assertEqual(
            make_finding(tool="t", title="x", severity="info",
                         description="d", status="false-positive")["verdict"],
            -1,
        )
        with self.assertRaises(ValueError):
            make_finding(tool="t", title="x", severity="info",
                         description="d", status="false-positive", verdict=0)

    def test_confirmed_l3_without_evidence_rejected(self):
        with self.assertRaises(ValueError):
            make_finding(
                tool="t", title="x", severity="critical", description="d",
                evidence_kind="request-response", status="confirmed", verdict=3,
            )
        # whitespace evidence is not evidence
        with self.assertRaises(ValueError):
            _confirmed_l3(request="   ", response="", poc=None)

    def test_confirmed_l3_with_evidence_passes(self):
        f = _confirmed_l3()
        self.assertEqual(f["verdict"], 3)
        self.assertTrue(f["reportable"])
        # one evidence field is enough
        f2 = _confirmed_l3(request=None, response="HTTP/1.1 200 OK")
        self.assertTrue(f2["reportable"])

    def test_confirmed_low_verdict_without_evidence_allowed(self):
        # posture inventory: confirmed L0 without request/response evidence
        f = make_finding(
            tool="t", title="x", severity="info", description="d",
            status="confirmed", verdict=0,
        )
        self.assertFalse(f["reportable"])

    def test_confirmed_must_not_be_minus_one(self):
        with self.assertRaises(ValueError):
            _confirmed_l3(verdict=-1)


class TestValidateFindingGate(unittest.TestCase):
    def test_unconfirmed_l3_via_dict_rejected(self):
        f = _confirmed_l3()
        f["status"] = "unconfirmed"
        errs = validate_finding(f)
        self.assertTrue(any("unconfirmed" in e for e in errs), errs)

    def test_l3_without_evidence_via_dict_rejected(self):
        f = _confirmed_l3()
        f["request"] = None
        f["response"] = None
        f["poc"] = None
        errs = validate_finding(f)
        self.assertTrue(any("without evidence" in e for e in errs), errs)

    def test_false_positive_verdict_non_minus_one_rejected(self):
        f = _confirmed_l3()
        f["status"] = "false-positive"
        f["verdict"] = 3
        f["verdict_tag"] = "L3 DETERMINISTICALLY VERIFIED"
        f["reportable"] = True
        errs = validate_finding(f)
        self.assertTrue(any("false-positive" in e for e in errs), errs)

    def test_confidence_string_rejected_like_rust(self):
        # sync: serde f64 in contract.rs rejects the string "0.5" at parse time;
        # the python validator must not be more lenient (two-language drift)
        f = _confirmed_l3(confidence=0.9)
        f["confidence"] = "0.9"
        errs = validate_finding(f)
        self.assertTrue(any("confidence" in e for e in errs), errs)

    def test_confidence_bool_rejected(self):
        f = _confirmed_l3(confidence=0.9)
        f["confidence"] = True
        errs = validate_finding(f)
        self.assertTrue(any("confidence" in e for e in errs), errs)

    def test_lead_finding_without_evidence_valid(self):
        f = make_finding(
            tool="t", title="x", severity="low", description="d",
            evidence_kind="header", status="unconfirmed",
        )
        self.assertEqual([], validate_finding(f))


if __name__ == "__main__":
    unittest.main()
