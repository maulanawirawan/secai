"""F2 — proof verifier: verifikasi substantif bukti L3+ (kritik A).

Positif: bukti yang benar-benar membuktikan lolos.
Negatif: bukti ADA tapi tidak membuktikan klaim -> ditolak/diturunkan.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from findings import make_finding, validate_finding  # noqa: E402
from proof_verifier import verify, downgrade  # noqa: E402

_AK2 = "AKIA" + "IOSFODNN7SAMPLE0"


def l3(**over):
    base = dict(
        tool="t", title="Refleksi parameter di /cari", severity="high",
        description="Refleksi marker di response (probe echo).",
        target_url="http://x/cari?q=MARKER123abc",
        request="GET /cari?q=MARKER123abc HTTP/1.1",
        response='HTTP/1.1 200 OK ... hasil untuk "MARKER123abc" ...',
        evidence_kind="request-response", confidence=0.9,
        status="confirmed", verdict=3,
    )
    base.update(over)
    return make_finding(**base)


class ProofVerifierTest(unittest.TestCase):
    def test_rv1_valid_reflection_with_reflected_marker(self):
        ok, reason = verify(l3())
        self.assertTrue(ok, reason)

    def test_rv1_reflection_without_marker_rejected(self):
        # bukti ADA (response 200) tapi marker TIDAK terpantul = bukan bukti
        f = l3(response='HTTP/1.1 200 OK ... hasil pencarian kosong ...')
        ok, reason = verify(f)
        self.assertFalse(ok)
        self.assertIn("RV-1", reason)

    def test_rv1_identical_echo_rejected(self):
        f = l3(response="GET /cari?q=MARKER123abc HTTP/1.1")
        ok, reason = verify(f)
        self.assertFalse(ok)
        self.assertIn("RV-4", reason)

    def test_rv2_claimed_version_absent_from_evidence_rejected(self):
        f = make_finding(
            tool="t", title="Server version disclosure: 3.2.1",
            severity="info", description="Server header leaks version 3.2.1.",
            target_url="http://x", request="GET / HTTP/1.1",
            response="HTTP/1.1 200 OK Server: GenericServer",
            evidence_kind="request-response", confidence=0.9,
            status="confirmed", verdict=3)
        ok, reason = verify(f)
        self.assertFalse(ok)
        self.assertIn("RV-2", reason)

    def test_rv2_claimed_version_present_in_evidence_passes(self):
        f = make_finding(
            tool="t", title="Server version disclosure: 3.2.1",
            severity="info", description="Server header leaks version 3.2.1.",
            target_url="http://x", request="GET / HTTP/1.1",
            response="HTTP/1.1 200 OK Server: GenericServer/3.2.1",
            evidence_kind="request-response", confidence=0.9,
            status="confirmed", verdict=3)
        ok, reason = verify(f)
        self.assertTrue(ok, reason)

    def test_rv3_secret_without_strong_format_rejected(self):
        f = make_finding(
            tool="t", title="Hardcoded secret found",
            severity="high", description="Secret hardcoded in the source.",
            target_url="file:x.py#1", request=None, response="nilai ada di file",
            evidence_kind="file-manifest", confidence=0.9,
            status="confirmed", verdict=3,
            extra={"category": "SECRET-EXPOSURE"})
        ok, reason = verify(f)
        self.assertFalse(ok)
        self.assertIn("RV-3", reason)

    def test_rv3_secret_with_strong_format_passes(self):
        f = make_finding(
            tool="t", title="Hardcoded secret found",
            severity="high", description="Secret hardcoded in the source.",
            target_url="file:x.py#1", request=None,
            response='API_KEY = "' + _AK2 + '"',
            evidence_kind="file-manifest", confidence=0.9,
            status="confirmed", verdict=3,
            extra={"category": "SECRET-EXPOSURE"})
        ok, reason = verify(f)
        self.assertTrue(ok, reason)

    def test_l1_not_checked(self):
        ok, reason = verify(make_finding(
            tool="t", title="lead", severity="low", description="d",
            evidence_kind="header", status="unconfirmed"))
        self.assertTrue(ok)
        self.assertIn("does not apply", reason)

    def test_downgrade_yields_valid_l1(self):
        f = l3(response="hasil kosong")
        ok, reason = verify(f)
        self.assertFalse(ok)
        down = downgrade(f, reason)
        self.assertEqual(down["verdict"], 1)
        self.assertFalse(down["reportable"])
        self.assertIn("PROOF-VERIFY", down["description"])
        self.assertEqual(validate_finding(down), [])  # hasil turunan tetap sah


if __name__ == "__main__":
    unittest.main()
