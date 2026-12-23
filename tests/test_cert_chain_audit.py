"""Zero network — test cert_chain_audit (offline X.509 certificate chain auditor).

Fixture = static lab certificates in tests/fixtures/b12/ (made once with the
cryptography lib + openssl during development; the tool itself is pure stdlib and
only reads files). --now is pinned for determinism.
"""
from __future__ import annotations

import datetime
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import cert_chain_audit as cca  # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "b12"
NOW = "2026-11-08T13:00:00Z"  # after the notBefore of every fixture


def _iso_now(iso: str) -> datetime.datetime:
    return datetime.datetime.fromisoformat(iso.replace("Z", "+00:00"))


def pem(*names: str) -> bytes:
    return b"".join((FIX / n).read_bytes() for n in names)


def lint_bytes(data: bytes, now=NOW):
    return cca.lint_source(data, "test.pem", _iso_now(now))


def checks(fnds):
    return {f["check"] for f in fnds}


class TestChain(unittest.TestCase):
    """Zero network — chain-level checks."""

    def test_clean_only_reasonable_info(self):
        fnds, meta = lint_bytes(pem("leaf.pem", "inter.pem", "root.pem"))
        self.assertFalse([f for f in fnds if f["severity"] in ("high", "medium")],
                         msg=str(fnds))
        self.assertEqual(meta["certs"], 3)
        self.assertNotIn("no-revocation", checks(fnds))

    def test_pathlen_violated(self):
        fnds, _ = lint_bytes(pem("leaf_p0.pem", "inter_p0.pem", "root_p0.pem"))
        self.assertIn("pathlen-violated", checks(fnds))
        self.assertTrue(any(f["severity"] == "high" and f["check"] == "pathlen-violated"
                            for f in fnds))

    def test_broken_chain_order(self):
        # the leaf is followed directly by the root (missing intermediate)
        fnds, _ = lint_bytes(pem("leaf.pem", "root.pem"))
        self.assertIn("chain-order", checks(fnds))

    def test_leaf_ca_true(self):
        fnds, _ = lint_bytes(pem("cata.pem", "inter.pem", "root.pem"))
        self.assertIn("leaf-ca-true", checks(fnds))

    def test_single_cert_without_chain_check(self):
        fnds, meta = lint_bytes(pem("leaf.pem"))
        self.assertEqual(meta["certs"], 1)
        for chain_check in ("chain-order", "leaf-ca-true", "no-revocation",
                            "ca-no-bc", "self-signed-middle"):
            self.assertNotIn(chain_check, checks(fnds), msg=fnds)


class TestPerCert(unittest.TestCase):
    """Zero network — per-certificate checks."""

    def test_expired(self):
        fnds, _ = lint_bytes(pem("expired.pem", "inter.pem", "root.pem"))
        self.assertIn("expired", checks(fnds))

    def test_not_yet_valid(self):
        fnds, _ = lint_bytes(pem("future.pem", "inter.pem", "root.pem"),
                             now="2026-11-08T13:00:00Z")
        self.assertIn("not-yet-valid", checks(fnds))

    def test_weak_sig_sha1(self):
        fnds, _ = lint_bytes(pem("sha1_leaf.pem", "inter.pem", "root.pem"))
        self.assertIn("sig-weak", checks(fnds))
        self.assertTrue(any("sha1" in f["message"].lower() for f in fnds))

    def test_weak_sig_self_signed_info(self):
        # SHA-1 on the root's self-signature: not validated within the chain path
        fnds, _ = lint_bytes(pem("sha1_self.pem"))
        self.assertIn("sig-weak", checks(fnds))
        self.assertTrue(all(f["severity"] == "info"
                            for f in fnds if f["check"] == "sig-weak"))

    def test_rsa_short(self):
        fnds, _ = lint_bytes(pem("rsa1024.pem", "inter.pem", "root.pem"))
        self.assertIn("rsa-short", checks(fnds))
        self.assertTrue(any("1024" in f["message"] for f in fnds))

    def test_small_ec(self):
        fnds, _ = lint_bytes(pem("ec224.pem", "inter.pem", "root.pem"))
        self.assertIn("ec-small", checks(fnds))

    def test_long_validity_info(self):
        fnds, _ = lint_bytes(pem("long_leaf.pem", "inter.pem", "root.pem"))
        self.assertIn("long-validity", checks(fnds))
        self.assertTrue(all(f["severity"] == "info"
                            for f in fnds if f["check"] == "long-validity"))

    def test_no_revocation_info(self):
        fnds, _ = lint_bytes(pem("leaf_nocrl.pem", "inter.pem", "root.pem"))
        self.assertIn("no-revocation", checks(fnds))
        # a leaf with CRL DP + OCSP is not flagged
        fnds2, _ = lint_bytes(pem("leaf.pem", "inter.pem", "root.pem"))
        self.assertNotIn("no-revocation", checks(fnds2))

    def test_weak_serial(self):
        fnds, _ = lint_bytes(pem("short_serial.pem", "inter.pem", "root.pem"))
        self.assertIn("serial-weak", checks(fnds))
        self.assertTrue(any(f["severity"] == "medium" for f in fnds))

    def test_negative_serial_via_der_patch(self):
        # patch the serial INTEGER 12345 (0x3039) -> negative value (high bit set)
        der_text = (FIX / "short_serial.pem").read_text()
        import base64
        body = "".join(l for l in der_text.splitlines() if "-----" not in l)
        der = bytearray(base64.b64decode(body))
        cert = cca.Cert(bytes(der), "s")
        self.assertFalse(cert.serial_neg)
        # find the serial TLV: second child of the TBS (after [0] version)
        tag, vpos, vlen = cca._read_tlv(der, 0)
        kids = cca._children(der, vpos, vpos + vlen)
        tbs = kids[0]
        tkids = cca._children(der, tbs[1], tbs[1] + tbs[2])
        stag, spos, slen = tkids[1]
        self.assertEqual(stag, 0x02)
        der[spos] |= 0x80  # set the sign bit -> negative
        pem_txt = ("-----BEGIN CERTIFICATE-----\n"
                   + base64.encodebytes(bytes(der)).decode()
                   + "-----END CERTIFICATE-----")
        fnds, _ = lint_bytes(pem_txt.encode())
        self.assertIn("serial-weak", checks(fnds))
        self.assertTrue(any("negative" in f["message"] for f in fnds))


class TestFailClosed(unittest.TestCase):
    """Zero network — a failed parse is never counted as clean."""

    def test_truncated_pem(self):
        fnds, meta = lint_bytes(b"-----BEGIN CERTIFICATE-----\nMIIB\n")
        self.assertEqual(checks(fnds), {"file-unparsed"})
        self.assertEqual(fnds[0]["severity"], "high")
        self.assertTrue(meta["unparsed"])

    def test_broken_der(self):
        fnds, _ = lint_bytes(b"\x30\x10\xff\xff\xff\xff")
        self.assertIn("file-unparsed", checks(fnds))

    def test_garbage_bytes(self):
        fnds, _ = lint_bytes(b"garbage-not-pem-not-der")
        self.assertIn("file-unparsed", checks(fnds))

    def test_unknown_key_info(self):
        # DSA (outside the RSA/EC map) -> key-unknown info, not a firm finding
        fnds, _ = lint_bytes(pem("dsa.pem"))
        self.assertIn("key-unknown", checks(fnds))
        self.assertTrue(all(f["severity"] == "info"
                            for f in fnds if f["check"] == "key-unknown"))


class TestCLI(unittest.TestCase):
    """Zero network — exit codes + JSON out + directory."""

    def _run(self, argv):
        return cca.main(argv)

    def test_clean_exit(self):
        chain = self._tmp_chain("leaf.pem", "inter.pem", "root.pem")
        self.assertEqual(self._run(["--source", str(chain), "--now", NOW]), 0)

    def test_exit_fail_on_medium(self):
        chain = self._tmp_chain("leaf.pem", "inter.pem", "root.pem")
        # a clean chain only has info -> fail-on medium stays 0
        self.assertEqual(self._run(["--source", str(chain), "--now", NOW,
                                    "--fail-on", "medium"]), 0)
        broken = self._tmp_chain("leaf.pem", "root.pem")
        self.assertEqual(self._run(["--source", str(broken), "--now", NOW]), 1)

    def test_exit_input_error(self):
        self.assertEqual(self._run(["--source", str(FIX / "missing.pem")]), 2)
        self.assertEqual(self._run(["--source", str(FIX / "missing.pem"),
                                    "--now", "not-iso"]), 2)

    def test_json_out_and_directory(self):
        import tempfile
        out = Path(tempfile.mkdtemp())
        jf = out / "results.json"
        self.assertEqual(self._run(["--source", str(FIX), "--json", str(jf),
                                    "--now", NOW]), 1)
        data = json.loads(jf.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], "secai.cert-chain-audit/1")
        self.assertGreater(data["summary"]["files"], 5)
        self.assertGreater(data["summary"]["high"], 0)

    def _tmp_chain(self, *names: str) -> Path:
        import tempfile
        d = Path(tempfile.mkdtemp())
        f = d / "chain.pem"
        f.write_bytes(pem(*names))
        return f


if __name__ == "__main__":
    unittest.main()
