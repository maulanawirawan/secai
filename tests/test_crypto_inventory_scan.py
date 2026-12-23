"""Test crypto_inventory_scan (#0746) — zero network, fixture inline."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import crypto_inventory_scan as cis


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, name, text):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def _run(self, *extra, scan=None):
        scan = scan or [str(self.root)]
        out = self.root / "_out.json"
        rc = cis.main(["--scan", *scan, "--out", str(out), *extra])
        rep = json.loads(out.read_text(encoding="utf-8"))
        return rc, rep


class TestClassification(Base):
    def test_rsa_medium_asym_shor(self):
        self._write("srv.py", "context = ssl.SSLContext()\n"
                              "key = rsa.generate_private_key()\n")
        rc, rep = self._run()
        f = [x for x in rep["findings"] if x["field"] == "RSA"]
        self.assertEqual(rc, 1)
        self.assertEqual(f[0]["check"], "asym-shor-token")
        self.assertEqual(f[0]["severity"], "medium")
        self.assertEqual(f[0]["line"], 2)

    def test_number_and_mode_suffix_hit(self):
        self._write("t.conf",
                    "groups = ML-KEM-768\n"
                    "cipher = aes-128-gcm\n"
                    "dhparam = rsa-2048\n")
        rc, rep = self._run()
        fields = {x["field"] for x in rep["findings"]}
        self.assertIn("RSA", fields)  # rsa-2048 -> RSA
        self.assertIn("ML-KEM (FIPS 203)", rep["inventory"])
        self.assertEqual(rep["inventory"]["AES-128"]["class"],
                         "grover-note")

    def test_dedup_per_file_and_algorithm(self):
        self._write("a.py", "rsa = 1\nrsa = 2\nrsa = 3\n")
        rc, rep = self._run()
        rsa = [x for x in rep["findings"] if x["field"] == "RSA"]
        self.assertEqual(len(rsa), 1, "dedup per (file, algorithm)")
        self.assertEqual(rep["summary"]["algorithms"], 1)

    def test_jws_alg_names_mapped(self):
        self._write("auth.py", 'alg = "RS256"\nalg2 = "ES256"\n'
                               'mac = "HS256"\n')
        rc, rep = self._run()
        fields = {x["field"] for x in rep["findings"]}
        self.assertIn("JWS RS256 (RSA)", fields)
        self.assertIn("JWS ES256 (EC)", fields)
        # HS256 = HMAC (symmetric) -> grover-note, not a finding
        self.assertNotIn("JWS HS256 (HMAC-SHA256)", fields)
        self.assertIn("JWS HS256 (HMAC-SHA256)", rep["inventory"])

    def test_weak_legacy_medium(self):
        self._write("hash.py", "digest = md5(data)\n"
                               "cipher = DES.new(k)\n")
        rc, rep = self._run()
        checks = {x["check"] for x in rep["findings"]}
        self.assertEqual(checks, {"weak-legacy-token"})
        self.assertEqual(rep["summary"]["by_severity"]["medium"], 2)

    def test_weak_mode_suffix(self):
        self._write("old.conf", "cipher = rc4-md5\ndigest = sha1\n")
        rc, rep = self._run()
        checks = {x["check"] for x in rep["findings"]}
        self.assertEqual(checks, {"weak-legacy-token"})
        self.assertEqual(rep["summary"]["by_severity"]["medium"], 3)
        fields = {x["field"] for x in rep["findings"]}
        self.assertEqual(fields, {"RC4", "MD5", "SHA-1"})

    def test_sha1_and_sha_dash_1_both(self):
        self._write("h.go", "a := sha1.Sum(b)\n")
        rc, rep = self._run()
        self.assertEqual([x["field"] for x in rep["findings"]],
                         ["SHA-1"])

    def test_pqc_does_not_become_finding(self):
        self._write("new.py", "kem = ML-KEM-768\nsig = ML-DSA-65\n"
                              "group = X25519MLKEM768\n")
        rc, rep = self._run()
        self.assertEqual(rc, 0)
        self.assertEqual(rep["findings"], [])
        self.assertIn("ML-KEM (FIPS 203)", rep["inventory"])
        self.assertIn("hybrid X25519MLKEM768", rep["inventory"])
        self.assertEqual(rep["inventory"]["ML-KEM (FIPS 203)"]["class"],
                         "pqc")

    def test_grover_recorded_not_a_finding(self):
        self._write("c.py", "cipher = AES-128-GCM\nsum = sha256(x)\n"
                            "h = sha384(y)\naes256 = True\n")
        rc, rep = self._run()
        self.assertEqual(rc, 0)
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["inventory"]["AES-128"]["class"],
                         "grover-note")
        # sha384 must NOT be mislabelled as SHA-3 (digit boundary)
        self.assertNotIn("SHA-3", rep["inventory"])
        self.assertIn("SHA-384", rep["inventory"])
        self.assertIn("AES-256", rep["inventory"])

    def test_hybrid_not_mislabelled_x25519(self):
        # the whole hybrid token is recognised as pqc; bare x25519 stays shor
        self._write("n.conf",
                    "ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1;\n")
        rc, rep = self._run()
        fields = {x["field"] for x in rep["findings"]}
        self.assertNotIn("hybrid X25519MLKEM768", fields)
        self.assertIn("X25519 (classic, non-hybrid)", fields)
        self.assertIn("secp256r1/P-256", fields)


class TestAntiFP(Base):
    def test_glued_words_not_hit(self):
        self._write("w.py", "rsaparam = 1\necdhx = 2\nsha1hash = 3\n"
                            "md5sum_tool = 4\nbuckets = 5\n")
        rc, rep = self._run()
        self.assertEqual(rc, 0, "tokens must be whole words")

    def test_generic_variable_not_hit(self):
        self._write("clean.py", "diff = a - b\ncache = {}\n"
                                "des_list = []\n"
                                "idea_text = 'concept'\n"
                                "falcon_app = True\nlms_id = 3\n")
        rc, rep = self._run()
        self.assertEqual(rc, 0)
        self.assertEqual(rep["findings"], [])

    def test_aes_key_size_with_digits(self):
        self._write("c.conf", "cipher = AES256-GCM\n")
        rc, rep = self._run()
        # "AES256" is not a table token (aes-128/aes/aes128) — not hit
        self.assertEqual(rep["findings"], [])


class TestMosca(Base):
    def test_priority_when_past_the_line(self):
        self._write("a.py", "rsa = 1\n")
        rc, rep = self._run("--data-lifetime-years", "15",
                            "--crqc-years", "10",
                            "--migration-years", "2")
        self.assertTrue(rep["mosca"]["hndl_priority"])
        self.assertIn("HNDL", rep["notes"][0])

    def test_no_priority_still_recorded(self):
        self._write("a.py", "rsa = 1\n")
        rc, rep = self._run("--data-lifetime-years", "5")
        self.assertFalse(rep["mosca"]["hndl_priority"])
        self.assertIn("do not ignore", rep["notes"][0])

    def test_no_argument_note(self):
        self._write("a.py", "rsa = 1\n")
        rc, rep = self._run()
        self.assertIsNone(rep["mosca"])
        self.assertTrue(any("Mosca not computed" in n
                            for n in rep["notes"]))


class TestFileHandling(Base):
    def test_binary_skipped_and_counted(self):
        self._write("bin.dat", "ok")
        (self.root / "bin.dat").write_bytes(b"\x00\x01\x02" + b"x" * 100)
        rc, rep = self._run()
        self.assertEqual(rep["summary"]["skipped_binary"], 1)
        self.assertTrue(any("binary" in n for n in rep["notes"]))

    def test_max_bytes(self):
        self._write("big.txt", "rsa = 1\n" * 400000)  # ~2.8MB
        rc, rep = self._run("--max-bytes", "1000")
        self.assertEqual(rep["summary"]["skipped_size"], 1)
        self.assertEqual(rep["summary"]["files_scanned"], 0)
        self.assertTrue(any("NOT cleanliness" in n for n in rep["notes"]))

    def test_subdirectories_walked(self):
        self._write("sub/a.py", "sig = ecdsa.sign(msg)\n")
        self._write("sub/deep/b.py", "data = rc4(key, x)\n")
        rc, rep = self._run()
        self.assertEqual(rep["summary"]["files_scanned"], 2)
        self.assertEqual(rep["summary"]["findings"], 2)

    def test_pem_key_redirected_not_a_finding(self):
        self._write("key.pem",
                    "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n"
                    "-----END RSA PRIVATE KEY-----\n")
        rc, rep = self._run()
        self.assertEqual([x for x in rep["findings"] if "PEM" in
                          x["check"]], [])
        self.assertTrue(any("repo_secret_scan" in n
                            for n in rep["notes"]))

    def test_missing_path_exit_2(self):
        rc = cis.main(["--scan", str(self.root / "nope")])
        self.assertEqual(rc, 2)

    def test_without_scan_exit_2(self):
        rc = cis.main([])
        self.assertEqual(rc, 2)


class TestAllow(Base):
    def test_allow_alg(self):
        self._write("a.py", "rsa = 1\nmd5 = 2\n")
        out = self.root / "_out.json"
        rc = cis.main(["--scan", str(self.root), "--allow-alg", "rsa",
                       "--out", str(out)])
        rep = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual([x["field"] for x in rep["findings"]], ["MD5"])
        self.assertTrue(any("rsa" in n for n in rep["notes"]))

    def test_allow_check(self):
        self._write("a.py", "rsa = 1\n")
        out = self.root / "_out.json"
        rc = cis.main(["--scan", str(self.root),
                       "--allow-check", "asym-shor-token",
                       "--out", str(out)])
        rep = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(rc, 0)
        self.assertEqual(rep["findings"], [])
        self.assertIn("asym-shor-token", " ".join(rep["notes"]))


if __name__ == "__main__":
    unittest.main()
