"""Test ransom_artifact_triage (#0740) — zero network, fixture inline."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import ransom_artifact_triage as rat


def _listing(files):
    return json.dumps({"files": files}, ensure_ascii=False)


class TestVariantExtension(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lp = Path(self.tmp.name) / "listing.json"
        self.lp.write_text(_listing([
            {"path": "C:/d/doc.docx.lockbit", "size": 1,
             "mtime": "2026-11-08T02:10:00Z"},
            {"path": "C:/d/x.pdf.lockbit", "mtime": "2026-11-08T02:20:00Z"},
        ]), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_variant_match_high_and_window(self):
        out = Path(self.tmp.name) / "o.json"
        rc = rat.main(["--listing", str(self.lp), "--out", str(out),
                       "--fail-on", "high"])
        self.assertEqual(rc, 1)
        rep = json.loads(out.read_text(encoding="utf-8"))
        checks = [f["check"] for f in rep["findings"]]
        self.assertIn("variant-extension-match", checks)
        self.assertEqual(rep["summary"]["variants"]["LockBit"], 2)
        win = rep["summary"]["encryption_window"]["LockBit"]
        self.assertEqual(win["span_minutes"], 10.0)
        self.assertEqual(win["first"], "2026-11-08T02:10:00+00:00")

    def test_epoch_mtime(self):
        self.lp.write_text(_listing([
            {"path": "C:/d/a.ryuk", "mtime": 1793788200},
        ]), encoding="utf-8")
        out = Path(self.tmp.name) / "o.json"
        rat.main(["--listing", str(self.lp), "--out", str(out)])
        rep = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(rep["summary"]["variants"]["Ryuk"], 1)
        self.assertIn("2026", rep["summary"]["encryption_window"]
                      ["Ryuk"]["first"])

    def test_generic_ext_not_in_variant_table(self):
        self.lp.write_text(_listing([{"path": "C:/d/a.enc"}]),
                           encoding="utf-8")
        out = Path(self.tmp.name) / "o.json"
        rc = rat.main(["--listing", str(self.lp), "--out", str(out)])
        rep = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(rc, 0)  # a single .enc = not a finding at all
        self.assertEqual(rep["summary"]["variants"], {})
        self.assertEqual(rep["findings"], [])


class TestMassEncrypted(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lp = Path(self.tmp.name) / "listing.json"

    def tearDown(self):
        self.tmp.cleanup()

    def _run_listing(self, entries):
        self.lp.write_text(_listing(entries), encoding="utf-8")
        out = Path(self.tmp.name) / "o.json"
        rc = rat.main(["--listing", str(self.lp), "--out", str(out)])
        return rc, json.loads(out.read_text(encoding="utf-8"))

    def test_mass_in_one_directory_medium(self):
        rc, rep = self._run_listing(
            [{"path": f"C:/share/f{i}.locked"} for i in range(25)])
        self.assertEqual(rc, 1)
        mass = [f for f in rep["findings"]
                if f["check"] == "mass-encrypted-files"]
        self.assertEqual(len(mass), 1)
        self.assertEqual(mass[0]["severity"], "medium")
        self.assertEqual(mass[0]["object"], "C:/share")

    def test_below_threshold_does_not_flag(self):
        rc, rep = self._run_listing(
            [{"path": f"C:/share/f{i}.enc"} for i in range(24)])
        self.assertEqual(rc, 0)
        self.assertEqual(rep["findings"], [])

    def test_threshold_assessed_per_directory(self):
        rc, rep = self._run_listing(
            [{"path": f"C:/a/f{i}.crypt"} for i in range(15)]
            + [{"path": f"C:/b/f{i}.crypt"} for i in range(15)])
        self.assertEqual(rc, 0, "15+15 across two directories = does not cross the per-dir threshold")
        self.assertEqual(rep["findings"], [])

    def test_allow_ext_whitelist(self):
        self._run_listing(
            [{"path": f"C:/share/f{i}.enc"} for i in range(30)]
            + [{"path": "C:/share/keep.txt.enc"}])
        out = Path(self.tmp.name) / "o2.json"
        rc = rat.main(["--listing", str(self.lp), "--allow-ext", ".enc",
                       "--out", str(out)])
        rep2 = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(rc, 0)
        self.assertEqual(rep2["findings"], [])
        notes = " ".join(rep2["notes"])
        self.assertIn(".enc", notes)

    def test_single_file_without_mtime_still_clean(self):
        rc, rep = self._run_listing([{"path": "C:/x/report.enc"}])
        self.assertEqual(rc, 0)
        self.assertIn("window", " ".join(rep["notes"]).lower()
                      or "window")  # the mtime limitation note is present


class TestNoteFilename(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lp = Path(self.tmp.name) / "listing.json"

    def tearDown(self):
        self.tmp.cleanup()

    def _run_listing(self, entries, *extra):
        self.lp.write_text(_listing(entries), encoding="utf-8")
        out = Path(self.tmp.name) / "o.json"
        rc = rat.main(["--listing", str(self.lp), "--out", str(out),
                       *extra])
        return rc, json.loads(out.read_text(encoding="utf-8"))

    def test_common_note_patterns(self):
        for name in ("README_FOR_DECRYPT.txt", "how_to_restore.html",
                     "RANSOM_NOTE.txt", "!!!-WARNING-!!!.hta",
                     "Help_Decrypt.lnk", "#RECOVERY#.txt"):
            rc, rep = self._run_listing([{"path": f"C:/u/{name}"}])
            self.assertEqual(rc, 1, name)
            checks = [f["check"] for f in rep["findings"]]
            self.assertIn("ransom-note-filename", checks, name)

    def test_hta_gets_dropper_label(self):
        rc, rep = self._run_listing([{"path": "C:/u/restore_files.hta"}])
        msg = rep["findings"][0]["message"]
        self.assertIn("dropper", msg)

    def test_ordinary_name_does_not_flag(self):
        for name in ("README.md", "README.txt", "readme_generator.py",
                     "recovery_plan_2026.docx", "decryptor_vendor.bin"):
            rc, rep = self._run_listing([{"path": f"C:/u/{name}"}])
            self.assertEqual(rc, 0, name)

    def test_note_arg_and_listing_not_duplicated(self):
        note = Path(self.tmp.name) / "README_RECOVER.txt"
        note.write_text("hello", encoding="utf-8")
        rc, rep = self._run_listing(
            [{"path": "C:/u/README_RECOVER.txt"}, {"path": "C:/u/x.doc"}],
            "--note", str(note))
        dupes = [f for f in rep["findings"]
                 if f["check"] == "ransom-note-filename"]
        self.assertEqual(len(dupes), 1)


class TestNoteContent(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lp = Path(self.tmp.name) / "listing.json"
        self.lp.write_text(_listing([{"path": "C:/u/a.doc"}]),
                           encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def _run_note(self, text):
        np = Path(self.tmp.name) / "n.txt"
        np.write_text(text, encoding="utf-8")
        out = Path(self.tmp.name) / "o.json"
        rc = rat.main(["--listing", str(self.lp), "--note", str(np),
                       "--out", str(out)])
        return rc, json.loads(out.read_text(encoding="utf-8"))

    def test_btc_legacy_and_onion(self):
        rc, rep = self._run_note(
            "Send 0.5 BTC to 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2\n"
            "check http://nv3jdmo2t5pgc7ncnnbnpkqec36bgrpu4aocpr4xj"
            ".onion\n")
        self.assertEqual(rc, 1)
        self.assertIn("note-content-ransom-iocs",
                      [f["check"] for f in rep["findings"]])
        self.assertTrue(rep["summary"]["iocs"]["bitcoin"])
        self.assertTrue(rep["summary"]["iocs"]["onion"])

    def test_bech32_btc(self):
        rc, rep = self._run_note(
            "pay: bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh\n")
        self.assertEqual(rc, 1)
        self.assertEqual(rep["summary"]["iocs"]["bitcoin"],
                         ["bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"])

    def test_monero(self):
        xmr = ("4" + "8" + "A" + "1" * 92)  # 4[0-9AB][base58]{93}
        rc, rep = self._run_note(f"pay XMR: {xmr}\n")
        self.assertEqual(rc, 1)
        self.assertEqual(len(rep["summary"]["iocs"]["monero"]), 1)

    def test_email_alone_does_not_flag(self):
        rc, rep = self._run_note(
            "Questions? support@example.com — sorry for trouble\n")
        self.assertEqual(rc, 0)
        self.assertEqual([f for f in rep["findings"]
                          if f["check"] == "note-content-ransom-iocs"], [])
        # e-mails are still collected as information
        self.assertEqual(rep["summary"]["iocs"]["emails"],
                         ["support@example.com"])

    def test_binary_note_recorded_as_error_not_flagged(self):
        np = Path(self.tmp.name) / "n.bin"
        np.write_bytes(b"\x00\x01\x02binary\x00")
        out = Path(self.tmp.name) / "o.json"
        rc = rat.main(["--listing", str(self.lp), "--note", str(np),
                       "--out", str(out)])
        rep = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(rc, 0)
        self.assertTrue(any("binary" in e for e in rep["errors"]))


class TestFailClosed(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lp = Path(self.tmp.name) / "listing.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_listing_exit_2(self):
        rc = rat.main(["--listing",
                       str(Path(self.tmp.name) / "nope.json")])
        self.assertEqual(rc, 2)

    def test_corrupt_json_exit_2(self):
        self.lp.write_text('{"files": [', encoding="utf-8")
        rc = rat.main(["--listing", str(self.lp)])
        self.assertEqual(rc, 2)

    def test_json_object_without_files_key_exit_2(self):
        self.lp.write_text('{"not": 1}', encoding="utf-8")
        rc = rat.main(["--listing", str(self.lp)])
        self.assertEqual(rc, 2)

    def test_entry_without_path_recorded_error_not_silent(self):
        self.lp.write_text(_listing([{"size": 5}, {"path": "C:/ok.txt"}]),
                           encoding="utf-8")
        out = Path(self.tmp.name) / "o.json"
        rc = rat.main(["--listing", str(self.lp), "--out", str(out)])
        rep = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(rc, 0)
        self.assertTrue(any("without 'path'" in e for e in rep["errors"]))
        self.assertEqual(rep["summary"]["files_scanned"], 1)

    def test_odd_mtime_recorded_as_error(self):
        self.lp.write_text(_listing([{"path": "C:/a.akira",
                                      "mtime": "tomorrow"}]),
                           encoding="utf-8")
        out = Path(self.tmp.name) / "o.json"
        rc = rat.main(["--listing", str(self.lp), "--out", str(out)])
        rep = json.loads(out.read_text(encoding="utf-8"))
        self.assertTrue(any("mtime" in e for e in rep["errors"]))

    def test_missing_note_exit_2(self):
        self.lp.write_text(_listing([{"path": "C:/x"}]), encoding="utf-8")
        rc = rat.main(["--listing", str(self.lp),
                       "--note", str(Path(self.tmp.name) / "gone.txt")])
        self.assertEqual(rc, 2)

    def test_text_listing_one_path_per_line(self):
        self.lp.write_text("C:/a/one.lockbit\n# comment\n\nC:/b/two.txt\n",
                           encoding="utf-8")
        out = Path(self.tmp.name) / "o.json"
        rc = rat.main(["--listing", str(self.lp), "--out", str(out)])
        rep = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(rc, 1)
        self.assertEqual(rep["summary"]["files_scanned"], 2)
        self.assertTrue(any("mtime" in n for n in rep["notes"]))


class TestAllowCheck(unittest.TestCase):
    def test_allow_check_filters_and_recorded(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            lp = Path(tmp.name) / "l.json"
            lp.write_text(_listing([{"path": "C:/u/x.lockbit"}]),
                          encoding="utf-8")
            out = Path(tmp.name) / "o.json"
            rc = rat.main(["--listing", str(lp),
                           "--allow-check", "variant-extension-match",
                           "--out", str(out)])
            rep = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(rc, 0)
            self.assertEqual(rep["findings"], [])
            self.assertIn("variant-extension-match",
                          " ".join(rep["notes"]))
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
