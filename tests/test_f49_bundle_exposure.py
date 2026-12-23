"""Test F49 — bundle exposure audit (the defensive side of RE-class tools).

ZERO network. Locked in: URLs/API paths/formatted secrets/debug flags
are detected; clean code = one CLEAR row; fail-closed on a missing file;
valid contract for every row.
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "core"))

import bundle_exposure as be  # noqa: E402
from findings import validate_finding  # noqa: E402


def _write(tmp: Path, content: str) -> Path:
    f = tmp / "app.js"
    f.write_text(content, encoding="utf-8")
    return f


class BundleExposureTest(unittest.TestCase):
    def test_endpoints_secret_flag_detected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            f = _write(Path(td),
                       'const API = "https://api.example-app.com/v2";\n'
                       'fetch(API + "/auth/login");\n'
                       'fetch(API + "/admin/export-all");\n'
                       'const DEBUG_SECRET = "sk_live_' + "51H8x" + "TestKey0000" + '";\n'
                       'var adminMode = true;\n')
            rows, meta = be.audit_bundle(f)
        kinds = {r.get("kind") for r in rows}
        self.assertIn("urls", kinds)
        self.assertIn("api_paths", kinds)
        self.assertIn("secret-literal", kinds)
        self.assertIn("debug-flag", kinds)
        self.assertEqual(meta["api_paths"], 2)
        self.assertTrue(all(validate_finding(r) == [] for r in rows))
        # L0 inventory for URLs/paths; L1 lead for secrets/flags
        self.assertTrue(any(r["verdict"] == 1 for r in rows))

    def test_clean_code_single_clear(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            f = _write(Path(td), "export function add(a, b) {\n"
                                 "  return a + b;\n}\n")
            rows, meta = be.audit_bundle(f)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["verdict"], 0)
        self.assertEqual(meta["exposures"], 0)

    def test_placeholder_still_lead_not_claim(self):
        # a secret-shaped value stays a LEAD (manual verification) — it is
        # never claimed to be certainly real
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            f = _write(Path(td), 'const k = "ghp_' + "a" * 36 + '";\n')
            rows, meta = be.audit_bundle(f)
        self.assertEqual(rows[0]["verdict"], 1)
        self.assertEqual(rows[0]["cwe"], "CWE-798")

    def test_missing_file_fail_closed(self):
        rows, meta = be.audit_bundle(Path("Z:/missing/none.js"))
        self.assertEqual(rows, [])
        self.assertIn("error", meta)

    def test_demo_bundle_end_to_end(self):
        # the real bundle used by the rea verification — results must match
        f = ROOT / "scratch" / "rea-target-app" / "app.js"
        if not f.exists():
            self.skipTest("demo fixture not present")
        rows, meta = be.audit_bundle(f)
        self.assertEqual(meta["api_paths"], 2)
        self.assertEqual(meta["secrets"], 1)


class TreeAuditTest(unittest.TestCase):
    """F50 — bundle tree: bounded walk, deployed sourcemap = lead
    (CWE-540) + its content is audited too, cross-file dedup (a unique fact =
    one row with the list of files)."""

    def _mk_tree(self, td: Path) -> Path:
        dist = td / "dist"
        dist.mkdir(parents=True)
        nl = chr(10)
        (dist / "app.js").write_text(
            'const API="https://api.example-app.com/v2";' + nl +
            'fetch(API+"/auth/login");' + nl +
            'const k="sk_live_' + "51H8x" + "TestKey0000" + '";' + nl, encoding="utf-8")
        (dist / "vendor.js").write_text(
            'fetch("https://cdn.vendor.example/v2/track");' + nl +
            'var debugMode = true;' + nl, encoding="utf-8")
        (dist / "app.js.map").write_text(json.dumps({
            "version": 3, "sources": ["src/app.ts"],
            "sourcesContent": [
                '// internal only' + nl +
                'fetch(API+"/internal/debug");' + nl]}), encoding="utf-8")
        (dist / "readme.txt").write_text("not a bundle", encoding="utf-8")
        return dist

    def test_tree_dedup_and_sourcemap(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            dist = self._mk_tree(Path(td))
            rows, meta = be.audit_tree(dist)
        self.assertEqual(meta["files_found"], 3)  # .txt is not scanned
        self.assertEqual(meta["sourcemaps"], 1)
        kinds = {r.get("kind") for r in rows}
        self.assertIn("sourcemap", kinds)
        self.assertIn("urls", kinds)
        self.assertIn("api_paths", kinds)
        # dedup: the URL row merges both production files
        urls_row = next(r for r in rows if r.get("kind") == "urls")
        self.assertEqual(sorted(urls_row["files"]),
                         ["app.js", "vendor.js"])
        # the internal endpoint from the original source in the sourcemap is visible,
        # and its source file is recorded as app.js.map#sources[0]
        api_row = next(r for r in rows if r.get("kind") == "api_paths")
        self.assertTrue(any("/internal/debug" in i
                            for i in api_row["items"]))
        self.assertIn("app.js.map#sources[0]", api_row["files"])
        # the secret lead carries the list of files
        secret = next(r for r in rows if r.get("kind") == "secret-literal")
        self.assertEqual(secret["files"], ["app.js"])
        self.assertTrue(all(validate_finding(r) == [] for r in rows))

    def test_tree_clean_single_clear(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            dist = Path(td) / "dist"
            dist.mkdir()
            (dist / "ok.js").write_text(
                "export const add = (a, b) => a + b;" + chr(10),
                encoding="utf-8")
            rows, meta = be.audit_tree(dist)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["verdict"], 0)

    def test_tree_missing_dir_fail_closed(self):
        rows, meta = be.audit_tree(Path("Z:/missing/none"))
        self.assertEqual(rows, [])
        self.assertIn("error", meta)


class RestoreTest(unittest.TestCase):
    """F51 — restore the original source from a sourcemap: the physical artefact
    'an attacker could recover'; anti-traversal is MANDATORY (lfi discipline)."""

    def test_restore_writes_safe_sources_blocks_traversal(self):
        import json as _json
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            dist = td / "dist"
            dist.mkdir()
            (dist / "app.js.map").write_text(_json.dumps({
                "sources": ["../src/evil.ts", "src/ok.ts",
                            "C:/win/evil.ts"],
                "sourcesContent": ["MUST BE REJECTED",
                                   "const ok = 1;",
                                   "MUST BE REJECTED"]}), encoding="utf-8")
            restore = td / "restored"
            rows, meta = be.audit_tree(dist, restore_dir=restore)
            self.assertEqual(meta["restored"], 1)
            self.assertEqual(meta["restore_blocked"], 2)
            ok_file = restore / "app.js" / "src" / "ok.ts"
            self.assertTrue(ok_file.exists())
            self.assertEqual(ok_file.read_text(encoding="utf-8"),
                             "const ok = 1;")
            # no new files outside the restore folder
            outside = [p for p in td.rglob("evil.ts")]
            self.assertEqual(outside, [])


class BinarySurfaceTest(unittest.TestCase):
    """F51 — binary strings surface: ASCII + UTF-16LE with byte offsets;
    secret = L1 lead (CWE-798); clean = CLEAR; fail-closed."""

    def _bin(self, td: Path, content: bytes) -> Path:
        f = td / "app.exe"
        f.write_bytes(content)
        return f

    def test_real_module_ascii_utf16_offsets(self):
        import tempfile
        import binary_strings_surface as bs
        with tempfile.TemporaryDirectory() as td:
            data = (b"MZ" + b"\x00" * 40
                    + b"https://api.example-app.com/v2/auth"
                    + b"\x00" * 4 + b"sk_live_" + b"51H8x" + b"TestKey0000"
                    + b"\x00" * 4
                    + "https://telemetry.example.com/ping".encode(
                        "utf-16-le"))
            rows, meta = bs.audit_binary(self._bin(Path(td), data))
        self.assertEqual(meta["urls"], 2)
        self.assertEqual(meta["secrets"], 1)
        url_row = next(r for r in rows if r.get("kind") == "urls")
        offsets = [i["offset_hex"] for i in url_row["items"]]
        self.assertEqual(len(offsets), 2)
        self.assertTrue(all(o.startswith("0x") for o in offsets))
        secret = next(r for r in rows
                      if r.get("kind") == "secret-literal")
        self.assertEqual(secret["verdict"], 1)
        self.assertEqual(secret["cwe"], "CWE-798")
        self.assertTrue(all(validate_finding(r) == [] for r in rows))

    def test_clean_binary_single_clear(self):
        import tempfile
        import binary_strings_surface as bs
        with tempfile.TemporaryDirectory() as td:
            rows, meta = bs.audit_binary(
                self._bin(Path(td), b"MZ" + b"\x00" * 64))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["verdict"], 0)

    def test_missing_binary_fail_closed(self):
        import binary_strings_surface as bs
        rows, meta = bs.audit_binary(Path("Z:/missing/none.exe"))
        self.assertEqual(rows, [])
        self.assertIn("error", meta)


if __name__ == "__main__":
    unittest.main()
