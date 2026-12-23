"""Zero network — test zeroize_scan (zeroization of sensitive material).

Cases follow the internal specification: key buffer without a wipe = lead; a
plain memset does not count (DSE); an approved wipe API clears it; comments/
strings do not count; non-secret names (public key, path) are skipped.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import zeroize_scan as zs  # noqa: E402

C_NO_WIPE = """#include <string.h>

void use_key(void) {
    unsigned char api_key[32];
    memcpy(api_key, input, 32);
    process(api_key, 32);
}
"""

C_WITH_WIPE = """#include <string.h>
#include <openssl/crypto.h>

void use_key(void) {
    unsigned char api_key[32];
    memcpy(api_key, input, 32);
    process(api_key, 32);
    OPENSSL_cleanse(api_key, sizeof(api_key));
}
"""

C_PLAIN_MEMSET = """void store_secret(void) {
    char secret_buf[64];
    fill(secret_buf);
    memset(secret_buf, 0, 64);
}
"""

C_COPY = """void copy_token(void) {
    char token_buf[64];
    load(token_buf);
    char duplicate[64];
    memcpy(duplicate, token_buf, 64);
}
"""

C_CLEAN = """/* comment: unsigned char api_key[32]; in a comment is not code */
void nothing_sensitive(void) {
    char file_name[64];
    greet("password in a string is not a declaration");
    consume(file_name);
}
"""

RUST_NO_WIPE = """fn load_key() {
    let mut api_key = vec![0u8; 32];
    load(&mut api_key);
    consume(&api_key);
}
"""

RUST_WIPE = """use zeroize::Zeroize;

fn load_key() {
    let mut api_key = vec![0u8; 32];
    load(&mut api_key);
    consume(&api_key);
    api_key.zeroize();
}
"""

C_GLOBAL = """unsigned char static_key[32];

void init(void) {
    load(static_key, 32);
}
"""


def kinds(fs):
    return [f["kind"] for f in fs]


class TestC(unittest.TestCase):
    """Zero network — C/C++."""

    def test_without_wipe(self):
        fs = zs.scan_source(C_NO_WIPE, "a.c")
        self.assertIn("secret-buffer-no-wipe", kinds(fs))
        self.assertIn("secret-copy-memcpy", kinds(fs))  # memcpy(api_key, input,..)
        for f in fs:
            self.assertEqual(f["severity"], "medium")

    def test_approved_wipe_removes_lead(self):
        fs = zs.scan_source(C_WITH_WIPE, "b.c")
        self.assertNotIn("secret-buffer-no-wipe", kinds(fs))

    def test_plain_memset_not_counted(self):
        fs = zs.scan_source(C_PLAIN_MEMSET, "c.c")
        self.assertIn("secret-buffer-no-wipe", kinds(fs))

    def test_copy_triggers_separately(self):
        fs = zs.scan_source(C_COPY, "d.c")
        self.assertIn("secret-copy-memcpy", kinds(fs))
        line = [f["line"] for f in fs if f["kind"] == "secret-copy-memcpy"][0]
        self.assertEqual(line, 5)

    def test_comment_and_string_skipped(self):
        fs = zs.scan_source(C_CLEAN, "e.c")
        self.assertEqual(fs, [], msg=str(fs))

    def test_global_buffer(self):
        fs = zs.scan_source(C_GLOBAL, "g.c")
        self.assertIn("secret-buffer-global", kinds(fs))

    def test_non_sensitive_name(self):
        src = "void f(void) { char monkey[32]; char pub_key[32]; fill(monkey, pub_key); }\n"
        fs = zs.scan_source(src, "n.c")
        self.assertEqual(fs, [], msg=str(fs))

    def test_unbalanced_braces(self):
        fs = zs.scan_source("void f(void) { char api_key[8];", "x.c")
        self.assertEqual(kinds(fs), ["file-unparsed"])
        self.assertEqual(fs[0]["severity"], "high")


class TestRust(unittest.TestCase):
    """Zero network — Rust."""

    def test_without_zeroize(self):
        fs = zs.scan_source(RUST_NO_WIPE, "a.rs")
        self.assertIn("secret-buffer-no-wipe", kinds(fs))

    def test_zeroize_removes_lead(self):
        fs = zs.scan_source(RUST_WIPE, "b.rs")
        self.assertNotIn("secret-buffer-no-wipe", kinds(fs))

    def test_string_is_not_a_declaration(self):
        src = 'fn f() { let s = "password in a string"; consume(s); }\n'
        fs = zs.scan_source(src, "c.rs")
        self.assertEqual(fs, [], msg=str(fs))


class TestMain(unittest.TestCase):
    """Zero network — CLI + exit codes + meta."""

    def write(self, td: Path, name: str, text: str) -> str:
        p = td / name
        p.write_text(text, encoding="utf-8")
        return str(p)

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            clean = self.write(td, "ok.c", C_CLEAN)
            self.assertEqual(zs.main(["--source", clean]), 0)
            dirty = self.write(td, "ko.c", C_NO_WIPE)
            self.assertEqual(zs.main(["--source", dirty]), 1)
            self.assertEqual(
                zs.main(["--source", dirty, "--fail-on", "high"]), 0)
            self.assertEqual(zs.main(["--source", str(td / "missing.c")]), 2)

    def test_directory_extension_filtered(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            self.write(td, "a.c", C_NO_WIPE)
            self.write(td, "b.txt", C_NO_WIPE)   # not a target
            self.write(td, "c.rs", RUST_NO_WIPE)
            self.assertEqual(zs.main(["--source", str(td)]), 1)

    def test_json_out(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            dirty = self.write(td, "ko.c", C_NO_WIPE)
            out = td / "o.json"
            self.assertEqual(zs.main(["--source", dirty, "--json", str(out)]), 1)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], zs.SCHEMA)
            self.assertEqual(data["meta"]["scanned"], 1)
            self.assertGreaterEqual(data["meta"]["findings"], 2)


if __name__ == "__main__":
    unittest.main()
