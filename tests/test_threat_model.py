"""oss-scanner research — threat_model loader per SecAI program.

Fail-closed: optional (absent = None), bounded to 64 KB, the path MUST be
inside programs/ (symlink/traversal outside = rejected), hashed output.
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import threat_model  # noqa: E402


def make_programs(tmp: Path, layout: dict):
    """Build a temporary programs/ folder with an index + optional files."""
    pdir = tmp / "programs"
    pdir.mkdir()
    index = {"version": 1, "programs": layout.get("programs", [])}
    import json
    (pdir / "index.json").write_text(
        json.dumps(index, ensure_ascii=False), encoding="utf-8")
    for rel, content in layout.get("files", {}).items():
        f = pdir / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(content.encode("utf-8"))  # no newline translation
    return pdir


class ThreatModelTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def test_no_files(self):
        pdir = make_programs(self.tmp, {"programs": [
            {"id": "p1", "name": "P1"}]})
        out = threat_model.load_for_program(
            {"id": "p1"}, programs_dir=pdir, root=self.tmp)
        self.assertIsNone(out)  # optional — not an error

    def test_load_normal_with_hash_and_sections(self):
        content = ("# Threat model: P2\n\n"
                   "## Where untrusted input enters\nhttp API.\n\n"
                   "## How you rate severity\nhigh+critical only.\n")
        pdir = make_programs(self.tmp, {
            "programs": [{"id": "p2"}],
            "files": {"p2/threat_model.md": content}})
        out = threat_model.load_for_program({"id": "p2"}, programs_dir=pdir,
                                            root=self.tmp)
        self.assertIsNotNone(out)
        self.assertEqual(out["title"], "Threat model: P2")
        self.assertEqual(len(out["sections"]), 2)
        self.assertEqual(out["bytes"], len(content.encode()))
        self.assertEqual(len(out["sha256"]), 16)
        self.assertIn("severity", out["text"])

    def test_size_over_bound_rejected(self):
        pdir = make_programs(self.tmp, {
            "programs": [{"id": "p3"}],
            "files": {"p3/threat_model.md": "x" * (threat_model.MAX_BYTES + 1)}})
        out = threat_model.load_for_program({"id": "p3"}, programs_dir=pdir,
                                            root=self.tmp)
        self.assertIsNotNone(out)
        self.assertIn("denied", out.get("rejected", ""))

    def test_field_path_outside_programs_rejected(self):
        pdir = make_programs(self.tmp, {"programs": [
            {"id": "p4", "threat_model": "findings/secret/tm.md"}]})
        out = threat_model.load_for_program(
            {"id": "p4", "threat_model": "findings/secret/tm.md"},
            programs_dir=pdir, root=self.tmp)
        self.assertIsNotNone(out)
        self.assertIn("outside programs/", out.get("rejected", ""))

    def test_escaping_traversal_rejected(self):
        pdir = make_programs(self.tmp, {"programs": [
            {"id": "p5", "threat_model": "programs/../secrets/tm.md"}]})
        # create the target file outside programs/
        target = self.tmp / "secrets"
        target.mkdir()
        (target / "tm.md").write_text("# secret", encoding="utf-8")
        out = threat_model.load_for_program(
            {"id": "p5", "threat_model": "programs/../secrets/tm.md"},
            programs_dir=pdir, root=self.tmp)
        self.assertIsNotNone(out)
        self.assertIn("outside programs/", out.get("rejected", ""))

    def test_escaping_symlink_rejected(self):
        pdir = make_programs(self.tmp, {"programs": [{"id": "p6"}]})
        target = self.tmp / "outside.md"
        target.write_text("# secret", encoding="utf-8")
        link = pdir / "p6"
        link.mkdir()
        try:
            (link / "threat_model.md").symlink_to(target)
        except OSError:
            self.skipTest("symlinks are not supported in this environment")
        out = threat_model.load_for_program({"id": "p6"}, programs_dir=pdir,
                                            root=self.tmp)
        self.assertIn("outside programs/", out.get("rejected", ""))

    def test_summarize_short(self):
        meta = {"title": "TM X", "sections": ["A", "B"],
                "text": "# TM X\n\n## A\n\n## B\n"}
        s = threat_model.summarize(meta)
        self.assertIn("TM X", s)
        self.assertIn("A; B", s)
        self.assertIsNone(threat_model.summarize(None))
        self.assertIsNone(threat_model.summarize({"rejected": "x"}))


if __name__ == "__main__":
    unittest.main()
