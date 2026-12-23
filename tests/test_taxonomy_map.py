"""The taxonomy map stays true: real modules, honest counts, synced docs."""
from __future__ import annotations

import json
import re
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import _render_taxonomy as render  # noqa: E402

DOC = json.loads((ROOT / "docs" / "taxonomy.json").read_text(encoding="utf-8"))
MODULES = {p.stem for d in ("skills", "tools") for p in (ROOT / d).glob("*.py")}
MODULES.add("core-rs")  # the native scan mode


class TaxonomyMapTest(unittest.TestCase):
    def test_every_named_module_exists(self):
        named = {m for i in DOC["items"] for m in i.get("modules", [])}
        named |= {d["module"] for d in DOC["external_dependencies"]}
        named |= set(DOC["internal_modules"])
        self.assertEqual(sorted(named - MODULES), [])

    def test_covered_entries_name_a_module(self):
        bad = [i["id"] for i in DOC["items"]
               if i["coverage"] == "covered" and not i.get("modules")]
        self.assertEqual(bad, [])

    def test_missing_entries_name_no_module(self):
        bad = [i["id"] for i in DOC["items"]
               if i["coverage"] == "missing" and i.get("modules")]
        self.assertEqual(bad, [])

    def test_externally_fed_modules_are_not_coverage(self):
        # intel_sync also pulls the public CVE feeds on its own.
        external = {d["module"] for d in DOC["external_dependencies"]}
        external.discard("intel_sync")
        bad = [i["id"] for i in DOC["items"]
               if external & set(i.get("modules", []))]
        self.assertEqual(bad, [])

    def test_ids_and_names_are_unique(self):
        ids = [i["id"] for i in DOC["items"]]
        gone = [r["id"] for r in DOC["retired"]]
        self.assertEqual(len(ids + gone), len(set(ids + gone)))
        names = Counter(re.sub(r"[^a-z0-9]+", " ", i["name"].lower()).strip()
                        for i in DOC["items"])
        self.assertEqual([n for n, c in names.items() if c > 1], [])

    def test_retired_entries_point_to_live_ones(self):
        live = {i["id"] for i in DOC["items"]}
        bad = [r["id"] for r in DOC["retired"]
               if set(r["covered_by"]) - live]
        self.assertEqual(bad, [])

    def test_counts_match_the_entries(self):
        per_skill: dict[str, Counter] = {}
        for item in DOC["items"]:
            per_skill.setdefault(item["skill"], Counter())[item["coverage"]] += 1
        self.assertEqual({s["key"] for s in DOC["skills"]}, set(per_skill))
        for skill in DOC["skills"]:
            for state in ("covered", "partial", "missing"):
                self.assertEqual(skill[state], per_skill[skill["key"]][state],
                                 f"{skill['key']}: {state}")
        count = DOC["counts"]
        self.assertEqual(count["total"], len(DOC["items"]))
        self.assertEqual(count["skills"], len(DOC["skills"]))
        self.assertEqual(count["retired"], len(DOC["retired"]))
        self.assertEqual(
            count["covered"] + count["partial"] + count["missing"],
            count["total"])

    def test_roadmap_does_not_plan_an_existing_module(self):
        keys = {s["key"] for s in DOC["skills"]}
        for step in DOC["roadmap"]:
            self.assertIn(step["skill"], keys)
            self.assertNotIn(step["build"], MODULES)

    def test_documents_are_rendered_from_the_data(self):
        self.assertEqual(
            render.TARGETS["taxonomy"].read_text(encoding="utf-8"),
            render.render_taxonomy(DOC))
        self.assertEqual(
            render.TARGETS["roadmap"].read_text(encoding="utf-8"),
            render.render_roadmap(DOC))


if __name__ == "__main__":
    unittest.main()
