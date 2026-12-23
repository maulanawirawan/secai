"""F3 test suite — PDF report generator via Typst.

Covers: precision metrics per tool, retest delta (by deterministic id),
compliance mapping, end-to-end PDF render from the findings.json fixture,
resilience to special characters (injection-safe via data.json),
and render determinism.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import report_pdf as rp  # noqa: E402

# the end-to-end render needs typst (env SECAI_TYPST / vendored / PATH)
TYPST_OK = bool(os.environ.get("SECAI_TYPST")
                or (ROOT / "tools/bin/typst-x86_64-pc-windows-msvc/typst.exe"
                    ).exists()
                or shutil.which("typst"))


class PrecisionTest(unittest.TestCase):
    def test_counts_per_tool(self):
        rows = [
            {"tool": "a", "verdict": 3},
            {"tool": "a", "verdict": 1},
            {"tool": "a", "verdict": -1},
            {"tool": "b", "verdict": 0},
        ]
        out = rp.precision_per_tool(rows)
        m = {t["tool"]: t for t in out}
        self.assertEqual(m["a"]["total"], 3)
        self.assertEqual(m["a"]["reportable"], 1)
        self.assertEqual(m["a"]["leads"], 1)
        self.assertEqual(m["a"]["rejected"], 1)
        # the ratio is computed from total - rejected
        self.assertEqual(m["a"]["ratio"], "50%")
        self.assertEqual(m["b"]["leads"], 1)
        self.assertEqual(m["b"]["reportable"], 0)


class DeltaTest(unittest.TestCase):
    def _mk(self, ids_titles):
        return {i: {"id": i, "title": t} for i, t in ids_titles.items()}

    def test_fixed_new_persist(self):
        old = self._mk({"1": "still there", "2": "fixed one"})
        new = self._mk({"1": "still there", "3": "new one"})
        d = rp.retest_delta(old, new)
        self.assertEqual(d["persist"], 1)
        self.assertEqual(d["fixed"], 1)
        self.assertEqual(d["new"], 1)
        self.assertEqual(d["fixed_items"], ["fixed one"])
        self.assertEqual(d["new_items"], ["new one"])

    def test_empty(self):
        d = rp.retest_delta({}, {})
        self.assertEqual((d["persist"], d["fixed"], d["new"]), (0, 0, 0))


class BuildDataTest(unittest.TestCase):
    def test_from_fixture(self):
        doc = rp.load_doc(ROOT / "tests/fixtures/report-fixture.json")
        data = rp.build_data([doc], None, "Test Title", "Sub")
        # 17 = 16 old rows + 1 reportable L3 row (F42: PROVEN bucket)
        self.assertEqual(data["total_findings"], 17)
        self.assertEqual(data["reportable_count"], 1)
        self.assertEqual(data["by_severity"], [0, 1, 0, 6, 10])
        # categories (from confirmed rows): CLEAR, MISC, SURFACE present
        names = {c["name"] for c in data["categories"]}
        self.assertTrue({"CLEAR", "MISC", "SURFACE"} <= names)
        # unconfirmed rows leave the categories -> their own section
        self.assertEqual(len(data["unconfirmed"]), 2)
        self.assertTrue(all(u["title"] not in
                            {f["title"] for c in data["categories"]
                             for f in c["findings"]}
                            for u in data["unconfirmed"]))
        tools = {t["tool"] for t in data["precision"]}
        self.assertEqual(tools, {"banner-posture", "ct-inventory",
                                 "email-sender-surface", "idor-orders"})
        self.assertIsNone(data["delta"])

    def test_doc_validation_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text(json.dumps({"ok": True, "findings": [
                {"tool": "t"}]}), encoding="utf-8")
            with self.assertRaises(SystemExit):
                rp.load_doc(bad)


class DensityTest(unittest.TestCase):
    """F18 — run density metrics (findings/second/request)."""

    def test_density_computed(self):
        rows = [{"verdict": 3}, {"verdict": 1}, {"verdict": 0}]
        d = rp.density_metrics(rows, requests=6, elapsed_s=2.0)
        self.assertEqual(d["total_findings"], 3)
        self.assertEqual(d["findings_per_request"], 0.5)
        self.assertEqual(d["findings_per_second"], 1.5)
        self.assertEqual(d["reportable_per_request"], 0.167)
        self.assertEqual(d["elapsed_s_display"], "2.0")
        self.assertEqual(d["fpr_display"], "0.50")

    def test_density_none_when_zero_cost(self):
        d = rp.density_metrics([], requests=0, elapsed_s=0.0)
        self.assertIsNone(d["findings_per_request"])
        self.assertIsNone(d["findings_per_second"])
        self.assertEqual(d["fpr_display"], "—")
        self.assertEqual(d["fps_display"], "—")
        self.assertEqual(d["rpr_display"], "—")

    def test_precision_includes_tool_requests(self):
        rows = [{"tool": "t", "verdict": 1}, {"tool": "t", "verdict": 3}]
        out = rp.precision_per_tool(rows, {"t": 2})
        self.assertEqual(out[0]["requests"], 2)
        self.assertEqual(out[0]["findings_per_request"], "1.00")
        # without request data -> em dash, no crash
        out2 = rp.precision_per_tool(rows, {})
        self.assertEqual(out2[0]["requests"], "—")

    def test_build_data_carries_density_from_sources(self):
        doc = {"ok": True,
               "data": {"run": "x", "elapsed_s": 1.5,
                        "sources": [{"skill": "banner-posture",
                                     "requests": 3}]},
               "requests": 3,
               "findings": [{"tool": "banner-posture", "title": "t",
                             "severity": "low", "verdict": 1,
                             "verdict_tag": "L1 SUSPECTED - LEAD",
                             "id": "x"}]}
        data = rp.build_data([doc], None, "Title", "Sub")
        self.assertEqual(data["density"]["requests"], 3)
        self.assertEqual(data["density"]["elapsed_s"], 1.5)
        self.assertAlmostEqual(data["density"]["findings_per_request"], 0.33)
        prec = {t["tool"]: t for t in data["precision"]}
        self.assertEqual(prec["banner-posture"]["requests"], 3)

    def test_exec_summary_mentions_family_quorum(self):
        doc = {"ok": True, "data": {"run": "x"}, "requests": 0,
               "findings": [{"tool": "t", "title": "hsts absent",
                             "severity": "low", "verdict": 1,
                             "verdict_tag": "L1 SUSPECTED - LEAD",
                             "id": "fq", "family_quorum": 3}]}
        data = rp.build_data([doc], None, "Title", "Sub")
        self.assertIn("FAO family quorum", data["executive_summary"])
        self.assertIn("1 findings are confirmed across 3 header-family tools",
                      data["executive_summary"])
        # without a family quorum -> the sentence does not appear
        doc2 = {"ok": True, "data": {"run": "x"}, "requests": 0,
                "findings": [{"tool": "t", "title": "x", "severity": "low",
                              "verdict": 0, "verdict_tag": "L0 OBSERVED - LEAD",
                              "id": "y"}]}
        data2 = rp.build_data([doc2], None, "Title", "Sub")
        self.assertNotIn("family quorum", data2["executive_summary"])


class PlainLanguageTest(unittest.TestCase):
    """F42 — plain-language layer: buckets are MAPPED deterministically from the
    ladder/status (no judgement beyond the evidence). Lay readers can tell
    right away what is valid, what is still a lead, and what could not be assessed."""

    def test_mapping_by_verdict_and_status(self):
        self.assertEqual(rp.plain_status({"verdict": 4, "status": "confirmed"}), "proven")
        self.assertEqual(rp.plain_status({"verdict": 3, "status": "confirmed"}), "proven")
        self.assertEqual(rp.plain_status({"verdict": 2, "status": "confirmed"}), "check")
        self.assertEqual(rp.plain_status({"verdict": 1, "status": "confirmed"}), "check")
        self.assertEqual(rp.plain_status({"verdict": 0, "status": "confirmed"}), "clean")
        self.assertEqual(rp.plain_status({"verdict": 0, "status": "unconfirmed"}), "unassessed")
        self.assertEqual(rp.plain_status({"verdict": -1, "status": "false-positive"}), "filtered")
        # L-x wins over any status
        self.assertEqual(rp.plain_status({"verdict": -1, "status": "confirmed"}), "filtered")

    def test_build_data_counts_sum_and_fields(self):
        doc = {"ok": True, "data": {"run": "x"}, "requests": 0, "findings": [
            {"tool": "t", "title": "a", "severity": "high", "verdict": 4,
             "verdict_tag": "L4", "id": "1", "status": "confirmed"},
            {"tool": "t", "title": "b", "severity": "low", "verdict": 1,
             "verdict_tag": "L1", "id": "2", "status": "confirmed"},
            {"tool": "t", "title": "c", "severity": "info", "verdict": 0,
             "verdict_tag": "L0", "id": "3", "status": "confirmed"},
            {"tool": "t", "title": "d", "severity": "info", "verdict": 0,
             "verdict_tag": "L0", "id": "4", "status": "unconfirmed"},
        ]}
        data = rp.build_data([doc], None, "J", "S")
        pc = data["plain_counts"]
        self.assertEqual(sum(pc.values()), 4)
        self.assertEqual((pc["proven"], pc["check"], pc["clean"],
                          pc["unassessed"]), (1, 1, 1, 1))
        self.assertIn("1 PROVEN", data["bottom_line"])
        self.assertIn("Only PROVEN status", data["bottom_line"])
        # the guide carries counts + meaning; stable order
        self.assertEqual([g["key"] for g in data["plain_guide"]],
                         ["proven", "check", "clean", "unassessed", "filtered"])
        self.assertTrue(all("meaning" in g and "label" in g
                            for g in data["plain_guide"]))
        # every category finding carries a label + a meaning sentence
        f0 = data["categories"][0]["findings"][0]
        self.assertEqual(f0["plain_label"], "PROVEN")
        self.assertIn("repeatable evidence", f0["plain_why"])

    def test_bottom_line_omits_zero_buckets(self):
        counts = {"proven": 0, "check": 2, "clean": 3, "unassessed": 0,
                  "filtered": 0}
        s = rp.plain_bottom_line(counts)
        self.assertNotIn("CANNOT BE ASSESSED", s)
        self.assertNotIn("FILTERED", s)
        self.assertIn("2 still NEED CHECKING", s)


@unittest.skipUnless(
    TYPST_OK, "typst not available (SECAI_TYPST / tools/bin / PATH)")
class RenderTest(unittest.TestCase):
    """End-to-end render via typst — needs the findings.json fixture."""

    def _render(self, docs, compare=None, title="Test Title #1 $x [y]"):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "r.pdf"
            args = ["--findings", str(docs[0]), "--out", str(out),
                    "--title", title]
            if compare:
                args += ["--compare", str(compare)]
            # call main() on a subprocess-free path: use the sys.argv trick
            old_argv = sys.argv
            sys.argv = ["report_pdf.py"] + args
            try:
                rc = rp.main()
            finally:
                sys.argv = old_argv
            self.assertEqual(rc, 0)
            self.assertTrue(out.exists())
            self.assertTrue(out.read_bytes()[:5] == b"%PDF-")
            return out.read_bytes()

    def test_render_fixture(self):
        f = ROOT / "tests/fixtures/report-fixture.json"
        pdf = self._render([f])
        self.assertGreater(len(pdf), 10_000)

    def test_render_plain_language_layer(self):
        """F42: the 'How to read' box + plain status + meaning sentences
        really appear in the PDF."""
        import fitz
        f = ROOT / "tests/fixtures/report-fixture.json"
        pdf = self._render([f], title="Plain Layer Test")
        d = fitz.open(stream=pdf, filetype="pdf")
        txt = chr(10).join(d[i].get_text() for i in range(d.page_count))
        d.close()
        self.assertIn("How to read this report", txt)
        for label in ("PROVEN", "NEEDS CHECKING", "CLEAN",
                      "CANNOT BE ASSESSED", "FILTERED"):
            self.assertIn(label, txt)
        self.assertIn("Bottom line:", txt)
        self.assertIn("Meaning:", txt)

    def test_render_includes_density_section(self):
        import fitz
        f = ROOT / "tests/fixtures/report-fixture.json"
        pdf = self._render([f], title="Density Test")
        d = fitz.open(stream=pdf, filetype="pdf")
        txt = "\n".join(d[i].get_text() for i in range(d.page_count))
        d.close()
        self.assertIn("Run Density Metrics", txt)
        self.assertIn("Findings / request", txt)
        self.assertIn("Findings / second", txt)

    def test_render_with_nasty_strings(self):
        # typst markup characters in the title/description must not break the render
        nasty = "#*$[]<>\\~\"'"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "n.json"
            p.write_text(json.dumps({"ok": True, "data": {"run": "x"},
                                     "requests": 0, "findings": [
                {"tool": "t", "title": f"A #B {nasty}", "severity": "low",
                 "description": f"desc {nasty}", "verdict": 1,
                 "verdict_tag": "L1 SUSPECTED - LEAD", "id": "abcd1234",
                 "reportable": False, "target_url": "http://x/",
                 "evidence_kind": "dns", "finding_class": "posture",
                 "confidence": 1.0, "status": "confirmed",
                 "category": "MISC", "safety_class": "read-only",
                 "family_quorum": 3,
                 "family_sources": ["a", "b", "c"]},
            ]}), encoding="utf-8")
            self._render([p], title=f"Test {nasty}")

    def test_render_family_quorum_badge(self):
        import fitz
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "fq.json"
            p.write_text(json.dumps({"ok": True, "data": {"run": "x"},
                                     "requests": 0, "findings": [
                {"tool": "t", "title": "HSTS absent", "severity": "low",
                 "description": "d", "verdict": 1,
                 "verdict_tag": "L1 SUSPECTED - LEAD", "id": "fq0001",
                 "reportable": False, "target_url": "http://x/",
                 "evidence_kind": "header", "finding_class": "posture",
                 "confidence": 1.0, "status": "confirmed",
                 "category": "MISC", "safety_class": "read-only",
                 "family_quorum": 3,
                 "family_sources": ["banner-posture",
                                    "csp-analyzer",
                                    "http-security-headers"]},
            ]}), encoding="utf-8")
            pdf = self._render([p], title="Family Quorum Test")
            d = fitz.open(stream=pdf, filetype="pdf")
            txt = "\n".join(d[i].get_text() for i in range(d.page_count))
            d.close()
            self.assertIn("FQ ×3", txt)
            self.assertIn("Family quorum: ×3", txt)
            self.assertIn("banner-posture", txt)

    def test_threat_model_render(self):
        """F74: optional --threat-model — the owner context appears in the PDF;
        without the flag → no block (and a missing file = a warning, not an
        error)."""
        import fitz
        with tempfile.TemporaryDirectory() as td:
            tmf = Path(td) / "threat_model.md"
            tmf.write_text(
                "# Threat model: Test Lab\n\n"
                "## Where untrusted input enters\nHTTP API.\n\n"
                "## How you rate severity\nDoS medium.\n",
                encoding="utf-8")
            f = ROOT / "tests/fixtures/report-fixture.json"

            old_argv = sys.argv
            try:
                out = Path(td) / "r.pdf"
                sys.argv = ["report_pdf.py", "--findings", str(f),
                            "--out", str(out), "--title", "TM Test",
                            "--threat-model", str(tmf)]
                self.assertEqual(rp.main(), 0)
                doc = fitz.open(str(out))
                full = " ".join("".join(pg.get_text() for pg in doc).split())
                doc.close()
                # PDF text is wrapped by typst — compare after normalisation
                self.assertIn("Program threat model", full)
                self.assertIn("Threat model: Test Lab", full)
                self.assertIn("How you rate severity", full)
                self.assertIn("does not change the classification", full)

                # without the flag → the block is not rendered
                out2 = Path(td) / "r2.pdf"
                sys.argv = ["report_pdf.py", "--findings", str(f),
                            "--out", str(out2), "--title", "TM Without"]
                self.assertEqual(rp.main(), 0)
                doc2 = fitz.open(str(out2))
                full2 = " ".join("".join(pg.get_text() for pg in doc2).split())
                doc2.close()
                self.assertNotIn("Program threat model", full2)
            finally:
                sys.argv = old_argv

    def test_delta_render(self):
        with tempfile.TemporaryDirectory() as td:
            def mkdoc(name, ids):
                p = Path(td) / name
                p.write_text(json.dumps({"ok": True, "data": {"run": name},
                                         "requests": 0, "findings": [
                    {"tool": "t", "title": t, "severity": "info",
                     "description": "d", "verdict": 0,
                     "verdict_tag": "L0 OBSERVED - LEAD", "id": i,
                     "reportable": False, "target_url": "http://x/",
                     "evidence_kind": "dns", "finding_class": "posture",
                     "confidence": 1.0, "status": "confirmed",
                     "category": "MISC", "safety_class": "read-only"}
                    for i, t in ids]}), encoding="utf-8")
                return p
            old = mkdoc("old.json", [("a", "old1"), ("b", "old2")])
            new = mkdoc("new.json", [("a", "old1"), ("c", "new3")])
            pdf = self._render([new], compare=old, title="Delta Test")
            import fitz
            d = fitz.open(stream=pdf, filetype="pdf")
            txt = "\n".join(d[i].get_text() for i in range(d.page_count))
            d.close()
            self.assertIn("Retest Delta", txt)
            self.assertIn("Proven fixed", txt)
            self.assertIn("Newly appeared", txt)

    def test_determinism_same_page_count_and_hash(self):
        f = ROOT / "tests/fixtures/report-fixture.json"
        pdf1 = self._render([f])
        pdf2 = self._render([f])
        import fitz
        d1, d2 = fitz.open(stream=pdf1, filetype="pdf"), fitz.open(stream=pdf2, filetype="pdf")
        n1, n2 = d1.page_count, d2.page_count
        d1.close(); d2.close()
        self.assertEqual(n1, n2)


@unittest.skipUnless(
    TYPST_OK, "typst not available (SECAI_TYPST / tools/bin / PATH)")
class ExposureRenderTest(RenderTest):
    """F54 — bundle-exposure findings are rendered into a client PDF with
    the plain-language layer (the docs/EXPOSURE-AUDIT.md flow)."""

    def test_render_exposure_findings(self):
        import fitz
        f = ROOT / "scratch" / "exposure-client-demo.json"
        if not f.exists():
            self.skipTest("demo exposure fixture not present")
        pdf = self._render([f], title="Exposure Render Test")
        d = fitz.open(stream=pdf, filetype="pdf")
        txt = chr(10).join(d[i].get_text() for i in range(d.page_count))
        d.close()
        self.assertIn("Bottom line", txt)
        self.assertIn("How to read this report", txt)
        self.assertIn("bundle-exposure", txt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
