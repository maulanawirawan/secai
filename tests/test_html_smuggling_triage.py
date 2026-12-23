"""Test html_smuggling_triage — ZERO network, mocked documents.

Contracts locked in:
  - a full smuggling pattern (msSaveOrOpenBlob/createObjectURL/event-arm/
    js-anchor-download/hidden-iframe/embedded-base64) scores high;
  - zero-FP: a normal page (ordinary download link, external script) -> 0
    signals, clean;
  - fail-closed: text without HTML markup -> exit 2 via main;
  - CLI: --file is required, --out writes a file, exit 0 on success.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import html_smuggling_triage as hs  # noqa: E402

SMUGGLE = """<html><body>
<script>
var b64 = "TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
           "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAjAAAA";
document.addEventListener("mousemove", function(e){
  var blob = new Blob([atob(b64)], {type:"application/octet-stream"});
  var url = URL.createObjectURL(blob);
  var a = document.createElement("a");
  a.href = url; a.download = "invoice.pdf.scr"; a.click();
});
</script>
<iframe style="display:none" srcdoc="<b>loading</b>"></iframe>
</body></html>
"""

# legacy variant: direct msSaveOrOpenBlob, payload split per literal
LEGACY = """<html><body><script>
var payload = "TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAA" +
              "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
              "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
              "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
var blob = new Blob([decodeURIComponent(escape(atob(payload)))],
                    {type:"application/octet-stream"});
navigator.msSaveOrOpenBlob(blob, "quarterly-report.xls");
</script></body></html>
"""

# anchor literal data: href
ANCHOR = """<html><body>
<a href="data:application/octet-stream;base64,TVqQAAMAAAAEAAAA" download="setup.exe">Installer</a>
</body></html>
"""

BENIGN = """<html><head><title>Report</title>
<script src="app.js"></script></head>
<body><h1>Sales Report</h1><p>Table below.</p>
<a href="/files/report.pdf" download>Download the PDF report</a>
<a href="https://example.com/home">Home</a>
<script>console.log("page ready");</script>
</body></html>
"""


class HtmlSmugglingTriageTest(unittest.TestCase):
    def _run(self, tmp: Path, text: str) -> dict:
        src = tmp / "in.html"
        src.write_text(text, encoding="utf-8")
        out = tmp / "o.json"
        rc = hs.main(["--file", str(src), "--out", str(out)])
        self.assertEqual(rc, 0)
        return json.loads(out.read_text(encoding="utf-8"))

    def test_full_smuggle_high(self):
        with tempfile.TemporaryDirectory() as td:
            d = self._run(Path(td), SMUGGLE)
            self.assertEqual(d["severity"], "high")
            self.assertGreaterEqual(d["score"], 3)
            for sig in ("create-object-url", "event-armed",
                        "js-anchor-download", "hidden-iframe-data"):
                self.assertIn(sig, d["signals"])
            self.assertEqual(d["finding_count"], 1)
            self.assertTrue(d["read_only"])

    def test_legacy_ms_save_detected(self):
        with tempfile.TemporaryDirectory() as td:
            d = self._run(Path(td), LEGACY)
            self.assertIn("ms-save-blob", d["signals"])
            self.assertIn("embedded-base64", d["signals"])
            self.assertGreaterEqual(d["score"], 2)

    def test_anchor_data_href_detected(self):
        with tempfile.TemporaryDirectory() as td:
            d = self._run(Path(td), ANCHOR)
            self.assertIn("anchor-download-data", d["signals"])
            self.assertEqual(d["score"], 1)
            self.assertEqual(d["severity"], "low")

    def test_zero_fp_benign_page(self):
        with tempfile.TemporaryDirectory() as td:
            d = self._run(Path(td), BENIGN)
            self.assertEqual(d["score"], 0)
            self.assertEqual(d["severity"], "info")
            self.assertEqual(d["signals"], [])
            self.assertEqual(d["finding_count"], 0)

    def test_fail_closed_non_html(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "plain.txt"
            src.write_text("this is plain text without markup\n", encoding="utf-8")
            rc = hs.main(["--file", str(src)])
            self.assertEqual(rc, 2)

    def test_fail_closed_missing_file(self):
        rc = hs.main(["--file", str(Path("missing/none/x.html"))])
        self.assertEqual(rc, 2)

    def test_stdout_json_valid(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "in.html"
            src.write_text(SMUGGLE, encoding="utf-8")
            import io
            buf = io.StringIO()
            old = sys.stdout
            sys.stdout = buf
            try:
                rc = hs.main(["--file", str(src)])
            finally:
                sys.stdout = old
            self.assertEqual(rc, 0)
            d = json.loads(buf.getvalue())
            self.assertEqual(d["schema"], hs.SCHEMA)


if __name__ == "__main__":
    unittest.main(verbosity=1)
