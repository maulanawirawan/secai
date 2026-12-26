"""skills/wayback_history.py: one request to the archive, none to the target.
The archive is replaced; no network."""
from __future__ import annotations

import json
import sys
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in ("core", "skills", "tools"):
    sys.path.insert(0, str(ROOT / p))

import wayback_history as skill  # noqa: E402
from findings import validate_finding  # noqa: E402
from report_pdf import plain_status  # noqa: E402

HEAD = ["timestamp", "original", "mimetype", "statuscode"]
ROW = ["20200101000000", "http://lab.test/", "text/html", "200"]


class _Archive:
    """Stands in for urlopen: remembers the requests, answers with body."""

    def __init__(self, body):
        self.body, self.asked = body, []

    def __call__(self, req, timeout=None):
        self.asked.append(req.full_url)
        if isinstance(self.body, Exception):
            raise self.body
        return self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n):
        return self.body[:n]


def _run(monkeypatch, tmp_path, body):
    archive, out = _Archive(body), tmp_path / "out.json"
    monkeypatch.setattr(skill.urllib.request, "urlopen", archive)
    monkeypatch.setattr(sys, "argv", ["x", "--domain", "lab.test", "--out", str(out)])
    assert skill.main() == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert [validate_finding(r) for r in doc["findings"]] == [[]]
    assert len(archive.asked) == doc["requests"] == 1
    assert archive.asked[0].startswith("https://web.archive.org/cdx/search/xd?url=lab.test/")
    return doc["findings"][0]


def test_a_history_is_an_observation_not_a_finding(monkeypatch, tmp_path):
    row = _run(monkeypatch, tmp_path, json.dumps([HEAD, ROW, ROW]).encode())
    assert "2 snapshot(s)" in row["title"] and row["verdict"] == 0 and row["category"] == "SURFACE"
    assert "http://lab.test/" in row["response"]


@pytest.mark.parametrize("answer", [[], [HEAD]])
def test_an_empty_answer_means_no_history(monkeypatch, tmp_path, answer):
    row = _run(monkeypatch, tmp_path, json.dumps(answer).encode())
    assert row["title"] == "No Wayback history for lab.test" and row["status"] == "confirmed"


@pytest.mark.parametrize("body", [
    urllib.error.URLError("refused"),
    urllib.error.HTTPError("u", 503, "busy", {}, None),
    b"<html>Too many requests</html>",
    b"{}", b"null", b'"busy"',
    b"[" + b" " * skill.MAX_RESPONSE_BYTES + b"]"])
def test_without_a_usable_answer_nothing_is_known(monkeypatch, tmp_path, body):
    row = _run(monkeypatch, tmp_path, body)
    assert plain_status(row) == "unassessed" and "No Wayback history" not in row["title"]
