"""Test F40 — new fintech playbooks (idempotency replay + CSV injection).

ZERO external network: test opponent = tools/lab_target.py on 127.0.0.1
port ephemeral. Locked in:
  - replay-transfer (tier-2): the canary transfer is sent 2x with the
    same idempotency key -> processed 2x (CWE-837) -> L3; the safe control
    endpoint blocks the replay (409);
  - csv-injection (tier-2): the canary formula is exported raw (CWE-1236)
    -> L3; export-safe = OWASP guard (quote prefix);
  - the canary is ALWAYS cleaned up (transfer list empty again, note
    deleted) — the engine's tier-2 guarantee;
  - aggression ladder: tier-2 playbooks are refused in 'proof' mode (skip);
  - every row passes the validate_finding contract.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "core"))

import exploit_engine as ee  # noqa: E402
import exploit_playbooks as ep  # noqa: E402
import lab_target  # noqa: E402
from findings import validate_finding  # noqa: E402


class LabTestCase(unittest.TestCase):
    """ONE lab server instance for the whole test class."""

    @classmethod
    def setUpClass(cls):
        cls.server, cls.base_url = lab_target.start_lab()

    @classmethod
    def tearDownClass(cls):
        lab_target.stop_lab(cls.server)

    def _config(self, playbooks, mode="mutate", params=None) -> Path:
        target = {"id": "lab", "base_url": self.base_url,
                  "exploit_allowed": True, "mode": mode,
                  "credentials": {"username": "alice",
                                  "password": "alicepass"},
                  "params": params or {
                      "replay-transfer": {}, "csv-injection": {}}}
        p = Path(tempfile.mkdtemp()) / "exp.json"
        p.write_text(json.dumps({"targets": [target],
                                 "playbooks": playbooks}),
                     encoding="utf-8")
        return p

    def _run(self, playbooks, mode="mutate"):
        out = Path(tempfile.mkdtemp()) / "findings.json"
        ee.main_with_args(["--config", str(self._config(playbooks, mode)),
                           "--out", str(out)])
        return json.loads(out.read_text(encoding="utf-8"))


class TestFintechPlaybooks(LabTestCase):
    """Zero network — the two new playbooks end-to-end via the engine."""

    def test_replay_transfer_proven_l3(self):
        d = self._run(["replay-transfer"])
        rows = [f for f in d["findings"] if f.get("playbook") ==
                "replay-transfer" and "not proven" not in f.get("title", "")]
        self.assertTrue(rows, "the replay must be proven in the vulnerable lab")
        f = rows[0]
        self.assertEqual(f["verdict"], 3)
        self.assertEqual(f["cwe"], "CWE-837")
        self.assertGreaterEqual(f["extra"]["occurrences"]
                                if "extra" in f else f["occurrences"], 2)
        self.assertEqual(validate_finding(f), [])

    def test_csv_injection_proven_l3(self):
        d = self._run(["csv-injection"])
        rows = [f for f in d["findings"] if f.get("playbook") ==
                "csv-injection" and "not proven" not in f.get("title", "")]
        self.assertTrue(rows, "csv injection must be proven in the vulnerable lab")
        f = rows[0]
        self.assertEqual(f["verdict"], 3)
        self.assertEqual(f["cwe"], "CWE-1236")
        self.assertEqual(validate_finding(f), [])

    def test_canary_clean_after_both_playbooks(self):
        # full engine run, then verify the lab is clean via public endpoints
        self._run(["replay-transfer", "csv-injection"])
        import urllib.request
        # log in again to check the transfer list
        req = urllib.request.Request(
            self.base_url + "/login",
            data=b"username=alice&password=alicepass", method="POST")
        with urllib.request.urlopen(req) as r:
            sid = r.headers.get("Set-Cookie", "").split(";")[0]
        rq = urllib.request.Request(self.base_url + "/api/transfer/list")
        rq.add_header("Cookie", sid)
        with urllib.request.urlopen(rq) as r:
            total = json.loads(r.read().decode())["total"]
        self.assertEqual(total, 0, "the canary transfer must be cleaned up")
        rq2 = urllib.request.Request(self.base_url + "/api/statement/export")
        rq2.add_header("Cookie", sid)
        with urllib.request.urlopen(rq2) as r:
            body = r.read().decode()
        self.assertNotIn("=HYPERLINK", body,
                         "the canary note must be deleted after cleanup")

    def test_tier2_rejected_in_proof_mode(self):
        # aggression ladder: proof mode refuses tier-2 playbooks (skip, not run)
        d = self._run(["replay-transfer", "csv-injection"], mode="proof")
        self.assertEqual(d.get("findings", []), [])
        skipped = [t for t in d.get("data", {}).get("targets", [])
                   if t.get("skipped")]
        self.assertEqual(len(skipped), 2)


class TestRegistry(unittest.TestCase):
    """Zero network — registry count + never-list."""

    def test_registry_41_and_never_list_clean(self):
        self.assertEqual(len(ep.PLAYBOOKS), 42)
        self.assertIn("replay-transfer", ep.PLAYBOOKS)
        self.assertIn("csv-injection", ep.PLAYBOOKS)
        self.assertIsNone(ep.check_never_list(
            ep.PLAYBOOKS["replay-transfer"]))
        self.assertIsNone(ep.check_never_list(
            ep.PLAYBOOKS["csv-injection"]))


if __name__ == "__main__":
    unittest.main()
