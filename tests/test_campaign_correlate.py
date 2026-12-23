"""Zero network — test campaign_correlate (weighted campaign correlation score).
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import campaign_correlate as cc  # noqa: E402


def ev(eid, t, **kw):
    d = {"id": eid, "time": t, "ips": [], "domains": [], "hashes": [],
         "ttps": [], "sector": "", "geography": ""}
    d.update(kw)
    return d


def evs(*raw):
    """Build a loaded-shaped event (t0/etc.) via load_events, from JSON."""
    import tempfile
    f = Path(tempfile.mkdtemp()) / "ev.json"
    f.write_text(json.dumps(list(raw)), encoding="utf-8")
    events, leads = cc.load_events(f)
    assert not leads, leads
    return events


def corr(*raw):
    return cc.correlate(evs(*raw), cc._load_cdn(None))


class TestScoring(unittest.TestCase):
    """Zero network — scoring engine & thresholds."""

    def test_high_all_pivots(self):
        events_raw = [
            ev("A", "2026-09-01T09:00:00Z", ips=["185.220.1.5"],
               hashes=["deadbeef"], ttps=["T1566.001", "T1059"],
               sector="financial"),
            ev("B", "2026-09-02T08:00:00Z", ips=["185.220.1.5"],
               hashes=["deadbeef"], ttps=["T1566.001", "T1059"],
               sector="financial"),
        ]
        pairs = cc.correlate(evs(*events_raw), cc._load_cdn(None))
        self.assertEqual(len(pairs), 1)
        p = pairs[0]
        # infra 40 (IPs unique to both sides, not private/CDN) + cap 35 +
        # temporal 15 + victim 10 = 100
        self.assertEqual(p["score"], 100.0)
        self.assertEqual(p["verdict"], "HIGH")

    def test_medium_infra_temporal(self):
        events_raw = [
            ev("A", "2026-09-01T09:00:00Z", ips=["198.51.100.7"]),
            ev("B", "2026-09-02T09:00:00Z", ips=["198.51.100.7"]),
        ]
        p = corr(*events_raw)[0]
        self.assertEqual(p["score"], 55.0)  # infra 40 + temporal 15
        self.assertEqual(p["verdict"], "MEDIUM")

    def test_low_only_temporal(self):
        events_raw = [
            ev("A", "2026-09-01T09:00:00Z"),
            ev("B", "2026-09-02T09:00:00Z"),
        ]
        p = corr(*events_raw)[0]
        self.assertLess(p["score"], cc.MEDIUM)
        self.assertEqual(p["verdict"], "LOW")

    def test_same_ttp_without_recycling_guard(self):
        # capability overlap -> not purely temporal, the guard stays off
        events_raw = [
            ev("A", "2026-09-01T09:00:00Z", ttps=["T1105"]),
            ev("B", "2026-09-02T09:00:00Z", ttps=["T1105"]),
        ]
        p = corr(*events_raw)[0]
        self.assertFalse(any("recycled" in r for r in p["reasons"]))
        self.assertEqual(p["pivots"]["capability"], cc.W_CAP)

    def test_pure_temporal_recycling_guard(self):
        events_raw = [
            ev("A", "2026-09-01T09:00:00Z"),
            ev("B", "2026-09-02T09:00:00Z"),
        ]
        p = corr(*events_raw)[0]
        self.assertEqual(p["pivots"]["temporal"], cc.W_TEMP * cc.GUARD_TEMPORAL_ONLY)
        self.assertTrue(any("recycled" in r for r in p["reasons"]))

    def test_temporal_window_overlap(self):
        events_raw = [
            ev("A", "2026-09-01T09:00:00Z", window_hours=48, ips=["198.51.100.9"]),
            ev("B", "2026-09-02T18:00:00Z", ips=["198.51.100.9"]),
        ]
        p = corr(*events_raw)[0]
        # 33 h gap - 48 h window -> effectively 0 -> full temporal score
        self.assertEqual(p["pivots"]["temporal"], cc.W_TEMP)


class TestGuards(unittest.TestCase):
    """Zero network — false-positive guards."""

    def test_private_ip_pruned(self):
        events_raw = [
            ev("A", "2026-09-01T09:00:00Z", ips=["10.0.5.8"]),
            ev("B", "2026-09-02T09:00:00Z", ips=["10.0.5.8"]),
        ]
        p = corr(*events_raw)[0]
        self.assertAlmostEqual(p["pivots"]["infra"], cc.W_INFRA * cc.GUARD_SHARED)
        self.assertTrue(any("private" in r for r in p["reasons"]))

    def test_ip_cdn_pruned(self):
        # 104.16.132.229 = a real Cloudflare address, in the default range
        events_raw = [
            ev("A", "2026-09-01T09:00:00Z", ips=["104.16.132.229"]),
            ev("B", "2026-09-02T09:00:00Z", ips=["104.16.132.229"]),
        ]
        p = corr(*events_raw)[0]
        self.assertAlmostEqual(p["pivots"]["infra"], cc.W_INFRA * cc.GUARD_SHARED)
        self.assertTrue(any("CDN" in r for r in p["reasons"]))

    def test_cdn_file_custom(self):
        nets = cc._load_cdn(None)
        self.assertTrue(nets)
        # CIDR custom via tmp file
        import tempfile
        f = Path(tempfile.mkdtemp()) / "cdn.txt"
        f.write_text("# comment\n198.51.100.0/24\n", encoding="utf-8")
        nets2 = cc._load_cdn(f)
        self.assertTrue(any(str(n) == "198.51.100.0/24" for n in nets2))

    def test_cdn_file_cidr_broken(self):
        import tempfile
        f = Path(tempfile.mkdtemp()) / "cdn.txt"
        f.write_text("not-a-cidr\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            cc._load_cdn(f)

    def test_invalid_ip(self):
        self.assertEqual(cc._ip_flags("not-an-ip", cc._load_cdn(None)), (False, False))


class TestFailClosed(unittest.TestCase):
    """Zero network — invalid events are never counted as clean."""

    def test_event_without_id(self):
        events, leads = cc.load_events(Path(self._write([{"ips": ["1.2.3.4"]}])) )
        self.assertEqual(len(events), 0)
        self.assertEqual(len(leads), 1)
        self.assertEqual(leads[0]["check"], "event-unparsed")
        self.assertEqual(leads[0]["severity"], "high")

    def test_broken_time(self):
        events, leads = cc.load_events(
            Path(self._write([{"id": "E1", "time": "not-a-time"}])))
        self.assertEqual(len(events), 0)
        self.assertEqual(leads[0]["message"].startswith("event E1"), True)

    def test_root_not_a_list(self):
        import tempfile
        f = Path(tempfile.mkdtemp()) / "x.json"
        f.write_text('{"not": "list"}', encoding="utf-8")
        with self.assertRaises(ValueError):
            cc.load_events(f)

    def test_list_field_safe(self):
        # non-string/non-list fields do not blow up: strictly filtered
        events, _ = cc.load_events(Path(self._write(
            [{"id": "E1", "time": "2026-09-01T09:00:00Z",
              "ips": ["1.2.3.4", 42, "", None], "ttps": "T1566"}])))
        self.assertEqual(events[0]["ips"], ["1.2.3.4"])
        self.assertEqual(events[0]["ttps"], [])  # non-list -> empty (fail-safe)

    def _write(self, data) -> str:
        import tempfile
        f = Path(tempfile.mkdtemp()) / "ev.json"
        f.write_text(json.dumps(data), encoding="utf-8")
        return str(f)


class TestCLI(unittest.TestCase):
    """Zero network — exit codes + output."""

    def _run(self, argv):
        return cc.main(argv)

    def _tmp(self, data) -> Path:
        import tempfile
        f = Path(tempfile.mkdtemp()) / "ev.json"
        f.write_text(json.dumps(data), encoding="utf-8")
        return f

    def test_clean_exit(self):
        f = self._tmp([ev("A", "2026-09-01T09:00:00Z", ips=["198.51.100.1"]),
                       ev("B", "2026-09-10T09:00:00Z", ips=["203.0.113.5"])])
        self.assertEqual(self._run(["--source", str(f)]), 0)

    def test_exit_lead_unparsed(self):
        f = self._tmp([{"id": "E1", "time": "broken"}])
        self.assertEqual(self._run(["--source", str(f)]), 1)

    def test_exit_input_error(self):
        self.assertEqual(self._run(["--source", "T:/missing/none.json"]), 2)
        f = self._tmp({"x": 1})
        self.assertEqual(self._run(["--source", str(f)]), 2)

    def test_min_score_filter_and_json_out(self):
        import tempfile
        events = [ev("A", "2026-09-01T09:00:00Z", ips=["198.51.100.1"]),
                  ev("B", "2026-09-01T09:30:00Z", ips=["198.51.100.1"]),
                  ev("C", "2026-09-09T09:00:00Z", ips=["203.0.113.9"])]
        f = self._tmp(events)
        jf = Path(tempfile.mkdtemp()) / "out.json"
        self.assertEqual(self._run(["--source", str(f), "--json", str(jf),
                                    "--min-score", "45"]), 0)
        data = json.loads(jf.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], "secai.campaign-correlate/1")
        self.assertEqual(data["summary"]["pairs"], 1)  # only A-B MEDIUM
        self.assertEqual(data["pairs"][0]["verdict"], "MEDIUM")


if __name__ == "__main__":
    unittest.main()
