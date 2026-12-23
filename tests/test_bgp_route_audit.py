"""bgp_route_audit — announcements against route origin authorisations."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bgp_route_audit as m  # noqa: E402

ROAS = [{"asn": "AS64500", "prefix": "203.0.113.0/24", "maxLength": 24}, {"asn": 64501, "prefix": "2001:db8::/32", "maxLength": 48},
        {"asn": "AS64500", "prefix": "198.51.100.0/22", "maxLength": 24}]


def _run(tmp_path, routes, own=None):
    r, a, w, o = (tmp_path / n for n in ("r.json", "a.json", "w.json", "o.json"))
    r.write_text(json.dumps([dict(zip(("prefix", "origin", "path"), x)) for x in routes]), encoding="utf-8")
    a.write_text(json.dumps({"roas": ROAS}), encoding="utf-8")
    argv = ["--routes", str(r), "--roas", str(a), "--out", str(o)]
    if own:
        w.write_text(json.dumps(own), encoding="utf-8")
        argv += ["--own", str(w)]
    o.unlink(missing_ok=True)
    code = m.main(argv)
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": [], "stats": {}}
    return code, {f["check"] for f in d["findings"]}, d


def test_valid_routes_are_clean(tmp_path):
    code, checks, d = _run(tmp_path, [("203.0.113.0/24", 64500), ("2001:db8:1::/48", "AS64501")])
    assert (code, checks) == (0, set()) and d["stats"]["valid"] == 2


def test_invalid_origin_and_length(tmp_path):
    _, checks, d = _run(tmp_path, [("203.0.113.0/24", 64666), ("203.0.113.0/25", 64500), ("192.0.2.0/24", 1)])
    assert checks == {"origin-not-authorised", "prefix-too-specific"} and d["stats"]["not_found"] == 1


def test_own_prefixes(tmp_path):
    own = {"203.0.113.0/24": [64500], "198.51.100.0/22": [64500]}
    _, checks, _ = _run(tmp_path, [("203.0.113.0/25", 64666), ("198.51.100.0/22", 64500)], own)
    assert {"more-specific-of-own-prefix", "own-prefix-missing"} <= checks
    _, checks, _ = _run(tmp_path, [("203.0.113.0/24", 64666), ("198.51.100.0/22", 64500)], own)
    assert "own-prefix-other-origin" in checks
    _, checks, _ = _run(tmp_path, [("203.0.113.0/24", 64500), ("198.51.100.0/22", 64500)], own)
    assert checks == {"authorisation-wider-than-used"}


def test_input_errors(tmp_path):
    assert _run(tmp_path, [])[0] == 2
    assert _run(tmp_path, [("nonsense", 1)])[0] == 2
