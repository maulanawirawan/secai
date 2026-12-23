"""idp_signin_triage — Entra and Okta shaped sign-in logs."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import idp_signin_triage as m  # noqa: E402

T0 = datetime(2026, 12, 1, 8, 0, tzinfo=timezone.utc)
CITY = {"JKT": ("ID", -6.2, 106.8), "SGP": ("SG", 1.35, 103.8), "AMS": ("NL", 52.4, 4.9)}


def entra(minute, user="a@own.test", ip="198.51.100.1", city="JKT", code=0, **kw):
    c, lat, lon = CITY[city]
    return {"createdDateTime": (T0 + timedelta(minutes=minute)).isoformat().replace("+00:00", "Z"), "userPrincipalName": user,
            "ipAddress": ip, "location": {"countryOrRegion": c, "geoCoordinates": {"latitude": lat, "longitude": lon}},
            "status": {"errorCode": code}, "clientAppUsed": "Browser", "appDisplayName": "Portal", "userAgent": "UA1", **kw}


def okta(minute, etype="user.session.start", result="SUCCESS", ip="198.51.100.1", city="JKT", sid="s1", user="a@own.test"):
    c, lat, lon = CITY[city]
    return {"published": (T0 + timedelta(minutes=minute)).isoformat(), "eventType": etype, "actor": {"alternateId": user},
            "client": {"ipAddress": ip, "geographicalContext": {"country": c, "geolocation": {"lat": lat, "lon": lon}},
                       "userAgent": {"rawUserAgent": "UA1"}},
            "outcome": {"result": result}, "authenticationContext": {"externalSessionId": sid}}


def _run(tmp_path, rows, *extra):
    p, o = tmp_path / "s.json", tmp_path / "o.json"
    p.write_text(json.dumps({"value": rows}), encoding="utf-8")
    code = m.main(["--log", str(p), "--out", str(o), *extra])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": [], "notes": []}
    return code, {f["check"] for f in d["findings"]}, d


def test_a_normal_week_is_silent(tmp_path):
    rows = [entra(1440 * d + h * 60) for d in range(7) for h in (0, 4, 8)]
    rows += [entra(1440 * d + 5, user="b@own.test", ip="198.51.100.2", code=50126 if d == 3 else 0) for d in range(7)]
    rows += [entra(1440 * 7 + 600, city="SGP", ip="203.0.113.5")]  # a real flight the next day
    assert _run(tmp_path, rows)[:2] == (0, set())


def test_impossible_travel_and_trusted_egress(tmp_path):
    rows = [entra(0), entra(45, city="AMS", ip="203.0.113.9")]
    code, checks, _ = _run(tmp_path, rows)
    assert code == 1 and checks == {"impossible-travel"}
    assert _run(tmp_path, rows, "--trusted-ip", "203.0.113.0/24")[1] == set()
    assert _run(tmp_path, [entra(0), entra(45, city="AMS", ip="203.0.113.9", code=50126)])[1] == set()


def test_mfa_fatigue_with_and_without_success(tmp_path):
    rows = [entra(i, code=500121) for i in range(6)]
    code, checks, d = _run(tmp_path, rows)
    assert checks == {"mfa-fatigue"} and d["findings"][0]["severity"] == "medium"
    _, checks, d = _run(tmp_path, rows + [entra(7)])
    assert d["findings"][0]["severity"] == "high"
    _, checks, _ = _run(tmp_path, [okta(i, "user.mfa.okta_verify.deny_push", "FAILURE") for i in range(6)])
    assert "mfa-fatigue" in checks


def test_device_code(tmp_path):
    rows = [entra(0), entra(60), entra(90, authenticationProtocol="deviceCode", ip="203.0.113.9")]
    _, checks, d = _run(tmp_path, rows)
    assert checks == {"device-code-signin"} and d["findings"][0]["severity"] == "high"
    known = [entra(0), entra(60, authenticationProtocol="deviceCode")]
    assert _run(tmp_path, known)[2]["findings"][0]["severity"] == "medium"


def test_password_spray(tmp_path):
    rows = [entra(i / 10, user=f"u{i}@own.test", code=50126, ip="203.0.113.7") for i in range(12)]
    _, checks, d = _run(tmp_path, rows)
    assert checks == {"password-spray"} and d["findings"][0]["severity"] == "high"
    _, _, d = _run(tmp_path, rows + [entra(5, user="u3@own.test", ip="203.0.113.7")])
    assert d["findings"][0]["severity"] == "critical" and "u3@own.test" in d["findings"][0]["message"]


def test_session_used_from_two_countries(tmp_path):
    rows = [okta(0), okta(3, etype="user.authentication.sso", city="AMS", ip="203.0.113.9")]
    assert "session-in-two-places" in _run(tmp_path, rows)[1]


def test_break_glass_and_legacy(tmp_path):
    rows = [entra(0, user="bg@own.test"), entra(1, clientAppUsed="IMAP4")]
    _, checks, _ = _run(tmp_path, rows, "--break-glass", "bg@own.test")
    assert checks == {"break-glass-used", "legacy-protocol-signin"}


def test_missing_location_is_noted_and_garbage_refused(tmp_path):
    r = entra(0)
    del r["location"]
    assert any("location" in n for n in _run(tmp_path, [r])[2]["notes"])
    assert _run(tmp_path, [{"x": 1}])[0] == 2
