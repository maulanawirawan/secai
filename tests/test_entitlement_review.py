"""entitlement_review — access exports."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import entitlement_review as m  # noqa: E402

HEAD = "user,role,status,last_login,manager,expires,type\n"
OK = "ann,Reader,active,2026-12-20,bo,,employee\nbo,Domain Admin,active,2026-12-21,cy,2027-03-01,employee\ncy,Approver,active,2026-12-19,di,,employee\n"


def _run(tmp_path, rows, *extra):
    p, o = tmp_path / "a.csv", tmp_path / "o.json"
    p.write_text(HEAD + rows, encoding="utf-8")
    o.unlink(missing_ok=True)
    code = m.main(["--access", str(p), "--today", "2026-12-23", "--out", str(o), *extra])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": [], "notes": []}
    return code, {f["check"] for f in d["findings"]}, d


def test_reviewed_export_is_clean(tmp_path):
    assert _run(tmp_path, OK)[:2] == (0, set())


def test_each_problem(tmp_path):
    for want, row in {
        "disabled-user-keeps-access": "ex,Billing,disabled,2026-01-01,bo,,employee\n",
        "dormant-privileged-account": "old,Domain Admin,active,2026-05-01,bo,2027-01-01,employee\n",
        "privileged-without-owner": "svc,Domain Admin,active,2026-12-20,,2027-01-01,service\n",
        "external-access-never-ends": "ext,Reader,active,2026-12-20,bo,,contractor\n",
        "access-expired-but-active": "x,Reader,active,2026-12-20,bo,2026-06-01,employee\n",
        "never-used": "n,Domain Admin,active,,bo,2027-01-01,employee\n"}.items():
        assert _run(tmp_path, OK + row)[1] == {want}, want


def test_separation_of_duties(tmp_path):
    s = tmp_path / "sod.csv"
    s.write_text("role_a,role_b,reason\nCreator,Approver,may approve own invoices\n", encoding="utf-8")
    rows = OK + "cy,Creator,active,2026-12-19,di,,employee\n"
    code, checks, d = _run(tmp_path, rows, "--conflicts", str(s))
    assert code == 1 and checks == {"conflicting-roles"} and "own invoices" in d["findings"][0]["message"]
    assert _run(tmp_path, OK, "--conflicts", str(s))[1] == set()


def test_missing_columns_are_said(tmp_path):
    p = tmp_path / "b.csv"
    p.write_text("user,role\na,Admin\n", encoding="utf-8")
    o = tmp_path / "o.json"
    assert m.main(["--access", str(p), "--out", str(o)]) == 0
    assert any("last_login" in n for n in json.loads(o.read_text(encoding="utf-8"))["notes"])
    p.write_text("x,y\n1,2\n", encoding="utf-8")
    assert m.main(["--access", str(p)]) == 2
