"""Registry hive reader, Xpress-Huffman and win_exec_artifacts, tested on
files that Windows itself wrote (see fixtures/win_artifacts/README.md)."""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import _regf  # noqa: E402
import _xpress  # noqa: E402
import win_exec_artifacts as m  # noqa: E402
from _triage import read_bytes  # noqa: E402

FX = ROOT / "tests" / "fixtures" / "win_artifacts"


def test_hive_values_names_and_big_data():
    h = _regf.Hive(read_bytes(FX / "NTUSER.DAT.gz"))
    k = h.key(r"Software\Demo")
    v = {x.name: x.value for x in k.values()}
    assert v[""] == "default" and v["Größe"] == "ünï" and v["num"] == 42
    assert v["big"] == bytes(i % 251 for i in range(40000))
    assert [s.name for s in k.subkeys()] == [f"k{i:04d}" for i in range(700)]
    assert h.key(r"software\DEMO\K0699") is not None and h.key(r"Software\Missing") is None


@pytest.mark.parametrize("data", [b"", b"regf", b"x" * 9000, b"regf" + b"\0" * 9000])
def test_broken_hives_raise(data):
    with pytest.raises(_regf.RegfError):
        list(_regf.Hive(data).root.subkeys())


def test_truncated_hive_never_loops():
    raw = read_bytes(FX / "NTUSER.DAT.gz")
    for cut in (4096 + 64, 8192, 100_000):
        try:
            h = _regf.Hive(raw[:cut])
            [list(s.values()) for s in h.root.subkeys()]
        except _regf.RegfError:
            pass


def test_xpress_huffman_block_made_by_windows():
    raw = (FX / "UPDATE.EXE-CAFE1234.pf").read_bytes()
    out = _xpress.huffman(raw[8:], struct.unpack_from("<I", raw, 4)[0])
    assert out[4:8] == b"SCCA" and len(out) == 492
    with pytest.raises(ValueError):
        _xpress.huffman(raw[8:200], 492)


def _run(tmp_path, *argv):
    o, t = tmp_path / "o.json", tmp_path / "t.jsonl"
    o.unlink(missing_ok=True)
    code = m.main([*argv, "--timeline", str(t), "--out", str(o)])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": [], "stats": {}}
    rows = [json.loads(x) for x in t.read_text(encoding="utf-8").splitlines()] if t.exists() else []
    return code, {f["check"] for f in d["findings"]}, rows, d


def test_prefetch(tmp_path):
    _, checks, rows, _ = _run(tmp_path, "--prefetch", str(FX / "UPDATE.EXE-CAFE1234.pf"))
    assert checks == {"run-from-user-folder"}
    assert rows[-1]["time"] == "2026-12-23T10:00:00+00:00" and rows[-1]["runs"] == 7
    assert rows[-1]["path"].endswith(r"\TEMP\UPDATE.EXE")


def test_user_hive(tmp_path):
    code, checks, rows, _ = _run(tmp_path, "--hive", str(FX / "NTUSER.DAT.gz"))
    assert code == 1 and {"suspicious-run-dialog-command", "run-from-user-folder"} <= checks
    ua = {r["path"]: r for r in rows if r["source"] == "UserAssist"}
    assert ua[r"C:\Users\demo\AppData\Local\Temp\update.exe"]["runs"] == 3
    assert not any("UEME" in p for p in ua)
    mru = [r["path"] for r in rows if r["source"] == "RunMRU"]
    assert mru[0].startswith("powershell") and mru[1] == "notepad"


def test_system_and_amcache_hives(tmp_path):
    _, checks, rows, _ = _run(tmp_path, "--hive", str(FX / "SYSTEM.gz"), "--hive", str(FX / "Amcache.hve.gz"))
    assert {"double-extension", "run-from-user-folder"} <= checks
    shim = [r for r in rows if r["source"] == "ShimCache"]
    assert [r["path"] for r in shim][1].endswith("invoice.pdf.exe")
    am = next(r for r in rows if r["source"] == "AmCache")
    assert am["sha1"] == "ab" * 20


def test_clean_profile_and_unreadable_input(tmp_path):
    p = tmp_path / "bad.pf"
    p.write_bytes(b"MAM\x04\x10\0\0\0broken")
    code, _, _, d = _run(tmp_path, "--prefetch", str(p))
    assert code == 2
    (tmp_path / "ok.pf").write_bytes((FX / "UPDATE.EXE-CAFE1234.pf").read_bytes())
    _, _, _, d = _run(tmp_path, "--prefetch", str(tmp_path))
    assert d["stats"]["unreadable"] == 1 and any("unknown" in n for n in d["notes"])
    assert m.judge([{"source": "Prefetch", "path": r"\WINDOWS\SYSTEM32\NOTEPAD.EXE", "time": None}]) == []
    assert m.judge([{"source": "RunMRU", "path": "cmd", "time": None}, {"source": "RunMRU", "path": r"\\files\share", "time": None}]) == []
