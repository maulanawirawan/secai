"""tools/_core_exe.py: every tool finds the native core on every system.
Zero network; the core itself is not needed."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import _core_exe  # noqa: E402
import program_sweep  # noqa: E402


@pytest.mark.parametrize("platform, name", [("win32", "secai.exe"), ("linux", "secai"), ("darwin", "secai")])
def test_name_follows_the_platform(monkeypatch, platform, name):
    monkeypatch.delenv("SECAI_EXE", raising=False)
    monkeypatch.setattr(_core_exe.sys, "platform", platform)
    assert _core_exe.core_exe() == ROOT / "core-rs" / "target" / "release" / name


def test_the_variable_overrides_it(monkeypatch):
    monkeypatch.setenv("SECAI_EXE", "/opt/secai/core")
    assert _core_exe.core_exe() == Path("/opt/secai/core")


def test_no_tool_has_its_own_lookup():
    own = [p.name for p in sorted((ROOT / "tools").glob("*.py")) if "secai.exe" in p.read_text(encoding="utf-8")]
    assert own == ["_core_exe.py"]


@pytest.mark.parametrize("argv", [
    ["program_sweep.py"], ["benchmark_accuracy.py", "--run"],
    ["audit_offline.py", "--source", ".", "--out", "out"]])
def test_without_the_core_it_says_so(tmp_path, monkeypatch, argv):
    monkeypatch.setenv("SECAI_EXE", str(tmp_path / "not-built"))
    p = subprocess.run([sys.executable, str(ROOT / "tools" / argv[0]), *argv[1:]], cwd=tmp_path,
                       capture_output=True, text=True, timeout=60)
    assert p.returncode == 2 and "not found" in p.stderr and "Traceback" not in p.stderr


def _sweep(monkeypatch, tmp_path, programs):
    core = tmp_path / "secai"
    core.write_text("", encoding="utf-8")
    index = tmp_path / "index.json"
    index.write_text(programs, encoding="utf-8")
    calls = []

    def run(argv, **_):
        calls.append(argv)
        out = Path(argv[argv.index("--out") + 1])
        out.mkdir(parents=True)
        (out / "findings.json").write_text(json.dumps(
            {"ok": True, "requests": 3, "data": {"total_findings": 1}, "findings": [{"id": "a", "title": "t"}]}), encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0, "", "")
    monkeypatch.setattr(program_sweep, "EXE", core)
    monkeypatch.setattr(program_sweep, "INDEX", index)
    monkeypatch.setattr(program_sweep.subprocess, "run", run)
    monkeypatch.setattr(sys, "argv", ["program_sweep.py", "--out", str(tmp_path / "out")])
    return program_sweep.main(), calls


def test_the_sweep_starts_that_core_once_per_program(monkeypatch, tmp_path):
    code, calls = _sweep(monkeypatch, tmp_path, '{"programs": [{"id": "own", "domain": "lab.test"}]}')
    assert code == 0 and [c[:2] for c in calls] == [[str(tmp_path / "secai"), "scan"]]
    assert calls[0][-2:] == ["--max-requests", "64"]  # not the 300 of a single scan
    summary = json.loads((tmp_path / "out" / "sweep-summary.json").read_text(encoding="utf-8"))
    assert summary["results"][0]["findings"] == 1


def test_a_broken_program_list_is_exit_2(monkeypatch, tmp_path, capsys):
    code, calls = _sweep(monkeypatch, tmp_path, "{")
    assert code == 2 and calls == [] and "program list" in capsys.readouterr().err
