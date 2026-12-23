"""The commands a new user types first: demo, hunt, check, list, run."""
from __future__ import annotations

import io
import os
import subprocess
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import secai  # noqa: E402
import _demo  # noqa: E402
from test_doc_counts_truth import truth  # noqa: E402


def _say(*argv, runner=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = secai.dispatch(list(argv), runner=runner)
    return code, out.getvalue(), err.getvalue()


def test_demo_shows_proof_and_a_dropped_candidate():
    lines = [t for _, t in _demo.transcript()]
    text = "\n".join(lines)
    assert text.count("PROVEN   L3") == 2 and text.count("DROPPED") == 1 and text.count("CLEAR") == 1
    hits = [x for x in lines if x.strip()[:3] == "08:"]
    assert len(hits) == 4 and hits == sorted(hits)
    assert text.isascii()


def test_demo_picture_is_current():
    want = _demo.svg(_demo.transcript())
    assert (ROOT / "assets" / "media" / "demo.svg").read_text(encoding="utf-8") == want, \
        "run: python secai.py demo --svg assets/media/demo.svg"


def test_demo_runs_as_a_command():
    r = subprocess.run([sys.executable, str(ROOT / "secai.py"), "demo"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "PROVEN" in r.stdout and "secai hunt" in r.stdout


def test_hunt_and_check_go_to_their_modules():
    seen = []
    for mode, script in (("hunt", "sigma_hunt.py"), ("check", "check_engine.py")):
        assert _say(mode, "--help", runner=lambda a: seen.append(a) or 0)[0] == 0
        assert Path(seen[-1][1]).name == script and seen[-1][2:] == ["--help"]


def test_list_finds_tools_by_word():
    code, out, _ = _say("list", "saml")
    assert code == 0 and "saml_response_audit" in out and "saml_metadata_audit" in out and "sbom_gen" not in out
    code, out, _ = _say("list")
    n = len(secai.catalogue())
    assert code == 0 and out.startswith(f"{n} of {n} tools") and n > truth()["tools"]
    assert _say("list", "zzzz")[0] == 1


def test_run_starts_any_tool_and_refuses_unknown_names():
    seen = []
    assert _say("run", "sbom_gen", "--help", runner=lambda a: seen.append(a) or 0)[0] == 0
    assert Path(seen[0][1]).name == "sbom_gen.py"
    for bad in ("nope", "../secai", "_triage"):
        code, _, err = _say("run", bad, runner=lambda a: seen.append(a) or 0)
        assert code == 2 and "secai list" in err
    assert len(seen) == 1


@pytest.mark.parametrize("args", [[], ["demo"], ["list"], ["skills"], ["no-such-mode"]])
@pytest.mark.parametrize("encoding", ["cp1252", "ascii"])
def test_a_narrow_console_never_ends_in_a_traceback(args, encoding):
    r = subprocess.run([sys.executable, str(ROOT / "secai.py"), *args], capture_output=True, timeout=60,
                       env={**os.environ, "PYTHONIOENCODING": encoding, "PYTHONUTF8": "0"})
    assert r.returncode == (2 if args == ["no-such-mode"] else 0)
    assert b"Traceback" not in r.stdout + r.stderr
