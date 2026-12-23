"""Version and licence are stated in several files; they must agree."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


VERSION = re.search(r'^version = "([^"]+)"', _read("pyproject.toml"), re.M).group(1)


def test_version_is_the_same_everywhere():
    readme = _read("README.md")
    assert re.findall(r"/releases/download/v([\d.]+)/secai-([\d.]+)-py3-none-any\.whl", readme)
    for tag, wheel in re.findall(r"/releases/download/v([\d.]+)/secai-([\d.]+)-py3-none-any\.whl", readme):
        assert tag == wheel == VERSION
    assert set(re.findall(r"maulanawirawan/secai@v([\d.]+)", readme)) == {VERSION}
    assert f"## [v{VERSION}]" in _read("CHANGELOG.md")
    assert (ROOT / "docs" / "releases" / f"v{VERSION}.md").is_file()


def test_licence_is_the_same_everywhere():
    text = _read("LICENSE")
    assert "Apache License" in text[:200] and "END OF TERMS AND CONDITIONS" in text and len(text) > 11_000
    assert 'license = "Apache-2.0"' in _read("pyproject.toml")
    assert 'license = "Apache-2.0"' in _read("core-rs/Cargo.toml")
    assert not (ROOT / "LICENSE.md").exists()
    files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.split("\n")
    assert "license-Apache%202.0" in _read("README.md")
    history = {"CHANGELOG.md", "README.md", f"docs/releases/v{VERSION}.md", "tests/test_release_consistency.py"}
    old = [f for f in files if f.endswith((".md", ".py", ".toml", ".yml", ".rs", ".sh")) and f not in history
           and (ROOT / f).is_file() and re.search(r"polyform", (ROOT / f).read_text(encoding="utf-8", errors="replace"), re.I)]
    assert old == []
