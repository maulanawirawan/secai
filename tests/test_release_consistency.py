"""Version and licence are stated in several files; they must agree."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


VERSION = re.search(r'^version = "([^"]+)"', _read("pyproject.toml"), re.M).group(1)
READMES = ("README.md", "README.es.md", "README.zh.md")


def test_version_is_the_same_everywhere():
    for readme in READMES:
        assert set(re.findall(r"maulanawirawan/secai@v([\d.]+)", _read(readme))) == {VERSION}, readme
    assert f"## [v{VERSION}]" in _read("CHANGELOG.md")
    notes = _read(f"docs/releases/v{VERSION}.md")
    assert notes.startswith(f"## secai v{VERSION}: ")


def test_package_name_is_the_same_everywhere():
    name = re.search(r'^name = "([^"]+)"', _read("pyproject.toml"), re.M).group(1)
    assert name == "secai-cli" and f"{name} = " in _read("pyproject.toml")  # `uvx NAME` runs the script of that name
    for doc in (*READMES, "docs/INSTALL.md"):
        assert f"uvx {name} demo" in _read(doc)


@pytest.mark.parametrize("translation", READMES[1:])
def test_translations_follow_the_english_readme(translation):
    """The words are up to the translator. Commands, sections and link targets
    are not: the translations had kept commands of an older version, which
    still worked, so nothing noticed (#8)."""
    def parts(name):
        text = _read(name)
        blocks = re.findall(r"^```\w+\n.*?^```$", text, re.M | re.S)
        links = {x for x in re.findall(r"\]\(([^)]+)\)", text) if "/README" not in x}
        return blocks, len(re.findall(r"^## ", text, re.M)), links
    assert parts(translation) == parts("README.md")


def test_readme_links_also_work_on_pypi():
    links = re.findall(r"\]\(([^)]+)\)", _read("README.md"))
    assert [x for x in links if not x.startswith(("https://", "#"))] == []
    for x in links:
        m = re.match(r"https://(?:github\.com/maulanawirawan/secai/blob|raw\.githubusercontent\.com/maulanawirawan/secai)/main/([^#]+)", x)
        assert m is None or (ROOT / m.group(1)).exists(), x


def test_licence_is_the_same_everywhere():
    text = _read("LICENSE")
    assert "Apache License" in text[:200] and "END OF TERMS AND CONDITIONS" in text and len(text) > 11_000
    assert 'license = "Apache-2.0"' in _read("pyproject.toml")
    assert 'license = "Apache-2.0"' in _read("core-rs/Cargo.toml")
    assert not (ROOT / "LICENSE.md").exists()
    files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.split("\n")
    assert "license-Apache%202.0" in _read("README.md")
    history = {"CHANGELOG.md", *READMES, "docs/releases/v0.5.0.md", "tests/test_release_consistency.py"}
    old = [f for f in files if f.endswith((".md", ".py", ".toml", ".yml", ".rs", ".sh")) and f not in history
           and (ROOT / f).is_file() and re.search(r"polyform", (ROOT / f).read_text(encoding="utf-8", errors="replace"), re.I)]
    assert old == []
