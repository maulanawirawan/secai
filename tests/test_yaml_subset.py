"""tools/_miniyaml.py — the strict YAML subset used for rules and workflows."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import _miniyaml as _yaml  # noqa: E402


def test_block_structures():
    doc = _yaml.load("""
# comment
title: A rule   # trailing
level: high
count: 3
ratio: 1.5
on: true
none: ~
empty:
tags:
  - attack.t1059
  - 'it''s'
same:
- one
- two
detection:
  sel:
    Image|endswith:
      - '\\cmd.exe'
      - "\\\\x\\t"
    Id: 1
  condition: sel and not (a or b)
list:
  - name: x
    run: y
  -   deep:
        k: v
  - - 1
    - 2
""")
    assert doc["title"] == "A rule" and doc["count"] == 3 and doc["ratio"] == 1.5
    assert doc["on"] is True and doc["none"] is None and doc["empty"] is None
    assert doc["tags"] == ["attack.t1059", "it's"] and doc["same"] == ["one", "two"]
    assert doc["detection"]["sel"]["Image|endswith"] == ["\\cmd.exe", "\\x\t"]
    assert doc["detection"]["condition"] == "sel and not (a or b)"
    assert doc["list"] == [{"name": "x", "run": "y"}, {"deep": {"k": "v"}}, [1, 2]]


def test_block_scalars_and_flow():
    doc = _yaml.load('a: |\n  one\n    two\n\n  three\nb: >-\n  x\n  y\nc: [1, "a, b", {k: v}]\nd: {x: 1, y: [2]}\ne: []\n')
    assert doc == {"a": "one\n  two\n\nthree\n", "b": "x y", "c": [1, "a, b", {"k": "v"}], "d": {"x": 1, "y": [2]}, "e": []}


def test_multi_line_plain_and_urls():
    doc = _yaml.load("d: first line\n  second line\nu: https://x.test/a#b\nt: 12:30\nv: '#no'\n")
    assert doc == {"d": "first line second line", "u": "https://x.test/a#b", "t": "12:30", "v": "#no"}


def test_literal_at_the_end_of_an_unterminated_file():
    assert _yaml.load("a: |\n  x") == {"a": "x"}
    assert _yaml.load("a: |\n  x\n") == {"a": "x\n"}


def test_documents():
    assert _yaml.load_all("---\na: 1\n---\nb: 2\n...\n") == [{"a": 1}, {"b": 2}]


@pytest.mark.parametrize("text", ["a: &x 1\nb: *x\n", "a: !!python/object:os.system x\n", "a:\n\tb: 1\n",
                                  "a: 1\na: 2\n", "a: [1, 2\n", "? x\n: y\n", "a: 'open\n", "- a\nb: 1\n"])
def test_unsupported_or_broken_input_is_refused(text):
    with pytest.raises(_yaml.YamlError):
        _yaml.load(text)
