"""file_integrity_baseline — baseline, comparison and a sealed baseline file."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import file_integrity_baseline as m  # noqa: E402


@pytest.fixture()
def tree(tmp_path):
    r = tmp_path / "root"
    (r / "bin").mkdir(parents=True)
    (r / "bin" / "ls").write_bytes(b"ls")
    (r / "etc").mkdir()
    (r / "etc" / "passwd").write_bytes(b"root")
    (r / "log.txt").write_bytes(b"1")
    return r


def _create(tree, tmp_path, *extra):
    b = tmp_path / "b.json"
    assert m.main(["create", "--root", str(tree), "--baseline", str(b), *extra]) == 0
    return b


def _check(tree, b, tmp_path, *extra):
    o = tmp_path / "o.json"
    o.unlink(missing_ok=True)
    code = m.main(["check", "--root", str(tree), "--baseline", str(b), "--out", str(o), *extra])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": []}
    return code, {(f["check"], f["path"]) for f in d["findings"]}


def test_unchanged_tree_is_clean(tree, tmp_path):
    b = _create(tree, tmp_path)
    os.utime(tree / "log.txt", (1, 1))  # a new time alone is not a change of content
    assert _check(tree, b, tmp_path) == (0, set())


def test_every_kind_of_change(tree, tmp_path):
    b = _create(tree, tmp_path)
    (tree / "bin" / "ls").write_bytes(b"xx")  # same size
    (tree / "etc" / "passwd").unlink()
    (tree / "new.sh").write_bytes(b"x")
    code, got = _check(tree, b, tmp_path)
    assert code == 1 and got == {("file-modified", "bin/ls"), ("file-removed", "etc/passwd"), ("file-added", "new.sh")}


def test_ignore_patterns_apply_to_both_steps(tree, tmp_path):
    b = _create(tree, tmp_path, "--ignore", "*.txt")
    (tree / "log.txt").write_bytes(b"2")
    (tree / "other.txt").write_bytes(b"2")
    assert _check(tree, b, tmp_path) == (0, set())


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_new_setuid_bit(tree, tmp_path):
    b = _create(tree, tmp_path)
    os.chmod(tree / "bin" / "ls", 0o4755)
    assert ("setuid-added", "bin/ls") in _check(tree, b, tmp_path)[1]


def test_permission_change_is_compared(tree):
    old = {"a": {"sha256": "x", "size": 1, "mode": 0o644, "uid": 0, "gid": 0}}
    new = {"a": {"sha256": "x", "size": 1, "mode": 0o4755, "uid": 0, "gid": 0}}
    assert [f["check"] for f in m.compare(old, new)] == ["setuid-added"]
    new["a"].update(mode=0o666, uid=1000)
    assert sorted(f["check"] for f in m.compare(old, new)) == ["owner-changed", "permissions-changed"]


def test_tampered_baseline_is_refused(tree, tmp_path, monkeypatch):
    monkeypatch.setenv("SECAI_BASELINE_KEY", "k1")
    b = _create(tree, tmp_path)
    assert _check(tree, b, tmp_path)[0] == 0
    d = json.loads(b.read_text(encoding="utf-8"))
    d["files"]["bin/ls"]["sha256"] = "0" * 64
    b.write_text(json.dumps(d), encoding="utf-8")
    assert _check(tree, b, tmp_path)[0] == 2
    monkeypatch.delenv("SECAI_BASELINE_KEY")
    assert _check(tree, b, tmp_path)[0] == 2  # sealed, but no key to verify with


def test_input_errors(tree, tmp_path):
    assert m.main(["create", "--root", str(tmp_path / "none"), "--baseline", str(tmp_path / "x")]) == 2
    (tmp_path / "e").mkdir()
    assert m.main(["create", "--root", str(tmp_path / "e"), "--baseline", str(tmp_path / "x")]) == 2
    assert _check(tree, tmp_path / "none.json", tmp_path)[0] == 2
