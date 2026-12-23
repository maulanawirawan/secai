"""model_file_scan — code execution hidden in model files (nothing is loaded)."""
from __future__ import annotations

import io
import json
import os
import pickle
import struct
import sys
import zipfile
from collections import OrderedDict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import model_file_scan as m  # noqa: E402


class Evil:
    def __reduce__(self):
        return os.system, ("echo should-never-run",)


def _run(tmp_path, *extra):
    o, b = tmp_path / "o.json", tmp_path / "aibom.json"
    code = m.main(["--path", str(tmp_path / "m"), "--out", str(o), "--aibom", str(b), *extra])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": [], "notes": [], "stats": {}}
    return code, {(f["check"], f["severity"]) for f in d["findings"]}, d, b


def _put(tmp_path, name, data):
    d = tmp_path / "m"
    d.mkdir(exist_ok=True)
    (d / name).write_bytes(data)


def _zip(**files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in files.items():
            z.writestr(n.replace("__", "/"), d)
    return b.getvalue()


def _safetensors(header):
    h = json.dumps(header).encode()
    return struct.pack("<Q", len(h)) + h + b"\0" * 8


def _gguf(**kv):
    def s(t):
        return struct.pack("<Q", len(t.encode())) + t.encode()
    return b"GGUF" + struct.pack("<IQQ", 3, 0, len(kv)) + b"".join(s(k.replace("__", ".")) + struct.pack("<I", 8) + s(v) for k, v in kv.items())


def test_plain_weights_are_clean(tmp_path):
    _put(tmp_path, "w.pkl", pickle.dumps(OrderedDict(a=[1.0, 2.0], b={"x": "os.system"})))
    _put(tmp_path, "w.safetensors", _safetensors({"t": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}))
    _put(tmp_path, "w.gguf", _gguf(general__name="x", tokenizer__chat_template="{% for m in messages %}{{ m['content'] }}{% endfor %}"))
    _put(tmp_path, "config.json", b'{"model_type": "llama"}')
    code, checks, d, bom = _run(tmp_path)
    assert (code, checks) == (0, set()) and d["stats"]["files"] == 4
    c = json.loads(bom.read_text(encoding="utf-8"))["components"]
    assert {x["type"] for x in c} == {"machine-learning-model"} and all(x["hashes"] for x in c)


def test_pickle_payloads_in_every_wrapper(tmp_path):
    for proto in (0, 2, 4):
        _put(tmp_path, f"p{proto}.pkl", pickle.dumps(Evil(), protocol=proto))
    _put(tmp_path, "model.pt", _zip(archive__data_pkl=b"", **{"archive__data.pkl": pickle.dumps(Evil())}))
    code, checks, d, _ = _run(tmp_path)
    assert code == 1 and checks == {("pickle-code-execution", "critical")}
    assert len(d["findings"]) == 4 and "system" in d["findings"][0]["message"]


def test_unknown_callable_is_a_lead(tmp_path):
    _put(tmp_path, "x.pkl", b"cmypkg.loader\nbuild\n(S'a'\ntR.")
    code, checks, _, _ = _run(tmp_path)
    assert code == 0 and checks == {("pickle-unknown-callable", "medium")}


def test_payload_followed_by_garbage_is_still_found(tmp_path):
    _put(tmp_path, "x.pkl", pickle.dumps(Evil())[:-1] + b"\xff\xff\xffgarbage")
    assert ("pickle-code-execution", "critical") in _run(tmp_path)[1]


def test_keras_lambda_template_remote_code_and_paths(tmp_path):
    _put(tmp_path, "k.keras", _zip(**{"config.json": json.dumps({"config": {"layers": [{"class_name": "Lambda", "config": {}}]}})}))
    _put(tmp_path, "t.gguf", _gguf(tokenizer__chat_template="{{ cycler.__init__.__globals__.os.popen('x').read() }}"))
    _put(tmp_path, "config.json", b'{"auto_map": {"AutoModel": "modeling_x.X"}}')
    _put(tmp_path, "slip.pt", _zip(**{"../../evil.py": "x"}))
    _put(tmp_path, "s.safetensors", struct.pack("<Q", 2**40) + b"{}")
    checks = {c for c, _ in _run(tmp_path)[1]}
    assert {"keras-lambda-layer", "template-code-execution", "repository-code-required", "archive-path-traversal", "broken-header"} <= checks


def test_nothing_to_scan(tmp_path):
    (tmp_path / "m").mkdir()
    assert _run(tmp_path)[0] == 2
    _put(tmp_path, "readme.md", b"x")
    assert _run(tmp_path)[0] == 2
