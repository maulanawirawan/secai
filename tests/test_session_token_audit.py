"""session_token_audit — session identifiers and remember-me values."""
from __future__ import annotations

import base64
import hashlib
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import session_token_audit as m  # noqa: E402

R = random.Random(11)


def _run(tmp_path, values, *extra):
    p, o = tmp_path / "s.txt", tmp_path / "o.json"
    p.write_text("\n".join(values) + "\n", encoding="utf-8")
    o.unlink(missing_ok=True)
    code = m.main(["--samples", str(p), "--out", str(o), *extra])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": []}
    return code, {f["check"] for f in d["findings"]}, d


def _b64(s):
    return base64.b64encode(s.encode()).decode()


def test_random_identifiers_are_clean(tmp_path):
    assert _run(tmp_path, [f"{R.getrandbits(128):032x}" for _ in range(8)])[:2] == (0, set())
    assert _run(tmp_path, [f"Set-Cookie: sid={R.getrandbits(160):040x}; Path=/; HttpOnly" for _ in range(8)])[:2] == (0, set())


def test_guessable_and_readable_values(tmp_path):
    assert "sequential-tokens" in _run(tmp_path, [f"{70000001 + i}" for i in range(6)])[1]
    assert "client-side-role" in _run(tmp_path, [_b64(json.dumps({"user": "ann", "role": "user", "n": i})) for i in range(5)])[1]
    assert "serialized-object" in _run(tmp_path, [_b64('O:4:"User":1:{s:4:"name";s:3:"ann";}')])[1]


def test_remember_me_with_plain_hash(tmp_path):
    v = _b64("ann:1893456000000:" + hashlib.md5(b"x").hexdigest())
    assert "predictable-remember-me" in _run(tmp_path, [v])[1]


def test_unsigned_jwt_like_session(tmp_path):
    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    assert "unsigned-token" in _run(tmp_path, [seg({"alg": "none"}) + "." + seg({"sub": "a"}) + "."])[1]
    assert _run(tmp_path, [seg({"alg": "HS256"}) + "." + seg({"sub": "a"}) + "." + "x" * 43])[1] == set()


def test_same_value_before_and_after_login(tmp_path):
    a = f"{R.getrandbits(128):032x}"
    assert "session-kept-after-login" in _run(tmp_path, [a], "--before-login", a, "--after-login", a)[1]
    assert _run(tmp_path, [a], "--before-login", a, "--after-login", f"{R.getrandbits(128):032x}")[1] == set()


def test_no_values(tmp_path):
    assert _run(tmp_path, ["", "# x"])[0] == 2
