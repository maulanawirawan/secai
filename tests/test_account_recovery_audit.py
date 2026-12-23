"""account_recovery_audit — reset tokens, reset page and passkey options."""
from __future__ import annotations

import base64
import hashlib
import json
import random
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import account_recovery_audit as m  # noqa: E402


def _run(tmp_path, *argv):
    o = tmp_path / "o.json"
    o.unlink(missing_ok=True)
    code = m.main([*argv, "--out", str(o)])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {}
    return code, {f["check"] for f in d.get("findings", [])}, d


def _tokens(tmp_path, toks, times=None):
    p = tmp_path / "t.txt"
    p.write_text("".join(f"{times[i] + ' ' if times else ''}{t}\n" for i, t in enumerate(toks)), encoding="utf-8")
    return str(p)


def test_random_tokens_are_clean(tmp_path):
    rnd = random.Random(7)
    hexes = [f"{rnd.getrandbits(256):064x}" for _ in range(12)]
    b64 = [base64.urlsafe_b64encode(rnd.randbytes(32)).decode().rstrip("=") for _ in range(12)]
    v4 = [str(uuid.UUID(int=rnd.getrandbits(128), version=4)) for _ in range(12)]
    for toks in (hexes, b64, v4):
        assert _run(tmp_path, "--tokens", _tokens(tmp_path, toks))[:2] == (0, set())


def test_weak_token_families(tmp_path):
    rnd = random.Random(3)
    cases = {
        "sequential-tokens": [f"{100000 + 3 * i:010d}" for i in range(8)],
        "short-token": [f"{rnd.randrange(10**6):06d}" for _ in range(8)],
        "repeated-token": ["a" * 40, "a" * 40, "b" * 40, "c" * 40],
        "uuid-v1-token": [str(uuid.uuid1()) for _ in range(5)],
        "readable-token": [base64.b64encode(json.dumps({"email": "a@own.test", "n": i}).encode()).decode()
                           for i in range(5)],
    }
    for want, toks in cases.items():
        code, checks, _ = _run(tmp_path, "--tokens", _tokens(tmp_path, toks))
        assert want in checks, want
        assert code == (0 if want == "short-token" else 1), want  # short codes need a rate limit: a lead


def test_hash_of_mail_or_time_is_found(tmp_path):
    mail = "alice@own.test"
    t = [hashlib.md5(mail.encode()).hexdigest()] + [f"{random.Random(i).getrandbits(128):032x}" for i in range(4)]
    assert "derived-token" in _run(tmp_path, "--tokens", _tokens(tmp_path, t), "--email", mail)[1]
    times = [f"2026-12-23T10:0{i}:00Z" for i in range(5)]
    epoch = 1798020000
    t = [hashlib.md5(str(epoch + 60 * i).encode()).hexdigest() for i in range(5)]
    assert "derived-token" in _run(tmp_path, "--tokens", _tokens(tmp_path, t, times))[1]


def test_fixed_part_is_reported(tmp_path):
    rnd = random.Random(5)
    toks = ["ACME2026RESET" * 2 + f"{rnd.getrandbits(24):06x}" for _ in range(10)]
    assert "low-variation" in _run(tmp_path, "--tokens", _tokens(tmp_path, toks))[1]


def test_too_few_tokens_is_unknown_not_clean(tmp_path):
    code, checks, d = _run(tmp_path, "--tokens", _tokens(tmp_path, ["f" * 64]))
    assert code == 2 or any("few" in n for n in d["notes"])


def _page(tmp_path, headers, body):
    p = tmp_path / "page.txt"
    p.write_text("HTTP/1.1 200 OK\r\n" + "".join(h + "\r\n" for h in headers) + "\r\n" + body, encoding="utf-8")
    return str(p)


def test_reset_page_referer(tmp_path):
    ext = '<script src="https://stats.other.test/a.js"></script>'
    url = ["--page-url", "https://own.test/reset?token=abc"]
    assert "referer-leak" in _run(tmp_path, "--page", _page(tmp_path, ["Referrer-Policy: unsafe-url"], ext), *url)[1]
    # today's browser default does not send the query to other origins
    assert _run(tmp_path, "--page", _page(tmp_path, [], ext), *url)[1] == {"third-party-script-on-reset-page"}
    good = _page(tmp_path, ["Referrer-Policy: no-referrer", "Cache-Control: no-store"], "<form></form>")
    assert _run(tmp_path, "--page", good, *url)[1] == set()


def test_passkey_options(tmp_path):
    def w(name, **kw):
        ch = base64.urlsafe_b64encode(kw.pop("ch", bytes(range(32)))).decode().rstrip("=")
        p = tmp_path / name
        p.write_text(json.dumps({"publicKey": {"challenge": ch, "rpId": "own.test", **kw}}), encoding="utf-8")
        return str(p)
    good = w("a.json", userVerification="required")
    other = w("b.json", userVerification="required", ch=bytes(range(1, 33)))
    assert _run(tmp_path, "--webauthn", good, "--webauthn", other)[1] == set()
    assert "challenge-reused" in _run(tmp_path, "--webauthn", good, "--webauthn", good)[1]
    assert "user-verification-off" in _run(tmp_path, "--webauthn", w("c.json", userVerification="discouraged"))[1]
    assert "short-challenge" in _run(tmp_path, "--webauthn", w("d.json", ch=b"1234", userVerification="required"))[1]


def test_no_input(tmp_path):
    assert _run(tmp_path)[0] == 2
