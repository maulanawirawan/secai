"""[SAFETY: read-only] session_token_audit — OFFLINE check of session
identifiers and remember-me values collected from your OWN test accounts.
NO network.

Niche vs existing code: cookie_scope and cookie_flags_aggregate read cookie
attributes, jwt_token_audit reads tokens in depth, account_recovery_audit judges
reset links. This tool looks at the session value itself; the statistics are
shared with account_recovery_audit.

Input: --samples FILE, one value per line in the order they were issued; plain
values or whole `Set-Cookie:` / `name=value` lines. Collect 4 or more new
sessions. --before-login / --after-login take one value each.

Checks: everything account_recovery_audit knows about random values
(sequential-tokens, repeated-token, derived-token, uuid-v1-token,
low-variation, short-token), and
  client-side-role (high)        readable data with a role or user in it
  serialized-object (high)       a serialized PHP, Java, .NET or Python object
  predictable-remember-me (high) name, expiry time and a plain hash
  unsigned-token (critical)      a token whose header says it is not signed
  session-kept-after-login (high) the same value before and after login lets
                                 an attacker fix the session in advance

A readable value may still be signed at the end; whether a changed value is
accepted has to be tried on your own account.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, read_text, run  # noqa: E402
from account_recovery_audit import audit_tokens  # noqa: E402

SCHEMA = "secai.session-token-audit/1"
ROLE = re.compile(r"[\"'&;:]?\b(role|roles|admin|is_?admin|user_?id|uid|username|user|group|privilege|level)\b[\"']?\s*[=:]", re.I)
SERIAL = ((re.compile(rb"^(O:\d+:\"|a:\d+:\{)"), "PHP"), (re.compile(rb"^\xac\xed\x00\x05"), "Java"), (re.compile(rb"^\x00\x01\x00\x00\x00\xff\xff\xff\xff"), ".NET"),
          (re.compile(rb"^\x80[\x02-\x05].*\.$", re.S), "Python pickle"))


def value_of(line: str) -> str:
    s = re.sub(r"^\s*set-cookie:\s*", "", line.strip(), flags=re.I).split(";")[0].strip()
    m = re.match(r"^[\w.-]{1,64}=(.+)$", s)
    if m and not re.fullmatch(r"[A-Za-z0-9+/_-]+={1,2}", s):
        s = m.group(1)
    return urllib.parse.unquote(s.strip('"'))


def decoded(v: str) -> list[bytes]:
    out = [v.encode()]
    t = v.replace("-", "+").replace("_", "/").rstrip("=")
    if len(t) >= 8 and re.fullmatch(r"[A-Za-z0-9+/]+", t):
        try:
            out.append(base64.b64decode(t + "=" * (-len(t) % 4), validate=True))
        except (binascii.Error, ValueError):
            pass
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}){8,}", v):
        out.append(bytes.fromhex(v))
    return out


def judge(v: str) -> "dict | None":
    shown = v[:6] + "…"
    parts = v.split(".")
    if len(parts) == 3:
        try:
            head = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
        except (binascii.Error, ValueError):
            head = None
        if isinstance(head, dict) and "alg" in head:
            if str(head["alg"]).lower() == "none" or not parts[2]:
                return finding("unsigned-token", "critical", f"{shown} says alg {head['alg']!r}; anyone can write such a token")
            return None  # a signed token: jwt_token_audit goes further
    for raw in decoded(v):
        for rx, name in SERIAL:
            if rx.match(raw):
                return finding("serialized-object", "high", f"{shown} holds a serialized {name} object; changing it may run code on the server")
        if len(raw) < 6 or not all(9 <= b < 127 for b in raw):
            continue
        text = raw.decode("ascii")
        if re.fullmatch(r"[^:\s]{1,80}:\d{10,13}:[0-9a-fA-F]{32,64}", text):
            size = len(text.rsplit(":", 1)[1])
            return finding("predictable-remember-me", "high", f"{shown} is name, expiry time and a {size * 4}-bit hash; if the hash key is weak or missing, "
                           "it can be made for any user")
        if ROLE.search(text) and (raw != v.encode() or re.search(r"[={]", text)):
            keys = sorted({m.group(1).lower() for m in ROLE.finditer(text)})
            return finding("client-side-role", "high", f"{shown} holds readable data: {', '.join(keys)}; try whether a changed value is accepted")
    return None


def collect(args):
    values = [value_of(ln) for ln in read_text(args.samples).splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    values = [v for v in values if v]
    if not values:
        raise InputError("no values in --samples")
    out = []
    special = [f for f in map(judge, values) if f]
    if special:
        out.append(special[0])
        notes = ["the values are readable, so their randomness was not judged"]
    elif any(len(v.split(".")) == 3 for v in values):
        notes = ["signed tokens: use jwt_token_audit for their content"]
    else:
        found, notes = audit_tokens([(None, v) for v in values], args.account)
        out += [f for f in found if f["check"] != "readable-token"]
    if args.before_login and args.after_login:
        if value_of(args.before_login) == value_of(args.after_login):
            out.append(finding("session-kept-after-login", "high", "the session value does not change at login"))
    else:
        notes.append("no --before-login and --after-login: session fixation was not judged")
    return out, {"samples": len(values)}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--samples", required=True, help="file with one session value or Set-Cookie line per line")
        ap.add_argument("--account", help="address of the own account (for derived values)")
        ap.add_argument("--before-login", help="session value before login")
        ap.add_argument("--after-login", help="session value after login")
    return run(argv, doc="Offline check of session identifiers and remember-me values.", schema=SCHEMA, configure=configure,
               collect=collect)


if __name__ == "__main__":
    sys.exit(main())
