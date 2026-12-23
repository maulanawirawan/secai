"""[SAFETY: read-only] password_hash_audit — OFFLINE check how the passwords
of your OWN system are stored. NO network, and no password is guessed.

Niche vs existing code: insecure_defaults and crypto_inventory_scan look at
source code. This tool looks at the stored values: a shadow file, a user
table export, an LDAP dump.

Input: --hashes FILE, one entry per line, `user:hash` (more fields after the
hash are ignored, as in a shadow file) or only the hash.

Checks: clear-text-password (critical), fast-hash (high; MD5, SHA-1, SHA-2, NT
or LM without a cost factor), outdated-algorithm (high; DES crypt, md5crypt,
phpass, plain MySQL), low-cost (medium; bcrypt under 10, PBKDF2-SHA256 under
310,000 or SHA-crypt under 100,000 rounds, Argon2 under 19 MiB), shared-password
(high; the same value for several users means no salt), no-password (high).

Values never appear in the output, only user names and counts. A 32-digit hex
value can be MD5 or NT; both are fast, so the verdict is the same.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, run, windows_text  # noqa: E402

SCHEMA = "secai.password-hash-audit/1"
LOCKED = re.compile(r"^(!+|\*+|x|!!|\*LK\*|\*NP\*|!\*)$")
# (pattern, name, kind)
FORMS = [
    (re.compile(r"^\$2[abxy]\$(\d\d)\$[./A-Za-z0-9]{53}$"), "bcrypt", "bcrypt"), (re.compile(r"^\$argon2(id|i|d)\$.*?m=(\d+)"), "Argon2", "argon"),
    (re.compile(r"^\$(y|gy|7)\$"), "yescrypt", "good"), (re.compile(r"^(\$scrypt\$|scrypt:)"), "scrypt", "good"),
    (re.compile(r"^\$([56])\$(?:rounds=(\d+)\$)?"), "SHA-crypt", "shacrypt"),
    (re.compile(r"^(?:\$pbkdf2-sha(?:256|512)\$|pbkdf2_sha(?:256|512)\$|pbkdf2:sha(?:256|512):)(\d+)"), "PBKDF2", "pbkdf2"),
    (re.compile(r"^(\$1\$|\$apr1\$)"), "md5crypt", "old"), (re.compile(r"^\$[PH]\$"), "phpass", "old"),
    (re.compile(r"^\*[0-9A-Fa-f]{40}$"), "plain MySQL hash", "old"), (re.compile(r"^\{(MD5|SMD5|SHA|SSHA|SSHA256|SSHA512|CRYPT)\}", re.I), "LDAP hash", "fast"),
    (re.compile(r"^[0-9a-fA-F]{32}$"), "MD5 or NT hash", "fast"), (re.compile(r"^[0-9a-fA-F]{40}$"), "SHA-1", "fast"),
    (re.compile(r"^[0-9a-fA-F]{64}$"), "SHA-256", "fast"), (re.compile(r"^[0-9a-fA-F]{128}$"), "SHA-512", "fast"),
    (re.compile(r"^[./A-Za-z0-9]{13}$"), "DES crypt", "old")]


def judge(value: str) -> "tuple[str, str, str] | None":
    """(check, severity, reason) of one stored value; None when it is fine."""
    for rx, name, kind in FORMS:
        m = rx.match(value)
        if not m:
            continue
        if kind == "good":
            return None
        if kind == "bcrypt":
            return ("low-cost", "medium", f"bcrypt with cost {int(m.group(1))}") if int(m.group(1)) < 10 else None
        if kind == "argon":
            return ("low-cost", "medium", f"Argon2 with {int(m.group(2)) // 1024} MiB") if int(m.group(2)) < 19456 else None
        if kind == "pbkdf2":
            return ("low-cost", "medium", f"PBKDF2 with {m.group(1)} rounds") if int(m.group(1)) < 310_000 else None
        if kind == "shacrypt":
            n = int(m.group(2) or 5000)
            return ("low-cost", "medium", f"SHA-crypt with {n} rounds") if n < 100_000 else None
        return ("outdated-algorithm" if kind == "old" else "fast-hash", "high", name)
    return "clear-text-password", "critical", "not a known hash format, probably clear text"


def collect(args):
    if not Path(args.hashes).is_file():
        raise InputError(f"file not found: {args.hashes}")
    groups, same, total, locked = defaultdict(list), defaultdict(list), 0, 0
    for no, ln in enumerate(windows_text(args.hashes).splitlines(), 1):
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        user, sep, rest = ln.partition(":")
        value = rest.split(":")[0] if sep and not re.match(r"(scrypt|pbkdf2)$", user) else ln
        if re.match(r"(scrypt|pbkdf2):", rest):
            value = rest
        user = user if sep and value != ln else f"line {no}"
        total += 1
        if LOCKED.match(value):
            locked += 1
            continue
        if not value:
            groups[("no-password", "high", "empty password field")].append(user)
            continue
        hit = judge(value)
        if hit:
            groups[hit].append(user)
        same[value].append(user)
    if not total:
        raise InputError("no entries in the file")
    out = [finding(c, s, f"{why}: {len(u)} user(s), for example {', '.join(u[:5])}", users=len(u)) for (c, s, why), u in sorted(groups.items())]
    for users in same.values():
        if len(users) > 1:
            out.append(finding("shared-password", "high", f"{len(users)} users have the same stored value: {', '.join(users[:5])}", users=len(users)))
    return out, {"entries": total, "locked": locked}, []


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--hashes", required=True, help="file with user:hash lines of your own system")
    return run(argv, doc="Offline check of password storage formats.", schema=SCHEMA, configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
