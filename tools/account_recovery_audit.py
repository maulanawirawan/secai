"""[SAFETY: read-only] account_recovery_audit — OFFLINE check of password
reset tokens, the reset page and passkey options of your OWN test accounts.
NO network.

Niche vs existing code: exploit_playbooks proves host-header poisoning of
reset mails; skills/mfa_step_prover tests the second login step live. This
tool judges the material those flows hand out.

Inputs (any combination):
  --tokens FILE     one reset token per line, in the order they were issued,
                    optionally preceded by the ISO 8601 time of the request.
                    Collect at least 4, better 10, for your own account.
  --email ADDRESS   the account they belong to (for derived-token)
  --page FILE       raw HTTP response of the reset page; --page-url its URL
  --webauthn FILE   passkey options JSON from the server; repeat for reuse

Token checks: repeated-token, sequential-tokens, derived-token (a hash of
the address or of the request time), readable-token (decodes to plain
data), uuid-v1-token (time and MAC, not random), low-variation (most of
the token never changes), short-token (under 64 bits; acceptable for a
code that expires fast and has an attempt limit, so only a lead).
Page checks: referer-leak (the policy sends the full URL, token included,
to other sites), third-party-script-on-reset-page (such a script can read
the token from the address bar).
Passkey checks: challenge-reused, short-challenge, user-verification-off.

A clean result covers these patterns only. It is not a proof of
randomness, and fewer than 4 tokens say nothing about variation.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import math
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, load_json, read_text, run  # noqa: E402

SCHEMA = "secai.account-recovery-audit/1"
MIN_TOKENS = 4
MIN_BITS = 64
WINDOW_S = 30
LEAKY = {"unsafe-url", "no-referrer-when-downgrade"}
HASHES = ("md5", "sha1", "sha256", "sha512")


def parse_tokens(text: str) -> list[tuple["datetime | None", str]]:
    out = []
    for ln in text.splitlines():
        parts = ln.split()
        if not parts or parts[0].startswith("#"):
            continue
        when = None
        if len(parts) > 1:
            try:
                when = datetime.fromisoformat(parts[0].replace("Z", "+00:00"))
                when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
            except ValueError:
                raise InputError(f"not a time: {parts[0]!r} (use: TIME TOKEN)") from None
        out.append((when, parts[-1]))
    if not out:
        raise InputError("no tokens in --tokens")
    return out


def charset_bits(tokens: list[str]) -> float:
    s = set("".join(tokens))
    if s <= set("0123456789"):
        n = 10
    elif s <= set("0123456789abcdef-") or s <= set("0123456789ABCDEF-"):
        n = 16
    elif all(c.isdigit() or c.islower() for c in s) or all(c.isdigit() or c.isupper() for c in s):
        n = 36
    else:
        n = 64
    return math.log2(n)


def readable(tok: str) -> "str | None":
    """Decoded text when the token is plain data in base64 or hex."""
    cands = []
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}){6,}", tok):
        cands.append(bytes.fromhex(tok))
    t = tok.replace("-", "+").replace("_", "/").rstrip("=")
    try:
        cands.append(base64.b64decode(t + "=" * (-len(t) % 4), validate=True))
    except (binascii.Error, ValueError):
        pass
    for raw in cands:
        if len(raw) >= 6 and all(32 <= b < 127 for b in raw) and re.search(rb"[A-Za-z@:=]{2}", raw):
            return raw.decode()
    return None


def derived(tok: str, when: "datetime | None", email: "str | None") -> "str | None":
    t = tok.lower()
    if not re.fullmatch(r"[0-9a-f]{32,128}", t):
        return None
    names = {email, email.lower(), email.split("@")[0]} if email else set()
    seeds = {n: "the account address" for n in names}
    if when:
        for d in range(-WINDOW_S, WINDOW_S + 1):
            s = str(int(when.timestamp()) + d)
            seeds[s] = "the request time"
            for n in names:
                seeds[n + s] = seeds[s + n] = "the account address and the request time"
    for seed, what in seeds.items():
        for h in HASHES:
            if hashlib.new(h, seed.encode()).hexdigest() == t:
                return f"{h.upper()} of {what}"
    return None


def audit_tokens(items: list, email: "str | None") -> tuple[list[dict], list[str]]:
    toks = [t for _, t in items]
    out, notes = [], []

    def show(t):
        return t[:6] + "…" if len(t) > 8 else t
    if len(set(toks)) < len(toks):
        out.append(finding("repeated-token", "high", f"{len(toks) - len(set(toks))} of {len(toks)} tokens were issued "
                           "before; a reset token must be unique"))
    for when, t in items:
        why = derived(t, when, email)
        if why:
            out.append(finding("derived-token", "critical", f"token {show(t)} is the {why}; anyone can compute it"))
            break
    for t in toks:
        text = readable(t)
        if text and t.count(".") != 2:
            out.append(finding("readable-token", "high", f"token {show(t)} decodes to plain data ({len(text)} "
                               "characters); without a signature it can be forged"))
            break
    v1 = 0
    for t in toks:
        try:
            v1 += uuid.UUID(t).version == 1
        except ValueError:
            pass
    if v1:
        out.append(finding("uuid-v1-token", "high", f"{v1} token(s) are version 1 UUIDs: built from the clock and the "
                           "network card, so neighbours can be calculated"))
    per_char = charset_bits(toks)
    total = min(len(t.replace("-", "")) for t in toks) * per_char
    if total < MIN_BITS:
        out.append(finding("short-token", "medium", f"at most {total:.0f} bits per token; acceptable only for a code that "
                           "expires within minutes and has an attempt limit"))
    if len(toks) < MIN_TOKENS:
        notes.append(f"too few tokens ({len(toks)}) to judge variation; collect at least {MIN_TOKENS}")
        return out, notes
    base = 10 if all(t.isdigit() for t in toks) else 16 if all(re.fullmatch(r"[0-9a-fA-F]+", t) for t in toks) else 0
    if base:
        nums = [int(t, base) for t in toks]
        steps = [b - a for a, b in zip(nums, nums[1:])]
        if all(0 < s < 100_000 for s in steps) or all(-100_000 < s < 0 for s in steps):
            out.append(finding("sequential-tokens", "critical", f"tokens count up in small steps (largest: "
                               f"{max(map(abs, steps))}); the next one can be guessed"))
    uniq = sorted(set(toks))
    if total >= MIN_BITS and len({len(t) for t in uniq}) == 1 and len(uniq) >= MIN_TOKENS:
        moving = sum(1 for col in zip(*uniq) if len(set(col)) > 1)
        if moving * per_char < MIN_BITS:
            out.append(finding("low-variation", "high", f"only {moving} of {len(uniq[0])} characters ever change, about "
                               f"{moving * per_char:.0f} bits"))
    return out, notes


def audit_page(raw: str, url: str) -> list[dict]:
    head, _, body = re.sub(r"\r+\n", "\n", raw).partition("\n\n")
    headers = {k.strip().lower(): v.strip() for k, _, v in (ln.partition(":") for ln in head.splitlines()[1:])}
    policy = headers.get("referrer-policy", "").lower()
    m = re.search(r"<meta[^>]+name=[\"']referrer[\"'][^>]*content=[\"']([\w-]+)", body, re.I)
    if m:
        policy = m.group(1).lower()
    policy = policy.split(",")[-1].strip()
    here = (urlsplit(url).hostname or "").lower()
    hosts: dict[str, set] = {"script": set(), "any": set()}
    for tag, attr in re.findall(r"<(script|img|iframe|link|a|source|video)\b[^>]*?\b(?:src|href)=[\"']([^\"']+)", body, re.I):
        h = (urlsplit(urljoin(url, attr)).hostname or "").lower()
        if h and h != here:
            hosts["any"].add(h)
            if tag.lower() == "script":
                hosts["script"].add(h)
    out = []
    if hosts["any"] and policy in LEAKY:
        out.append(finding("referer-leak", "high", f"Referrer-Policy {policy} sends the full reset URL to "
                           f"{', '.join(sorted(hosts['any']))}"))
    if hosts["script"]:
        out.append(finding("third-party-script-on-reset-page", "medium", "scripts from "
                           f"{', '.join(sorted(hosts['script']))} run on the reset page and can read the token"))
    return out


def audit_webauthn(paths: list[str]) -> list[dict]:
    out, seen = [], {}
    for p in paths:
        d = load_json(p)
        d = d.get("publicKey", d) if isinstance(d, dict) else {}
        ch = d.get("challenge")
        if not isinstance(ch, str):
            raise InputError(f"no challenge string in {p}")
        s = ch.replace("-", "+").replace("_", "/").rstrip("=")
        try:
            raw = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
        except (binascii.Error, ValueError):
            raw = ch.encode()
        if len(raw) < 16:
            out.append(finding("short-challenge", "high", f"{Path(p).name}: challenge has {len(raw)} bytes, 16 is the minimum"))
        if ch in seen:
            out.append(finding("challenge-reused", "high", f"{Path(p).name}: same challenge as {seen[ch]}; a recorded "
                               "answer can be replayed"))
        seen[ch] = Path(p).name
        uv = d.get("userVerification") or (d.get("authenticatorSelection") or {}).get("userVerification")
        if uv == "discouraged":
            out.append(finding("user-verification-off", "medium", f"{Path(p).name}: userVerification is discouraged; a stolen "
                               "security key alone is enough when this is the only factor"))
    return out


def collect(args):
    if not (args.tokens or args.page or args.webauthn):
        raise InputError("need --tokens, --page or --webauthn")
    findings, notes, stats = [], [], {}
    if args.tokens:
        items = parse_tokens(read_text(args.tokens))
        f, n = audit_tokens(items, args.email)
        findings += f
        notes += n
        stats["tokens"] = len(items)
    if args.page:
        if not args.page_url:
            raise InputError("--page needs --page-url")
        findings += audit_page(read_text(args.page), args.page_url)
        stats["page"] = args.page_url.partition("?")[0]
    if args.webauthn:
        findings += audit_webauthn(args.webauthn)
        stats["webauthn"] = len(args.webauthn)
    notes.append("a clean result covers the listed patterns only; also test on your own account that a token "
                 "works once, expires, and dies when a new one is requested")
    return findings, stats, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--tokens", help="file with one [TIME] TOKEN per line")
        ap.add_argument("--email", help="address of the own account the tokens belong to")
        ap.add_argument("--page", help="raw HTTP response of the reset page")
        ap.add_argument("--page-url", help="URL of the reset page")
        ap.add_argument("--webauthn", action="append", default=[], help="passkey options JSON (repeatable)")
    return run(argv, doc="Offline check of reset tokens, the reset page and passkey options.", schema=SCHEMA,
               configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
