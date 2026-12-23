r"""[SAFETY: read-only] jwt_token_audit — OFFLINE audit of JWT token content
(header + claims) taken from triage evidence: header vectors
(alg=none and its variants, external jku/x5u, inline jwk, kid
injection) and claim hygiene (missing exp, expired exp, long lifetime). NO
network, NO signature verification (needs keys/JWKS — live ops).

Input -> mechanism -> output:
  - Input : --tokens FILE (one token per line, token = base64url
            segments separated by '.'; empty/# lines skipped) OR
            --token "..." (repeatable).
  - Mechanism: split segments -> decode header/claims (base64url) ->
            deterministic per-token checks.
  - Output: findings {check, severity, token_index, ...} + stats +
            notes; sensitive claim content is NOT echoed in full (only
            truncated iss/aud/sub, numeric exp/iat).

Checks:
  alg-none        (high)  : header alg missing / set to none (variants
                            None/NONE/nOnE) — signature verification
                            is skipped if the server accepts it.
  jwk-header      (high)  : a jwk/jwks header containing an inline key from
                            the token itself — a key substitution vector
                            (attacker-supplied key, an old CVE
                            pattern; legitimate keys are never inline).
  kid-injection   (high)  : kid contains path traversal (../, %2e%2e),
                            SQL metacharacters ('/UNION SELECT/--), or
                            URLs (://) — kid is used for key lookup on the
                            server.
  jku-header      (medium): a jku header (JWKS URL) — keys can be redirected
                            to a third-party host; verify the host
                            manually (offline does not know the legitimate list).
  x5u-header      (medium): an x5u header (certificate URL) — the same vector.
  alg-asym-surface (medium): asymmetric alg (RS*/PS*/ES*/EdDSA) —
                            the HS256 alg-confusion surface; certainty that the
                            server accepts HS256 = a live playbook test.
  exp-missing     (medium): no exp claim — a token that never expires.
  signature-empty (low)   : a token without a signature segment (2 segments
                            or an empty third segment).
  exp-stale       (low)   : exp already passed at audit time — a dead token in
                            the evidence (hygiene: tokens should not linger in
                            log/evidence).
  exp-long-lived  (low)   : token lifetime (exp - iat) > 365 days.

Fail-closed:
  - missing file / ZERO parsed tokens / empty input -> exit 2.
  - broken tokens are recorded in meta (max 10 samples), not silently dropped.

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 error.

Usage:
  python tools/jwt_token_audit.py --tokens evidence/jwt.txt
  python tools/jwt_token_audit.py --token "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0."
  python tools/jwt_token_audit.py --tokens jwt.txt --fail-on medium --out result.json
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
import time
from pathlib import Path

SCHEMA = "secai.jwt-token-audit/1"
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_EVIDENCE_CHARS = 120
MAX_BROKEN_SAMPLES = 10

_ASYM_ALGS = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
              "ES256", "ES384", "ES512", "ES256K", "EdDSA"}
_NONE_RE = re.compile(r"^none$", re.I)
_KID_TRAV_RE = re.compile(r"\.\./|\.\.\\|%2e%2e", re.I)
_KID_SQL_RE = re.compile(
    r"('|%27)|(--)|(\bunion\s+select\b)|(\bor\s+1=1\b)|(\bsleep\s*\()",
    re.I)
_URL_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://", re.I)


def _b64url_decode(seg: str) -> bytes:
    pad = "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg + pad)


def parse_token(raw: str) -> dict:
    """Split + decode a token -> {header, claims, sig_len}; raises when the
    structure is broken."""
    parts = raw.strip().split(".")
    if len(parts) < 2:
        raise ValueError("fewer than 2 segments")
    header = json.loads(_b64url_decode(parts[0]))
    claims = json.loads(_b64url_decode(parts[1]))
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("header/claims is not a JSON object")
    return {"header": header, "claims": claims,
            "sig_len": len(parts[2]) if len(parts) > 2 else 0}


def audit_token(idx: int, tok: dict, now: float) -> list[dict]:
    """Deterministic checks of one token's content -> list of findings."""
    findings: list[dict] = []
    h, c = tok["header"], tok["claims"]
    alg = str(h.get("alg", "") or "")
    base = {"token_index": idx}
    if not alg or _NONE_RE.match(alg):
        findings.append({
            "check": "alg-none", "severity": "high", **base,
            "alg": alg or "(missing)",
            "message": "alg none/variant or missing — signature "
                       "verification can be skipped if the server accepts it",
        })
    if any(k in h for k in ("jwk", "jwks")):
        findings.append({
            "check": "jwk-header", "severity": "high", **base,
            "message": "inline key in the header (jwk/jwks) — an "
                       "attacker-supplied key substitution vector",
        })
    kid = str(h.get("kid", "") or "")
    if kid and (_KID_TRAV_RE.search(kid) or _KID_SQL_RE.search(kid)
                or _URL_RE.search(kid)):
        findings.append({
            "check": "kid-injection", "severity": "high", **base,
            "kid": kid[:MAX_EVIDENCE_CHARS],
            "message": "kid with a traversal/SQL/URL pattern — kid is used for "
                       "server key lookup, verify manually",
        })
    for key, chk in (("jku", "jku-header"), ("x5u", "x5u-header")):
        if key in h:
            findings.append({
                "check": chk, "severity": "medium", **base,
                "url": str(h[key])[:MAX_EVIDENCE_CHARS],
                "message": f"header {key} points to an external URL — "
                           "keys can be replaced by a third-party host, "
                           "match it against the legitimate JWKS host",
            })
    if alg in _ASYM_ALGS:
        findings.append({
            "check": "alg-asym-surface", "severity": "medium", **base,
            "alg": alg,
            "message": "asymmetric alg — the HS256 alg-confusion surface "
                       "(certainty = a live playbook test)",
        })
    exp = c.get("exp")
    iat = c.get("iat")
    if not isinstance(exp, (int, float)):
        findings.append({
            "check": "exp-missing", "severity": "medium", **base,
            "message": "no exp claim — the token never "
                       "expires",
        })
    else:
        if exp < now:
            findings.append({
                "check": "exp-stale", "severity": "low", **base,
                "exp": int(exp),
                "expired_days_ago": int((now - exp) / 86400),
                "message": "the token has already expired at audit time — "
                           "hygiene: dead tokens should not linger in "
                           "evidence/logs",
            })
        if isinstance(iat, (int, float)) \
                and exp - iat > 365 * 86400:
            findings.append({
                "check": "exp-long-lived", "severity": "low", **base,
                "age_days": int((exp - iat) / 86400),
                "message": "token lifetime > 1 year — rotation is not "
                           "enforced",
            })
    if tok["sig_len"] == 0:
        findings.append({
            "check": "signature-empty", "severity": "low", **base,
            "message": "token without a signature segment (2 segments / "
                       "empty segment)",
        })
    return findings


def _claim_evidence(c: dict) -> dict:
    out: dict = {}
    for k in ("iss", "aud", "sub"):
        v = c.get(k)
        if isinstance(v, (str, int)):
            out[k] = str(v)[:60]
    return out


def load_tokens(args: argparse.Namespace) -> tuple[list[str], str]:
    raws: list[str] = []
    src = ""
    if args.token:
        raws.extend(args.token)
        src = "cli"
    if args.tokens:
        p = Path(args.tokens)
        if not p.exists():
            raise FileNotFoundError(f"{args.tokens}: file not found")
        if p.stat().st_size > MAX_FILE_BYTES:
            raise ValueError(f"{args.tokens} > {MAX_FILE_BYTES} byte")
        text = p.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            raws.extend(line.split())
        src = str(args.tokens)
    return raws, src


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="OFFLINE audit of JWT token content (header/claims) "
                    "for alg-none/jwk/jku/x5u/kid vectors + exp "
                    "hygiene — zero network, no forging, read-only")
    ap.add_argument("--tokens", help="file containing tokens (1 token/"
                                     "segment per line)")
    ap.add_argument("--token", action="append",
                    help="token directly in the argument (repeatable)")
    ap.add_argument("--now", type=int, default=None,
                    help="reference unix epoch for exp (default: now)")
    ap.add_argument("--out", help="write the JSON result to this file")
    ap.add_argument("--fail-on", choices=["medium", "high"],
                    default="high")
    args = ap.parse_args(argv)

    if not args.tokens and not args.token:
        print("ERROR: need --tokens or --token", file=sys.stderr)
        return 2
    now = float(args.now) if args.now is not None else time.time()

    try:
        raws, src = load_tokens(args)
    except (OSError, ValueError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    parsed: list[tuple[int, dict]] = []
    broken: list[str] = []
    for i, raw in enumerate(raws):
        try:
            parsed.append((i, parse_token(raw)))
        except (ValueError, binascii.Error) as exc:
            if len(broken) < MAX_BROKEN_SAMPLES:
                broken.append(f"#{i}: {str(exc)[:60]} "
                              f"({raw[:20]}...)")
    if not parsed:
        print("ERROR: zero JWT tokens parsed from the input",
              file=sys.stderr)
        return 2

    findings: list[dict] = []
    alg_seen: dict[str, int] = {}
    for i, tok in parsed:
        findings.extend(audit_token(i, tok, now))
        alg = str(tok["header"].get("alg", "(missing)"))
        alg_seen[alg] = alg_seen.get(alg, 0) + 1

    stats = {
        "tokens_total": len(raws),
        "tokens_parsed": len(parsed),
        "alg_counts": dict(sorted(alg_seen.items())),
        "source": src,
    }
    notes: list[str] = [
        "token content audit is NOT signature verification — certainty of "
        "exploitation (alg confusion accepted by the server, jku fetched by "
        "the attacker) = a live JwtAlgConfusionPlaybook test",
        "sensitive claim content is not echoed in full (truncated evidence)",
    ]
    if broken:
        notes.append(f"{len(broken)} broken tokens recorded in meta "
                     "(not silently dropped)")
    findings.sort(key=lambda f: (f["check"], f["token_index"]))
    order = {"high": 0, "medium": 1, "info": 2, "low": 3}
    result = {
        "schema": SCHEMA,
        "findings": findings,
        "stats": stats,
        "notes": notes,
        "meta": {"broken_samples": broken,
                 "fail_on": args.fail_on,
                 "now": int(now)},
    }
    out = json.dumps(result, ensure_ascii=False, sort_keys=True,
                     indent=2)
    if args.out:
        Path(args.out).write_text(out + "\n", encoding="utf-8")
    else:
        print(out)
    gate = order[args.fail_on]
    hit = any(order[f["severity"]] <= gate for f in findings)
    return 1 if hit else 0


if __name__ == "__main__":
    sys.exit(main())
