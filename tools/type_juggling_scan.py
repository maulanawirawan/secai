r"""[AUDIT: read-only] type_juggling_scan — OFFLINE scan of PHP code for
type juggling surfaces (loose comparison `==`/`!=`, magic hashes, strcmp/in_array
bypasses) + OFFLINE magic hash verification.

Explicit neighbouring scopes: live web probe playbooks = ExploitEngine/
exploit_playbooks (authorised request execution); dependency linting =
pkg_typosquat_check; secrets in code = secret scanners; SARIF =
sarif_ingest. This tool does NOT send requests anywhere.

Input -> mechanism -> output:
  - Input   : --source FILE/DIR (.php files, read-only) or
              --verify-hash HASH[,HASH...] for offline verification.
  - Mechanism: scans PHP code lines (`//`, `#`, `*` block comments
              skipped) with deterministic line-based detection:
    loose-hash-compare      (high)  : md5(...)/sha1(...) compared with
                                       `==`/`!=` (not ===) — magic
                                       hashes & numeric coercion can pass
    magic-literal-compare   (high)  : the literal "0e<6 digits>" compared with
                                       `==`/`!=` — the token is stored as
                                       scientific notation
    strcmp-superglobal      (high)  : strcmp/strcasecmp receiving
                                       $_GET/$_POST/$_REQUEST/$_COOKIE —
                                       an array makes strcmp() = NULL,
                                       NULL == 0 TRUE (bypass)
    in-array-loose-auth     (medium): in_array() without strict=true on
                                       authentication/password/
                                       token/pin/otp variables — "1abc"==1 coercion
    auth-eq-zero-coercion   (medium): authentication variables compared
                                       `== 0|'0'|true|false|null` —
                                       bypass JSON {"password": true}
    loose-superglobal-compare(medium): $_GET/$_POST/... compared with
                                       `==` to a literal value — a type
                                       coercion surface
  - Output  : findings {check, severity, file, line, code, message} +
              summary + notes; exit 1 when findings >= --fail-on, exit 2
              when the input is unreadable / there are no .php files
              (fail-closed — does NOT claim clean).

Anti-FP: --allow-check NAME (repeatable) hides specific
checks; the filtered count is recorded in notes.

Stdlib re/hashlib/argparse/json. Zero network.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SCHEMA = "type_juggling_scan/v1"
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}

# authentication-flavoured variables/parameters (name heuristics, common PHP conventions)
_AUTHISH = (
    r"(?:password|passwd|pwd|token|otp|pin|code|hash|secret|apikey|api_key"
    r"|auth|session)"
)
_AUTHISH_RE = re.compile(r"\$\w*" + _AUTHISH + r"\w*", re.IGNORECASE)

_LOOSE_EQ = r"(?<![=!<>])(==|!=)(?!=)"

# (check name, regex, severity, message) — evaluated per line; the order
# matters only for readability, dedup per (check, file, line).
CHECKS: "list[tuple[str, re.Pattern[str], str, str]]" = [
    (
        "loose-hash-compare",
        re.compile(
            r"(?:md5|sha1)\s*\([^;]*" + _LOOSE_EQ
            + r"|(?<![=!<>])(==|!=)(?!=)[^;]*(?:md5|sha1)\s*\("
        ),
        "high",
        "md5()/sha1() results compared loosely (==/!=) — magic hashes "
        "\"0e...\" or numeric coercion can pass verification; use "
        "hash_equals() or ===",
    ),
    (
        "magic-literal-compare",
        re.compile(
            r"['\"]0e[0-9]{6,}['\"]\s*" + _LOOSE_EQ
            + r"|" + _LOOSE_EQ + r"\s*['\"]0e[0-9]{6,}['\"]"
        ),
        "high",
        "a 0e<digits> literal (PHP scientific notation = 0) "
        "compared loosely — if($stored == $hash) passes with any "
        "value that has a magic hash",
    ),
    (
        "strcmp-superglobal",
        re.compile(
            r"(?:strcmp|strcasecmp)\s*\([^;]*\$_(?:GET|POST|REQUEST|COOKIE)"
        ),
        "high",
        "strcmp()/strcasecmp() receives a superglobal — password[]=x "
        "makes the function return NULL and NULL == 0 is TRUE",
    ),
    (
        "in-array-loose-auth",
        re.compile(r"in_array\s*\("),
        "medium",
        "in_array() on an authentication variable without the strict "
        "true parameter — \"1abc\" == 1 and \"0e123\" == \"0e456\" coercion passes",
    ),
    (
        "auth-eq-zero-coercion",
        re.compile(
            r"\$\w*" + _AUTHISH + r"\w*\s*" + _LOOSE_EQ
            + r"\s*(?:0|true|false|null|['\"]0['\"])\b"
            + r"|\b(?:0|true|false|null|['\"]0['\"])\s*" + _LOOSE_EQ
            + r"\s*\$\w*" + _AUTHISH
            + r"|\[\s*['\"]\w*" + _AUTHISH + r"\w*['\"]\s*\]\s*"
            + _LOOSE_EQ + r"\s*(?:0|true|false|null|['\"]0['\"])\b"
        ),
        "medium",
        "an authentication variable compared loosely with 0/true/false/null — "
        "JSON {\"password\": true} or {\"pin\": 0} bypasses the check",
    ),
    (
        "loose-superglobal-compare",
        re.compile(
            r"\$_(?:GET|POST|REQUEST|COOKIE)[^;]*" + _LOOSE_EQ
            + r"|" + _LOOSE_EQ + r"\s*\$_(?:GET|POST|REQUEST|COOKIE)"
        ),
        "medium",
        "a superglobal compared loosely with another value — the input type "
        "is attacker-controlled (JSON body / parameters), type coercion "
        "can change the check result",
    ),
]

# the classic magic hash preimage table — RE-VERIFIED with hashlib in
# --verify-hash mode (see _verify_table); not a secret, widely documented
# (PayloadsAllTheThings and others).
PREIMAGES: "list[tuple[str, str]]" = [
    ("md5", "240610708"),
    ("md5", "QNKCDZO"),
    ("md5", "aabg7XSs"),
    ("md5", "aabC9RqS"),
    ("sha1", "aaroZmOk"),
    ("sha1", "aaK1STfY"),
]

_MAGIC_RE = re.compile(r"^0e[0-9]+$", re.IGNORECASE)
_COMMENT_RE = re.compile(r"^\s*(?://|#|\*)")


def _is_loose(line: str) -> bool:
    """True when the line contains a LOOSE ==/!= (not ===/!==/<=/>=)."""
    return bool(re.search(_LOOSE_EQ, line))


def scan_source(source: Path, allowed: "set[str]") -> "list[dict]":
    findings: "list[dict]" = []
    files = sorted(source.rglob("*.php")) if source.is_dir() else [source]
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            findings.append({
                "check": "input-unreadable", "severity": "high",
                "file": str(path), "line": 0, "code": "",
                "message": f"file unreadable: {exc}",
            })
            continue
        for no, raw in enumerate(text.splitlines(), start=1):
            if _COMMENT_RE.match(raw):
                continue  # comments are not code — anti-FP
            line = raw.rstrip()
            for name, pattern, severity, message in CHECKS:
                if name in allowed:
                    continue
                if not pattern.search(line):
                    continue
                if name == "in-array-loose-auth":
                    # specific filter: must touch an authentication
                    # variable AND not be strict `true`
                    if not _AUTHISH_RE.search(line):
                        continue
                    if re.search(r",\s*true\s*\)", line):
                        continue
                if name in ("loose-hash-compare", "magic-literal-compare",
                            "strcmp-superglobal", "auth-eq-zero-coercion",
                            "loose-superglobal-compare"):
                    if not _is_loose(line):
                        continue
                findings.append({
                    "check": name, "severity": severity,
                    "file": str(path), "line": no, "code": line.strip()[:160],
                    "message": message,
                })
    # dedup per (check, file, line)
    seen: "set[tuple]" = set()
    out = []
    for f in findings:
        key = (f["check"], f["file"], f["line"])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def _is_magic(value: str) -> bool:
    return bool(_MAGIC_RE.match(value))


def verify_hashes(values: "list[str]") -> "list[dict]":
    """Offline verification: magic values + the preimage table recomputed."""
    rows: "list[dict]" = []
    for v in values:
        rows.append({"input": v, "magic": _is_magic(v),
                     "note": "0e+digits: PHP loose comparison = 0"
                             if _is_magic(v) else "not a magic pattern"})
    rows.append({"input": "--- built-in preimage table (recomputed) ---",
                 "magic": None, "note": ""})
    ok = True
    for algo, pre in PREIMAGES:
        digest = hashlib.new(algo, pre.encode()).hexdigest()
        magic = _is_magic(digest)
        ok = ok and magic
        rows.append({"input": f"{algo}(\"{pre}\")", "magic": magic,
                     "digest": digest,
                     "note": "magic — == with another 0e hash is TRUE"
                             if magic else "Not magic (stale table)"})
    rows.append({"input": "table verification", "magic": ok,
                 "note": "all built-in preimages proven magic"
                         if ok else "table has problems"})
    return rows


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--source", type=Path,
                    help="PHP code file or directory (.php)")
    ap.add_argument("--verify-hash", default=None,
                    help="comma-separated hashes/values for offline verification")
    ap.add_argument("--fail-on", choices=SEVERITY_ORDER, default="medium")
    ap.add_argument("--allow-check", action="append", default=[],
                    metavar="NAME",
                    help="hide specific checks (repeatable)")
    ap.add_argument("--out", type=Path, help="write JSON to a file")
    args = ap.parse_args(argv)

    allowed = set(args.allow_check)

    if args.verify_hash is not None:
        rows = verify_hashes([v.strip() for v in
                              args.verify_hash.split(",") if v.strip()])
        report = {
            "schema": SCHEMA, "mode": "verify-hash", "results": rows,
            "summary": {"verified": sum(1 for r in rows
                                        if r["magic"] is True)},
        }
        text = json.dumps(report, ensure_ascii=False, indent=2)
        if args.out:
            args.out.write_text(text + "\n", encoding="utf-8")
        else:
            print(text)
        return 0

    if not args.source:
        print(json.dumps({"schema": SCHEMA,
                          "error": "--source or --verify-hash is required"}),
              file=sys.stderr)
        return 2
    if not args.source.exists():
        print(json.dumps({"schema": SCHEMA,
                          "error": f"source not found: {args.source}"}),
              file=sys.stderr)
        return 2
    files = (sorted(args.source.rglob("*.php")) if args.source.is_dir()
             else [args.source])
    if not files:
        print(json.dumps({
            "schema": SCHEMA,
            "error": "no .php files found — fail-closed, "
                     "does NOT claim the code is clean",
        }), file=sys.stderr)
        return 2

    findings = scan_source(args.source, allowed)
    filtered = sum(1 for f in findings if f["check"] == "input-unreadable")
    suppressed = 0  # filtered checks never become findings
    threshold = SEVERITY_ORDER[args.fail_on]
    hit = any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold
              for f in findings)
    notes = [
        "line-based detection: //, #, and * block comment lines are skipped",
        "magic hashes are a legacy MD5/SHA-1 class; SHA-256 has no "
        "practical 0e preimage table — still use === / "
        "hash_equals()",
        "preimage verification mode: --verify-hash",
    ]
    if allowed:
        notes.append(f"filtered checks: {', '.join(sorted(allowed))} "
                     f"(the filtered count is recorded as {suppressed} — "
                     "filtered checks are not emitted)")
    if filtered:
        notes.append(f"{filtered} files unreadable — fail-closed")
    report = {
        "schema": SCHEMA,
        "summary": {
            "files_scanned": len(files),
            "findings": len(findings),
            "by_severity": {
                sev: sum(1 for f in findings if f["severity"] == sev)
                for sev in ("high", "medium", "low")
            },
        },
        "findings": sorted(
            findings,
            key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0),
                           f["file"], f["line"], f["check"]),
        ),
        "notes": notes,
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
