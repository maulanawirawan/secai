r"""[AUDIT: read-only] crypto_inventory_scan — OFFLINE crypto inventory
(CBOM-lite) from a tree of text files: algorithm tokens in code/config/
IaC are classified as quantum-vulnerable (Shor), weak-legacy and
post-quantum; migration priority is computed with Mosca's inequality (data
lifetime + migration time vs CRQC estimate).

Classification basis (FIPS 203/204/205 + NIST SP 1800-38):
  - asym-shor    : RSA/DSA/DH/ECDH/ECDSA/EdDSA & classic curves — broken
                   by Shor once a CRQC exists; replace with ML-KEM/ML-DSA;
                   this is the ONLY class that must be migrated
  - weak-legacy  : DES/3DES/RC4/MD5/SHA-1 — weak EVEN without a CRQC
                   (lead; non-crypto hashes such as checksums may be legitimate)
  - grover-note  : strong AES/SHA family — merely weakened by Grover
                   (quadratic); recorded in the inventory, NOT a finding
  - pqc          : ML-KEM(Kyber)/ML-DSA(Dilithium)/SLH-DSA(SPHINCS+)/
                   FN-DSA(Falcon)/LMS/XMSS/hybrid X25519MLKEM768 — safe
JWS/JWT alg names (RS256/PS256/ES*/EdDSA) are mapped too (peer domain:
jwt_token_audit checks token CONTENT; this tool sweeps code/config).

Explicit neighbouring domains: X.509 certificate content = cert_chain_audit,
PEM private key blocks = repo_secret_scan (PEM headers are summarised in
summary, not findings), dependency CVEs = dependency_cve. This tool covers only
algorithm TOKENS in the scanned text files — not binary analysis,
not live negotiation (ssl_tls_analyzer/tls_cipher_suites_checker).

Input -> mechanism -> output:
  - Input   : --scan PATH... (file or directory, repeatable) — text
              <= --max-bytes per file (default 2MB); binary (NUL byte)
              / non-UTF8 skipped and COUNTED explicitly.
  - Mechanism: whole-word regex per token -> classification -> findings
              dedup'd per (file, algorithm) + inventory per
              algorithm (class, file count, examples) + Mosca:
              priority when data_lifetime + migration > crqc_years.
  - Output  : findings {check, severity, object, field, line, message} +
              inventory + mosca + notes + errors; exit 1 when findings
              >= --fail-on (default medium), exit 2 when a path is absent.

Checks:
  asym-shor-token   (medium): classic asymmetric token found — migration
                              LEAD; verify actual usage
  weak-legacy-token (medium): DES/3DES/RC4/MD5/SHA-1 — check context
                              (non-crypto hashes may be legitimate)
Fail-closed: a tree with no scanned text file at all = explicit
            note in notes (empty result is NOT cleanliness); path
            missing = exit 2.

Usage:
  python tools/crypto_inventory_scan.py --scan src/ --scan deploy.yaml
  python tools/crypto_inventory_scan.py --scan . --data-lifetime-years 15
Exit: 0 done; 1 findings fail the threshold; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.crypto-inventory-scan/1"
MAX_FILES_LISTED = 5

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}

# --- token table -> (class, canonical name, replacement note) ------------
# Whole-word, case-insensitive; explicit tokens only (anti-FP: no
# generic words like "encryption"/"key" without an algorithm name).

SHOR_TOKENS = {
    "rsa": ("asym-shor", "RSA", "ML-DSA (signatures) / ML-KEM (key exchange)"),
    "rs256": ("asym-shor", "JWS RS256 (RSA)", "ML-DSA / PS-style PQC"),
    "rs384": ("asym-shor", "JWS RS384 (RSA)", "ML-DSA"),
    "rs512": ("asym-shor", "JWS RS512 (RSA)", "ML-DSA"),
    "ps256": ("asym-shor", "JWS PS256 (RSA-PSS)", "ML-DSA"),
    "ps384": ("asym-shor", "JWS PS384 (RSA-PSS)", "ML-DSA"),
    "ps512": ("asym-shor", "JWS PS512 (RSA-PSS)", "ML-DSA"),
    "dsa": ("asym-shor", "DSA", "ML-DSA"),
    "ecdsa": ("asym-shor", "ECDSA", "ML-DSA"),
    "es256": ("asym-shor", "JWS ES256 (EC)", "ML-DSA"),
    "es384": ("asym-shor", "JWS ES384 (EC)", "ML-DSA"),
    "es512": ("asym-shor", "JWS ES512 (EC)", "ML-DSA"),
    "eddsa": ("asym-shor", "JWS EdDSA (Ed25519/Ed448)", "ML-DSA"),
    "ed25519": ("asym-shor", "Ed25519", "ML-DSA"),
    "ed448": ("asym-shor", "Ed448", "ML-DSA"),
    "ecdh": ("asym-shor", "ECDH", "ML-KEM / hybrid X25519MLKEM768"),
    "ecdhe": ("asym-shor", "ECDHE", "ML-KEM / hybrid"),
    "x25519": ("asym-shor", "X25519 (classic, non-hybrid)", "X25519MLKEM768"),
    "x448": ("asym-shor", "X448", "ML-KEM / hybrid"),
    "curve25519": ("asym-shor", "Curve25519", "ML-KEM / hybrid"),
    "secp256r1": ("asym-shor", "secp256r1/P-256", "ML-KEM / ML-DSA"),
    "prime256v1": ("asym-shor", "prime256v1/P-256", "ML-KEM / ML-DSA"),
    "secp384r1": ("asym-shor", "secp384r1/P-384", "ML-KEM / ML-DSA"),
    "secp521r1": ("asym-shor", "secp521r1/P-521", "ML-KEM / ML-DSA"),
    "elgamal": ("asym-shor", "ElGamal", "ML-KEM"),
    "diffie-hellman": ("asym-shor", "finite-field DH", "ML-KEM"),
    "dh": ("asym-shor", "DH (whole word — verify context)",
           "ML-KEM"),
}

WEAK_TOKENS = {
    "md5": ("weak-legacy", "MD5", "SHA-256/SHA-3"),
    "sha1": ("weak-legacy", "SHA-1", "SHA-256/SHA-3"),
    "sha-1": ("weak-legacy", "SHA-1", "SHA-256/SHA-3"),
    "des": ("weak-legacy", "single DES", "AES-256"),
    "3des": ("weak-legacy", "3DES/TDES", "AES-256"),
    "tdes": ("weak-legacy", "3DES/TDES", "AES-256"),
    "des-ede": ("weak-legacy", "DES-EDE", "AES-256"),
    "rc4": ("weak-legacy", "RC4", "AES-256-GCM / ChaCha20"),
    "rc2": ("weak-legacy", "RC2", "AES-256-GCM"),
    "blowfish": ("weak-legacy", "Blowfish", "AES-256-GCM"),
}

GROVER_TOKENS = {
    "aes-128": ("grover-note", "AES-128", "AES-256"),
    "aes128": ("grover-note", "AES-128", "AES-256"),
    "aes-256": ("grover-note", "AES-256", "-"),
    "aes256": ("grover-note", "AES-256", "-"),
    "aes": ("grover-note", "AES (key size not stated)",
            "AES-256 for the long term"),
    "chacha20": ("grover-note", "ChaCha20 (256-bit key)", "-"),
    "sha-224": ("grover-note", "SHA-224", "SHA-256+"),
    "sha224": ("grover-note", "SHA-224", "SHA-256+"),
    "sha-256": ("grover-note", "SHA-256", "SHA-384/512 for the long term"),
    "sha256": ("grover-note", "SHA-256", "SHA-384/512 for the long term"),
    "sha-384": ("grover-note", "SHA-384", "-"),
    "sha384": ("grover-note", "SHA-384", "-"),
    "sha-512": ("grover-note", "SHA-512", "-"),
    "sha512": ("grover-note", "SHA-512", "-"),
    "sha3": ("grover-note", "SHA-3", "-"),
    "sha3-256": ("grover-note", "SHA-3-256", "-"),
    "sha3-384": ("grover-note", "SHA-3-384", "-"),
    "sha3-512": ("grover-note", "SHA-3-512", "-"),
    "hmac": ("grover-note", "HMAC", "-"),
    "hs256": ("grover-note", "JWS HS256 (HMAC-SHA256)", "-"),
    "hs384": ("grover-note", "JWS HS384", "-"),
    "hs512": ("grover-note", "JWS HS512", "-"),
}

PQC_TOKENS = {
    "ml-kem": ("pqc", "ML-KEM (FIPS 203)", None),
    "mlkem": ("pqc", "ML-KEM (FIPS 203)", None),
    "kyber": ("pqc", "ML-KEM/CRYSTALS-Kyber", None),
    "ml-dsa": ("pqc", "ML-DSA (FIPS 204)", None),
    "mldsa": ("pqc", "ML-DSA (FIPS 204)", None),
    "dilithium": ("pqc", "ML-DSA/CRYSTALS-Dilithium", None),
    "slh-dsa": ("pqc", "SLH-DSA (FIPS 205)", None),
    "slhdsa": ("pqc", "SLH-DSA (FIPS 205)", None),
    "sphincs": ("pqc", "SLH-DSA/SPHINCS+", None),
    "fn-dsa": ("pqc", "FN-DSA (Falcon)", None),
    "xmss": ("pqc", "XMSS", None),
    "x25519mlkem768": ("pqc", "hybrid X25519MLKEM768", None),
    "x25519mlkem512": ("pqc", "hybrid X25519MLKEM512", None),
    "x25519kyber768": ("pqc", "hybrid draft X25519Kyber768", None),
    "secp256r1mlkem768": ("pqc", "hybrid SecP256r1MLKEM768", None),
}

ALL_TABLES = (SHOR_TOKENS, WEAK_TOKENS, GROVER_TOKENS, PQC_TOKENS)

# combined: token -> (class, canonical name, replacement)
TOKEN_INFO: "dict[str, tuple[str, str, str | None]]" = {}
for _tbl in ALL_TABLES:
    TOKEN_INFO.update(_tbl)

CANON_TO_TOKEN: "dict[str, str]" = {
    info[1]: tok for tok, info in TOKEN_INFO.items()}

RE_PEM_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")


def _compile_patterns() -> "dict[str, re.Pattern]":
    """Whole word with one allowance: a '-number'/'-mode' suffix is valid
    (ML-KEM-768, aes-128-gcm, rsa-2048); followed by a LETTER or UNDERSCORE =
    not a token (md5sum, des_list, rsaparam — anti-FP). Tokens
    ENDING in a digit must not be followed by another digit (sha3 ≠ sha384)."""
    pats = {}
    for token in TOKEN_INFO:
        neg = r"(?![A-Za-z_0-9])" if token[-1].isdigit() \
            else r"(?![A-Za-z_])"
        pats[token] = re.compile(r"(?<![A-Za-z0-9_])"
                                 + re.escape(token)
                                 + neg,
                                 re.IGNORECASE)
    return pats


def iter_text_files(paths: "list[Path]", max_bytes: int,
                    errors: "list[str]") -> "tuple[list[tuple[Path, str]], int, int]":
    """Walk the tree -> [(path, text)], number of binaries skipped, number
    of oversize files skipped. Non-UTF8/binary counted explicitly."""
    out: "list[tuple[Path, str]]" = []
    skipped_binary = 0
    skipped_size = 0

    def handle(p: Path) -> None:
        nonlocal skipped_binary, skipped_size
        try:
            size = p.stat().st_size
            if size > max_bytes:
                skipped_size += 1
                return
            data = p.read_bytes()
        except OSError as exc:
            errors.append(f"{p}: unreadable ({exc})")
            return
        if b"\x00" in data[:8192]:
            skipped_binary += 1
            return
        try:
            out.append((p, data.decode("utf-8")))
        except UnicodeDecodeError:
            skipped_binary += 1

    for base in paths:
        if base.is_dir():
            for p in sorted(base.rglob("*")):
                if p.is_file():
                    handle(p)
        elif base.is_file():
            handle(base)
        else:
            errors.append(f"{base}: does not exist — skipped (fail-closed "
                          "if ALL paths are like that, see scanned)")
    return out, skipped_binary, skipped_size


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scan", action="append", type=Path, default=[],
                    metavar="PATH",
                    help="file/directory to scan (repeatable)")
    ap.add_argument("--max-bytes", type=int, default=2 * 1024 * 1024,
                    metavar="N")
    ap.add_argument("--data-lifetime-years", type=float, default=None,
                    metavar="YRS",
                    help="longest secret-data lifetime in this asset "
                         "(Mosca; without it priority is not computed)")
    ap.add_argument("--crqc-years", type=float, default=10.0,
                    metavar="YRS",
                    help="estimated years until CRQC (default 10)")
    ap.add_argument("--migration-years", type=float, default=2.0,
                    metavar="YRS",
                    help="estimated migration time (default 2)")
    ap.add_argument("--allow-alg", action="append", default=[],
                    metavar="TOKEN",
                    help="excluded algorithm (deliberate, recorded)")
    ap.add_argument("--allow-check", action="append", default=[],
                    metavar="NAME", help="skipped check (recorded)")
    ap.add_argument("--fail-on", choices=SEVERITY_ORDER, default="medium")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)

    errors: "list[str]" = []
    findings: "list[dict]" = []
    notes_out: "list[str]" = []

    def add(check, severity, obj, field, line, message):
        if check in args.allow_check:
            return
        findings.append({"check": check, "severity": severity,
                         "object": obj, "field": field,
                         "line": line, "message": message})

    if not args.scan:
        print(json.dumps({
            "schema": SCHEMA,
            "error": "give at least one --scan PATH — fail-closed",
        }), file=sys.stderr)
        return 2

    patterns = _compile_patterns()
    allow_alg = {t.lower() for t in args.allow_alg}

    if all(not p.exists() for p in args.scan):
        print(json.dumps({
            "schema": SCHEMA,
            "error": "no --scan PATH exists — fail-closed",
        }), file=sys.stderr)
        return 2

    files, skipped_binary, skipped_size = iter_text_files(
        args.scan, args.max_bytes, errors)

    # per (file, canonical token) -> first line; per token -> file set
    hit_line: "dict[tuple[str, str], int]" = {}
    hit_files: "dict[str, set[str]]" = {}
    pem_files: "set[str]" = set()

    for p, text in files:
        rel = str(p)
        for ln, line in enumerate(text.splitlines(), 1):
            if RE_PEM_KEY.search(line):
                pem_files.add(rel)
            if not line:
                continue
            # collect every candidate with its span, then accept longest-
            # match-wins: "ML-DSA-65" = ml-dsa (pqc), NOT dsa (shor)
            cands: "list[tuple[int, int, str]]" = []
            for token, pat in patterns.items():
                if token in allow_alg:
                    continue
                if token.lower() not in line.lower():
                    continue
                for m in pat.finditer(line):
                    cands.append((m.start(), m.end(), token))
            accepted: "list[tuple[int, int, str]]" = []
            for s, e, tok in sorted(
                    cands, key=lambda c: (-(c[1] - c[0]), c[0])):
                if any(s < oe and os_ < e for os_, oe, _ in accepted):
                    continue
                accepted.append((s, e, tok))
            for _s, _e, tok in accepted:
                cls, canon, _repl = TOKEN_INFO[tok]
                key = (rel, canon)
                if key not in hit_line:
                    hit_line[key] = ln
                hit_files.setdefault(canon, set()).add(rel)

    for (rel, canon), ln in sorted(hit_line.items(),
                                   key=lambda kv: (kv[0][0], kv[0][1])):
        token = CANON_TO_TOKEN[canon]
        cls, _canon2, repl = TOKEN_INFO[token]
        if cls == "asym-shor" and repl:
            add("asym-shor-token", "medium", rel, canon, ln,
                f"'{canon}' is broken by Shor once a CRQC exists — "
                f"migration candidate to {repl}; token only = LEAD, verify "
                "actual usage (certificate domain = cert_chain_audit)")
        elif cls == "weak-legacy":
            add("weak-legacy-token", "medium", rel, canon, ln,
                f"'{canon}' is weak EVEN without a CRQC — check context; "
                "non-crypto hashes (checksum) may be legitimate; replacement: "
                f"{repl}")

    # inventory (all classes, including grover/pqc)
    inventory = {}
    for canon, files_set in sorted(hit_files.items()):
        cls = TOKEN_INFO[CANON_TO_TOKEN[canon]][0]
        sample = sorted(files_set)[:MAX_FILES_LISTED]
        inventory[canon] = {
            "class": cls,
            "files": len(files_set),
            "examples": sample,
        }

    mosca = None
    if args.data_lifetime_years is not None:
        total = args.data_lifetime_years + args.migration_years
        mosca = {
            "data_lifetime_years": args.data_lifetime_years,
            "migration_years": args.migration_years,
            "crqc_years": args.crqc_years,
            "hndl_priority": total > args.crqc_years,
            "rule": "data_lifetime + migration > crqc_years = priority",
        }
        if mosca["hndl_priority"]:
            notes_out.insert(0, "HNDL: this data is still readable when a CRQC "
                             f"arrives ({total:.0f} > {args.crqc_years:.0f} "
                             "years) — asym-shor migration goes first")
        else:
            notes_out.insert(0, "HNDL: below the Mosca line "
                             f"({total:.0f} <= {args.crqc_years:.0f} "
                             "years) — still record it, do not ignore")
    else:
        notes_out.append("Mosca not computed — give "
                         "--data-lifetime-years for HNDL priority")

    if pem_files:
        notes_out.append(
            f"{len(pem_files)} files contain a PEM private key block "
            f"({', '.join(sorted(pem_files)[:3])}"
            f"{'…' if len(pem_files) > 3 else ''}) — domain of "
            "repo_secret_scan, not a finding of this tool")
    if not files:
        notes_out.append("NO text file scanned — empty result "
                         "is NOT cleanliness (fail-closed, check the path)")
    if skipped_binary:
        notes_out.append(f"{skipped_binary} binary/non-UTF8 files "
                         "skipped (counted, not silent)")
    if skipped_size:
        notes_out.append(f"{skipped_size} files > --max-bytes skipped")
    if args.allow_alg:
        notes_out.append("whitelisted algorithms: "
                         + ", ".join(sorted(allow_alg)))
    if args.allow_check:
        notes_out.append("check filtered: "
                         + ", ".join(sorted(args.allow_check)))
    notes_out.extend([
        "scans text TOKENS — not proof of actual crypto usage; "
        "verify manually before reporting",
        "strong AES/SHA is only weakened by Grover (quadratic) — recorded in "
        "inventory, not a migration finding",
        "live steps (OpenSSL ML-KEM/ML-DSA, hybrid TLS) = internal reference "
        "runbook, outside the tool",
    ])

    threshold = SEVERITY_ORDER[args.fail_on]
    hit = any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold
              for f in findings)
    report = {
        "schema": SCHEMA,
        "summary": {
            "files_scanned": len(files),
            "skipped_binary": skipped_binary,
            "skipped_size": skipped_size,
            "algorithms": len(inventory),
            "findings": len(findings),
            "by_severity": {
                sev: sum(1 for f in findings if f["severity"] == sev)
                for sev in ("high", "medium", "low")
            },
        },
        "mosca": mosca,
        "inventory": inventory,
        "findings": sorted(
            findings,
            key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0),
                           f["object"], f["line"])),
        "notes": notes_out,
        "errors": errors,
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
