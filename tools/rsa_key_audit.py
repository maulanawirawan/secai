r"""[AUDIT: read-only] rsa_key_audit — OFFLINE audit of RSA key strength & storage
(PEM PKCS#1/PKCS#8/SPKI, OpenSSH private, SSH public keys)
per NIST SP 800-57: modulus size, exponent, passphrase and file
permissions. WITHOUT executing/touching the crypto material any further.

Explicitly split domains:
  - cert_chain_audit : X.509 certificates (chain, expiry, signature
    algorithm) — already checks short RSA ON certificates. This tool serves
    BARE KEYS (private/public key files, authorized_keys) that have no
    certificate — a different input class.
  - ssl_tls_analyzer / tls_cipher_suites_checker : live target
    negotiation — outside this offline tool's class.

Input -> mechanism -> output:
  - Input : --key FILE[,FILE...] and/or --dir DIR (any extension;
            files are format-detected, not guessed from the name).
            --min-bits (default 2048) — below this = a high finding.
  - Mechanism: (1) PEM armor -> base64 -> DER; (2) minimal ASN.1
            walker: PKCS#1 private (n=2nd INTEGER, e=3rd), PKCS#1
            public (n,e), PKCS#8 private (OID rsaEncryption -> OCTET
            STRING -> PKCS#1), SPKI public (BIT STRING -> PKCS#1
            public), OpenSSH private (magic "openssh-key-v1" + cipher
            name), SSH public key wire format ("ssh-rsa" + mpint e + mpint
            n); (3) deterministic checks below.
  - Checks : rsa-small          (high)  : bits < --min-bits (1024 =
            practical factoring; NIST 800-57: >=2048 for 112-bit).
            rsa-recommend-2030 (info) : 2048 <= bits < 3072 — safe
            until 2030; >=3072 for post-2030 (note, not a failure).
            weak-exponent       (high)  : e == 3 (PKCS#1 v1.5 vulnerable);
            e not 3/65537       (info)  : unusual.
            private-no-passphrase (medium): private PEM without ENCRYPTED
            (PKCS#8 "BEGIN PRIVATE KEY", PKCS#1 "BEGIN RSA PRIVATE
            KEY", or OpenSSH cipher=none).
            open-permissions    (medium): POSIX group/other can read
            the private key (Windows: skipped, recorded in meta).
            parse-failed        (counted in meta, not a finding;
            fail-closed — NEVER treated as "not a key = safe").
  - Output: findings.json (secai contract) + meta key size
            distribution; every finding carries a short poc (bit length,
            exponent, format) = arithmetic parse evidence.

Verdict: key structure facts proven from the artifact -> status
confirmed, evidence_kind "arithmetic", verdict L3 DETERMINISTICALLY_
VERIFIED with a non-empty poc (the make_finding contract is met).

Fail-closed: file missing / no key parsed -> exit 2;
other files (EC/DSA/certificates/non-keys) are recorded as skipped with a reason,
not silently. ZERO network.

Usage:
  python tools/rsa_key_audit.py --key id_rsa,id_rsa.pub --out f.json
  python tools/rsa_key_audit.py --dir keys/ --min-bits 2048
Exit: 0 clean, 1 findings, 2 input error.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import os
import re
import stat
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from findings import make_finding, write_findings  # noqa: E402

SCHEMA = "secai.rsa-key-audit/1"
MAX_FILE_BYTES = 8 * 1024 * 1024
MIN_BITS_DEFAULT = 2048
RE_2030 = 3072  # NIST 800-57: >=3072 for 128-bit (post-2030)
STD_EXPONENT = 65537

RE_PEM = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+?)-----\s*(.*?)-----END \1-----", re.S)
SSH_KEY_TYPES = ("ssh-rsa", "ssh-ed25519", "ssh-dss",
                 "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                 "ecdsa-sha2-nistp521")


# ---------------------------------------------------------------- DER
class DERError(ValueError):
    pass


def _der_read_len(buf: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(buf):
        raise DERError("len out of range")
    b = buf[pos]
    pos += 1
    if b < 0x80:
        return b, pos
    n = b & 0x7F
    if n == 0 or n > 4 or pos + n > len(buf):
        raise DERError("unreasonable DER length")
    length = int.from_bytes(buf[pos:pos + n], "big")
    return length, pos + n


def der_children(buf: bytes) -> list[tuple[int, bytes]]:
    """Parse a TLV STREAM -> [(tag, value_bytes), ...] (minimal: only
    the structures RSA uses; not a general ASN.1 parser)."""
    out = []
    pos = 0
    while pos < len(buf):
        if pos + 2 > len(buf):
            raise DERError("DER structure truncated")
        tag = buf[pos]
        length, pos2 = _der_read_len(buf, pos + 1)
        if pos2 + length > len(buf):
            raise DERError("value exceeds the buffer")
        out.append((tag, buf[pos2:pos2 + length]))
        pos = pos2 + length
    return out


def _seq_contents(buf: bytes) -> bytes:
    """buf = one whole SEQUENCE TLV -> return its CONTENT; a TLV stream
    -> as is. This keeps der_children callers always
    working on a stream, not on the 0x30 tag wrapper."""
    if buf and buf[0] == 0x30:
        _, pos2 = _der_read_len(buf, 1)
        return buf[pos2:]
    return buf


def _ints_from_pkcs1(buf: bytes) -> tuple[int, int] | None:
    """PKCS#1: private = SEQUENCE{version, n, e, ...} (first 3
    INTEGERs), public = SEQUENCE{n, e} (2 INTEGERs). -> (n, e)."""
    try:
        children = der_children(_seq_contents(buf))
    except DERError:
        return None
    ints = [v for t, v in children if t == 0x02]
    if len(ints) >= 3:  # private: version, n, e
        n, e = ints[1], ints[2]
    elif len(ints) == 2:  # public: n, e
        n, e = ints[0], ints[1]
    else:
        return None
    n = int.from_bytes(n, "big")
    e = int.from_bytes(e, "big")
    if n <= 0 or e <= 0:
        return None
    return n, e


def _pem_body(body_b64: str) -> bytes | None:
    try:
        return base64.b64decode("".join(body_b64.split()), validate=True)
    except (binascii.Error, ValueError):
        return None


def parse_pem_key(text: str) -> dict | None:
    """Return RSA key info from PEM, or None when it is not one."""
    m = RE_PEM.search(text)
    if not m:
        return None
    pem_type = m.group(1).strip().upper()
    body = _pem_body(m.group(2))
    if body is None:
        return {"kind": "pem-unreadable", "pem_type": pem_type}
    info: dict = {"pem_type": pem_type}
    if pem_type in ("RSA PRIVATE KEY", "PRIVATE KEY",
                    "ENCRYPTED PRIVATE KEY"):
        info["kind"] = "private"
        if pem_type == "ENCRYPTED PRIVATE KEY" or \
                "PROC-TYPE:" in text.upper():
            # encrypted PKCS#8 / encrypted legacy PKCS#1 (headers
            # Proc-Type:4,ENCRYPTED) — material unreadable without the
            # passphrase; that is exactly the correct condition.
            info["encrypted"] = True
            return info
        info["encrypted"] = False
        try:
            children = der_children(body)
        except DERError:
            return {"kind": "pem-unreadable", "pem_type": pem_type}
        if pem_type == "RSA PRIVATE KEY":
            ints = _ints_from_pkcs1(body)
            if ints:
                info["bits"] = ints[0].bit_length()
                info["exponent"] = ints[1]
            else:
                return {"kind": "pem-unreadable", "pem_type": pem_type}
        else:  # PKCS#8 unencrypted: SEQUENCE{ver, SEQ{oid, NULL}, OCTET}
            oid_rsa = False
            octet = None
            try:
                children = der_children(_seq_contents(body))
            except DERError:
                return {"kind": "pem-unreadable", "pem_type": pem_type}
            for t, v in children:
                if t == 0x30:
                    for t2, v2 in _safe_children(v):
                        if t2 == 0x06 and v2[:9] == bytes(
                                [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
                                 0x01, 0x01, 0x01]):
                            # full rsaEncryption 1.2.840.113549.1.1.1
                            oid_rsa = True
                if t == 0x04 and octet is None:
                    octet = v
            if not oid_rsa or octet is None:
                return {"kind": "non-rsa", "pem_type": pem_type}
            ints = _ints_from_pkcs1(octet)
            if not ints:
                return {"kind": "pem-unreadable", "pem_type": pem_type}
            info["bits"], info["exponent"] = ints[0].bit_length(), ints[1]
        return info
    if pem_type in ("PUBLIC KEY", "RSA PUBLIC KEY"):
        info["kind"] = "public"
        target = body
        try:
            if pem_type == "PUBLIC KEY":  # SPKI: SEQ{SEQ{oid,NULL}, BITSTR}
                inner = der_children(_seq_contents(body))
                bit = next((v for t, v in inner if t == 0x03), None)
                if bit is None or len(bit) < 2:
                    return {"kind": "pem-unreadable", "pem_type": pem_type}
                target = bit[1:]  # drop the unused-bits byte
        except DERError:
            return {"kind": "pem-unreadable", "pem_type": pem_type}
        ints = _ints_from_pkcs1(target)
        if not ints:
            return {"kind": "non-rsa", "pem_type": pem_type}
        info["bits"], info["exponent"] = ints[0].bit_length(), ints[1]
        return info
    if pem_type == "OPENSSH PRIVATE KEY":
        info["kind"] = "private"
        try:
            if not body.startswith(b"openssh-key-v1\x00"):
                return {"kind": "pem-unreadable", "pem_type": pem_type}
            pos = 15
            clen = struct.unpack(">I", body[pos:pos + 4])[0]
            pos += 4
            cipher = body[pos:pos + clen].decode("ascii", "replace")
            info["cipher"] = cipher
            info["encrypted"] = cipher != "none"
        except (struct.error, IndexError):
            return {"kind": "pem-unreadable", "pem_type": pem_type}
        return info
    return None  # other PEM (CERTIFICATE/EC PARAMETERS/...) = not a key


def _safe_children(buf: bytes) -> list[tuple[int, bytes]]:
    try:
        return der_children(buf)
    except DERError:
        return []


def parse_ssh_public(line: str) -> dict | None:
    """'ssh-rsa AAAA... comment' -> info; None when not an SSH key."""
    parts = line.split()
    if len(parts) < 2 or parts[0] not in SSH_KEY_TYPES:
        return None
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        return None
    if parts[0] != "ssh-rsa":
        return {"kind": "non-rsa", "ssh_type": parts[0]}
    # wire: [len][ "ssh-rsa" ][len][ mpint e ][len][ mpint n ]
    try:
        pos = 0
        vals = []
        while pos < len(blob) and len(vals) < 3:
            (n,) = struct.unpack(">I", blob[pos:pos + 4])
            pos += 4
            vals.append(blob[pos:pos + n])
            pos += n
        if len(vals) < 3 or vals[0] != b"ssh-rsa":
            return {"kind": "non-rsa", "ssh_type": parts[0]}
        e = int.from_bytes(vals[1], "big") or 0
        n_bytes = vals[2]
        bits = int.from_bytes(n_bytes, "big").bit_length() if n_bytes else 0
    except (struct.error, IndexError):
        return None
    if bits <= 0:
        return None
    return {"kind": "public", "ssh_type": "ssh-rsa",
            "bits": bits, "exponent": e}


def parse_file(path: Path) -> dict | None:
    """Format detection: PEM first, then SSH public lines; None = not a key."""
    raw = path.read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        return None
    if b"\x00" in raw[:8192]:
        return None
    text = raw.decode("utf-8", "replace")
    info = parse_pem_key(text)
    if info is not None:
        return info
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        info = parse_ssh_public(line)
        if info is not None:
            return info
    return None


def _posix_public_read(path: Path) -> bool:
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return False
    return bool(mode & (stat.S_IRGRP | stat.S_IROTH))


def audit_file(path: Path, min_bits: int,
               platform: str) -> tuple[list[dict], dict]:
    """Audit one key file -> (findings, note)."""
    notes: dict = {}
    try:
        raw_head = path.read_bytes()[:8192]
    except OSError as e:
        return [], {"path": str(path), "status": "unreadable",
                    "detail": str(e)}
    if len(path.read_bytes()) > MAX_FILE_BYTES:
        return [], {"path": str(path), "status": "skipped",
                    "detail": "too large"}
    info = parse_file(path)
    if info is None:
        if b"-----BEGIN" in raw_head:
            kind = "pem-other"
            m = RE_PEM.search(raw_head.decode("utf-8", "replace"))
            label = m.group(1) if m else "unknown"
            return [], {"path": str(path), "status": "skipped",
                        "detail": f"PEM '{label}' — not an RSA key "
                                  "(cert = cert_chain_audit)"}
        return [], {"path": str(path), "status": "skipped",
                    "detail": "not PEM/an SSH key"}
    if info.get("kind") in ("pem-unreadable", "non-rsa"):
        return [], {"path": str(path), "status": "skipped",
                    "detail": info.get("pem_type")
                    or info.get("ssh_type") or info["kind"]}
    notes["path"] = str(path)
    notes["status"] = "parsed"
    notes["kind"] = info["kind"]
    notes["bits"] = info.get("bits")
    notes["exponent"] = info.get("exponent")
    notes["encrypted"] = info.get("encrypted")

    findings: list[dict] = []
    bits = info.get("bits")
    exp = info.get("exponent")
    fmt = (f"{info['pem_type']}" if info.get("pem_type")
           else f"SSH {info.get('ssh_type')}")
    poc_bits = f"{fmt}: modulus {bits} bit, e={exp}" if bits else f"{fmt}"
    is_private = info["kind"] == "private"

    if bits is not None:
        if bits < min_bits:
            findings.append(make_finding(
                tool="rsa_key_audit",
                title=f"RSA key {bits} bits < {min_bits} bits",
                severity="high",
                description=(
                    f"{fmt} key with a {bits}-bit modulus — below the "
                    f"threshold {min_bits}. {bits}-bit RSA (1024 or "
                    f"smaller) = practical factoring; NIST SP "
                    f"800-57 requires >= 2048 bits (112-bit) and "
                    f">= 3072 bits for post-2030."),
                recommendation="Replace the key with RSA >= 3072 bits "
                               "(or Ed25519) and rotate its usage.",
                file_path=str(path),
                status="confirmed",
                evidence_kind="arithmetic",
                poc=poc_bits,
                confidence=1.0,
                finding_class="weakness",
                extra={"bits": bits, "min_bits": min_bits},
            ))
        elif bits < RE_2030:
            findings.append(make_finding(
                tool="rsa_key_audit",
                title=f"RSA key {bits} bits (112-bit, sufficient until 2030)",
                severity="info",
                description=(
                    f"{fmt} key with a {bits}-bit modulus = 112-bit "
                    f"strength: still valid until ~2030 per NIST "
                    f"SP 800-57; for post-2030 use >= 3072 bits. "
                    f"Planning note, not a failure."),
                recommendation="Add it to the long-term key rotation "
                               "plan (3072 bits / Ed25519).",
                file_path=str(path),
                status="confirmed",
                evidence_kind="arithmetic",
                poc=poc_bits,
                confidence=1.0,
                finding_class="weakness",
                extra={"bits": bits},
            ))
    if exp is not None and exp == 3:
        findings.append(make_finding(
            tool="rsa_key_audit",
            title="RSA exponent e=3",
            severity="high",
            description=(
                f"{fmt} key uses public exponent e=3 — with "
                f"incorrect padding (PKCS#1 v1.5) it is vulnerable to "
                f" Bleichenbacher-style attacks; e=65537 is the safe standard."),
            recommendation="Regenerate the key with e=65537.",
            file_path=str(path),
            status="confirmed",
            evidence_kind="arithmetic",
            poc=poc_bits,
            confidence=1.0,
            finding_class="weakness",
            extra={"exponent": exp},
        ))
    elif exp is not None and exp != STD_EXPONENT:
        findings.append(make_finding(
            tool="rsa_key_audit",
            title=f"unusual RSA exponent (e={exp})",
            severity="info",
            description=(
                f"{fmt} key uses e={exp} (not the standard 65537). "
                f"Not automatically weak, but outside common practice — "
                f"worth confirming."),
            recommendation="Verify the owner's key policy; "
                           "standardise on 65537.",
            file_path=str(path),
            status="confirmed",
            evidence_kind="arithmetic",
            poc=poc_bits,
            confidence=0.9,
            finding_class="weakness",
            extra={"exponent": exp},
        ))
    if is_private and not info.get("encrypted", False):
        findings.append(make_finding(
            tool="rsa_key_audit",
            title="private key without a passphrase",
            severity="medium",
            description=(
                f"{fmt} private key is NOT encrypted (passphrase "
                f"absent{' — OpenSSH cipher=none' if info.get('cipher') == 'none' else ''})."
                f" Anyone who reads the file uses the key "
                f"directly; NIST SP 800-57 requires storage "
                f"protection (e.g. AES-256 passphrase / agent)."),
            recommendation="Encrypt the private key (PKCS#8 ENCRYPTED "
                           "or OpenSSH bcrypt) + store it 0600.",
            file_path=str(path),
            status="confirmed",
            evidence_kind="artifact-parse",
            poc=f"{fmt}: encrypted=False"
                + (f", cipher={info.get('cipher')}"
                   if info.get("cipher") else ""),
            confidence=1.0,
            finding_class="weakness",
            extra={"encrypted": False},
        ))
    if is_private and platform == "posix" and _posix_public_read(path):
        findings.append(make_finding(
            tool="rsa_key_audit",
            title="private key file permissions open",
            severity="medium",
            description=(
                f"Private key {str(path)} readable by group/other "
                f"(mode not 0600) — violates NIST SP 800-57 "
                f"private key storage."),
            recommendation="chmod 600 the private key.",
            file_path=str(path),
            status="confirmed",
            evidence_kind="artifact-parse",
            poc="mode group/other readable",
            confidence=1.0,
            finding_class="weakness",
            extra={"posix_perm": "open"},
        ))
    return findings, notes


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="RSA key strength audit (offline, stdlib)")
    ap.add_argument("--key", help="comma-separated list of key files")
    ap.add_argument("--dir", help="key scan directory")
    ap.add_argument("--min-bits", type=int, default=MIN_BITS_DEFAULT)
    ap.add_argument("--out", default="findings.json")
    args = ap.parse_args(argv)

    paths: list[Path] = []
    if args.key:
        for part in args.key.split(","):
            part = part.strip()
            if part:
                p = Path(part)
                if not p.is_file():
                    print(f"[rsa_key_audit] file not found: {part}",
                          file=sys.stderr)
                    return 2
                paths.append(p)
    if args.dir:
        d = Path(args.dir)
        if not d.is_dir():
            print(f"[rsa_key_audit] directory does not exist: {args.dir}",
                  file=sys.stderr)
            return 2
        for p in sorted(d.rglob("*")):
            if p.is_file() and not p.name.startswith("."):
                paths.append(p)
    if not paths:
        print("[rsa_key_audit] no --key/--dir: no keys "
              "-> no conclusion (fail-closed)", file=sys.stderr)
        return 2

    platform = "posix" if os.name == "posix" else "windows"
    findings: list[dict] = []
    notes: list[dict] = []
    bits_hist: dict[str, int] = {}
    parsed = 0
    for p in paths:
        f, note = audit_file(p, args.min_bits, platform)
        findings.extend(f)
        notes.append(note)
        if note.get("status") == "parsed" and note.get("bits"):
            parsed += 1
            bucket = ">=3072" if note["bits"] >= RE_2030 else str(
                note["bits"])
            bits_hist[bucket] = bits_hist.get(bucket, 0) + 1

    if not any(n["status"] == "parsed" for n in notes) and not findings:
        # no key parsed at all = the input contains no
        # assessable RSA key — fail-closed, not "clean"
        skipped = sum(1 for n in notes if n["status"] == "skipped")
        print(f"[rsa_key_audit] 0 keys parsed from {len(notes)} files "
              f"({skipped} skipped) — no conclusion (fail-closed)",
              file=sys.stderr)
        return 2

    meta = {
        "schema": SCHEMA,
        "files": len(paths),
        "parsed": parsed,
        "skipped": sum(1 for n in notes if n["status"] == "skipped"),
        "unreadable": sum(1 for n in notes if n["status"] == "unreadable"),
        "bits_distribution": dict(sorted(bits_hist.items())),
        "min_bits": args.min_bits,
        "perm_check": platform,
        "notes": notes,
        "nist_note": "<2048 high; 2048-3071 = 112-bit sufficient until 2030; "
                     ">=3072 recommended post-2030 (SP 800-57)",
    }
    write_findings(args.out, findings, meta)
    if findings:
        print(f"[rsa_key_audit] {len(findings)} findings from "
              f"{parsed} parsed keys -> {args.out}")
        return 1
    print(f"[rsa_key_audit] {parsed} clean keys (min {args.min_bits} "
          f"bit) -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
