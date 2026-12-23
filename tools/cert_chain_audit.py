r"""[SAFETY: read-only] cert_chain_audit — offline X.509 certificate chain
auditor (PEM/DER, pure stdlib, no decryption and no network).

Input -> mechanism -> output:
  - Input : .pem/.crt/.cer/.der file (one file = one chain, order
            leaf -> root; PEM may hold multiple certs) or a directory.
            Read-only, ZERO network, does not verify cryptographic
            signatures — structure only.
  - Mechanism: minimal DER parser (TLV, OID, Name, UTCTime/GeneralizedTime,
            SubjectPublicKeyInfo, extensions) -> model per-cert ->
            deterministic checks per certificate + per chain.
  - Output: list of leads {cert, line, check, severity, message} + meta
            (cert count, subject of each cert).

Checks (every verdict = LEAD, not a CA compliance claim):
  file-unparsed        (high)  : broken PEM/DER, unclosed block, invalid
                                  time — fail-closed, never
                                  counted as clean.
  chain-order          (high)  : issuer of cert i != subject of the previous cert
                                  — broken chain.
  self-signed-middle   (medium): issuer==subject in a non-last position.
  expired              (high)  : notAfter < now (or --now).
  not-yet-valid        (high)  : notBefore > now (or --now).
  long-validity        (info)  : > 398 days (CA/Browser forum limit —
                                  normal for internal CAs, info only).
  ca-no-bc             (high)  : cert in a CA position (not last) without
                                  basicConstraints CA:TRUE.
  leaf-ca-true         (medium): leaf in a chain of >= 2 is still CA:TRUE —
                                  mis-issuance risk.
  keyusage-ca-weak     (medium): CA cert has keyUsage BUT without
                                  keyCertSign; a CA with no keyUsage at
                                  all -> info (RFC 5280 SHOULD).
  pathlen-violated     (high)  : number of CAs below the cert > pathLenConstraint
                                  (only when the chain is linked).
  sig-weak             (high)  : MD2/MD5/SHA-1 on a cert that signs
                                  other certs; SHA-1 self-signature on a root
                                  -> info (not validated in the chain path).
  rsa-short            (high)  : RSA modulus < 2048 bits.
  ec-small             (high)  : EC curve < 256 bits (P-192/P-224).
  key-unknown          (info)  : key type/curve outside the map — needs
                                  further validation, not a definite finding.
  serial-weak          (medium): serial < 64 bits of entropy or negative
                                  (RFC 5280 4.1.2.2).
  no-revocation        (info)  : leaf with neither CRL DP nor AIA/OCSP —
                                  clients cannot check revocation.

Fail-closed: a parse error per file = a high "file-unparsed" lead and the file
is NOT counted as clean. Exit: 0 clean; 1 lead >= --fail-on
(default high); 2 input error (source missing / no valid files).

Usage:
  python tools/cert_chain_audit.py --source chain.pem
  python tools/cert_chain_audit.py --source certs/ --json results.json --fail-on medium
  python tools/cert_chain_audit.py --source chain.pem --now 2026-11-08T00:00:00Z
"""
from __future__ import annotations

import argparse
import base64
import binascii
import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA = "secai.cert-chain-audit/1"
CERT_EXTS = {".pem", ".crt", ".cer", ".der"}

SEV_ORDER = {"info": 0, "medium": 1, "high": 2}

# --- OID ---------------------------------------------------------------

OID_RSA = "1.2.840.113549.1.1.1"
OID_EC = "1.2.840.10045.2.1"
WEAK_SIG_OIDS = {
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.3.14.3.2.29": "sha1WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
}
# bit length of NIST/recommended curves; curves outside the map -> info key-unknown
EC_CURVE_BITS = {
    "1.2.840.10045.3.1.1": 192,   # P-192 (secp192r1)
    "1.3.132.0.33": 224,          # P-224 (secp224r1)
    "1.2.840.10045.3.1.7": 256,   # P-256 (secp256r1)
    "1.3.132.0.10": 256,          # secp256k1
    "1.3.132.0.34": 384,          # P-384
    "1.3.132.0.35": 521,          # P-521
}
OID_BC = "2.5.29.19"
OID_KU = "2.5.29.15"
OID_CRLDP = "2.5.29.31"
OID_AIA = "1.3.6.1.5.5.7.1.1"
OID_AIA_OCSP = "1.3.6.1.5.5.7.48.1"

TAG_INT = 0x02
TAG_BITSTR = 0x03
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_UTF8 = 0x0C
TAG_PRINTABLE = 0x13
TAG_T61 = 0x14
TAG_IA5 = 0x16
TAG_UTCTIME = 0x17
TAG_GENERALIZED = 0x18
TAG_BMP = 0x1E
TAG_SEQ = 0x30
TAG_SET = 0x31


class ParseError(ValueError):
    """Invalid DER/PEM — triggers a file-unparsed lead (fail-closed)."""


def _read_tlv(data: bytes, off: int) -> tuple[int, int, int]:
    """Read one TLV -> (tag, value position, value length)."""
    if off + 2 > len(data):
        raise ParseError("DER truncated in the TLV header")
    tag = data[off]
    if tag & 0x1F == 0x1F:
        raise ParseError("multi-byte tags not supported")
    idx = off + 1
    first = data[idx]
    idx += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise ParseError("indefinite length is invalid in DER")
    else:
        n = first & 0x7F
        if n == 0 or n > 4 or idx + n > len(data):
            raise ParseError("invalid long-form length")
        length = int.from_bytes(data[idx:idx + n], "big")
        idx += n
    if idx + length > len(data):
        raise ParseError("value length runs past the end of the data")
    return tag, idx, length


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    """Children of a constructed element in the range [start, end)."""
    out = []
    off = start
    while off < end:
        tag, vpos, vlen = _read_tlv(data, off)
        out.append((tag, vpos, vlen))
        off = vpos + vlen
    if off != end:
        raise ParseError("constructed element does not fit")
    return out


def _decode_oid(raw: bytes) -> str:
    if not raw:
        raise ParseError("empty OID")
    if raw[-1] & 0x80:
        raise ParseError("OID truncated in the middle of an arc")
    if raw[0] < 40:
        parts = ["0", str(raw[0])]
    elif raw[0] < 80:
        parts = ["1", str(raw[0] - 40)]
    else:
        parts = ["2", str(raw[0] - 80)]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def _decode_string(tag: int, raw: bytes) -> str:
    if tag == TAG_UTF8:
        return raw.decode("utf-8", "replace")
    if tag in (TAG_PRINTABLE, TAG_IA5):
        return raw.decode("ascii", "replace")
    if tag == TAG_T61:
        return raw.decode("latin-1", "replace")
    if tag == TAG_BMP:
        return raw.decode("utf-16-be", "replace")
    if tag in (TAG_INT, TAG_BITSTR):
        return binascii.hexlify(raw).decode("ascii")
    return binascii.hexlify(raw).decode("ascii")


def _decode_name(data: bytes, start: int, end: int) -> str:
    """RDNSequence -> canonical 'oid=value|oid=value' (order of appearance)."""
    pairs = []
    for tag_set, s_start, s_len in _children(data, start, end):
        if tag_set != TAG_SET:
            raise ParseError("RDN is not a SET")
        for tag_seq, a_start, a_len in _children(data, s_start, s_start + s_len):
            if tag_seq != TAG_SEQ:
                raise ParseError("ATV is not a SEQUENCE")
            kids = _children(data, a_start, a_start + a_len)
            if len(kids) != 2:
                raise ParseError("ATV must have two elements")
            tag_oid, o_start, o_len = kids[0]
            if tag_oid != TAG_OID:
                raise ParseError("first ATV element is not an OID")
            oid = _decode_oid(data[o_start:o_start + o_len])
            tag_val, v_start, v_len = kids[1]
            value = _decode_string(tag_val, data[v_start:v_start + v_len])
            pairs.append(f"{oid}={value}")
    return "|".join(pairs)


def _decode_time(data: bytes, start: int, end: int) -> datetime.datetime:
    raw = data[start:end].decode("ascii", "strict")
    if len(raw) and raw[-1] not in "Zz":
        raise ParseError("time is not UTC-Z")
    body = raw[:-1]
    try:
        if len(body) == 12:  # UTCTime YYMMDDHHMMSS
            yy = int(body[:2])
            year = 2000 + yy if yy < 50 else 1900 + yy
            return datetime.datetime(
                year, int(body[2:4]), int(body[4:6]), int(body[6:8]),
                int(body[8:10]), int(body[10:12]), tzinfo=datetime.timezone.utc)
        if len(body) == 14:  # GeneralizedTime YYYYMMDDHHMMSS
            return datetime.datetime(
                int(body[:4]), int(body[4:6]), int(body[6:8]), int(body[8:10]),
                int(body[10:12]), int(body[12:14]), tzinfo=datetime.timezone.utc)
    except ValueError as exc:
        raise ParseError(f"invalid time: {raw}") from exc
    raise ParseError(f"unknown time format: {raw}")


def _int_value(data: bytes, start: int, end: int) -> int:
    if start >= end:
        raise ParseError("empty INTEGER")
    return int.from_bytes(data[start:end], "big", signed=True)


def _bitstr_payload(data: bytes, start: int, end: int) -> bytes:
    if start >= end:
        raise ParseError("empty BIT STRING")
    unused = data[start]
    if unused > 7:
        raise ParseError("invalid BIT STRING unused bits")
    return data[start + 1:end]


class Cert:
    """Minimal model of one certificate (only the fields the checks use)."""

    def __init__(self, data: bytes, label: str):
        tag, vpos, vlen = _read_tlv(data, 0)
        if tag != TAG_SEQ:
            raise ParseError("top-level element is not a SEQUENCE")
        body = _children(data, vpos, vpos + vlen)
        if len(body) < 3:
            raise ParseError("Certificate < 3 elements")
        tbs_tag, tbs_pos, tbs_len = body[0]
        if tbs_tag != TAG_SEQ:
            raise ParseError("TBSCertificate is not a SEQUENCE")
        # signatureAlgorithm + signatureValue must be present
        sig_alg_tag, sig_alg_pos, sig_alg_len = body[1]
        if sig_alg_tag != TAG_SEQ:
            raise ParseError("signatureAlgorithm is not a SEQUENCE")
        alg_kids = _children(data, sig_alg_pos, sig_alg_pos + sig_alg_len)
        if not alg_kids or alg_kids[0][0] != TAG_OID:
            raise ParseError("signatureAlgorithm without an OID")
        self.sig_oid = _decode_oid(
            data[alg_kids[0][1]:alg_kids[0][1] + alg_kids[0][2]])

        self.label = label
        kids = _children(data, tbs_pos, tbs_pos + tbs_len)
        idx = 0
        self.version = 1
        if kids and kids[idx][0] == 0xA0:  # [0] EXPLICIT version
            vk = _children(data, kids[idx][1], kids[idx][1] + kids[idx][2])
            if not vk or vk[0][0] != TAG_INT:
                raise ParseError("version is not an INTEGER")
            self.version = _int_value(data, vk[0][1], vk[0][1] + vk[0][2]) + 1
            idx += 1
        if len(kids) < idx + 6:
            raise ParseError("TBS too short")

        serial_tag, s_pos, s_len = kids[idx]
        if serial_tag != TAG_INT:
            raise ParseError("serialNumber is not an INTEGER")
        raw_serial = data[s_pos:s_pos + s_len]
        self.serial_neg = bool(raw_serial and raw_serial[0] & 0x80)
        self.serial_bytes = len(raw_serial.lstrip(b"\x00")) or 1
        idx += 1

        alg_tag, a_pos, a_len = kids[idx]
        if alg_tag != TAG_SEQ:
            raise ParseError("TBS signature is not a SEQUENCE")
        tbs_alg = _children(data, a_pos, a_pos + a_len)
        if not tbs_alg or tbs_alg[0][0] != TAG_OID:
            raise ParseError("TBS signature without an OID")
        self.tbs_sig_oid = _decode_oid(
            data[tbs_alg[0][1]:tbs_alg[0][1] + tbs_alg[0][2]])
        idx += 1

        iss_tag, i_pos, i_len = kids[idx]
        if iss_tag != TAG_SEQ:
            raise ParseError("issuer is not a SEQUENCE")
        self.issuer = _decode_name(data, i_pos, i_pos + i_len)
        idx += 1

        val_tag, vv_pos, vv_len = kids[idx]
        if val_tag != TAG_SEQ:
            raise ParseError("validity is not a SEQUENCE")
        vt = _children(data, vv_pos, vv_pos + vv_len)
        if len(vt) != 2:
            raise ParseError("validity must have two times")
        self.not_before = _decode_time(data, vt[0][1], vt[0][1] + vt[0][2])
        self.not_after = _decode_time(data, vt[1][1], vt[1][1] + vt[1][2])
        idx += 1

        sub_tag, su_pos, su_len = kids[idx]
        if sub_tag != TAG_SEQ:
            raise ParseError("subject is not a SEQUENCE")
        self.subject = _decode_name(data, su_pos, su_pos + su_len)
        idx += 1

        spki_tag, sp_pos, sp_len = kids[idx]
        if spki_tag != TAG_SEQ:
            raise ParseError("subjectPublicKeyInfo is not a SEQUENCE")
        spki = _children(data, sp_pos, sp_pos + sp_len)
        if len(spki) != 2:
            raise ParseError("subjectPublicKeyInfo must have 2 elements")
        alg = _children(data, spki[0][1], spki[0][1] + spki[0][2])
        if not alg or alg[0][0] != TAG_OID:
            raise ParseError("SPKI algorithm without an OID")
        self.key_oid = _decode_oid(
            data[alg[0][1]:alg[0][1] + alg[0][2]])
        self.key_bits: int | None = None
        self.key_curve_bits: int | None = None
        if self.key_oid == OID_RSA:
            payload = _bitstr_payload(data, spki[1][1], spki[1][1] + spki[1][2])
            rt, rp, rl = _read_tlv(payload, 0)
            if rt != TAG_SEQ:
                raise ParseError("RSAPublicKey is not a SEQUENCE")
            ints = _children(payload, rp, rp + rl)
            if not ints or ints[0][0] != TAG_INT:
                raise ParseError("RSAPublicKey without a modulus")
            self.key_bits = (ints[0][2] - (1 if payload[ints[0][1]] == 0 else 0)) * 8
        elif self.key_oid == OID_EC:
            if len(alg) > 1 and alg[1][0] == TAG_OID:
                curve = _decode_oid(data[alg[1][1]:alg[1][1] + alg[1][2]])
                self.key_curve_bits = EC_CURVE_BITS.get(curve)
        idx += 1

        # extensions [3] EXPLICIT
        self.bc_present = False
        self.bc_ca: bool | None = None
        self.bc_pathlen: int | None = None
        self.ku_present = False
        self.ku_cert_sign = False
        self.has_crl_dp = False
        self.has_ocsp = False
        for ctag, cpos, clen in kids[idx:]:
            if ctag != 0xA3:
                continue
            outer = _children(data, cpos, cpos + clen)
            if not outer or outer[0][0] != TAG_SEQ:
                raise ParseError("extensions is not a SEQUENCE")
            for ext_tag, epos, elen in _children(data, outer[0][1], outer[0][1] + outer[0][2]):
                if ext_tag != TAG_SEQ:
                    raise ParseError("Extension is not a SEQUENCE")
                ek = _children(data, epos, epos + elen)
                if not ek or ek[0][0] != TAG_OID:
                    raise ParseError("Extension without an OID")
                ext_oid = _decode_oid(data[ek[0][1]:ek[0][1] + ek[0][2]])
                # elements: OID, [BOOLEAN critical], OCTET STRING extnValue
                val_kid = ek[-1]
                if val_kid[0] != 0x04:
                    raise ParseError("extnValue is not an OCTET STRING")
                vs, ve = val_kid[1], val_kid[1] + val_kid[2]
                if ext_oid == OID_BC:
                    self.bc_present = True
                    bt, bp, bl = _read_tlv(data, vs)
                    if bt == TAG_SEQ:
                        for itag, ipos, ilen in _children(data, bp, bp + bl):
                            if itag == 0x01:  # BOOLEAN cA
                                self.bc_ca = bool(data[ipos])
                            elif itag == TAG_INT:
                                self.bc_pathlen = _int_value(data, ipos, ipos + ilen)
                    else:
                        raise ParseError("basicConstraints is not a SEQUENCE")
                elif ext_oid == OID_KU:
                    self.ku_present = True
                    kt, kp, kl = _read_tlv(data, vs)
                    if kt != TAG_BITSTR:
                        raise ParseError("keyUsage is not a BIT STRING")
                    payload = _bitstr_payload(data, kp, kp + kl)
                    if payload and payload[0] & 0x04:  # bit 5 = keyCertSign
                        self.ku_cert_sign = True
                elif ext_oid == OID_CRLDP:
                    self.has_crl_dp = True
                elif ext_oid == OID_AIA:
                    if _scan_for_oid(data[vs:ve], OID_AIA_OCSP):
                        self.has_ocsp = True

    @property
    def self_signed(self) -> bool:
        return bool(self.subject) and self.subject == self.issuer


def _oid_bytes(oid: str) -> bytes:
    """Encode an OID string -> DER bytes (without the TLV header)."""
    parts = [int(x) for x in oid.split(".")]
    arcs = [parts[0] * 40 + parts[1]]
    for n in parts[2:]:
        chunks: list[int] = []
        val = n
        while True:
            chunks.insert(0, val & 0x7F)
            val >>= 7
            if not val:
                break
        for i in range(len(chunks) - 1):
            chunks[i] |= 0x80
        arcs.extend(chunks)
    return bytes(arcs)


def _scan_for_oid(data: bytes, oid: str) -> bool:
    """Look for a DER OID pattern in a blob (for the OCSP method in AIA)."""
    enc = _oid_bytes(oid)
    marker = bytes([TAG_OID, len(enc)]) + enc
    return marker in data


PEM_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----",
    re.DOTALL)


def parse_source(data: bytes, label: str) -> list[Cert]:
    """Parse a source file -> list of Certs (file order preserved)."""
    certs: list[Cert] = []
    blocks = PEM_RE.findall(data.decode("latin-1"))
    if blocks:
        for i, b64 in enumerate(blocks):
            compact = re.sub(r"\s+", "", b64)
            if not compact:
                raise ParseError(f"PEM block {i + 1} empty")
            try:
                der = base64.b64decode(compact, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ParseError(f"PEM block {i + 1} is not valid base64") from exc
            certs.append(Cert(der, f"{label}#{i + 1}"))
        return certs
    # not PEM -> try raw DER (even with a .pem extension, fail-closed is ok)
    certs.append(Cert(data, f"{label}#1"))
    return certs


SEV_HIGH = "high"
SEV_MED = "medium"
SEV_INFO = "info"


def _finding(cert_label: str, check: str, sev: str, msg: str) -> dict[str, str]:
    return {"cert": cert_label, "check": check, "severity": sev, "message": msg}


def audit_chain(certs: list[Cert], now: datetime.datetime) -> list[dict[str, str]]:
    """Deterministic checks per cert + per chain (order leaf -> root)."""
    out: list[dict[str, str]] = []
    n = len(certs)

    for i, c in enumerate(certs):
        lab = c.label
        if c.not_after < now:
            out.append(_finding(lab, "expired", SEV_HIGH,
                                f"notAfter {c.not_after.isoformat()} has passed"))
        elif c.not_before > now:
            out.append(_finding(lab, "not-yet-valid", SEV_HIGH,
                                f"notBefore {c.not_before.isoformat()} has not started"))
        if (c.not_after - c.not_before) > datetime.timedelta(days=398):
            out.append(_finding(lab, "long-validity", SEV_INFO,
                                "validity > 398 days (CA/B limit; normal for internal CAs)"))
        weak_sigs = {c.sig_oid, c.tbs_sig_oid} & set(WEAK_SIG_OIDS)
        if weak_sigs:
            names = sorted({WEAK_SIG_OIDS[o] for o in weak_sigs})
            if c.self_signed:
                out.append(_finding(lab, "sig-weak", SEV_INFO,
                                    "weak self-signature "
                                    f"({', '.join(names)}) — not validated "
                                    "in the chain path, info only"))
            else:
                out.append(_finding(lab, "sig-weak", SEV_HIGH,
                                    f"weak signature algorithm: {', '.join(names)}"))
        if c.key_oid == OID_RSA and c.key_bits is not None and c.key_bits < 2048:
            out.append(_finding(lab, "rsa-short", SEV_HIGH,
                                f"modulus RSA {c.key_bits} bit < 2048"))
        if c.key_oid == OID_EC:
            if c.key_curve_bits is None:
                out.append(_finding(lab, "key-unknown", SEV_INFO,
                                    "EC curve outside the map — manual validation"))
            elif c.key_curve_bits < 256:
                out.append(_finding(lab, "ec-small", SEV_HIGH,
                                    f"EC curve {c.key_curve_bits} bits < 256"))
        elif c.key_oid not in (OID_RSA, OID_EC):
            out.append(_finding(lab, "key-unknown", SEV_INFO,
                                "key type outside the RSA/EC map"))
        if c.serial_neg or c.serial_bytes < 8:
            kind = "negative" if c.serial_neg else f"{c.serial_bytes * 8} bits < 64 bits of entropy"
            out.append(_finding(lab, "serial-weak", SEV_MED,
                                f"serial number {kind} (RFC 5280 4.1.2.2)"))

        is_signer = i > 0  # everything except the leaf should be a CA
        if is_signer:
            if c.bc_ca is not True:
                out.append(_finding(lab, "ca-no-bc", SEV_HIGH,
                                    "CA cert without basicConstraints CA:TRUE"))
            if c.ku_present and not c.ku_cert_sign:
                out.append(_finding(lab, "keyusage-ca-weak", SEV_MED,
                                    "keyUsage present BUT without keyCertSign"))
            if not c.ku_present:
                out.append(_finding(lab, "keyusage-ca-weak", SEV_INFO,
                                    "CA with no keyUsage at all (RFC 5280 SHOULD)"))
        if i < n - 1 and c.self_signed:
            out.append(_finding(lab, "self-signed-middle", SEV_MED,
                                "self-signed cert in a non-last chain position"))

    # chain: order (leaf first: issuer of cert i-1 = subject of cert i) + pathlen
    linked = [False] * n
    for i in range(1, n):
        if certs[i].subject and certs[i - 1].issuer == certs[i].subject:
            linked[i] = True
        else:
            out.append(_finding(certs[i].label, "chain-order", SEV_HIGH,
                                f"issuer {certs[i - 1].label!r} does not equal "
                                f"subject {certs[i].label!r} — broken chain"))

    if n >= 2:
        if certs[0].bc_ca is True:
            out.append(_finding(certs[0].label, "leaf-ca-true", SEV_MED,
                                "leaf is still CA:TRUE — mis-issuance risk"))
        if certs[0].bc_present is False:
            out.append(_finding(certs[0].label, "ca-no-bc", SEV_INFO,
                                "leaf without basicConstraints (explicit CA:FALSE recommended)"))
        if not certs[0].has_crl_dp and not certs[0].has_ocsp:
            out.append(_finding(certs[0].label, "no-revocation", SEV_INFO,
                                "leaf with neither CRL DP nor AIA/OCSP"))

    for i in range(1, n):
        c = certs[i]
        if c.bc_pathlen is None or not linked[i]:
            continue
        below = i - 1  # number of CAs between this cert and the leaf
        if below > c.bc_pathlen:
            out.append(_finding(c.label, "pathlen-violated", SEV_HIGH,
                                f"pathLenConstraint {c.bc_pathlen} "
                                f"exceeded ({below} CAs below it)"))
    return out


def lint_source(data: bytes, label: str, now: datetime.datetime) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """Lint one file -> (findings, file meta)."""
    try:
        certs = parse_source(data, label)
        if not certs:
            raise ParseError("no certificates")
        fnds = audit_chain(certs, now)
    except ParseError as exc:
        return ([_finding(f"{label}#?", "file-unparsed", SEV_HIGH,
                          f"parse failed: {exc}")],
                {"schema": SCHEMA, "source": label, "certs": 0, "unparsed": True})
    meta = {
        "schema": SCHEMA,
        "source": label,
        "certs": len(certs),
        "subjects": [c.subject.rsplit("CN=", 1)[-1] or c.subject for c in certs],
    }
    return fnds, meta


def _iter_sources(src: Path) -> list[Path]:
    if src.is_dir():
        files = sorted(p for p in src.rglob("*")
                       if p.is_file() and p.suffix.lower() in CERT_EXTS)
        if not files:
            raise FileNotFoundError(f"no {sorted(CERT_EXTS)} files in {src}")
        return files
    if not src.is_file():
        raise FileNotFoundError(f"source does not exist: {src}")
    return [src]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="cert_chain_audit — offline X.509 certificate chain auditor "
                    "(read-only, zero network; #0341)")
    ap.add_argument("--source", required=True,
                    help="PEM/DER chain file (leaf first) or a directory")
    ap.add_argument("--json", dest="json_out", help="write the JSON result to a file")
    ap.add_argument("--fail-on", choices=sorted(SEV_ORDER), default="high",
                    help="threshold exit 1 (default high)")
    ap.add_argument("--now", help="override the current time, ISO-8601 UTC "
                                  "(default: real time; for tests/repro)")
    args = ap.parse_args(argv)

    now = datetime.datetime.now(datetime.timezone.utc)
    if args.now:
        try:
            now = datetime.datetime.fromisoformat(
                args.now.replace("Z", "+00:00"))
            if now.tzinfo is None:
                now = now.replace(tzinfo=datetime.timezone.utc)
        except ValueError as exc:
            print(f"ERROR --now invalid: {exc}", file=sys.stderr)
            return 2

    src = Path(args.source)
    try:
        files = _iter_sources(src)
    except FileNotFoundError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2

    findings: list[dict[str, str]] = []
    metas: list[dict[str, Any]] = []
    for f in files:
        fnds, meta = lint_source(f.read_bytes(), f.name, now)
        findings.extend(fnds)
        metas.append(meta)

    result = {
        "schema": SCHEMA,
        "source": str(src),
        "now": now.isoformat(),
        "files": metas,
        "findings": findings,
        "summary": {
            "files": len(files),
            "certs": sum(m["certs"] for m in metas),
            "unparsed": sum(1 for m in metas if m.get("unparsed")),
            "high": sum(1 for x in findings if x["severity"] == "high"),
            "medium": sum(1 for x in findings if x["severity"] == "medium"),
            "info": sum(1 for x in findings if x["severity"] == "info"),
        },
    }
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.json_out:
        Path(args.json_out).write_text(text, encoding="utf-8")
    else:
        print(text)
    thr = SEV_ORDER[args.fail_on]
    hit = any(SEV_ORDER[f["severity"]] >= thr for f in findings)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
