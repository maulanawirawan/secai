"""[SAFETY: 1-request] favicon-fingerprint: favicon fingerprint
(posture inventory / equivalent of the legacy favicon_hash, merged with the
tech-fingerprint path): ONE GET /favicon.ico, MurmurHash3 x86_32 hash of the
base64 body (the convention used by external favicon-hash services, so the
operator can look the hash up manually in a service of their choice).
The hash is a clean-room pure-stdlib implementation (public RFC/reference
MurmurHash3 algorithm, NO dependencies; test vectors verified).
Verdict: L1 factual inventory (hash + size + content-type), not a
vulnerability claim; 404/empty = CLEAR; network failure = unconfirmed.
No default fingerprint table is shipped (there is no primary data, and we
do not fabricate data).
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

UA = user_agent()


def mmh3_x86_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86_32 (public algorithm, clean-room stdlib).
    Returns signed 32-bit (the mmh3.hash convention)."""
    c1, c2 = 0xCC9E2D51, 0x1B873593

    def rotl(x: int, r: int) -> int:
        return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF

    def fmix(h: int) -> int:
        h ^= h >> 16
        h = (h * 0x85EBCA6B) & 0xFFFFFFFF
        h ^= h >> 13
        h = (h * 0xC2B2AE35) & 0xFFFFFFFF
        h ^= h >> 16
        return h

    h = seed & 0xFFFFFFFF
    nblocks = len(data) // 4
    for i in range(nblocks):
        k = int.from_bytes(data[i * 4:(i + 1) * 4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = rotl(k, 15)
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = rotl(h, 13)
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[nblocks * 4:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if len(tail) >= 1:
        k ^= tail[0]
        k = (k * c1) & 0xFFFFFFFF
        k = rotl(k, 15)
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= len(data)
    h = fmix(h)
    # convert to signed 32-bit (the mmh3.hash convention)
    return ctypes.c_int32(h).value


def favicon_hash(body: bytes) -> int:
    """Hash of the base64 body (the external favicon-hash service convention:
    mmh3 over the utf-8 representation of the base64 string)."""
    return mmh3_x86_32(base64.b64encode(body).decode("ascii")
                       .encode("utf-8"))


def probe(base_url: str, timeout: float = 15.0) -> dict:
    req = urllib.request.Request(base_url.rstrip("/") + "/favicon.ico",
                                 headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"status": r.status,
                    "content_type": r.headers.get("Content-Type", ""),
                    "body": r.read(256_000)}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "body": b"", "content_type": ""}
    except Exception as exc:
        return {"status": None, "body": b"",
                "error": type(exc).__name__}


def audit(base_url: str, result: dict) -> tuple[list[dict], dict]:
    status = result.get("status")
    body = result.get("body", b"")
    if result.get("error") or status is None:
        rows = [make_finding(
            tool="favicon-fingerprint",
            title=f"Favicon fingerprint on {base_url}: failed",
            severity="info",
            description=(f"Fetch failed ({result.get('error')}): favicon "
                         "not assessed (no claim, fail-closed)."),
            target_url=base_url,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "1-request"})]
        return rows, {"url": base_url, "error": True}
    if status != 200 or not body:
        rows = [make_finding(
            tool="favicon-fingerprint",
            title=f"Favicon fingerprint on {base_url}: no favicon",
            severity="info",
            description="No favicon.ico is served (status "
                        f"{status}): nothing to fingerprint "
                        "(CLEAR/inventory).",
            target_url=base_url,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "1-request",
                   "status": status})]
        return rows, {"url": base_url, "hash": None}
    h = favicon_hash(body)
    rows = [make_finding(
        tool="favicon-fingerprint",
        title=f"Favicon fingerprint on {base_url}: {h}",
        severity="info",
        description=f"Favicon ({len(body)} byte, "
                    f"{result.get('content_type') or 'no content-type'}) "
                    f"hash = {h} (MurmurHash3 x86_32 of the base64 body, the "
                    "external favicon-hash service convention). Factual "
                    "inventory: an identical hash across hosts = the same "
                    "app/panel; look the hash up manually in a service of "
                    "your choice to correlate. NOT a vulnerability claim.",
        target_url=base_url,
        response=f"len={len(body)} ct={result.get('content_type')}",
        evidence_kind="request-response", finding_class="posture",
        confidence=1.0, status="confirmed", verdict=1,
        extra={"category": "SURFACE", "safety_class": "1-request",
               "hash": h, "bytes": len(body)})]
    return rows, {"url": base_url, "hash": h}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="favicon_findings.json")
    args = ap.parse_args()
    result = probe(args.url)
    rows, meta = audit(args.url, result)
    write_findings(args.out, rows, {**meta, "requests": 1,
                                    "safety_class": "1-request"})
    print(f"favicon-fingerprint: hash={meta.get('hash', '-')} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
