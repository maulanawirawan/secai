r"""[AUDIT: read-only] rust_binary_triage — OFFLINE triage of compiled Rust
binaries (malware & lab artefacts): identifies Rust compilation
from its runtime markers, extracts the rustc version, inventories crates (embedded
.cargo registry paths + crate names from legacy-mangled symbols
`_ZN..E`), maps crates -> capability classes
(network/crypto/persist/recon/collection/ obfuscation), and malware-relevant
strings with offsets (URLs defanged).

Explicitly acknowledged limitations (fail-closed, anti-claim):
  - v0-mangled symbols (`_R...`) are NOT fully decoded (the base-62 grammar
    + generics are too broad for a regular parser); their presence is counted and
    recorded, crate names from symbols are only taken from legacy `_ZN..E`;
  - FULLY stripped binaries without registry strings can still be
    identified as Rust via runtime panic strings, but the crate inventory
    may be empty — empty is NOT proof of no dependencies;
  - the verdict states EVIDENCE, not a judgement: NO-RUST-EVIDENCE is not the same
    as "not Rust".

Explicit neighbouring scopes (do not move them here):
  - generic strings + formatted secrets = binary_strings_surface;
  - byte-level crypto constants (S-boxes, sigma) = crypto_constant_scan;
  - packedness PE = packer_scan; carve blob = carve_scan; APK = apk_
    firebase_scan + mobile_manifest_audit.

Input -> mechanism -> output:
  - Input : --file PATH (REQUIRED, one file).
  - Mechanism: count Rust runtime markers (panic strings, core::panicking,
            std::rt::lang_start, .cargo/registry paths, rustc version) ->
            crate inventory from registry-path patterns + decoding of
            legacy-mangled segments (strict limits: <= 2000 symbols, <= 512 bytes/symbol,
            malformed segments = symbol dropped) -> map known crates to
            capability classes (low leads) -> extract malware-keyword
            strings (URLs defanged with ioc_defang).
  - Output: JSON (stdout or --out): verdict, indicators, rustc version,
            crates {name: version}, crates-from-symbols, capabilities, strings.

Verdict (--fail-on gate order):
  NO-RUST-EVIDENCE < RUST-POSSIBLE (1 indicator) < RUST-LIKELY
  (>= 2 indicators, or 1 indicator + a rustc version).
  Exit: 0 done; 1 when the verdict >= --fail-on; 2 input error.

Usage:
  python tools/rust_binary_triage.py --file sample.bin
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from ioc_defang import defang_text  # noqa: E402

SCHEMA = "secai.rust-binary-triage/1"
MAX_FILE_BYTES = 64_000_000
MAX_SYMBOLS = 2000
MAX_SYMBOL_LEN = 512
MAX_STRINGS = 40
MAX_CRATES = 512

VERDICTS = ("NO-RUST-EVIDENCE", "RUST-POSSIBLE", "RUST-LIKELY")

INDICATORS: list[tuple[str, str]] = [
    ("panic-string", b"panicked at"),
    ("core-panicking", b"core::panicking"),
    ("lang-start", b"std::rt::lang_start"),
    ("cargo-registry", b".cargo/registry"),
    ("cargo-registry-win", b".cargo\\registry"),
]

_RUSTC_VER_RE = re.compile(rb"rustc[ ](\d+\.\d+\.\d+)")
# crates.io registry paths: crates.io-<hash>/<crate>-<ver> OR
# .cargo/registry/src/<registry>/<crate>-<ver>
_REGISTRY_PATH_RE = re.compile(
    rb"(?:crates\.io-[0-9a-f]{8,}[/\\]|\.cargo[/\\]registry[/\\]src[/\\]"
    rb"[^/\\]+[/\\])([A-Za-z0-9_.\-]+?)-(\d+\.\d+\.\d+)")
_LEGACY_SYMBOL_RE = re.compile(rb"_ZN((?:\d+[!-~]+){1,24})E")
_V0_SYMBOL_RE = re.compile(rb"_R[A-Za-z0-9_]{8,}")
_LEN_PREFIX_RE = re.compile(rb"(\d+)")

RUNTIME_SEGMENTS = {"std", "core", "alloc", "main", "crate", "self",
                    "super", "root", "unwind", "panic_unwind", "test",
                    "gimli", "addr2line", "miniz_oxide", "adler",
                    "rustc_demangle", "hashbrown", "libc", "memchr"}

_CRATE_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_\-]{1,30}$")

CAPABILITY_MAP: dict[str, list[str]] = {
    # network
    "reqwest": ["network"], "hyper": ["network"], "ureq": ["network"],
    "attohttpc": ["network"], "surf": ["network"], "isahc": ["network"],
    "curl": ["network"], "tungstenite": ["network-c2-channel"],
    "quinn": ["network"], "socket2": ["network"],
    # async runtime
    "tokio": ["async"], "async-std": ["async"], "smol": ["async"],
    "futures": ["async"],
    # crypto
    "aes": ["crypto"], "aes-gcm": ["crypto"], "chacha20": ["crypto"],
    "chacha20poly1305": ["crypto"], "salsa20": ["crypto"],
    "rsa": ["crypto"], "ring": ["crypto"], "sha1": ["crypto"],
    "sha2": ["crypto"], "md-5": ["crypto"], "hmac": ["crypto"],
    "des": ["crypto"], "rc4": ["crypto"], "block-modes": ["crypto"],
    "elliptic-curve": ["crypto"], "p256": ["crypto"], "p384": ["crypto"],
    "x25519-dalek": ["crypto"], "ed25519-dalek": ["crypto"],
    "curve25519-dalek": ["crypto"], "openssl": ["crypto"],
    # persist / registry
    "winreg": ["persist-registry"], "windows-registry": ["persist-registry"],
    "winapi": ["winapi"], "windows": ["winapi"],
    "windows-sys": ["winapi"], "ntapi": ["winapi-native"],
    "sysinfo": ["recon"], "hostname": ["recon"], "whoami": ["recon"],
    "uname": ["recon"], "local-ip-address": ["recon"],
    "mac_address": ["recon"], "systemstat": ["recon"],
    "os_info": ["recon"],
    # collection
    "screenshots": ["screen-capture"], "arboard": ["clipboard"],
    "clipboard": ["clipboard"], "clipboard-win": ["clipboard"],
    "rdev": ["input-capture"], "device_query": ["input-capture"],
    "global-hotkey": ["input-capture"],
    # archive (packaged exfil)
    "zip": ["archive"], "tar": ["archive"], "flate2": ["archive"],
    "xz2": ["archive"], "zstd": ["archive"], "lz4_flex": ["archive"],
    # evasion / string obfuscation
    "obfstr": ["string-obfuscation"], "litcrypt": ["string-obfuscation"],
    "goldberg": ["string-obfuscation"],
}

STRING_KEYWORDS = ("http", "socket", "encrypt", "decrypt", "shell",
                   "exec", "cmd", "upload", "download", "persist",
                   "registry", "mutex", "pipe", "inject", "keystroke",
                   "keylog", "screenshot", "credential", "passwd",
                   "ransom")
_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{8,}")
_URL_RE = re.compile(r"https?://\S+")


def _decode_legacy_mangle(payload: bytes) -> list[str] | None:
    """Decode the content of `_ZN<payload>E` -> name segments. None = malformed
    (the symbol is dropped — fail-closed, not guessed)."""
    segs: list[bytes] = []
    i = 0
    while i < len(payload):
        m = _LEN_PREFIX_RE.match(payload, i)
        if not m:
            return None
        n = int(m.group(1))
        i = m.end()
        if n <= 0 or i + n > len(payload):
            return None
        segs.append(payload[i:i + n])
        i += n
        if len(segs) >= 24:
            return None
    return [s.decode("ascii", "replace") for s in segs] if segs else None


def _crate_from_segments(segs: list[str]) -> str | None:
    """Crate = the first segment that is not a runtime segment."""
    for seg in segs:
        if seg in RUNTIME_SEGMENTS:
            continue
        if _CRATE_NAME_RE.match(seg):
            return seg
        return None
    return None


def scan(path: Path) -> dict:
    data = path.read_bytes()
    if not data:
        raise ValueError("empty file")
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"file {len(data)}B > scan limit "
                         f"{MAX_FILE_BYTES}B")
    findings: list[dict] = []

    # 1) Rust runtime indicators
    seen: list[dict] = []
    for name, marker in INDICATORS:
        n = data.count(marker)
        if n:
            seen.append({"id": name, "count": n})
    rustc_vers = sorted({m.group(1).decode() for m in
                         _RUSTC_VER_RE.finditer(data)})
    if rustc_vers:
        seen.append({"id": "rustc-version", "count": len(rustc_vers)})
    for s in seen:
        if s["id"] != "crates-io-paths":  # added later (when present)
            _add(findings, f"rust-indicator.{s['id']}", "info",
                 f"Rust runtime marker '{s['id']}' x{s['count']}",
                 {"count": s["count"]})

    # 2) crate inventory from registry paths
    crates: dict[str, str] = {}
    for m in _REGISTRY_PATH_RE.finditer(data):
        if len(crates) >= MAX_CRATES:
            break
        name = m.group(1).decode("ascii", "replace")
        ver = m.group(2).decode("ascii", "replace")
        if _CRATE_NAME_RE.match(name) and name not in crates:
            crates[name] = ver
    if crates:
        _add(findings, "crates.registry-paths", "info",
             f"{len(crates)} crates from embedded .cargo/registry paths",
             {"crates": dict(sorted(crates.items()))})
    # crates.io-<hash>/ paths from >= 3 different crates = an indicator of
    # Rust compilation (build artefacts embed crate source paths);
    # the threshold of 3 prevents FPs from text documents that use 1-2 paths
    if len(crates) >= 3:
        seen.append({"id": "crates-io-paths", "count": len(crates)})
        _add(findings, "rust-indicator.crates-io-paths", "info",
             f"{len(crates)} crates listed via crates.io registry "
             "paths — a Rust compilation indicator",
             {"count": len(crates)})

    # 3) crates from legacy-mangled symbols
    symbol_crates: set[str] = set()
    symbols_seen = 0
    for m in _LEGACY_SYMBOL_RE.finditer(data):
        if symbols_seen >= MAX_SYMBOLS:
            break
        symbols_seen += 1
        if len(m.group(0)) > MAX_SYMBOL_LEN:
            continue
        segs = _decode_legacy_mangle(m.group(1))
        if segs is None:
            continue
        crate = _crate_from_segments(segs)
        if crate:
            symbol_crates.add(crate)
    symbol_crates -= set(crates)
    symbol_crates = {c for c in symbol_crates
                     if _CRATE_NAME_RE.match(c)}
    if symbol_crates:
        _add(findings, "crates.legacy-symbols", "info",
             f"{len(symbol_crates)} extra crates from "
             "_ZN..E (legacy mangling)",
             {"crates": sorted(symbol_crates)})

    # 4) v0 symbols: counted, NOT decoded (explicit limitation)
    v0_count = len(_V0_SYMBOL_RE.findall(data))

    # 5) capability mapping from ALL known crates
    all_crates = set(crates) | symbol_crates
    caps: list[dict] = []
    for crate in sorted(all_crates):
        for klass in CAPABILITY_MAP.get(crate, []):
            caps.append({"crate": crate, "class": klass,
                         "source": "registry" if crate in crates
                         else "symbol"})
    for c in caps:
        _add(findings, "capability." + c["class"], "low",
             f"crate '{c['crate']}' -> capability {c['class']} "
             f"(source: {c['source']}) — a lead for the analysis direction, "
             "not a judgement", {"crate": c["crate"], "source": c["source"]})

    # 6) malware-relevant strings with offsets
    strings: list[dict] = []
    seen_str: set[str] = set()
    for m in _ASCII_RUN_RE.finditer(data):
        if len(strings) >= MAX_STRINGS:
            break
        s = m.group().decode("ascii")
        low = s.lower()
        if not any(k in low for k in STRING_KEYWORDS):
            continue
        key = s[:120]
        if key in seen_str:
            continue
        seen_str.add(key)
        display = defang_text(s[:200])
        strings.append({"offset": m.start(), "text": display})
    if strings:
        _add(findings, "strings.malware-relevant", "info",
             f"{len(strings)} malware-relevant strings (URLs defanged)",
             {"count": len(strings)})

    # verdict
    n_ind = len(seen)
    has_rustc = any(s["id"] == "rustc-version" for s in seen)
    if n_ind >= 2 or (n_ind >= 1 and has_rustc):
        verdict = "RUST-LIKELY"
    elif n_ind == 1:
        verdict = "RUST-POSSIBLE"
    else:
        verdict = "NO-RUST-EVIDENCE"
        _add(findings, "meta.no-rust-evidence", "info",
             "no Rust runtime markers — NOT a 'not Rust' claim "
             "(a fully stripped binary may still be Rust)")

    return {
        "schema": SCHEMA,
        "file": str(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "verdict": verdict,
        "indicators": seen,
        "rustc_versions": rustc_vers,
        "crates": dict(sorted(crates.items())),
        "crates_from_symbols": sorted(symbol_crates),
        "v0_symbols_count": v0_count,
        "capabilities": caps,
        "strings": strings,
        "limitations": [
            "v0 symbols (_R..) are not decoded — only counted",
            "an empty crate inventory != no dependencies",
            "verdict = evidence, not a malware judgement",
        ],
        "findings": findings,
        "read_only": True,
    }


def _add(findings: list[dict], fid: str, severity: str, detail: str,
         extra: dict | None = None) -> None:
    f = {"id": fid, "severity": severity, "detail": detail}
    if extra:
        f["evidence"] = extra
    findings.append(f)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Rust binary triage (read-only, ZERO network, no "
                    "decompilation)")
    ap.add_argument("--file", required=True, help="path to the binary file")
    ap.add_argument("--out", help="write the JSON result to a file")
    ap.add_argument("--fail-on", choices=VERDICTS, default="RUST-LIKELY",
                    help="gate exit 1 when verdict >= this choice")
    args = ap.parse_args(argv)

    path = Path(args.file)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    try:
        result = scan(path)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    line = json.dumps(result, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(line, encoding="utf-8")
    else:
        print(line)

    if VERDICTS.index(result["verdict"]) >= VERDICTS.index(args.fail_on):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
