r"""[SAFETY: read-only] packer_scan — detects packers/packed binaries in
PE files (Windows .exe/.dll).

Mechanism:
  - DOS/PE/COFF/Optional headers (PE32 & PE32+), section table
  - Shannon entropy per section (>= 7.0 in an executable section = indicator)
  - known packer section names: UPX0/UPX1/UPX2/.upx, .aspack, .adata,
    .themida, .vmp0/.vmp1, .MPRESS1/.MPRESS2, .petite, .pec1
  - the b"UPX!" magic inside the file
  - import table parsed (IMAGE_IMPORT_DESCRIPTOR) — import count &
    DLL list; packed files typically have <= 10 imports
  - entry point pointing to a section with 0 raw bytes (UPX0 pattern)
  - overlay (data after the last section) — size recorded

Verdict fail-closed:
  - PACKED-LIKELY  : packer section names, OR EP in a raw-0 section +
                     exec entropy >= 7.0, OR exec entropy >= 7.0 +
                     import <= 10
  - SUSPICIOUS     : exec entropy >= 7.0 without other indicators, OR
                     UPX! magic without UPX section names
  - INCONCLUSIVE   : broken header / unparseable imports / file > limit
                     — NEVER claims clean
  - CLEAN          : all checks finished without indicators
  - Not a PE -> exit 2.

Usage:
  python tools/packer_scan.py --pe sample.exe --out scan.json
  python tools/packer_scan.py --pe sample.exe --fail-on SUSPICIOUS
Exit: 0 verdict < fail-on; 1 verdict >= fail-on; 2 input error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
from collections import Counter
from pathlib import Path

SCHEMA = "secai.packer-scan/1"

VERDICTS = ("CLEAN", "INCONCLUSIVE", "SUSPICIOUS", "PACKED-LIKELY")
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_IMPORTS = 10_000
ENTROPY_EXEC_THRESHOLD = 7.0
FEW_IMPORTS = 10

PACKER_SECTIONS = (
    "upx0", "upx1", "upx2", ".upx",
    ".aspack", ".adata", ".themida", ".vmp0", ".vmp1",
    ".mpress1", ".mpress2", ".petite", ".pec1",
)

SCN_MEM_EXECUTE = 0x20000000


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _add(findings: list[dict], fid: str, severity: str, detail: str,
         evidence: dict | str = "") -> None:
    findings.append({"id": fid, "severity": severity, "detail": detail,
                     "evidence": evidence})


class PEFail(Exception):
    """PE header/anatomy cannot be parsed — fail-closed."""


def _rva_to_off(rva: int, sections: list[dict]) -> int | None:
    for s in sections:
        span = max(s["vsize"], s["rawsize"])
        if s["vaddr"] <= rva < s["vaddr"] + span:
            delta = rva - s["vaddr"]
            if delta < s["rawsize"]:
                return s["rawptr"] + delta
            return None
    return None


def _read_cstr(data: bytes, off: int, limit: int = 256) -> str | None:
    if off is None or off < 0 or off >= len(data):
        return None
    end = data.find(b"\x00", off, off + limit)
    if end == -1:
        return None
    try:
        return data[off:end].decode("ascii")
    except UnicodeDecodeError:
        return None


def parse_pe(data: bytes) -> dict:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PEFail("not DOS/PE (no MZ magic)")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew <= 0 or e_lfanew + 24 > len(data) \
            or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise PEFail("invalid PE signature")

    machine, nsec, _ts, _sym, _nsym, opt_size, _chars = \
        struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt = e_lfanew + 24
    if opt_size < 2 or opt + opt_size > len(data):
        raise PEFail("incomplete optional header")
    opt_magic = struct.unpack_from("<H", data, opt)[0]
    if opt_magic == 0x10B:      # PE32
        ep, dd_base = struct.unpack_from("<I", data, opt + 16)[0], opt + 96
    elif opt_magic == 0x20B:    # PE32+
        ep, dd_base = struct.unpack_from("<I", data, opt + 16)[0], opt + 112
    else:
        raise PEFail(f"unknown optional header magic: {opt_magic:#x}")

    dd_count = struct.unpack_from("<I", data, opt + 92)[0]
    import_rva = import_size = 0
    if dd_count > 1 and dd_base + 8 * 2 <= len(data):
        import_rva, import_size = struct.unpack_from("<II", data,
                                                     dd_base + 8)

    sec_table = opt + opt_size
    sections: list[dict] = []
    if sec_table + 40 * nsec > len(data):
        raise PEFail("incomplete section table")
    for i in range(nsec):
        base = sec_table + i * 40
        name = data[base:base + 8].rstrip(b"\x00").decode(
            "latin-1", errors="replace")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII",
                                                           data, base + 8)
        chars = struct.unpack_from("<I", data, base + 36)[0]
        raw = data[rawptr:rawptr + min(rawsize, MAX_FILE_BYTES)]
        sections.append({
            "name": name, "vsize": vsize, "vaddr": vaddr,
            "rawsize": rawsize, "rawptr": rawptr, "chars": chars,
            "entropy": round(_entropy(raw), 3),
            "is_exec": bool(chars & SCN_MEM_EXECUTE),
        })
    return {
        "machine": machine, "nsec": nsec, "entry_point": ep,
        "opt_magic": opt_magic,
        "sections": sections,
        "import_rva": import_rva, "import_size": import_size,
    }


def parse_imports(data: bytes, pe: dict,
                  sections: list[dict]) -> tuple[int, list[str], bool]:
    """Returns (import count, DLL list, ok). ok=False = failed to
    parse (fail-closed — the verdict must not be CLEAN)."""
    if pe["import_rva"] == 0:
        return 0, [], True
    off = _rva_to_off(pe["import_rva"], sections)
    if off is None:
        return 0, [], False
    entry_size = 8 if pe.get("opt_magic") == 0x20B else 4
    top_bit = 1 << (entry_size * 8 - 1)
    dlls: list[str] = []
    total = 0
    for i in range(MAX_IMPORTS):
        desc = off + i * 20
        if desc + 20 > len(data):
            return total, dlls, False
        oft, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII",
                                                         data, desc)
        if oft == 0 and name_rva == 0 and ft == 0:
            break
        dll = _read_cstr(data, _rva_to_off(name_rva, sections))
        if dll:
            dlls.append(dll)
        thunk_rva = oft or ft
        t_off = _rva_to_off(thunk_rva, sections)
        if t_off is None:
            continue
        for j in range(MAX_IMPORTS):
            t = t_off + j * entry_size
            if t + entry_size > len(data):
                return total, dlls, False
            val = (struct.unpack_from("<Q", data, t)[0] if entry_size == 8
                   else struct.unpack_from("<I", data, t)[0])
            if val == 0:
                break
            if val & top_bit:  # import by ordinal, not by name
                total += 1
                continue
            hint_off = _rva_to_off(val, sections)
            if hint_off is not None:
                total += 1
    return total, dlls, True


def scan(path: Path) -> dict:
    data = path.read_bytes()
    if len(data) > MAX_FILE_BYTES:
        # fail-closed: a large file must not be reported clean
        return {
            "schema": SCHEMA, "file": str(path), "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "verdict": "INCONCLUSIVE",
            "findings": [{"id": "limits", "severity": "info",
                          "detail": f"file {len(data)}B > scan limit "
                                    f"{MAX_FILE_BYTES}B", "evidence": ""}],
            "read_only": True,
        }
    findings: list[dict] = []
    pe = parse_pe(data)
    n_imp, dlls, imp_ok = parse_imports(data, pe, pe["sections"])

    exec_secs = [s for s in pe["sections"] if s["is_exec"]]
    max_exec_entropy = max((s["entropy"] for s in exec_secs), default=0.0)
    raw0_exec = [s["name"] for s in exec_secs
                 if s["rawsize"] == 0 and s["vsize"] > 0]
    ep_sec = next((s for s in pe["sections"]
                   if s["vaddr"] <= pe["entry_point"]
                   < s["vaddr"] + max(s["vsize"], s["rawsize"])), None)
    ep_raw0 = bool(ep_sec and ep_sec["rawsize"] == 0
                   and ep_sec["vsize"] > 0)
    packer_secs = [s["name"] for s in pe["sections"]
                   if s["name"].lower() in PACKER_SECTIONS]
    upx_magic = data.count(b"UPX!")
    end_raw = max((s["rawptr"] + s["rawsize"] for s in pe["sections"]),
                  default=0)
    overlay = max(0, len(data) - end_raw)

    if packer_secs:
        _add(findings, "pe.packer-section-names", "high",
             f"known packer section names: {', '.join(packer_secs)}",
             {"sections": packer_secs, "upx_magic_count": upx_magic})
    if ep_raw0 and max_exec_entropy >= ENTROPY_EXEC_THRESHOLD:
        _add(findings, "pe.ep-zero-raw-entropy", "high",
             "entry point in a raw-0 section + high exec entropy "
             "(unpacker stub pattern)", {
                 "entry_point": pe["entry_point"],
                 "entropy": max_exec_entropy})
    if (max_exec_entropy >= ENTROPY_EXEC_THRESHOLD
            and n_imp <= FEW_IMPORTS):
        _add(findings, "pe.high-entropy-few-imports", "high",
             f"exec entropy {max_exec_entropy} >= 7.0 with only "
             f"{n_imp} imports (packed pattern)", {
                 "entropy": max_exec_entropy, "imports": n_imp,
                 "dlls": dlls})
    if (max_exec_entropy >= ENTROPY_EXEC_THRESHOLD
            and n_imp > FEW_IMPORTS and not packer_secs and not ep_raw0):
        _add(findings, "pe.high-entropy-exec", "medium",
             f"exec entropy {max_exec_entropy} >= 7.0 (may be section "
             f"compression/encryption)", {"entropy": max_exec_entropy})
    if upx_magic and not packer_secs:
        _add(findings, "pe.upx-magic-no-name", "medium",
             f"UPX! magic x{upx_magic} without UPX section names "
             "(header possibly modified)", {"upx_magic_count": upx_magic})
    if not imp_ok:
        _add(findings, "pe.import-unreadable", "info",
             "import table not fully parsed (fail-closed)")
    if overlay:
        _add(findings, "pe.overlay", "info",
             f"{overlay} bytes of overlay after the last section",
             {"overlay_bytes": overlay})

    hard = [f for f in findings if f["severity"] == "high"]
    if hard:
        verdict = "PACKED-LIKELY"
    elif not imp_ok or not pe["sections"]:
        verdict = "INCONCLUSIVE"
    elif any(f["id"] in ("pe.high-entropy-exec", "pe.upx-magic-no-name")
             for f in findings):
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"
    return {
        "schema": SCHEMA,
        "file": str(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "machine": hex(pe["machine"]),
        "entry_point": pe["entry_point"],
        "sections": [{k: s[k] for k in ("name", "vsize", "rawsize",
                                        "entropy", "is_exec")}
                     for s in pe["sections"]],
        "imports_total": n_imp,
        "import_dlls": dlls,
        "upx_magic_count": upx_magic,
        "overlay_bytes": overlay,
        "verdict": verdict,
        "findings": findings,
        "read_only": True,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Packer detection in PE files (read-only, ZERO "
                    "network, no unpacking)")
    ap.add_argument("--pe", required=True, help="path to the PE file (.exe/.dll)")
    ap.add_argument("--out", help="write the JSON result to a file")
    ap.add_argument("--fail-on", choices=VERDICTS, default="PACKED-LIKELY",
                    help="gate exit 1 when verdict >= this choice")
    args = ap.parse_args(argv)

    path = Path(args.pe)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    try:
        result = scan(path)
    except PEFail as exc:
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
