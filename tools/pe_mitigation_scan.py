"""[SAFETY: read-only] pe_mitigation_scan — verifies Windows binary
mitigations (DEP/ASLR/CFG/SEH) from the PE header.

What is checked (DllCharacteristics bits, optional header offset 70 — the same
for PE32 and PE32+):
  - DEP   : 0x0100 IMAGE_DLLCHARACTERISTICS_NX_COMPAT
  - ASLR  : 0x0040 IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
  - HEVA  : 0x0020 IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA
            (only meaningful together with ASLR)
  - CFG   : 0x4000 IMAGE_DLLCHARACTERISTICS_GUARD_CF
            (support: data-directory entry index 10 / Load Config)
  - NO_SEH: 0x0400 IMAGE_DLLCHARACTERISTICS_NO_SEH (opt-in; this bit being
            absent is NORMAL, not a weakness — reported as info)

Verdict per file (fail-closed):
  - INCONCLUSIVE : missing file / not PE / truncated header — must NOT
    be counted as weak or as clear.
  - MITIGATED    : DEP + ASLR + CFG all present.
  - PARTIAL      : some core mitigations present.
  - WEAK         : DEP or ASLR missing (hardening basics missing).

Exit: 0 = all files parsed & (with --require) passed; 1 = failed the
--require gate; 2 = input error / some files INCONCLUSIVE.

Usage:
  python tools/pe_mitigation_scan.py binary.exe lib.dll --out pe.json
  python tools/pe_mitigation_scan.py target.exe --require DEP,ASLR,CFG
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

SCHEMA = "secai.pe-mitigation-scan/1"
MAX_FILE_BYTES = 512 * 1024 * 1024  # 512 MB — large binaries are still parsed

# DllCharacteristics bit -> (mitigation id, description)
BIT_DEP = 0x0100
BIT_ASLR = 0x0040
BIT_HEVA = 0x0020
BIT_CFG = 0x4000
BIT_NO_SEH = 0x0400

CORE_MITIGATIONS = ("DEP", "ASLR", "CFG")
MITIGATION_BITS = {
    "DEP": BIT_DEP,
    "ASLR": BIT_ASLR,
    "HEVA": BIT_HEVA,
    "CFG": BIT_CFG,
    "NO_SEH": BIT_NO_SEH,
}


class PEFail(Exception):
    """The PE header cannot be parsed — fail-closed."""


def parse_dll_characteristics(data: bytes) -> dict:
    """Take the minimum fields for mitigations: optional header magic,
    DllCharacteristics (offset 70), and data-directory index 10
    (Load Config, supporting evidence for CFG). Explicit errors (fail-closed).

    Layout taken from Microsoft's PE/COFF specification — the
    DllCharacteristics offset is the same (70) for PE32 and PE32+ because PE32+
    drops BaseOfData (4B) but enlarges ImageBase (+4B).
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PEFail("not DOS/PE (no MZ magic)")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew <= 0 or e_lfanew + 24 > len(data) \
            or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise PEFail("invalid PE signature")
    machine = struct.unpack_from("<H", data, e_lfanew + 4)[0]
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt = e_lfanew + 24
    if opt_size < 72 or opt + opt_size > len(data):
        raise PEFail("optional header too short (no "
                     "DllCharacteristics)")
    opt_magic = struct.unpack_from("<H", data, opt)[0]
    if opt_magic not in (0x10B, 0x20B):
        raise PEFail(f"unknown optional header magic: {opt_magic:#x}")

    dll_chars = struct.unpack_from("<H", data, opt + 70)[0]

    # data directory: PE32 count@opt+92 base@opt+96; PE32+ count@opt+108
    # base@opt+112. Load Config = index 10.
    load_config_present = None  # None = cannot be determined
    dd_count_off, dd_base_off = (108, 112) if opt_magic == 0x20B \
        else (92, 96)
    if dd_base_off + 8 * 11 <= opt + opt_size and dd_count_off + 4 <= \
            len(data):
        dd_count = struct.unpack_from("<I", data, opt + dd_count_off)[0]
        if dd_count > 10:
            rva, size = struct.unpack_from(
                "<II", data, opt + dd_base_off + 8 * 10)
            load_config_present = rva != 0 and size != 0

    return {
        "machine": machine,
        "opt_magic": opt_magic,
        "pe32plus": opt_magic == 0x20B,
        "dll_characteristics": dll_chars,
        "load_config_present": load_config_present,
    }


def assess(pe: dict) -> dict:
    """From PE fields -> mitigation status + verdict (fail-closed)."""
    bits = pe["dll_characteristics"]
    mitigations = {mid: bool(bits & bit)
                   for mid, bit in MITIGATION_BITS.items()}
    core_missing = [m for m in CORE_MITIGATIONS if not mitigations[m]]

    if core_missing == []:
        verdict = "MITIGATED"
    elif not mitigations["DEP"] or not mitigations["ASLR"]:
        verdict = "WEAK"
    else:
        verdict = "PARTIAL"

    notes: list[str] = []
    if mitigations["HEVA"] and not mitigations["ASLR"]:
        notes.append("HEVA set without ASLR — not meaningful")
    if mitigations["CFG"]:
        lcp = pe.get("load_config_present")
        if lcp is False:
            notes.append("CFG bit set but the Load Config directory "
                         "is missing — the CFG claim is doubtful")
        elif lcp is None:
            notes.append("Load Config cannot be determined from the "
                         "header — the CFG claim comes from the bit only")
    # NO_SEH absent = normal; only recorded when present (extra
    # hardening) so the report does not become a false-positive bomb.
    return {"mitigations": mitigations, "core_missing": core_missing,
            "verdict": verdict, "notes": notes}


def scan_file(path: Path) -> dict:
    """Scan one file -> JSON result (INCONCLUSIVE when unparseable)."""
    result: dict = {"file": str(path), "verdict": "INCONCLUSIVE",
                    "reason": None}
    try:
        data = path.read_bytes()
    except OSError as exc:
        result["reason"] = f"cannot be read: {exc}"
        return result
    result["size"] = len(data)
    result["sha256"] = hashlib.sha256(data).hexdigest()
    if len(data) > MAX_FILE_BYTES:
        result["reason"] = (f"file exceeds the {MAX_FILE_BYTES} "
                            "byte limit — not parsed")
        return result
    try:
        pe = parse_dll_characteristics(data)
    except PEFail as exc:
        result["reason"] = str(exc)
        return result
    result["machine"] = f"0x{pe['machine']:04x}"
    result["pe32plus"] = pe["pe32plus"]
    result["dll_characteristics"] = f"0x{pe['dll_characteristics']:04x}"
    result.update(assess(pe))
    return result


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Verify Windows binary mitigations from the PE header "
                    "(DEP/ASLR/CFG) — read-only, zero network.")
    ap.add_argument("files", nargs="+", help="PE binary paths (.exe/.dll)")
    ap.add_argument("--require", default="",
                    help="gate: list of required mitigations, comma-separated "
                         "(example: DEP,ASLR,CFG) — exit 1 when any "
                         "is missing in a parsed file")
    ap.add_argument("--out", help="write the JSON result to this file")
    args = ap.parse_args(argv)

    required = [r.strip().upper() for r in args.require.split(",")
                if r.strip()]
    unknown = [r for r in required if r not in MITIGATION_BITS]
    if unknown:
        print(f"ERROR: unknown mitigation in --require: "
              f"{','.join(unknown)} (choices: "
              f"{','.join(MITIGATION_BITS)})", file=sys.stderr)
        return 2

    results = [scan_file(Path(f)) for f in args.files]
    inconclusive = [r for r in results if r["verdict"] == "INCONCLUSIVE"]
    gate_fail = [
        {"file": r["file"],
         "missing": [m for m in required if not r["mitigations"].get(m)]}
        for r in results
        if r["verdict"] != "INCONCLUSIVE" and required
        and [m for m in required if not r["mitigations"].get(m)]
    ]
    summary = {
        "total": len(results),
        "mitigated": sum(1 for r in results
                         if r["verdict"] == "MITIGATED"),
        "partial": sum(1 for r in results
                       if r["verdict"] == "PARTIAL"),
        "weak": sum(1 for r in results if r["verdict"] == "WEAK"),
        "inconclusive": len(inconclusive),
    }
    out = {"schema": SCHEMA, "require": required, "files": results,
           "summary": summary}

    text = json.dumps(out, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        print(text)

    if inconclusive:
        for r in inconclusive:
            print(f"ERROR: {r['file']}: {r.get('reason')}",
                  file=sys.stderr)
        return 2
    if gate_fail:
        for g in gate_fail:
            print(f"GATE FAILED: {g['file']}: missing "
                  f"{','.join(g['missing'])}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
