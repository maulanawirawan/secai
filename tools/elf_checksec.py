r"""[AUDIT: read-only] elf_checksec — enumerates ELF (Linux) binary mitigations
from the header + dynamic table: NX (PT_GNU_STACK), PIE (e_type/
PT_INTERP/DF_1_PIE), RELRO (PT_GNU_RELRO + BIND_NOW), stack canary
(__stack_chk_* symbols in dynsym) — the analogue of tools/pe_mitigation_scan.py
for PE.

Neighbouring tool scopes written out explicitly:
  - pe_mitigation_scan : WINDOWS binary mitigations (PE: DEP/ASLR/CFG);
    this tool is the ELF side — the verdict vocabulary is the same (MITIGATED/
    PARTIAL/WEAK/INCONCLUSIVE) so the CI gate is the same;
  - binary_strings_surface : ELF provenance/sections, not mitigations;
  - packer_scan : PE entropy (not ELF).

Mitigations assessed (header facts, not vulnerability claims):
  - NX     : PT_GNU_STACK present and WITHOUT the PF_X bit; GNU_STACK absent =
             NX off (old kernels execute the stack — standard checksec
             behaviour); recorded as an nx-absent note.
  - PIE    : ET_DYN + (PT_INTERP OR DF_1_PIE in DT_FLAGS_1);
             ET_EXEC = no-PIE; ET_DYN without interp/without DF_1_PIE =
             a shared object -> INCONCLUSIVE (PIE does not apply).
  - RELRO  : PT_GNU_RELRO absent = none; present without BIND_NOW
             (DT_FLAGS 0x8 / DT_FLAGS_1 0x1 / DT_BIND_NOW) = partial;
             both = full. RELRO_FULL = a core mitigation.
  - CANARY : the __stack_chk_fail/__stack_chk_guard/
             __stack_chk_copy/__intel_security_cookie di dynsym
             symbols in dynsym (dynamic) OR symbol strings in the file (static — the method
             is recorded). "Absent" is ONLY decided when
             symbol enumeration succeeds — without DT_HASH/DT_GNU_HASH =>
             canary None + INCONCLUSIVE (fail-closed: cannot
             enumerate is NOT "absent").

The info layer does NOT affect the verdict (anti-FP, cf. the NO_SEH note
in pe_mitigation_scan): fortify_hint (glibc *_chk symbols),
rpath/runpath (DT_RPATH/DT_RUNPATH — a library hijack surface).

Input -> mechanism -> output:
  - Input   : ELF file paths (one or many) + --require (gate,
              optional) + --out.
  - Mechanism: parse e_ident/ehdr -> program headers -> PT_DYNAMIC
              -> dynamic entries -> dynsym name enumeration (count
              from DT_HASH nchain or by walking the DT_GNU_HASH chain);
              vaddr->offset via PT_LOAD.
  - Output  : JSON {schema, require, files: [...], summary}.

Fail-closed:
  - not ELF / truncated header / unknown ei_class-ei_data /
    wrong e_phentsize / table overrun -> verdict INCONCLUSIVE +
    reason; exit 2 (the pe_mitigation_scan pattern);
  - --require with an unknown mitigation -> exit 2;
  - gate: a parsed file with a core mitigation missing -> exit 1.

Usage:
  python tools/elf_checksec.py ./app.bin
  python tools/elf_checksec.py ./app.bin --require NX,PIE,RELRO_FULL,CANARY
Exit: 0 all passed; 1 gate failed; 2 input error / unparsed file.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

SCHEMA = "secai.elf-checksec/1"
MAX_FILE_BYTES = 512 * 1024 * 1024  # 512 MB — large binaries are still parsed

# Core mitigations (the same vocabulary as pe_mitigation_scan).
CORE_MITIGATIONS = ("NX", "PIE", "RELRO_FULL", "CANARY")

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PF_X = 0x1

ET_EXEC = 2
ET_DYN = 3

DT_NULL = 0
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_RPATH = 15
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_GNU_HASH = 0x6FFFFEF5
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000

CANARY_SYMBOLS = (b"__stack_chk_fail", b"__stack_chk_guard",
                  b"__stack_chk_copy", b"__intel_security_cookie")
FORTIFY_SUFFIX = b"_chk"

MACHINE_NAMES = {0x03: "x86", 0x08: "mips", 0x28: "arm",
                 0x3E: "x86-64", 0xB7: "aarch64", 0xF3: "riscv"}

MAX_SYMBOLS = 10_000_000  # guard against pathological tables
MAX_NAME_LEN = 512

ELF64_HEADER = "HHIQQQIHHHHHH"   # after e_ident[16]
ELF32_HEADER = "HHIIIIIHHHHHH"
ELF64_PHDR = "IIQQQQQQ"          # type, flags, offset, vaddr, paddr,
ELF32_PHDR = "IIIIIIII"          # filesz, memsz, align (flags idx 6)
ELF64_SYM = 24                   # I st_name + B B H + Q Q
ELF32_SYM = 16                   # I st_name + I I + B B H


class ELFFail(ValueError):
    """Unparseable binary -> INCONCLUSIVE."""


def _name(machine: int) -> str:
    return MACHINE_NAMES.get(machine, f"0x{machine:x}")


def _vaddr_to_off(segments: list[dict], vaddr: int) -> int | None:
    """Translasi vaddr -> offset file via PT_LOAD (bound p_filesz)."""
    for seg in segments:
        if seg["type"] != PT_LOAD:
            continue
        if seg["vaddr"] <= vaddr < seg["vaddr"] + seg["filesz"]:
            return seg["offset"] + (vaddr - seg["vaddr"])
    return None


def _read_cstr(data: bytes, off: int) -> bytes:
    """C string at offset; truncated at MAX_NAME_LEN (fail-closed)."""
    if off < 0 or off >= len(data):
        return b""
    end = data.find(b"\x00", off, off + MAX_NAME_LEN)
    if end < 0:
        return data[off:off + MAX_NAME_LEN]
    return data[off:end]


def _parse_dynamic(data: bytes, seg: dict, prefix: str, is64: bool
                   ) -> dict[int, int]:
    """Dynamic entries -> {tag: value} (the first value per tag wins)."""
    ent_fmt = prefix + ("QQ" if is64 else "II")
    ent_size = struct.calcsize(ent_fmt)
    mask = (1 << 64) - 1 if is64 else 0xFFFFFFFF
    entries: dict[int, int] = {}
    base = seg["offset"]
    limit = seg["offset"] + seg["filesz"]
    if limit > len(data):
        limit = len(data)
    while base + ent_size <= limit:
        tag, val = struct.unpack_from(ent_fmt, data, base)
        tag &= mask
        if tag == DT_NULL:
            break
        entries.setdefault(tag, val & mask)
        base += ent_size
    return entries


def _symbol_count(data: bytes, segments: list[dict],
                  entries: dict[int, int], prefix: str, is64: bool
                  ) -> int | None:
    """dynsym symbol count: DT_HASH.nchain OR walk DT_GNU_HASH."""
    if DT_HASH in entries:
        off = _vaddr_to_off(segments, entries[DT_HASH])
        if off is None or off + 8 > len(data):
            raise ELFFail("DT_HASH cannot be addressed / truncated")
        _nbucket, nchain = struct.unpack(prefix + "II",
                                         data[off:off + 8])
        if nchain > MAX_SYMBOLS:
            raise ELFFail(f"unreasonable DT_HASH nchain: {nchain}")
        return nchain
    if DT_GNU_HASH in entries:
        off = _vaddr_to_off(segments, entries[DT_GNU_HASH])
        if off is None or off + 16 > len(data):
            raise ELFFail("DT_GNU_HASH cannot be addressed")
        nbucket, symoffset, bloom_size, _shift = struct.unpack(
            prefix + "IIII", data[off:off + 16])
        buckets_off = off + 16 + bloom_size * (8 if is64 else 4)
        buckets_end = buckets_off + nbucket * 4
        if nbucket == 0 or buckets_end > len(data):
            raise ELFFail("unreasonable DT_GNU_HASH bucket table")
        buckets = struct.unpack(prefix + f"{nbucket}I",
                                data[buckets_off:buckets_end])
        max_idx = max(buckets)
        if max_idx < symoffset:
            return symoffset  # all buckets empty
        sym_off = _vaddr_to_off(segments, entries[DT_SYMTAB])
        if sym_off is None:
            raise ELFFail("DT_SYMTAB cannot be addressed")
        sym_entsize = ELF64_SYM if is64 else ELF32_SYM
        chain_base = sym_off + symoffset * sym_entsize
        idx = max_idx
        while idx < MAX_SYMBOLS:
            c_off = chain_base + (idx - symoffset) * 4
            if c_off + 4 > len(data):
                raise ELFFail("chain DT_GNU_HASH overrun")
            (chain,) = struct.unpack(prefix + "I", data[c_off:c_off + 4])
            if chain & 1:
                return idx + 1
            idx += 1
        raise ELFFail("DT_GNU_HASH chain without a terminator")
    return None


def _dynsym_names(data: bytes, segments: list[dict],
                  entries: dict[int, int], prefix: str, is64: bool
                  ) -> list[bytes] | None:
    """Dynamic symbol names — None when they CANNOT be enumerated
    (fail-closed; different from an empty list)."""
    if DT_SYMTAB not in entries or DT_STRTAB not in entries:
        return None
    count = _symbol_count(data, segments, entries, prefix, is64)
    if count is None:
        return None
    sym_off = _vaddr_to_off(segments, entries[DT_SYMTAB])
    str_off = _vaddr_to_off(segments, entries[DT_STRTAB])
    if sym_off is None or str_off is None:
        raise ELFFail("DT_SYMTAB/DT_STRTAB cannot be addressed")
    sym_entsize = ELF64_SYM if is64 else ELF32_SYM
    names: list[bytes] = []
    for i in range(count):
        base = sym_off + i * sym_entsize
        if base + 4 > len(data):
            break  # truncated table — use what could be read
        (st_name,) = struct.unpack_from(prefix + "I", data, base)
        if st_name == 0:
            continue
        names.append(_read_cstr(data, str_off + st_name))
    return names


def assess_elf(data: bytes) -> dict:
    """Mitigation facts from ELF bytes (purely deterministic)."""
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ELFFail("not an ELF file (no \\x7fELF magic)")
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2):
        raise ELFFail(f"unknown ei_class: {ei_class}")
    if ei_data not in (1, 2):
        raise ELFFail(f"unknown ei_data: {ei_data}")
    is64 = ei_class == 2
    prefix = "<" if ei_data == 1 else ">"

    hdr_fmt = prefix + (ELF64_HEADER if is64 else ELF32_HEADER)
    if len(data) < 16 + struct.calcsize(hdr_fmt):
        raise ELFFail("truncated ELF header")
    (e_type, e_machine, _ver, _entry, e_phoff, _shoff, _flags, _ehsize,
     e_phentsize, e_phnum, *_rest) = struct.unpack_from(hdr_fmt, data, 16)

    ph_fmt = prefix + (ELF64_PHDR if is64 else ELF32_PHDR)
    if e_phentsize != struct.calcsize(ph_fmt):
        raise ELFFail(f"e_phentsize {e_phentsize} != the class format size "
                      f"{struct.calcsize(ph_fmt)}")
    segments: list[dict] = []
    for i in range(e_phnum):
        base = e_phoff + i * e_phentsize
        if base + e_phentsize > len(data):
            raise ELFFail("program header table overrun")
        if is64:
            p_type, p_flags, p_offset, p_vaddr, _pa, p_filesz, _mem, _al \
                = struct.unpack_from(ph_fmt, data, base)
        else:
            (p_type, p_offset, p_vaddr, _pa, p_filesz, _mem, p_flags,
             _al) = struct.unpack_from(ph_fmt, data, base)
        segments.append({"type": p_type, "flags": p_flags,
                         "offset": p_offset, "vaddr": p_vaddr,
                         "filesz": p_filesz})

    notes: list[str] = []

    # --- NX -----------------------------------------------------------
    gnu_stack = [s for s in segments if s["type"] == PT_GNU_STACK]
    if gnu_stack:
        nx = not (gnu_stack[0]["flags"] & PF_X)
    else:
        nx = False
        notes.append("PT_GNU_STACK absent — executable stack on "
                     "old kernels (NX treated as off, standard checksec "
                     "behaviour)")

    # --- dynamic entries -----------------------------------------------
    dyn = next((s for s in segments if s["type"] == PT_DYNAMIC), None)
    entries: dict[int, int] = {}
    if dyn is not None:
        entries = _parse_dynamic(data, dyn, prefix, is64)
    flags = entries.get(DT_FLAGS, 0)
    flags1 = entries.get(DT_FLAGS_1, 0)

    # --- PIE / shared object -------------------------------------------
    has_interp = any(s["type"] == PT_INTERP for s in segments)
    if e_type == ET_DYN and (has_interp or (flags1 & DF_1_PIE)):
        pie = True
    else:
        pie = False
    dso = e_type == ET_DYN and not pie

    # --- RELRO -----------------------------------------------------------
    relro_present = any(s["type"] == PT_GNU_RELRO for s in segments)
    bind_now = bool(flags & DF_BIND_NOW) or bool(flags1 & DF_1_NOW) \
        or DT_BIND_NOW in entries
    if not relro_present:
        relro = "none"
    elif bind_now:
        relro = "full"
    else:
        relro = "partial"

    # --- CANARY ------------------------------------------------------------
    canary: bool | None = None
    fortify = False
    if dyn is not None:
        names = _dynsym_names(data, segments, entries, prefix, is64)
        if names is None:
            canary = None
            notes.append("dynsym cannot be enumerated (no "
                         "DT_HASH/DT_GNU_HASH) — the canary status cannot "
                         "be determined (fail-closed)")
        else:
            canary = any(n in CANARY_SYMBOLS for n in names)
            fortify = any(n.endswith(FORTIFY_SUFFIX)
                          and not n.startswith(b"__stack_chk")
                          for n in names)
    else:
        notes.append("no PT_DYNAMIC (static binary) — the canary is assessed "
                     "by searching symbol strings across the whole file")
        hit = any(sig in data for sig in CANARY_SYMBOLS)
        canary = hit
        fortify = b"__printf_chk" in data or b"__sprintf_chk" in data
        if not hit:
            notes.append("canary symbol strings not found in the static "
                         "file — the canary is treated as absent (method: "
                         "byte search, not symbol enumeration)")

    mitigations: dict[str, bool | None] = {
        "NX": nx, "PIE": pie, "RELRO_FULL": relro == "full",
        "CANARY": canary}
    core_missing = [m for m in CORE_MITIGATIONS if not mitigations.get(m)]

    if dso:
        verdict = "INCONCLUSIVE"
        reason = ("shared object (ET_DYN without PT_INTERP/DF_1_PIE) — "
                  "PIE does not apply; mitigation values are still reported "
                  "as facts")
    elif canary is None:
        verdict = "INCONCLUSIVE"
        reason = "the canary status cannot be determined (fail-closed)"
    elif not core_missing:
        verdict = "MITIGATED"
        reason = None
    elif not nx or not pie:
        verdict = "WEAK"
        reason = None
    else:
        verdict = "PARTIAL"
        reason = None

    for tag_val, label in ((DT_RPATH, "DT_RPATH"),
                           (DT_RUNPATH, "DT_RUNPATH")):
        if tag_val in entries:
            notes.append(f"{label} set — a library search path "
                         "embedded in the binary (a library hijack "
                         "surface, info not a mitigation)")

    return {
        "etype": e_type, "machine": _name(e_machine),
        "elf_class": 64 if is64 else 32,
        "endian": "le" if ei_data == 1 else "be",
        "relro_level": relro,
        "mitigations": mitigations,
        "fortify_hint": fortify,
        "notes": notes,
        "core_missing": core_missing,
        "verdict": verdict,
        "reason": reason,
    }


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
        result.update(assess_elf(data))
    except ELFFail as exc:
        result["reason"] = str(exc)
        result["verdict"] = "INCONCLUSIVE"
    return result


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Enumerate ELF binary mitigations (NX/PIE/RELRO/"
                    "canary) from the header — read-only, zero network. "
                    "The analogue of pe_mitigation_scan for PE.")
    ap.add_argument("files", nargs="+", help="ELF binary path")
    ap.add_argument("--require", default="",
                    help="gate: list of required mitigations, comma-separated "
                         "(NX,PIE,RELRO_FULL,CANARY) — exit 1 when "
                         "any is missing in a parsed file")
    ap.add_argument("--out", help="write the JSON result to this file")
    args = ap.parse_args(argv)

    required = [r.strip().upper() for r in args.require.split(",")
                if r.strip()]
    unknown = [r for r in required if r not in CORE_MITIGATIONS]
    if unknown:
        print(f"ERROR: unknown mitigation in --require: "
              f"{','.join(unknown)} (choices: "
              f"{','.join(CORE_MITIGATIONS)})", file=sys.stderr)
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
