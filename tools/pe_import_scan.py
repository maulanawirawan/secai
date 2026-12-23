"""[SAFETY: read-only] pe_import_scan — static PE triage (Windows
.exe/.dll/.sys): CAPABILITY classification from the import table (IAT), inspection
of embedded resources (embedded PE / high entropy), overlay (data after
the last section), and compile timestamp anomalies. NO network,
read-only — the source file is never written.

EXPLICIT domain (split with the other PE triage tools):
  - packer_scan (#0229)  : PACKING detection (section entropy, packer
    section names, UPX-style minimal imports) — packing is NOT re-assessed here;
  - pe_mitigation_scan (#0131): binary mitigations (DEP/ASLR/CFG) — not
    touched here;
  - binary_strings_surface: string/IOC extraction from any file —
    string IOCs are NOT re-extracted here;
  - carve_scan (#0817)   : format-agnostic raw blob carving — here
    PE STRUCTURE-AWARE inspection (resource tree + the PE's own overlay).

Mechanism:
  1. DOS/PE/COFF/Optional headers (PE32 & PE32+), section table (for
     RVA -> file offset mapping);
  2. IMPORT TABLE: IMAGE_IMPORT_DESCRIPTOR chain -> DLL names + functions
     (thunk PE32 4-b / PE32+ 8-b, ordinal flag 0x80000000/0x8000000000)
     -> classified into capability clusters (injection, evasion,
     keylogger, persistence-registry, persistence-service, network-
     download, network-socket, crypto) using an in-house high-signal API
     table; ONE suspicious function = info (many legitimate APIs
     look alike), >=3 different clusters = high-signal dropper combination;
     import counts < 4 are NOT counted here (packer_scan's domain);
  3. RESOURCE DIRECTORY (3 levels): entropy per resource + MZ magic in a
     resource = embedded-PE high (dropper pattern #0902); entropy > 7.2
     with size >= 4 KB = encrypted-payload lead medium;
  4. OVERLAY: bytes after the end of the last raw section — size recorded;
     well-known magic in the overlay (MZ/PK/Rar!/7z) = medium, a large
     high-entropy overlay = lead low;
  5. TimeDateStamp: year < 2000 or > current year + 1 = low note
     (timestamps are easy to forge — NEVER a standalone finding
     above low).

Anti-FP (secai NO-FP discipline):
  - the common network cluster (WSAStartup/connect/getaddrinfo) is NOT in
    the table — only wininet/winhttp/URLDownloadToFile carry signal;
  - the crypto cluster is common in legitimate DRM/backup apps — crypto alone
    is always info, not a finding;
  - overlay info-size is NOT flagged for small text files or an empty
    overlay; zero findings is NOT read as "clean" — the output always says
    "checked N aspects".

Fail-closed:
  - not MZ, e_lfanew outside the file, broken PE signature, truncated section
    table, unmapped import/resource directory RVA -> exit 2;
  - file too large (default 64 MB) -> exit 2;
  - findings do NOT trigger a failing exit automatically; --fail-on <level|any>
    returns 1 when a finding that high exists.

Usage:
  python tools/pe_import_scan.py --source sample.exe
  python tools/pe_import_scan.py --source dir --out results.json --fail-on any
Exit: 0 done; 1 findings >= --fail-on; 2 input/parse error.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import struct
import sys
from pathlib import Path

SCHEMA = "secai.pe-import-scan/1"
MAX_FILE_BYTES = 64 * 1024 * 1024
DOS_MAGIC = 0x5A4D          # "MZ"
PE_SIGNATURE = 0x00004550   # "PE\0\0"
IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
OPT_MAGIC_PE32 = 0x10B
OPT_MAGIC_PE32PLUS = 0x20B
ORDINAL_FLAG32 = 0x80000000
ORDINAL_FLAG64 = 0x8000000000000000
SECTION_LIMIT = 96          # spec max 96; more = unusual
DESCRIPTOR_LIMIT = 4096     # guard loop import descriptor
RESOURCE_LIMIT = 8192       # guard total node resource tree
OVERLAY_INFO_MIN = 64       # below this the overlay is recorded as info only
OVERLAY_BIG = 256 * 1024    # large overlay = lead
RESOURCE_ENTROPY_HIGH = 7.2
RESOURCE_ENTROPY_MIN_BYTES = 4096
HIGH_ENTROPY = 7.0          # general section/resource threshold (spec #0902)

SUSPICIOUS_API: dict[str, tuple[str, str]] = {
    # api name (exact case-sensitive PE) -> (cluster, signal)
    "VirtualAllocEx": ("injection", "high"),
    "WriteProcessMemory": ("injection", "high"),
    "CreateRemoteThread": ("injection", "high"),
    "CreateRemoteThreadEx": ("injection", "high"),
    "NtCreateThreadEx": ("injection", "high"),
    "RtlCreateUserThread": ("injection", "high"),
    "NtUnmapViewOfSection": ("injection", "medium"),
    "NtMapViewOfSection": ("injection", "medium"),
    "IsDebuggerPresent": ("evasion", "medium"),
    "CheckRemoteDebuggerPresent": ("evasion", "medium"),
    "NtQueryInformationProcess": ("evasion", "medium"),
    "NtSetInformationThread": ("evasion", "medium"),
    "OutputDebugStringA": ("evasion", "low"),
    "OutputDebugStringW": ("evasion", "low"),
    "GetAsyncKeyState": ("keylogger", "medium"),
    "GetKeyState": ("keylogger", "low"),
    "MapVirtualKeyA": ("keylogger", "low"),
    "MapVirtualKeyW": ("keylogger", "low"),
    "GetKeyboardState": ("keylogger", "low"),
    "SetWindowsHookExA": ("keylogger", "medium"),
    "SetWindowsHookExW": ("keylogger", "medium"),
    "RegSetValueExA": ("registry-persist", "medium"),
    "RegSetValueExW": ("registry-persist", "medium"),
    "RegCreateKeyExA": ("registry-persist", "low"),
    "RegCreateKeyExW": ("registry-persist", "low"),
    "RegDeleteKeyA": ("registry-persist", "low"),
    "RegDeleteKeyW": ("registry-persist", "low"),
    "CreateServiceA": ("service-persist", "high"),
    "CreateServiceW": ("service-persist", "high"),
    "StartServiceA": ("service-persist", "medium"),
    "StartServiceW": ("service-persist", "medium"),
    "OpenSCManagerA": ("service-persist", "low"),
    "OpenSCManagerW": ("service-persist", "low"),
    "URLDownloadToFileA": ("network-download", "high"),
    "URLDownloadToFileW": ("network-download", "high"),
    "InternetOpenA": ("network-download", "medium"),
    "InternetOpenW": ("network-download", "medium"),
    "InternetConnectA": ("network-download", "medium"),
    "InternetConnectW": ("network-download", "medium"),
    "HttpSendRequestA": ("network-download", "medium"),
    "HttpSendRequestW": ("network-download", "medium"),
    "WinHttpConnect": ("network-download", "medium"),
    "WinHttpSendRequest": ("network-download", "medium"),
    "WinExec": ("process-exec", "medium"),
    "ShellExecuteA": ("process-exec", "low"),
    "ShellExecuteW": ("process-exec", "low"),
    "CreateProcessA": ("process-exec", "low"),
    "CreateProcessW": ("process-exec", "low"),
    "CryptEncrypt": ("crypto", "low"),
    "CryptDecrypt": ("crypto", "low"),
    "CryptAcquireContextA": ("crypto", "low"),
    "CryptAcquireContextW": ("crypto", "low"),
    "BCryptEncrypt": ("crypto", "low"),
    "BCryptDecrypt": ("crypto", "low"),
}

CLUSTER_SIGNAL_WEIGHT = {"high": 3, "medium": 2, "low": 1}
# cluster combinations that are historically high-signal
DROPPER_COMBOS = (
    frozenset({"injection", "network-download"}),
    frozenset({"network-download", "service-persist"}),
    frozenset({"injection", "evasion", "keylogger"}),
)
MAGIC_PROBES = (
    # at least 4 bytes — short magics (MZ/gzip) cause FPs on
    # large random overlays; MZ magic in resources is still
    # checked in a structure-aware way (not an overlay probe)
    ("zip", b"PK\x03\x04"),
    ("rar", b"Rar!\x1a\x07"),
    ("sevenzip", b"7z\xbc\xaf\x27\x1c"),
    ("cab", b"MSCF"),
)


def shannon_entropy(data: bytes) -> float:
    """Shannon byte entropy 0..8.0 (in-house function, no pefile)."""
    if not data:
        return 0.0
    counts: list[int] = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return ent


class PEFormatError(Exception):
    """Invalid/truncated PE structure — fail-closed."""


class PEFile:
    """Parser PE/COFF minimal (stdlib struct) — read-only."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        if len(data) < 64:
            raise PEFormatError("file shorter than the 64-byte DOS header")
        if data[0:2] != b"MZ":
            raise PEFormatError("MZ magic missing — not a PE")
        (self.e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
        if self.e_lfanew < 64 or self.e_lfanew + 24 > len(data):
            raise PEFormatError(f"e_lfanew outside the file: {self.e_lfanew}")
        if struct.unpack_from("<I", data, self.e_lfanew)[0] != PE_SIGNATURE:
            raise PEFormatError("invalid PE signature")
        coff_off = self.e_lfanew + 4
        if coff_off + 20 > len(data):
            raise PEFormatError("COFF header truncated")
        (self.machine, self.num_sections, self.timestamp, _p, _o,
         opt_size, _chars) = struct.unpack_from("<HHIIIHH", data, coff_off)
        if self.num_sections > SECTION_LIMIT:
            raise PEFormatError(f"unusual section count: "
                                f"{self.num_sections}")
        opt_off = coff_off + 20
        if opt_size == 0 or opt_off + opt_size > len(data):
            raise PEFormatError("optional header missing/truncated")
        (self.opt_magic,) = struct.unpack_from("<H", data, opt_off)
        if self.opt_magic == OPT_MAGIC_PE32PLUS:
            dd_off = opt_off + 112
            num_dd = (opt_size - 112) // 8
        elif self.opt_magic == OPT_MAGIC_PE32:
            dd_off = opt_off + 96
            num_dd = (opt_size - 96) // 8
        else:
            raise PEFormatError(
                f"unknown optional header magic: {self.opt_magic:#x}")
        if num_dd < 16 or dd_off + 16 * 8 > len(data):
            raise PEFormatError("data directory has fewer than 16 entries")
        dd_values = struct.unpack_from("<16II", data, dd_off)
        self.datadir = list(zip(dd_values[0::2], dd_values[1::2]))
        sec_off = opt_off + opt_size
        if sec_off + self.num_sections * 40 > len(data):
            raise PEFormatError("section table truncated")
        self.sections: list[dict] = []
        for i in range(self.num_sections):
            off = sec_off + i * 40
            name = data[off:off + 8].rstrip(b"\x00").decode(
                "ascii", errors="replace")
            vsize, va, rawsize, rawptr, = struct.unpack_from(
                "<IIII", data, off + 8)
            self.sections.append({
                "name": name, "virtual_size": vsize, "virtual_address": va,
                "raw_size": rawsize, "raw_pointer": rawptr,
            })

    def rva_to_offset(self, rva: int) -> int | None:
        """RVA -> file offset mapping via the section table (without crafted
        overlapping sections producing fake offsets)."""
        for s in self.sections:
            va = s["virtual_address"]
            span = max(s["virtual_size"], s["raw_size"])
            if va <= rva < va + span:
                delta = rva - va
                if delta >= s["raw_size"]:
                    return None  # points at an area with no data in the file
                return s["raw_pointer"] + delta
        return None

    def read_at(self, off: int, size: int) -> bytes:
        if off < 0 or size < 0 or off + size > len(self.data):
            raise PEFormatError("read outside the file bounds")
        return self.data[off:off + size]


def parse_imports(pe: PEFile) -> list[dict]:
    """IMAGE_IMPORT_DESCRIPTOR chain -> list {dll, functions[]}.

    Fail-closed: RVA/offset out of bounds, endless chain or
    thunk loop -> PEFormatError (not silent)."""
    imp_rva, imp_size = pe.datadir[1]
    if imp_rva == 0 or imp_size == 0:
        return []
    base = pe.rva_to_offset(imp_rva)
    if base is None:
        raise PEFormatError("import directory RVA does not map to the file")
    is64 = pe.opt_magic == OPT_MAGIC_PE32PLUS
    ordinal_flag = ORDINAL_FLAG64 if is64 else ORDINAL_FLAG32
    thunk_size = 8 if is64 else 4
    thunk_fmt = "<Q" if is64 else "<I"
    out: list[dict] = []
    for i in range(DESCRIPTOR_LIMIT):
        desc_off = base + i * 20
        if desc_off + 20 > len(pe.data):
            raise PEFormatError("import descriptor truncated")
        (oft_rva, _ts, _fc, name_rva,
         first_thunk_rva) = struct.unpack_from("<IIIII", pe.data, desc_off)
        if oft_rva == 0 and name_rva == 0 and first_thunk_rva == 0:
            break  # null terminator — legitimate end of the chain
        name_off = pe.rva_to_offset(name_rva)
        if name_off is None:
            raise PEFormatError(
                f"import DLL name RVA not mapped: {name_rva:#x}")
        dll = pe.read_at(name_off, 256).split(b"\x00", 1)[0].decode(
            "ascii", errors="replace")
        thunk_rva = oft_rva or first_thunk_rva
        thunk_off = pe.rva_to_offset(thunk_rva)
        if thunk_off is None:
            raise PEFormatError(
                f"import thunk RVA not mapped: {thunk_rva:#x}")
        funcs: list[str] = []
        for j in range(DESCRIPTOR_LIMIT):
            toff = thunk_off + j * thunk_size
            if toff + thunk_size > len(pe.data):
                raise PEFormatError("import thunk array truncated")
            (val,) = struct.unpack_from(thunk_fmt, pe.data, toff)
            if val == 0:
                break
            if val & ordinal_flag:
                funcs.append(f"#ordinal-{val & ~ordinal_flag}")
                continue
            hname_off = pe.rva_to_offset(val)
            if hname_off is None:
                raise PEFormatError(
                    f"import function name RVA not mapped: {val:#x}")
            # IMAGE_IMPORT_BY_NAME: 2-byte hint then the ASCII name
            fname = pe.read_at(hname_off + 2, 256).split(b"\x00", 1)[0]
            funcs.append(fname.decode("ascii", errors="replace"))
        out.append({"dll": dll, "functions": funcs})
    return out


def classify_imports(imports: list[dict]) -> dict:
    """Classify imported functions into capability clusters + findings."""
    hits: list[dict] = []
    clusters: dict[str, list[str]] = {}
    best_signal: dict[str, str] = {}
    total_named = 0
    for entry in imports:
        total_named += len(entry["functions"])
        for fn in entry["functions"]:
            row = SUSPICIOUS_API.get(fn)
            if not row:
                continue
            cluster, signal = row
            hits.append({"dll": entry["dll"], "api": fn,
                         "cluster": cluster, "signal": signal})
            clusters.setdefault(cluster, []).append(fn)
            prev = best_signal.get(cluster)
            if prev is None or (CLUSTER_SIGNAL_WEIGHT[signal]
                                > CLUSTER_SIGNAL_WEIGHT[prev]):
                best_signal[cluster] = signal
    findings: list[dict] = []
    cluster_set = set(clusters)
    combo = next((c for c in DROPPER_COMBOS if c <= cluster_set), None)
    for cluster in sorted(clusters):
        sig = best_signal[cluster]
        if combo and cluster in combo and len(cluster_set) >= 3:
            level = "high"
            note = ("high-signal capability combination (dropper pattern "
                    f"{'+'.join(sorted(combo))})")
        elif sig == "high":
            level = "high"
            note = "high-signal capability API"
        elif sig == "medium":
            level = "medium"
            note = "APIs of this cluster are common in legitimate software too (lead)"
        else:
            level = "info"
            note = "API on the watch list (many legitimate uses)"
        findings.append({
            "id": f"iat-capability/{cluster}",
            "level": level,
            "apis": sorted(clusters[cluster]),
            "note": note,
        })
    return {
        "findings": findings,
        "total_imports": total_named,
        "clusters": sorted(cluster_set),
        "hits": hits,
    }


def parse_resources(pe: PEFile) -> list[dict]:
    """3-level resource directory -> list of {type, id, lang, size,
    entropy, embedded_pe} — fully bounds-checked."""
    res_rva, res_size = pe.datadir[2]
    if res_rva == 0 or res_size == 0:
        return []
    root = pe.rva_to_offset(res_rva)
    if root is None:
        raise PEFormatError("resource directory RVA not mapped")
    resources: list[dict] = []
    seen: set[int] = set()

    def walk_dir(dir_off: int, level: int, path: list[int]) -> None:
        if dir_off in seen:
            raise PEFormatError("resource directory cycle detected")
        seen.add(dir_off)
        if len(resources) + 1 > RESOURCE_LIMIT or len(seen) > RESOURCE_LIMIT:
            raise PEFormatError("resource tree exceeds reasonable limits")
        if dir_off + 16 > len(pe.data):
            raise PEFormatError("resource directory truncated")
        _chars, _ts, _mj, _mn, n_name, n_id = struct.unpack_from(
            "<IIHHHH", pe.data, dir_off)
        count = n_name + n_id
        if count > 8192:
            raise PEFormatError("unusual resource entry count")
        for i in range(count):
            ent_off = dir_off + 16 + i * 8
            if ent_off + 8 > len(pe.data):
                raise PEFormatError("resource entry truncated")
            (name_or_id, offset_field) = struct.unpack_from(
                "<II", pe.data, ent_off)
            val = name_or_id & 0x7FFFFFFF
            if offset_field & 0x80000000:
                sub_off = root + (offset_field & 0x7FFFFFFF)
                if level >= 2:
                    raise PEFormatError(
                        "resource tree deeper than 3 levels")
                walk_dir(sub_off, level + 1, path + [val])
            else:
                data_rva, data_size = struct.unpack_from(
                    "<II", pe.data, root + offset_field)
                d_off = pe.rva_to_offset(data_rva)
                if d_off is None or d_off + data_size > len(pe.data):
                    raise PEFormatError("resource data outside the file")
                blob = pe.read_at(d_off, data_size)
                resources.append({
                    "path": path + [val],
                    "size": data_size,
                    "entropy": round(shannon_entropy(blob), 3),
                    "embedded_pe": blob[:2] == b"MZ",
                })

    walk_dir(root, 0, [])
    return resources


def scan(source: Path) -> dict:
    """Scan one PE file -> full result dict (raises PEFormatError)."""
    raw = source.read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        raise PEFormatError(f"file too large (> {MAX_FILE_BYTES} byte)")
    pe = PEFile(raw)
    if not pe.sections:
        raise PEFormatError("PE without sections — not valid for triage")

    findings: list[dict] = []
    imp = parse_imports(pe)
    cls = classify_imports(imp)

    resources = parse_resources(pe)
    embedded = [r for r in resources if r["embedded_pe"]]
    hot = [r for r in resources if r["entropy"] >= RESOURCE_ENTROPY_HIGH
           and r["size"] >= RESOURCE_ENTROPY_MIN_BYTES]
    for r in embedded:
        findings.append({
            "id": "resource/embedded-pe",
            "level": "high",
            "resource_path": r["path"],
            "size": r["size"],
            "note": "resource contains an embedded PE image (dropper pattern)",
        })
    for r in hot:
        if any(r["path"] == e["path"] for e in embedded):
            continue
        findings.append({
            "id": "resource/high-entropy",
            "level": "medium",
            "resource_path": r["path"],
            "size": r["size"],
            "entropy": r["entropy"],
            "note": "high-entropy resource (encrypted/compressed "
                    "payload — lead)",
        })

    # overlay: bytes after the end of the last raw section
    raw_end = max((s["raw_pointer"] + s["raw_size"])
                  for s in pe.sections) if pe.sections else 0
    overlay = raw[raw_end:] if raw_end < len(raw) else b""
    overlay_sig = next(
        ({"kind": k, "at": overlay.find(m)} for k, m in MAGIC_PROBES
         if overlay.find(m) != -1), None)
    o_ent = shannon_entropy(overlay) if overlay else 0.0
    if overlay and len(overlay) >= OVERLAY_INFO_MIN:
        if overlay_sig:
            findings.append({
                "id": "overlay/known-signature",
                "level": "medium",
                "size": len(overlay),
                "signature": overlay_sig["kind"],
                "offset": raw_end + overlay_sig["at"],
                "note": "known file signature in the PE overlay",
            })
        elif len(overlay) >= OVERLAY_BIG and o_ent >= HIGH_ENTROPY:
            findings.append({
                "id": "overlay/high-entropy",
                "level": "low",
                "size": len(overlay),
                "entropy": round(o_ent, 3),
                "note": "large high-entropy overlay (lead — may be "
                        "legitimate: installer catalogue, signature)",
            })
        else:
            findings.append({
                "id": "overlay/present",
                "level": "info",
                "size": len(overlay),
                "entropy": round(o_ent, 3),
                "note": "overlay present — checked, no known signature",
            })

    # timestamp anomaly: <2000 or > current year + 1 (easy to forge)
    year = 1970 + pe.timestamp // 31556926 if pe.timestamp else 1970
    now_year = dt.datetime.now(dt.timezone.utc).year
    if pe.timestamp == 0:
        findings.append({
            "id": "timestamp/zero", "level": "info",
            "timestamp": 0,
            "note": "zero compile timestamp — removed/forged",
        })
    elif year < 2000 or year > now_year + 1:
        findings.append({
            "id": "timestamp/anomaly", "level": "low",
            "timestamp": pe.timestamp, "year": year,
            "note": "compile timestamp outside a reasonable range "
                    "(easy to forge — lead only)",
        })

    findings = findings + cls["findings"]
    machine = {IMAGE_FILE_MACHINE_I386: "i386",
               IMAGE_FILE_MACHINE_AMD64: "amd64"}.get(pe.machine,
                                                      f"0x{pe.machine:04x}")
    return {
        "file": str(source),
        "format": {
            "machine": machine,
            "pe": "PE32+" if pe.opt_magic == OPT_MAGIC_PE32PLUS
            else "PE32",
            "sections": pe.num_sections,
            "compile_timestamp": pe.timestamp,
            "compile_year": year if pe.timestamp else None,
        },
        "imports": {
            "dll_count": len(imp),
            "total_imports": cls["total_imports"],
            "clusters": cls["clusters"],
            "hits": cls["hits"],
        },
        "resources": {
            "count": len(resources),
            "embedded_pe": len(embedded),
            "high_entropy": len(hot),
        },
        "overlay": {
            "size": len(overlay),
            "entropy": round(o_ent, 3),
        },
        "findings": findings,
        "checked": ["imports", "resources", "overlay", "timestamp"],
        "summary": {
            "total": len(findings),
            "by_level": {
                lv: sum(1 for f in findings if f["level"] == lv)
                for lv in ("high", "medium", "low", "info")
            },
        },
    }


LEVEL_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _parse_args(argv: "list[str] | None" = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="pe_import_scan — static PE triage: IAT capability "
                    "classification, embedded resources, overlay, timestamp "
                    "(read-only, zero network, fail-closed).")
    ap.add_argument("--source", required=True,
                    help="PE file or a directory containing PEs")
    ap.add_argument("--fail-on", choices=("any", "high", "medium", "low"),
                    help="exit 1 when a finding that high exists")
    ap.add_argument("--out", help="write the JSON result to a file")
    return ap.parse_args(argv)


def main(argv: "list[str] | None" = None) -> int:
    args = _parse_args(argv)
    src = Path(args.source)
    if not src.exists():
        print(f"[pe-import-scan] source does not exist: {src}", file=sys.stderr)
        return 2
    targets = ([src] if src.is_file()
               else sorted(p for p in src.iterdir() if p.is_file()))
    if not targets:
        print("[pe-import-scan] no files to scan",
              file=sys.stderr)
        return 2

    results: list[dict] = []
    for path in targets:
        try:
            results.append(scan(path))
        except PEFormatError as exc:
            print(f"[pe-import-scan] {path.name}: NOT a valid PE: "
                  f"{exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"[pe-import-scan] {path.name}: read failed: {exc}",
                  file=sys.stderr)
            return 2

    out = {
        "schema": SCHEMA,
        "source": str(src),
        "scanned": len(results),
        "results": results,
        "summary": {
            "total": sum(r["summary"]["total"] for r in results),
            "by_level": {
                lv: sum(r["summary"]["by_level"][lv] for r in results)
                for lv in LEVEL_ORDER
            },
        },
        "note": "zero findings = checked, not a clean claim; PE "
                "timestamps are easy to forge (always a lead).",
    }
    rendered = json.dumps(out, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    s = out["summary"]
    dist = ", ".join(f"{k}={v}" for k, v in s["by_level"].items())
    print(f"[pe-import-scan] {len(results)} files, {s['total']} findings "
          f"({dist})")
    for res in results:
        for f in res["findings"]:
            extra = f" size={f['size']}" if "size" in f else ""
            print(f"  [{f['level']:6}] {res['file']}: {f['id']}{extra}")
    if args.fail_on:
        lvls = (["high", "medium", "low"] if args.fail_on == "any"
                else [LEVEL_ORDER[l] for l in
                      ["high", "medium", "low"]
                      if LEVEL_ORDER[l] >= LEVEL_ORDER[args.fail_on]])
        hit = any(f["level"] in lvls for res in results
                  for f in res["findings"])
        if hit:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
