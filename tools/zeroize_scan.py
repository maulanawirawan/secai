r"""[SAFETY: read-only] zeroize_scan — scanner for zeroization of sensitive
material in source code.

Input -> mechanism -> output:
  - Input : .c/.cc/.cpp/.h/.hpp/.rs files or directories (read-only,
            ZERO network, ZERO execution of target code).
  - Mechanism: lines are stripped of comments (// /* */) and string
            literals; brace depth marks function scope; sensitive buffer
            declarations (names containing key/secret/password/token/credential/
            seed/nonce at segment boundaries) are matched with C/C++/
            Rust patterns; approved-wipe tokens are searched in the same scope.
  - Output: a list of leads {file, line, kind, severity, message} + meta.

Lead categories:
  secret-buffer-no-wipe   (medium): a sensitive buffer is declared and the
    function scope ends WITHOUT an approved wipe. Plain memset() is deliberately
    NOT counted (dead-store elimination can remove it — that is the
    core point).
  secret-buffer-global    (medium): a sensitive buffer at file scope
    (global/static) — static key material in the binary, review wipe
    habits.
  secret-copy-memcpy      (medium): memcpy/strcpy etc. copy from/to a
    sensitive identifier — copies whose wipe trail is not tracked.
  file-unparsed           (high)  : unbalanced braces / unreadable —
    the file is NOT assessed and never counted as clean (fail-closed).

Precision over recall (NO-FP): names containing public/pub/path/file/
dir/name/url/uri/env/len/size/count are skipped (public key, path, label —
not secret material); keywords must be at name segment boundaries
(api_key matches, monkey does not); identifiers inside comments and strings
are skipped. Language coverage: C/C++/Rust; other extensions are skipped (meta).

Exit: 0 clean; 1 lead >= --fail-on (default medium); 2 input error.

Usage:
  python tools/zeroize_scan.py --source src/
  python tools/zeroize_scan.py --source vault.c --json result.json --fail-on high
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA = "secai.zeroize-scan/1"

EXT = {".c", ".cc", ".cpp", ".h", ".hpp", ".rs"}

# approved-wipe: zeroization APIs that (by design) cannot be
# removed by the compiler / are explicitly safe — written by us from each
# library's public documentation.
WIPE_C = frozenset({
    "explicit_bzero", "memset_s", "SecureZeroMemory", "OPENSSL_cleanse",
    "sodium_memzero", "CRYPTO_memzero", "explicit_memset",
})
WIPE_RUST = ("zeroize", "Zeroizing")

# sensitive keywords at name segment boundaries (precision, anti "monkey")
SENSITIVE_RE = re.compile(
    r"(?:^|_)(?:key|secret|password|passwd|token|credential|cred|seed|nonce)"
    r"(?:s)?(?:_|[0-9]|$)")
# names that are clearly NOT secret material (public key, path, label, etc.)
NAME_EXCLUDE = ("public", "pub", "path", "file", "dir", "name", "url",
                "uri", "env", "len", "size", "count")

C_DECL_PATTERNS = (
    re.compile(r"\b(?:unsigned\s+)?char\s*\*?\s*([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*[;=]"),
    re.compile(r"\b(?:uint8_t|BYTE|byte)\s+\*?\s*([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*[;=]"),
    re.compile(r"\bstd::string\s+([A-Za-z_]\w*)\s*[;=(]"),
    re.compile(r"\bstd::vector<\s*(?:unsigned\s+char|std::uint8_t|uint8_t|BYTE|byte)"
               r"\s*>\s+([A-Za-z_]\w*)"),
    re.compile(r"\b([A-Za-z_]\w*)\s*=\s*(?:malloc|calloc|realloc|mmap)\s*\("),
)
RUST_DECL_RE = re.compile(r"\blet\s+(?:mut\s+)?([a-z_][a-z0-9_]*)\s*"
                          r"(?::\s*([^=;]+))?=\s*([^;]+);")
RUST_BUFFER_HINT = re.compile(r"\b(u8|Vec|String|str|bytes)\b|vec!|\bas_bytes")
COPY_CALL_RE = re.compile(
    r"\b(memcpy|memcpy_s|strcpy|strncpy|strcat|RtlCopyMemory|CopyMemory)\s*\(")


def _is_sensitive(name: str) -> bool:
    low = name.lower()
    if any(x in low for x in NAME_EXCLUDE):
        return False
    return bool(SENSITIVE_RE.search(low))


def strip_line(line: str, in_block: bool) -> tuple[str, bool]:
    """Remove comments (//, /* */) and string/char literal contents — code text only."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if in_block:
            j = line.find("*/", i)
            if j == -1:
                i = n
            else:
                in_block = False
                i = j + 2
            continue
        c = line[i]
        if line[i:i + 2] == "//":
            break
        if line[i:i + 2] == "/*":
            in_block = True
            i += 2
            continue
        if c == '"' or c == "'":
            quote = c
            i += 1
            while i < n and line[i] != quote:
                if line[i] == "\\":
                    i += 1
                i += 1
            i += 1
            out.append(" ")
            continue
        out.append(c)
        i += 1
    return "".join(out), in_block


def _match_c_decl(code: str) -> str | None:
    for rx in C_DECL_PATTERNS:
        m = rx.search(code)
        if m and _is_sensitive(m.group(1)):
            return m.group(1)
    return None


def _match_rust_decl(code: str) -> str | None:
    m = RUST_DECL_RE.search(code)
    if not m:
        return None
    name, typ, val = m.group(1), m.group(2) or "", m.group(3)
    if not _is_sensitive(name):
        return None
    if typ and RUST_BUFFER_HINT.search(typ):
        return name
    if RUST_BUFFER_HINT.search(val):
        return name
    return None


def scan_source(text: str, filename: str) -> list[dict[str, Any]]:
    """Scan one file — returns a list of leads (no confirmed claims)."""
    cleaned: list[str] = []
    depths: list[int] = []          # depth AFTER each line
    depth = 0
    in_block = False
    for raw in text.splitlines():
        code, in_block = strip_line(raw, in_block)
        cleaned.append(code)
        depth += code.count("{") - code.count("}")
        depths.append(depth)
    if depth != 0:
        return [{"file": filename, "line": 0, "kind": "file-unparsed",
                 "severity": "high",
                 "message": f"unbalanced braces ({depth:+d}) — file NOT assessed"}]

    findings: list[dict[str, Any]] = []
    n = len(cleaned)
    for idx, code in enumerate(cleaned):
        is_rust = filename.endswith(".rs")
        name = _match_rust_decl(code) if is_rust else _match_c_decl(code)
        if not name:
            continue
        decl_depth = depths[idx - 1] if idx else 0
        floor = 1 if decl_depth >= 1 else 0
        # scope = until depth drops below the floor (function) / EOF (global)
        end = n
        for j in range(idx, n):
            if depths[j] < floor:
                end = j + 1
                break
        scope = "\n".join(cleaned[idx:end])
        wiped = any(w in scope for w in WIPE_C)
        if not wiped:
            wiped = any(w in scope for w in WIPE_RUST)
        if decl_depth == 0:
            findings.append({"file": filename, "line": idx + 1,
                             "kind": "secret-buffer-global", "severity": "medium",
                             "message": f"sensitive buffer '{name}' at file scope "
                                        f"(global/static) — static key material, "
                                        f"review wipe habits (lead)"})
        elif not wiped:
            findings.append({"file": filename, "line": idx + 1,
                             "kind": "secret-buffer-no-wipe", "severity": "medium",
                             "message": f"sensitive buffer '{name}' has no "
                                        f"approved-wipe trail in the same scope (plain "
                                        f"memset is not counted — DSE can remove it) "
                                        f"(lead)"})
        # sensitive copies in the same scope
        name_re = re.compile(rf"\b{re.escape(name)}\b")
        for k, line2 in enumerate(cleaned[idx:end], start=idx):
            cm = COPY_CALL_RE.search(line2)
            if cm and (name_re.search(line2[cm.end():])
                       or name_re.search(line2[:cm.start()])):
                findings.append({"file": filename, "line": k + 1,
                                 "kind": "secret-copy-memcpy", "severity": "medium",
                                 "message": f"{cm.group(1)} touches '{name}' — "
                                            f"a secret copy, the destination's wipe trail is not "
                                            f"tracked (lead)"})
    return findings


def iter_source(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    return sorted(p for p in root.rglob("*") if p.suffix.lower() in EXT and p.is_file())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Scan for zeroization of sensitive material in C/C++/"
                    "Rust source (read-only, zero network; a source-level subset of "
                    "the zeroize-audit concept).")
    ap.add_argument("--source", required=True, help="source file or directory")
    ap.add_argument("--fail-on", choices=["medium", "high"], default="medium",
                    help="exit 1 threshold (default medium)")
    ap.add_argument("--json", metavar="OUT", help="write the result to a JSON file")
    args = ap.parse_args(argv)

    root = Path(args.source)
    if not root.exists():
        print(f"ERROR: source not found: {root}", file=sys.stderr)
        return 2
    files = iter_source(root)
    if not files:
        print("ERROR: no C/C++/Rust files in the source", file=sys.stderr)
        return 2

    threshold = {"medium": 0, "high": 1}[args.fail_on]
    sev_rank = {"medium": 0, "high": 1}
    findings: list[dict[str, Any]] = []
    meta: dict[str, Any] = {"schema": SCHEMA, "files": len(files),
                            "scanned": 0, "unparsed": 0}
    for f in files:
        try:
            text = f.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as e:
            findings.append({"file": str(f), "line": 0, "kind": "file-unparsed",
                             "severity": "high",
                             "message": f"file cannot be read: {e}"})
            meta["unparsed"] += 1
            continue
        meta["scanned"] += 1
        findings.extend(scan_source(text, str(f)))

    counted = [x for x in findings if sev_rank[x["severity"]] >= threshold]
    meta["findings"] = len(findings)
    meta["counted"] = len(counted)
    for x in findings:
        print(f"[{x['severity']:>6}] {x['file']}:{x['line']} {x['kind']}: "
              f"{x['message']}")
    print(f"SUMMARY: {meta['files']} files, {meta['scanned']} scanned, "
          f"{meta['unparsed']} unparsed, {len(findings)} lead "
          f"({len(counted)} >= threshold {args.fail_on})")

    if args.json:
        Path(args.json).write_text(
            json.dumps({"schema": SCHEMA, "meta": meta, "findings": findings},
                       ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 1 if counted else 0


if __name__ == "__main__":
    sys.exit(main())
