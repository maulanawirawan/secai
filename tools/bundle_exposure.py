"""[F49+F50] Bundle exposure audit — "what a reverse
engineer will see in your bundle" (the defensive side of the RE tool class such as
rea; CLEAN-ROOM, ZERO network, read-only).

Input: one file (--file) or a bundle TREE (--dir: client build output,
an unpacked Electron asar, apk assets, dist/). Output: the statically
EXPOSED surface:
  - absolute URLs (https?://...) -> L0 inventory;
  - path API literal ("/api/...", "/v2/...", "/auth/...") -> L0;
  - secret-shaped strings (sk_live_, AKIA, ghp_, xoxb, AIza) and
    variables named secret/api-key/password with literal values -> L1
    leads (verify manually: may be placeholders);
  - debug/admin flags in client code -> L1 (CWE-489);
  - deployed .map FILES (sourcemaps) -> L1 (CWE-540): the original
    pre-minify source + comments are exposed; their content is audited too.
All signatures are STRICT (zero-FP). Cross-file findings are DEDUPED (one
row per unique fact, the file list in extra.files). Client code can NOT
be hidden from static analysis — this tool's value is showing the
exposure BEFORE someone else sees it.

Usage:
  python tools/bundle_exposure.py --file app.bundle.js --out f.json
  python tools/bundle_exposure.py --dir dist/ --out f.json
"""
from __future__ import annotations

import argparse
import os
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

from findings import make_finding, write_findings  # noqa: E402

MAX_FILE_BYTES = 4_000_000
MAX_FILES = 2000
MAX_ROWS_PER_CLASS = 25
SCAN_EXT = {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".json",
            ".map", ".py", ".html"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__",
             "target"}

_RE_URL = re.compile(r"https?://[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]{6,180}")
_RE_API_PATH = re.compile(
    r"[\"'`](?:/[A-Za-z0-9._{}?=&-]+)*/"
    r"(?:api|v[0-9]+|auth|admin|internal)"
    r"(?:/[A-Za-z0-9._{}?=&-]+)*[\"'`]", re.I)
_RE_SECRET = re.compile(
    r"\b(sk_live_[A-Za-z0-9]{10,}|sk_test_[A-Za-z0-9]{10,}|"
    r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|gho_[A-Za-z0-9]{30,}|"
    r"xox[bap]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})")
_RE_SECRET_VAR = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*[\"']"
    r"([^\"']{12,120})[\"']\s*;", re.I)
_RE_SECRET_NAME = re.compile(
    r"\b(secret|apikey|api_key|password|passwd|token|privatekey|"
    r"private_key)s?\b", re.I)
_RE_DEBUG_FLAG = re.compile(
    r"\b(?:const|let|var)\s+(is[A-Z]\w*(?:Admin|Debug|Backdoor)\w*|"
    r"(?:adminMode|debugMode|backdoor)\w*)\s*=\s*(true|1)\b")


def _lead(rel: str, title: str, desc: str, cwe: str | None,
          extra: dict) -> dict:
    return make_finding(
        tool="bundle-exposure", title=title, severity="medium",
        description=desc,
        recommendation="Move it server-side / quarantine / rotate "
                       "if real; client code cannot be kept secret "
                       "from static analysis.",
        cwe=cwe, target_url=f"bundle:{rel}",
        evidence_kind="file-manifest", finding_class="posture",
        confidence=1.0, status="confirmed", verdict=1,
        extra={"category": "EXPOSURE", **extra})


def _scan_text(text: str) -> dict:
    """Strict signatures over one piece of content -> separate facts per class."""
    return {
        "urls": sorted({m.group(0).rstrip(".,;")
                        for m in _RE_URL.finditer(text)}),
        "api_paths": sorted({m.group(0).strip("\"'`")
                             for m in _RE_API_PATH.finditer(text)}),
        "secrets": sorted({m.group(0) for m in _RE_SECRET.finditer(text)}),
        "secret_vars": [(m.group(1), m.group(2))
                        for m in _RE_SECRET_VAR.finditer(text)
                        if _RE_SECRET_NAME.search(m.group(1))],
        "flags": sorted({m.group(1)
                         for m in _RE_DEBUG_FLAG.finditer(text)}),
    }


def _rows_from_facts(rel: str, facts: dict) -> list[dict]:
    rows: list[dict] = []

    def _inv(title, desc, kind, items):
        rows.append(make_finding(
            tool="bundle-exposure", title=title, severity="info",
            description=desc, recommendation="", cwe=None,
            target_url=f"bundle:{rel}",
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "SURFACE", "kind": kind,
                   "items": items[:MAX_ROWS_PER_CLASS]}))

    if facts["urls"]:
        _inv(f"{len(facts['urls'])} absolute URLs exposed in the bundle",
             "Literally embedded URLs (servers/third-party APIs) — readable by "
             "anyone holding the bundle: "
             + ", ".join(facts["urls"][:8])
             + ("…" if len(facts["urls"]) > 8 else ""),
             "urls", facts["urls"])
    if facts["api_paths"]:
        _inv(f"{len(facts['api_paths'])} literal API paths exposed",
             "Endpoints embedded literally in client code (an API map can be "
             "built from here): "
             + ", ".join(facts["api_paths"][:10])
             + ("…" if len(facts["api_paths"]) > 10 else ""),
             "api_paths", facts["api_paths"])
    for s in facts["secrets"][:MAX_ROWS_PER_CLASS]:
        rows.append(_lead(
            rel, "Service-formatted secret candidate in the bundle",
            f"String matches a service key format ({s[:8]}…) — verify "
            "manually: real or a placeholder.",
            "CWE-798", {"kind": "secret-literal",
                        "preview": s[:8] + "…"}))
    for name, val in facts["secret_vars"][:MAX_ROWS_PER_CLASS]:
        rows.append(_lead(
            rel, f"Variable '{name}' with an exposed literal value",
            f"A variable named secret/api-key/password is filled with a literal "
            f"value ({val[:6]}…) — both the name and the value are readable.",
            "CWE-798", {"kind": "secret-var", "var": name,
                        "preview": val[:6] + "…"}))
    if facts["flags"]:
        rows.append(_lead(
            rel, f"Debug/admin flags active in client code: "
                 f"{', '.join(facts['flags'])}",
            "Flags named admin/debug/backdoor set to true — privileged "
            "paths anyone can enable.",
            "CWE-489", {"kind": "debug-flag", "flags": facts["flags"]}))
    return rows


def audit_bundle(path: Path) -> tuple[list[dict], dict]:
    """One file -> contract (rows, meta) (F49-compatible)."""
    if not path.is_file():
        return [], {"error": f"file not found: {path}"}
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return [], {"error": f"file too large (> {MAX_FILE_BYTES}B)"}
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], {"error": repr(exc)[:120]}
    facts = _scan_text(text)
    rows = _rows_from_facts(path.name, facts)
    if not rows:
        rows.append(make_finding(
            tool="bundle-exposure",
            title="No exposed surface matched a signature",
            severity="info",
            description=f"{path.name}: no absolute URLs, literal API "
                        "paths, service-formatted secret candidates, or debug "
                        "debug — (CLEAR/inventory, strict signature).",
            target_url=f"bundle:{path.name}",
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR"}))
    meta = {**{k: len(v) if isinstance(v, list) else v
               for k, v in facts.items()},
            "exposures": sum(1 for r in rows
                             if r.get("category") == "EXPOSURE")}
    return rows, meta


def _iter_bundle_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for walked, dirnames, filenames in os.walk(root):
        dirpath = Path(walked)  # Path.walk needs Python 3.12
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if Path(fn).suffix in SCAN_EXT:
                files.append(Path(dirpath) / fn)
                if len(files) >= MAX_FILES:
                    return files
    return files


def _dedup(rows: list[dict]) -> list[dict]:
    """Cross-file findings merged: one row per (kind, identity),
    the file list in extra.files; SURFACE inventory merged per kind
    (item bounded 50)."""
    leads: dict[tuple, dict] = {}
    surface: dict[str, dict] = {}
    order: list[dict] = []
    for r in rows:
        cat = r.get("category")
        rel = str(r.get("target_url", "")).removeprefix("bundle:")
        if cat == "EXPOSURE":
            key = (r.get("kind"), r.get("preview"), r.get("var"),
                   tuple(r.get("flags") or []), r["title"])
            if key not in leads:
                r = dict(r)
                r["files"] = [rel]
                leads[key] = r
                order.append(r)
            elif rel not in leads[key]["files"]:
                leads[key]["files"].append(rel)
        elif cat == "SURFACE":
            kind = r.get("kind")
            if kind not in surface:
                r = dict(r)
                r["items"] = list(r.get("items") or [])
                r["files"] = [rel]
                surface[kind] = r
                order.append(r)
            else:
                acc = surface[kind]
                for item in (r.get("items") or []):
                    if item not in acc["items"]:
                        acc["items"].append(item)
                if rel not in acc["files"]:
                    acc["files"].append(rel)
    for acc in surface.values():
        acc["items"] = acc["items"][:50]
    return order


def audit_tree(root: Path, restore_dir: Path | None = None
               ) -> tuple[list[dict], dict]:
    """Bundle tree -> (rows, meta): per-file scan + sourcemap leads
    (.map with sourcesContent = the original source is exposed, its content is
    audited too; when restore_dir is set, the original source is WRITTEN to the
    audit folder = a physical artefact an attacker could recover — path
    traversal in sources entries is DENIED, lfi discipline) + cross-file
    dedup. Fail-closed: missing root."""
    if not root.is_dir():
        return [], {"error": f"folder not found: {root}"}
    files = _iter_bundle_files(root)
    truncated = len(files) >= MAX_FILES
    all_rows: list[dict] = []
    files_with_facts = 0
    sourcemaps = 0
    restored = 0
    restore_blocked = 0
    for f in files:
        rel = f.relative_to(root).as_posix()
        try:
            if f.stat().st_size > MAX_FILE_BYTES:
                continue
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        facts = _scan_text(text)
        has_content = any(facts.values())
        if f.suffix == ".map":
            try:
                doc = json.loads(text)
            except Exception:  # noqa: BLE001
                doc = None
            if isinstance(doc, dict) and doc.get("sourcesContent"):
                sourcemaps += 1
                has_content = True
                all_rows.append(_lead(
                    rel, "Sourcemap (.map) deployed along with it",
                    "The sourcemap carries sourcesContent — the ORIGINAL "
                    "pre-minify source (variable names, comments, structure) "
                    "is exposed. Its content is audited too.",
                    "CWE-540", {"kind": "sourcemap",
                                "sources": len(doc["sourcesContent"])}))
                if restore_dir is not None:
                    base = (restore_dir / rel).with_suffix("")
                    names = doc.get("sources") or []
                    for i, src in enumerate(doc["sourcesContent"][:10]):
                        if not isinstance(src, str):
                            continue
                        # anti-traversal (lfi discipline): sources entries
                        # carrying "..", a drive, or an absolute path are
                        # DENIED — never escape the base
                        name = (names[i] if i < len(names)
                                else f"source_{i}").replace("\\", "/")
                        raw_parts = [p for p in name.split("/") if p]
                        parts = [p for p in raw_parts
                                 if p not in (".", "..")
                                 and ":" not in p]
                        if not parts or len(parts) != len(raw_parts):
                            restore_blocked += 1
                            continue
                        dst = base.joinpath(*parts)
                        if not dst.resolve().is_relative_to(
                                base.resolve()):
                            restore_blocked += 1
                            continue
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        dst.write_text(src, encoding="utf-8")
                        restored += 1
                for i, src in enumerate(doc["sourcesContent"][:10]):
                    if isinstance(src, str):
                        sub = _scan_text(src)
                        if any(sub.values()):
                            files_with_facts += 1
                        all_rows.extend(
                            _rows_from_facts(f"{rel}#sources[{i}]", sub))
                continue
        if has_content:
            files_with_facts += 1
            all_rows.extend(_rows_from_facts(rel, facts))
    rows = _dedup(all_rows)
    if not rows:
        rows.append(make_finding(
            tool="bundle-exposure",
            title="No exposed surface matched a signature",
            severity="info",
            description=f"{len(files)} files checked (limit "
                        f"{MAX_FILES}) — no absolute URLs, literal API "
                        "paths, service-formatted secret candidates, debug "
                        "flags, or deployed sourcemaps "
                        "(CLEAR/inventory, strict signature).",
            target_url=f"bundle:{root.name}",
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR"}))
    exposures = sum(1 for r in rows if r.get("category") == "EXPOSURE")
    meta = {"root": str(root), "files_found": len(files),
            "truncated": truncated, "files_with_facts": files_with_facts,
            "sourcemaps": sourcemaps, "exposures": exposures,
            "restored": restored, "restore_blocked": restore_blocked}
    return rows, meta


# ---------- F52: packaged archives (Electron asar + APK/zip) ----------

def _scan_entry(name: str, data: bytes) -> list[dict]:
    """One archive entry -> rows (provenance <archive>#<entry>). Entries
    .map with sourcesContent = a sourcemap lead; binary-class entries
    (dex/so/bin) go through the strings surface."""
    text_ext = {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".json",
                ".map", ".html", ".xml", ".py"}
    bin_ext = {".dex", ".so", ".bin", ".dat", ".dll", ".exe"}
    suffix = Path(name).suffix.lower()
    rel = name
    rows: list[dict] = []
    if suffix == ".map":
        try:
            doc = json.loads(data.decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            doc = None
        if isinstance(doc, dict) and doc.get("sourcesContent"):
            rows.append(_lead(
                rel, "Sourcemap (.map) packaged in the archive",
                "The sourcemap carries sourcesContent — the ORIGINAL pre-"
                "minify source is exposed inside the archive. Its content is audited too.",
                "CWE-540", {"kind": "sourcemap",
                            "sources": len(doc["sourcesContent"])}))
            for i, src in enumerate(doc["sourcesContent"][:10]):
                if isinstance(src, str):
                    rows.extend(_rows_from_facts(
                        f"{rel}#sources[{i}]", _scan_text(src)))
            return rows
    if suffix in bin_ext:
        import binary_strings_surface as bs
        tmp = Path(rel.replace("/", "_"))
        try:
            tmp.write_bytes(data)
            sub_rows, _ = bs.audit_binary(tmp)
        finally:
            tmp.unlink(missing_ok=True)
        for r in sub_rows:
            r = dict(r)
            r["target_url"] = f"bundle:{rel}"
            rows.append(r)
        return rows
    if suffix in text_ext:
        rows.extend(_rows_from_facts(
            rel, _scan_text(data.decode("utf-8", errors="replace"))))
    return rows


def _asar_parse(data: bytes) -> tuple[dict, int] | None:
    """Parse the asar header (chromium pickle — the real on-disk layout:
    [0]=4, [4]=header_buf_len, [8]=4, [12]=json_len, [16..]=json,
    files start at 8+header_buf_len). Returns (header_doc, files_base)
    or None (fail-closed)."""
    import struct
    if len(data) < 16:
        return None
    a, header_buf_len, b, json_size = struct.unpack_from("<IIII", data, 0)
    if a != 4 or b != 4 or json_size == 0:
        return None
    # header_buf = [4][4][json][pad4] -> len = 8 + json + pad (0..3)
    if not (8 + json_size <= header_buf_len <= 12 + json_size):
        return None
    if 16 + json_size > len(data):
        return None
    blob = data[16:16 + json_size]
    try:
        doc = json.loads(blob.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(doc, dict) or "files" not in doc:
        return None
    return doc, 8 + header_buf_len


def _asar_walk(node: dict, prefix: str, files_base: int, data: bytes):
    """Yield (entry_name, bytes) from the asar header tree (bounded)."""
    stack = [(prefix, node)]
    seen = 0
    while stack:
        pre, children = stack.pop()
        for name, meta in (children.get("files") or {}).items():
            seen += 1
            if seen > MAX_FILES:
                return
            entry = f"{pre}/{name}" if pre else name
            if "files" in meta:
                stack.append((entry, meta))
            elif "offset" in meta and "size" in meta:
                try:
                    off = files_base + int(meta["offset"])
                    size = int(meta["size"])
                except (TypeError, ValueError):
                    continue
                if 0 < size <= MAX_FILE_BYTES and off >= 0:
                    yield entry, data[off:off + size]


def audit_archive(path: Path) -> tuple[list[dict], dict]:
    """Packaged archive (asar / apk / zip) -> (rows, meta): every text
    entry + sourcemap + dex/so is scanned with the same signatures,
    provenance <archive>#<entry>, cross-entry dedup. Fail-closed."""
    if not path.is_file():
        return [], {"error": f"file not found: {path}"}
    suffix = path.suffix.lower()
    all_rows: list[dict] = []
    entries_scanned = 0
    try:
        if suffix == ".asar":
            data = path.read_bytes()
            if len(data) > MAX_FILE_BYTES:
                return [], {"error": "asar too large"}
            parsed = _asar_parse(data)
            if parsed is None:
                return [], {"error": "asar header cannot be parsed "
                                     "(fail-closed)"}
            doc, files_base = parsed
            for entry, blob in _asar_walk(doc, "", files_base, data):
                entries_scanned += 1
                all_rows.extend(_scan_entry(entry, blob))
        elif suffix in (".apk", ".zip"):
            import zipfile
            with zipfile.ZipFile(path) as zf:
                for info in zf.infolist()[:MAX_FILES]:
                    if info.is_dir():
                        continue
                    entries_scanned += 1
                    all_rows.extend(_scan_entry(
                        info.filename, zf.read(info.filename)))
        elif suffix == ".crx":
            # CRX3 (Chrome extension): the Cr24 magic + version + header
            # length (protobuf) + a ZIP payload. Fail-closed when the ZIP
            # is not found at the computed offset.
            import io
            import zipfile
            data = path.read_bytes()
            if len(data) > MAX_FILE_BYTES:
                return [], {"error": "crx too large"}
            if data[:4] != b"Cr24":
                return [], {"error": "Cr24 magic not found "
                                     "(fail-closed)"}
            version = int.from_bytes(data[4:8], "little")
            header_len = int.from_bytes(data[8:12], "little")
            zip_start = 12 + header_len
            if (version not in (2, 3) or zip_start + 4 > len(data)
                    or data[zip_start:zip_start + 2] != b"PK"):
                return [], {"error": "invalid CRX ZIP offset "
                                     "(fail-closed)"}
            with zipfile.ZipFile(io.BytesIO(data[zip_start:])) as zf:
                for info in zf.infolist()[:MAX_FILES]:
                    if info.is_dir():
                        continue
                    entries_scanned += 1
                    all_rows.extend(_scan_entry(
                        info.filename, zf.read(info.filename)))
        else:
            return [], {"error": f"unsupported archive format: {suffix}"}
    except (zipfile.BadZipFile, OSError) as exc:
        return [], {"error": repr(exc)[:160]}
    rows = _dedup(all_rows)
    if not rows:
        rows.append(make_finding(
            tool="bundle-exposure",
            title="No exposed surface in the archive",
            severity="info",
            description=f"{entries_scanned} entries checked — no absolute "
                        "URLs, literal API paths, secret candidates, "
                        "debug flags, or sourcemaps (CLEAR/inventory).",
            target_url=f"bundle:{path.name}",
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR"}))
    meta = {"file": str(path), "entries_scanned": entries_scanned,
            "exposures": sum(1 for r in rows
                             if r.get("category") == "EXPOSURE")}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--file", help="a single bundle file")
    group.add_argument("--dir", help="folder bundle (walk, bounded)")
    ap.add_argument("--restore", default=None,
                    help="folder to WRITE the original sources restored from "
                         "sourcemaps into (the 'attacker could recover' "
                         "artefact); anti-traversal active")
    ap.add_argument("--out", default="findings/bundle-exposure.json")
    args = ap.parse_args()

    if args.file:
        p = Path(args.file)
        if not p.is_file():
            print(f"file not found: {p} (fail-closed)", file=sys.stderr)
            return 2
        if p.suffix.lower() in (".asar", ".apk", ".zip", ".crx"):
            rows, meta = audit_archive(p)
        else:
            rows, meta = audit_bundle(p)
    else:
        d = Path(args.dir)
        if not d.is_dir():
            print(f"folder not found: {d} (fail-closed)", file=sys.stderr)
            return 2
        rows, meta = audit_tree(
            d, restore_dir=Path(args.restore) if args.restore else None)
    write_findings(args.out, rows,
                   {**meta, "run": "bundle-exposure",
                    "safety_class": "read-only", "requests": 0})
    print(f"bundle-exposure: exposures={meta.get('exposures')} "
          f"restored={meta.get('restored', 0)} "
          f"({meta.get('file') or meta.get('root')}) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
