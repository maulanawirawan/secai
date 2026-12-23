"""Merges several findings.json files into ONE findings.json (single entry point).

[tidy-up] Since cross-mode dedup, the dedup SEMANTICS have TWO equivalent
implementations (this tool + `secai merge --dedup-id`). This tool is now a THIN
WRAPPER: it delegates merge+dedup to the `secai merge` binary (one
implementation), then normalises the meta back into this tool's contract shape
(run label, sources [{file,findings,meta}], summed requests) so that
existing consumers (report_pdf etc.) do not change.

The pure-python fallback is kept INTACT for when the binary is missing
(e.g. an OSS export without a build). When the binary EXISTS but fails
(contract-invalid input) → hard error exit 1: fail-closed, it does NOT
silently fall back to the path without validation.

Usage (old flags kept):
  python tools/merge_findings.py --out findings/t/findings.json \
      findings/t/a.json findings/t/b.json [--run label] [--dedup-id]

Env: SECAI_EXE = path binary (default core-rs/target/release/secai).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from atomic import atomic_write_text  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def resolve_exe() -> Path | None:
    env = os.environ.get("SECAI_EXE")
    if env:
        p = Path(env)
        return p if p.exists() else None
    exe = "secai.exe" if sys.platform == "win32" else "secai"
    p = ROOT / "core-rs" / "target" / "release" / exe
    return p if p.exists() else None


def load_sources(inputs: list[str]) -> tuple[list[dict], list[Path]]:
    """Read valid inputs (present + ok=true) — source meta is computed
    here so the output meta is identical on the binary and python paths."""
    sources: list[dict] = []
    usable: list[Path] = []
    for inp in inputs:
        p = Path(inp)
        if not p.exists():
            print(f"SKIP (missing): {p}")
            continue
        doc = json.loads(p.read_text(encoding="utf-8"))
        if not doc.get("ok"):
            print(f"SKIP (ok=false): {p}")
            continue
        n = len(doc.get("findings", []))
        sources.append({"file": str(p), "findings": n,
                        "meta": doc.get("data", {})})
        usable.append(p)
        print(f"+ {p} ({n} findings)")
    return sources, usable


def merge_via_binary(exe: Path, usable: list[Path], dedup_id: bool
                     ) -> list[dict] | None:
    """Delegate to `secai merge` (contract validation + dedup_by_id).
    Returns the merged findings list, None when the binary fails (the caller
    decides: fallback only when the binary is missing)."""
    with tempfile.TemporaryDirectory(prefix="secai-merge_") as td:
        tmp_out = Path(td) / "merged.json"
        argv = [str(exe), "merge", "--out", str(tmp_out)]
        if dedup_id:
            argv.append("--dedup-id")
        argv += [str(p) for p in usable]
        r = subprocess.run(argv, capture_output=True, text=True,
                           cwd=str(ROOT), timeout=600)
        if r.returncode != 0 or not tmp_out.exists():
            print(f"ERROR: secai merge failed (rc={r.returncode}): "
                  f"{(r.stderr or r.stdout)[-400:]}", file=sys.stderr)
            return None
        doc = json.loads(tmp_out.read_text(encoding="utf-8"))
        return doc.get("findings", [])


def merge_pure_python(usable: list[Path], dedup_id: bool) -> tuple[list[dict], int]:
    """Fallback path without the binary: merge + id dedup (FAO semantics)."""
    merged: list[dict] = []
    seen: dict[str, int] = {}
    dups = 0
    for p in usable:
        doc = json.loads(p.read_text(encoding="utf-8"))
        for f in doc.get("findings", []):
            fid = f.get("id")
            if dedup_id and fid and fid in seen:
                dups += 1
                merged[seen[fid]]["dup_count"] = (
                    merged[seen[fid]].get("dup_count", 1) + 1)
                continue
            if dedup_id and fid:
                seen[fid] = len(merged)
            merged.append(f)
    return merged, dups


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("inputs", nargs="+", help="file findings.json input")
    ap.add_argument("--out", required=True)
    ap.add_argument("--run", default="tier0-run",
                    help="run label stored in meta")
    ap.add_argument("--dedup-id", action="store_true",
                    help="drop findings with identical ids (id = sha tool|title|"
                         "target|file|param) — FAO dedup semantics; the first "
                         "row is kept + dup_count recorded")
    args = ap.parse_args()

    sources, usable = load_sources(args.inputs)
    if not usable:
        print("no valid input — nothing to merge", file=sys.stderr)
        return 2

    dedup_dropped: int | None = None
    exe = resolve_exe()
    if exe is not None:
        findings = merge_via_binary(exe, usable, args.dedup_id)
        if findings is None:
            return 1  # binary present but failed — fail-closed, no silent fallback
        if args.dedup_id:
            # dedup meta recomputed from the rows (dup_count) so the
            # meta is identical to the python path without an extra pass
            dedup_dropped = sum(
                int(f.get("dup_count", 1)) - 1 for f in findings
                if f.get("dup_count"))
    else:
        findings, dedup_dropped = merge_pure_python(usable, args.dedup_id)
        if not args.dedup_id:
            dedup_dropped = None

    out_doc = {
        "ok": True,
        "data": {
            "run": args.run,
            "sources": sources,
            "total_findings": len(findings),
            **({"dedup": {"duplicates_dropped": dedup_dropped}}
               if args.dedup_id else {}),
        },
        "findings": findings,
        "requests": int(sum(s["meta"].get("requests", 0) for s in sources)),
    }
    p = Path(args.out)
    # atomic write: readers never see half a file during a
    # large merge or when the process dies mid-write
    atomic_write_text(p, json.dumps(out_doc, indent=2, ensure_ascii=False))
    dup_note = (f" (dedup: {dedup_dropped} duplicates dropped)"
                if args.dedup_id else "")
    engine = "secai merge" if exe is not None else "pure python"
    print(f"merged: {len(findings)} findings{dup_note} -> {p} [{engine}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
