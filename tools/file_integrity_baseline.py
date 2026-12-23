"""[SAFETY: read-only] file_integrity_baseline — records the state of a
directory tree and reports what changed since. Own hashing and comparison,
NO network. It writes only the baseline and report files you name.

Niche vs existing code: aide_change_triage reads the report of an external
integrity checker. This tool needs none.

  create --root DIR --baseline FILE [--ignore PATTERN ...]
  check  --root DIR --baseline FILE [--out FILE] [--fail-on LEVEL]

Checks: file-modified (high; by content, a new time alone is not a change),
file-removed (medium), file-added (medium; high for a new setuid file),
setuid-added (critical), permissions-changed (medium), owner-changed
(medium), link-changed (medium), unreadable (low, state unknown).

Protect the baseline: whoever can change the files can usually change it
too. Keep it on another machine, or set SECAI_BASELINE_KEY when creating
and checking: the file is then sealed with an HMAC, and a changed or
unsealed baseline is refused.

--ignore uses shell patterns on the relative path and is stored in the
baseline, so both steps skip the same files. Ignored patterns are listed in
every report, because an attacker likes ignored folders.

Exit: 0 nothing at or above --fail-on (default medium); 1 changes; 2 input error.
"""
from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import os
import stat
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, load_json, run  # noqa: E402

SCHEMA = "secai.file-integrity/1"
KEY_ENV = "SECAI_BASELINE_KEY"
SETID = stat.S_ISUID | stat.S_ISGID


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def ignored(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel.rsplit("/", 1)[-1], p) for p in patterns)


def scan(root: Path, patterns: list[str]) -> dict:
    if not root.is_dir():
        raise InputError(f"not a directory: {root}")
    out: dict = {}
    for d, dirs, files in os.walk(root):
        rel_d = Path(d).relative_to(root).as_posix()
        dirs[:] = sorted(x for x in dirs if not ignored((x if rel_d == "." else f"{rel_d}/{x}"), patterns))
        links = [x for x in dirs if (Path(d) / x).is_symlink()]
        for n in sorted(files) + links:
            p = Path(d) / n
            rel = p.relative_to(root).as_posix()
            if ignored(rel, patterns):
                continue
            try:
                s = p.lstat()
                row = {"size": s.st_size, "mode": stat.S_IMODE(s.st_mode), "uid": s.st_uid, "gid": s.st_gid}
                if stat.S_ISLNK(s.st_mode):
                    row["link"] = os.readlink(p)
                elif stat.S_ISREG(s.st_mode):
                    row["sha256"] = _sha256(p)
                else:
                    row["special"] = stat.S_IFMT(s.st_mode)
            except OSError as exc:
                row = {"error": type(exc).__name__}
            out[rel] = row
    if not out:
        raise InputError(f"no files in {root}")
    return out


def compare(old: dict, new: dict) -> list[dict]:
    out = []

    def add(check, sev, path, msg):
        out.append(finding(check, sev, f"{path}: {msg}", path=path))
    for path in sorted(set(old) | set(new)):
        a, b = old.get(path), new.get(path)
        if a is None:
            setid = b.get("mode", 0) & SETID
            add("file-added", "high" if setid else "medium", path, "new file" + (" with setuid or setgid" if setid else ""))
            continue
        if b is None:
            add("file-removed", "medium", path, "file is gone")
            continue
        if "error" in a or "error" in b:
            add("unreadable", "low", path, "could not be read in one of the two runs; its state is unknown")
            continue
        if a.get("link") != b.get("link"):
            add("link-changed", "medium", path, f"link target {a.get('link')} is now {b.get('link')}")
        elif a.get("sha256") != b.get("sha256"):
            add("file-modified", "high", path, f"content changed ({a.get('size')} to {b.get('size')} bytes)")
        if a.get("mode") != b.get("mode"):
            gained = b["mode"] & SETID & ~a["mode"]
            add("setuid-added" if gained else "permissions-changed", "critical" if gained else "medium", path,
                f"mode {a['mode']:o} is now {b['mode']:o}")
        if (a.get("uid"), a.get("gid")) != (b.get("uid"), b.get("gid")):
            add("owner-changed", "medium", path, f"owner {a.get('uid')}:{a.get('gid')} is now {b.get('uid')}:{b.get('gid')}")
    return out


def _seal(doc: dict, key: str) -> str:
    body = json.dumps({k: v for k, v in doc.items() if k != "seal"}, sort_keys=True, ensure_ascii=True).encode()
    return hmac.new(key.encode(), body, hashlib.sha256).hexdigest()


def create(root: Path, baseline: Path, patterns: list[str]) -> int:
    files = scan(root, patterns)
    doc = {"schema": SCHEMA, "ignore": patterns, "files": files}
    key = os.environ.get(KEY_ENV, "")
    if key:
        doc["seal"] = _seal(doc, key)
    baseline.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    bad = sum("error" in v for v in files.values())
    print(f"baseline: {len(files)} files -> {baseline}" + (" (sealed)" if key else f" (not sealed; set {KEY_ENV} to seal it)"))
    if bad:
        print(f"note: {bad} file(s) could not be read; their state is unknown", file=sys.stderr)
    return 0


def load_baseline(path: str) -> dict:
    doc = load_json(path)
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or not isinstance(doc.get("files"), dict):
        raise InputError(f"not a baseline of this tool: {path}")
    key = os.environ.get(KEY_ENV, "")
    if "seal" in doc and not key:
        raise InputError(f"the baseline is sealed; set {KEY_ENV} to verify it")
    if key and not hmac.compare_digest(str(doc.get("seal", "")), _seal(doc, key)):
        raise InputError("the baseline seal does not match: the file was changed, or the key is another one")
    return doc


def collect(args):
    doc = load_baseline(args.baseline)
    now = scan(Path(args.root), doc.get("ignore") or [])
    notes = [] if "seal" in doc else ["the baseline is not sealed; a changed baseline would not be noticed"]
    if doc.get("ignore"):
        notes.append("not checked: " + ", ".join(doc["ignore"]))
    return compare(doc["files"], now), {"baseline_files": len(doc["files"]), "files_now": len(now)}, notes


def main(argv: "list[str] | None" = None) -> int:
    import argparse
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["create"]:
        ap = argparse.ArgumentParser(prog="file_integrity_baseline create", description="Record the state of a directory tree.")
        ap.add_argument("--root", required=True, type=Path)
        ap.add_argument("--baseline", required=True, type=Path)
        ap.add_argument("--ignore", action="append", default=[], help="shell pattern on the relative path (repeatable)")
        a = ap.parse_args(args[1:])
        try:
            return create(a.root, a.baseline, a.ignore)
        except (InputError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    if args[:1] == ["check"]:
        def configure(ap):
            ap.add_argument("--root", required=True, help="the same directory as at creation")
            ap.add_argument("--baseline", required=True)
        return run(args[1:], doc="Compare a directory tree with its baseline.", schema=SCHEMA, configure=configure,
                   collect=collect, fail_on="medium", clean="unchanged")
    ap = argparse.ArgumentParser(description="File integrity baseline: create one, then check against it.")
    ap.add_argument("command", choices=["create", "check"])
    ap.parse_args(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
