"""[AUDIT: read-only] secret_history_scan — secret candidates in git HISTORY,
not only the working tree.

The security core of the "open-sourcing" flow (a concept from the open-sourcing skill of
trailofbits/skills — 8k+ stars, CC-BY-SA-4.0: the secret audit must come
FIRST because its result decides whether a repo is published or rebuilt) that
had no counterpart in secai: repo-secret-scan skips the .git directory —
its coverage is the working tree only. Secrets in old commits still leak once
a private repo is published, even if they were deleted from HEAD long ago. This tool
closes that gap. Built from scratch (the git object walk mechanism was written
by us); the pattern vocabulary is REUSED from repo-secret-scan so the
zero-FP discipline is identical (strong patterns + generic with entropy + placeholder suppression +
value masking). secai licence: PolyForm NC.

Mechanism (ZERO network, local git objects):
  1. `git rev-list --objects --all` (limited to the --max-commits newest commits,
     default 5000) -> every path-bearing object reachable from history.
  2. `git cat-file --batch-check`: filter by blob type + size; blobs >
     MAX_BLOB_BYTES are skipped BEFORE reading (recorded in meta).
  3. `git cat-file --batch` streaming (Popen, read per header+body):
     binary blobs (NUL in the first 8KB) are skipped and recorded.
  4. Text is scanned with the imported repo_secret_scan vocabulary.
  5. Flagged blobs are mapped to their introducing commit
     (`git log --all --find-object`, limited by --max-intro-commits).

Findings = secai contract make_finding: status "confirmed" (the blob is proven
to be in history — blob sha + commit evidence), verdict L2 REPRODUCED (path+line
evidence; a "publicly visible" claim needs publication context, not L3).
Secret values are NEVER printed in full (mask: 6-char prefix + length).

Usage:
  python tools/secret_history_scan.py --repo path/to/repo --out f.json
  python tools/secret_history_scan.py --repo . --max-commits 1000
Exit: 0 clean; 1 findings; 2 input error.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills"))
sys.path.insert(0, str(ROOT / "core"))

from findings import make_finding, write_findings  # noqa: E402
import repo_secret_scan as rss  # noqa: E402  (pattern vocabulary + shannon + mask)

SCHEMA = "secai.secret-history-scan/1"
TOOL_NAME = "secret-history-scan"
MAX_COMMITS_DEFAULT = 5000
MAX_BLOBS = 20000
MAX_BLOB_BYTES = 1024 * 1024
MAX_ROWS = 200
MAX_HITS_PER_BLOB = 20
MAX_INTRO_COMMITS_DEFAULT = 50
BINARY_SNIFF = 8192


class InputError(Exception):
    """Invalid input -> exit 2."""


def _git(repo: Path, *args: str, data: bytes | None = None,
         timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], input=data,
                          capture_output=True, timeout=timeout)


def list_objects(repo: Path, max_commits: int) -> tuple[list[tuple[str, str]], int]:
    """Every path-bearing object from history -> [(sha, path)], number of commits scanned."""
    r = _git(repo, "rev-list", "--objects", "--all",
             f"--max-count={max_commits}")
    if r.returncode != 0:
        raise InputError(
            "git rev-list failed: " + r.stderr.decode("utf-8", "replace")[:200])
    objects: list[tuple[str, str]] = []
    for raw in r.stdout.decode("utf-8", "replace").splitlines():
        if not raw:
            continue
        sha, _, path = raw.partition(" ")
        if len(sha) == 40 and path:
            objects.append((sha, path))
    # the commit count is computed explicitly (lines without a path in --objects can
    # also be root trees — not only commits)
    rc = _git(repo, "rev-list", "--all", f"--max-count={max_commits}", "--count")
    commits = int(rc.stdout.decode().strip() or "0") if rc.returncode == 0 else 0
    return objects, commits


def filter_blobs(repo: Path, objects: list[tuple[str, str]],
                 ) -> tuple[list[tuple[str, str, int]], dict[str, int]]:
    """Filter blobs via cat-file --batch-check -> ([(sha, path, size)], skip).

    skip = {"non_blob": n, "large": n} — large blobs are skipped BEFORE reading.
    """
    if not objects:
        return [], {"non_blob": 0, "large": 0}
    shas = [sha for sha, _ in objects]
    r = _git(repo, "cat-file", "--batch-check", data="\n".join(shas).encode())
    if r.returncode != 0:
        raise InputError("git cat-file --batch-check failed: "
                         + r.stderr.decode("utf-8", "replace")[:200])
    info: dict[str, tuple[str, int]] = {}
    for line in r.stdout.decode("utf-8", "replace").splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "blob":
            try:
                info[parts[0]] = ("blob", int(parts[2]))
            except ValueError:
                continue
    blobs: list[tuple[str, str, int]] = []
    skip = {"non_blob": 0, "large": 0}
    for sha, path in objects:
        kind = info.get(sha)
        if kind is None:
            skip["non_blob"] += 1
        elif kind[1] > MAX_BLOB_BYTES:
            skip["large"] += 1
        else:
            blobs.append((sha, path, kind[1]))
    return blobs, skip


def _read_blob_batches(repo: Path, blobs: list[tuple[str, str, int]],
                       max_batch_bytes: int = 64 * 1024 * 1024):
    """Yield (sha, content_bytes) per blob via `git cat-file --batch`.

    The interactive pipe is replaced by batched subprocess.run (the interactive pipe protocol
    is not reliable on Windows: short reads/hangs). One batch = a set of SHAs
    with a total size <= max_batch_bytes — controlled memory, no deadlock.
    Per-object format: '<sha> blob <size>\\n' + body + '\\n' (trailing LF).
    """
    batch: list[tuple[str, int]] = []
    total = 0

    def flush() -> None:
        nonlocal batch, total
        if not batch:
            return
        r = _git(repo, "cat-file", "--batch",
                 data="\n".join(s for s, _ in batch).encode())
        if r.returncode != 0:
            raise InputError("git cat-file --batch failed: "
                             + r.stderr.decode("utf-8", "replace")[:200])
        buf = r.stdout
        pos = 0
        for sha, size in batch:
            nl = buf.find(b"\n", pos)
            if nl < 0:
                return  # truncated response — stop cleanly
            header = buf[pos:nl].decode("utf-8", "replace").split()
            if len(header) != 3 or header[1] != "blob" or int(header[2]) != size:
                return  # desync/unexpected — stop cleanly
            start = nl + 1
            yield sha, buf[start:start + size]
            pos = start + size + 1  # +1: the trailing LF of each object
        batch, total = [], 0

    for sha, _, size in blobs:
        if batch and total + size > max_batch_bytes:
            yield from flush()
        batch.append((sha, size))
        total += size
    yield from flush()


def scan_blob_text(text: str) -> list[tuple[str, str, int, str]]:
    """Classify the hits of one blob -> [(kind, value, offset, strength)].

    Vocabulary & discipline identical to repo_secret_scan: strong patterns = enough;
    generic ones must pass placeholder suppression + minimum entropy.
    """
    hits: list[tuple[str, str, int, str]] = []
    for kind, pattern in rss.STRONG_PATTERNS:
        for m in pattern.finditer(text):
            hits.append((kind, m.group(0), m.start(), "strong"))
    for m in rss.GENERIC_PATTERN.finditer(text):
        value = m.group(1)
        if rss.PLACEHOLDER_RE.search(value):
            continue  # placeholder — not a secret
        if rss.shannon(value) < rss.ENTROPY_MIN:
            continue  # low-entropy generic value
        hits.append(("generic-credential", value, m.start(1), "generic"))
    return hits


def first_intro_commit(repo: Path, blob_sha: str) -> str | None:
    """The first commit that introduced a blob (silent failure: None on failure)."""
    r = _git(repo, "log", "--all", f"--find-object={blob_sha}",
             "--format=%H", "-n", "1", timeout=60)
    if r.returncode != 0:
        return None
    out = r.stdout.decode("utf-8", "replace").strip()
    return out or None


def audit_history(repo: Path, max_commits: int = MAX_COMMITS_DEFAULT,
                  max_intro_commits: int = MAX_INTRO_COMMITS_DEFAULT,
                  ) -> tuple[list[dict], dict]:
    """Scan a repo's git history -> (findings, meta). Contract (rows, meta)."""
    if not repo.is_dir():
        raise InputError(f"repo not found: {repo}")
    if not (repo / ".git").exists():
        raise InputError(f"not a git repository: {repo}")
    meta: dict = {"schema": SCHEMA, "tool": TOOL_NAME, "ok": True,
                  "max_commits": max_commits,
                  "commits_scanned": 0, "objects_listed": 0,
                  "blobs_scanned": 0, "blobs_skipped_non_blob": 0,
                  "blobs_skipped_large": 0, "blobs_skipped_binary": 0,
                  "blobs_truncated": False, "rows_truncated": False,
                  "intro_map_truncated": False}
    objects, commits = list_objects(repo, max_commits)
    meta["commits_scanned"] = commits
    meta["objects_listed"] = len(objects)
    blobs, skip = filter_blobs(repo, objects)
    meta["blobs_skipped_non_blob"] = skip["non_blob"]
    meta["blobs_skipped_large"] = skip["large"]
    if len(blobs) > MAX_BLOBS:
        blobs = blobs[:MAX_BLOBS]
        meta["blobs_truncated"] = True
    paths = {sha: path for sha, path, _ in blobs}
    rows: list[dict] = []
    intro_done = 0
    for sha, content in _read_blob_batches(repo, blobs):
        path = paths.get(sha, sha[:12])
        if b"\x00" in content[:BINARY_SNIFF]:
            meta["blobs_skipped_binary"] += 1
            continue
        meta["blobs_scanned"] += 1
        text = content.decode("utf-8", "replace")
        for kind, value, offset, strength in \
                scan_blob_text(text)[:MAX_HITS_PER_BLOB]:
            if len(rows) >= MAX_ROWS:
                meta["rows_truncated"] = True
                break
            line = text.count("\n", 0, offset) + 1
            intro = None
            if intro_done < max_intro_commits:
                intro = first_intro_commit(repo, sha)
                intro_done += 1
            if intro is None and intro_done >= max_intro_commits:
                meta["intro_map_truncated"] = True
            loc = f"{path or sha[:12]}:{line}"
            extra = {"blob_sha": sha, "history": True}
            if intro:
                extra["intro_commit"] = intro
            rows.append(make_finding(
                tool=TOOL_NAME,
                title=f"Secret candidate in git HISTORY ({kind}) at {loc}",
                severity="high" if strength == "strong" else "medium",
                description=(
                    "Credential pattern detected in git history blob "
                    f"{sha[:12]}"
                    + (f" (introducing commit {intro[:12]})" if intro else "")
                    + " — still readable from history even though deleted from "
                    f"HEAD. VALUE CENSORED: {rss.mask(value)}. Manual verification "
                    "is required before concluding a real leak (it may be a "
                    "sample/test)."),
                recommendation=(
                    "Rotate the credential immediately; remove it from history "
                    "(git filter-repo/BFG) BEFORE the repo is published — "
                    "deleting it in a new commit does not remove it from history."),
                request=f"git -C <repo> show {sha}",
                poc=f"git -C <repo> log --all --find-object={sha} --format=%H -n 1",
                file_path=path or None,
                line_start=line,
                cwe="CWE-798",
                status="confirmed",
                verdict=2,
                extra=extra,
            ))
        if meta["rows_truncated"]:
            break
    return rows, meta


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="secret_history_scan — secret candidates in git history "
                    "(old blobs stay readable even when deleted from HEAD)")
    ap.add_argument("--repo", default=".", help="git repository path (default .)")
    ap.add_argument("--out", default=None, help="write the findings JSON to a file")
    ap.add_argument("--max-commits", type=int, default=MAX_COMMITS_DEFAULT,
                    help=f"limit of newest commits read "
                         f"(default {MAX_COMMITS_DEFAULT})")
    ap.add_argument("--max-intro-commits", type=int,
                    default=MAX_INTRO_COMMITS_DEFAULT,
                    help="limit for blob->introducing commit mapping")
    args = ap.parse_args(argv)
    try:
        rows, meta = audit_history(Path(args.repo), args.max_commits,
                                   args.max_intro_commits)
    except InputError as e:
        print(f"[INPUT-ERROR] {e}", file=sys.stderr)
        return 2
    if args.out:
        write_findings(args.out, rows, meta)
    tag = "CLEAR-HISTORY" if not rows else f"{len(rows)} CANDIDATES"
    print(f"secret_history_scan: {tag}; commit={meta['commits_scanned']} "
          f"blob={meta['blobs_scanned']} "
          f"(skipped binary={meta['blobs_skipped_binary']} "
          f"large={meta['blobs_skipped_large']}) "
          f"truncated={meta['blobs_truncated'] or meta['rows_truncated']}")
    return 1 if rows else 0


if __name__ == "__main__":
    sys.exit(main())
