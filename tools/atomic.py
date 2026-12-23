"""Atomic file write + single-writer lock (pattern from the review
bridge: important state is stored via temp+rename so it is not
corrupted on a crash, and two writers must not damage the same file).

- atomic_write_text/bytes: write to a temp file IN THE SAME FOLDER,
  fsync, then os.replace — other readers never see half a file.
  replace is atomic within one filesystem (temp must be on it too).
- single_writer_lock: non-blocking exclusive lock on a .lock file —
  Windows LockFileEx (msvcrt.locking), POSIX flock. A second holder
  FAILS FAST (fail-closed) with holder info, instead of queueing
  silently.
"""
from __future__ import annotations

import os
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


def atomic_write_bytes(path: str | Path, data: bytes,
                       retries: int = 5) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(p.parent),
                                    prefix=p.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        # Windows: replace fails if another reader still holds the
        # file (sharing violation) — short retry, CLI readers are
        # short-lived
        for attempt in range(retries):
            try:
                os.replace(tmp_name, p)  # atomic on the same filesystem
                break
            except PermissionError:
                if attempt == retries - 1:
                    raise
                time.sleep(0.02 * (attempt + 1))
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return p


def atomic_write_text(path: str | Path, text: str,
                      encoding: str = "utf-8") -> Path:
    return atomic_write_bytes(path, text.encode(encoding))


@contextmanager
def single_writer_lock(lock_path: str | Path):
    """Non-blocking exclusive lock. RuntimeError when another process
    holds it — the caller decides (skip / retry / fail)."""
    lp = Path(lock_path)
    lp.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lp), os.O_CREAT | os.O_RDWR)
    holder = f"pid={os.getpid()}"
    try:
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, ImportError) as e:
            # holder info is written from offset 1 — byte 0 is locked
            # and on Windows cannot be read across handles
            existing = ""
            try:
                with open(lp, "rb") as f:
                    f.seek(1)
                    existing = f.read(120).decode("utf-8", "replace").strip()
            except OSError:
                pass
            raise RuntimeError(
                f"lock {lp} held by another process ({existing or e}) — "
                "fail-closed") from e
        try:
            os.write(fd, b" " + holder.encode())
        except OSError:
            pass
        yield lp
    finally:
        try:
            if os.name == "nt":
                import msvcrt
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_UN)
        except (OSError, ImportError):
            pass
        os.close(fd)
