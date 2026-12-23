"""Reader for Windows registry hive files (regf). Read-only, bounds-checked.

Transaction logs are not replayed; `Hive.dirty` says when that matters.
"""
from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone

BASE = 0x1000
MAX_ITEMS = 200_000
NO_CELL = 0xFFFFFFFF


class RegfError(ValueError):
    """Not a hive, or damaged beyond the requested item."""


def filetime(v: int) -> "datetime | None":
    if not 0 < v < 0x7000000000000000:
        return None
    try:
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=v // 10)
    except OverflowError:
        return None


class Value:
    def __init__(self, name: str, kind: int, raw: bytes):
        self.name, self.kind, self.raw = name, kind, raw

    @property
    def value(self):
        r = self.raw
        if self.kind in (1, 2, 6):
            return r.decode("utf-16-le", "replace").split("\0")[0]
        if self.kind == 7:
            return [x for x in r.decode("utf-16-le", "replace").split("\0") if x]
        if self.kind == 4 and len(r) >= 4:
            return struct.unpack_from("<I", r)[0]
        if self.kind == 11 and len(r) >= 8:
            return struct.unpack_from("<Q", r)[0]
        return r


class Key:
    def __init__(self, hive: "Hive", off: int):
        self.hive = hive
        c = hive.cell(off)
        if c[:2] != b"nk" or len(c) < 76:
            raise RegfError(f"no key at {off:#x}")
        flags, self._time = struct.unpack_from("<HQ", c, 2)
        self._nsub, = struct.unpack_from("<I", c, 20)
        self._subs, = struct.unpack_from("<I", c, 28)
        self._nval, self._vals = struct.unpack_from("<II", c, 36)
        n, = struct.unpack_from("<H", c, 72)
        raw = c[76:76 + n]
        self.name = raw.decode("latin-1") if flags & 0x20 else raw.decode("utf-16-le", "replace")

    @property
    def modified(self):
        return filetime(self._time)

    def subkeys(self):
        if self._nsub and self._subs != NO_CELL:
            for i, off in enumerate(self.hive.key_list(self._subs)):
                if i >= MAX_ITEMS:
                    raise RegfError("too many subkeys")
                yield Key(self.hive, off)

    def values(self):
        if not self._nval or self._vals == NO_CELL:
            return
        if self._nval > MAX_ITEMS:
            raise RegfError("too many values")
        c = self.hive.cell(self._vals)
        if len(c) < 4 * self._nval:
            raise RegfError("value list is cut off")
        for off in struct.unpack_from(f"<{self._nval}I", c):
            yield self.hive.value(off)

    def get(self, name: str) -> "Value | None":
        return next((v for v in self.values() if v.name.lower() == name.lower()), None)


class Hive:
    def __init__(self, data: bytes):
        if len(data) < BASE + 32 or data[:4] != b"regf":
            raise RegfError("not a registry hive")
        self.data = data
        seq1, seq2 = struct.unpack_from("<II", data, 4)
        self.dirty = seq1 != seq2
        self.root = Key(self, struct.unpack_from("<I", data, 0x24)[0])

    def cell(self, off: int) -> bytes:
        p = BASE + off
        if off == NO_CELL or p + 8 > len(self.data):
            raise RegfError(f"cell {off:#x} is outside the file")
        size = -struct.unpack_from("<i", self.data, p)[0]
        if size < 8 or p + size > len(self.data):
            raise RegfError(f"cell {off:#x} is free or cut off")
        return self.data[p + 4:p + size]

    def key_list(self, off: int, depth: int = 0) -> list[int]:
        c = self.cell(off)
        sig, n = c[:2], struct.unpack_from("<H", c, 2)[0]
        step = 8 if sig in (b"lf", b"lh") else 4
        if sig not in (b"lf", b"lh", b"li", b"ri") or len(c) < 4 + step * n or depth > 2:
            raise RegfError(f"bad subkey list at {off:#x}")
        offs = [struct.unpack_from("<I", c, 4 + step * i)[0] for i in range(n)]
        return [x for o in offs for x in self.key_list(o, depth + 1)] if sig == b"ri" else offs

    def value(self, off: int) -> Value:
        c = self.cell(off)
        if c[:2] != b"vk" or len(c) < 20:
            raise RegfError(f"no value at {off:#x}")
        n, size, where, kind, flags = struct.unpack_from("<HIIIH", c, 2)
        name = c[20:20 + n].decode("latin-1") if flags & 1 else c[20:20 + n].decode("utf-16-le", "replace")
        if size & 0x80000000:
            raw = c[8:8 + min(size & 0x7FFFFFFF, 4)]
        elif not size:
            raw = b""
        else:
            raw = self.cell(where)
            if size > 16344 and raw[:2] == b"db":
                count, lst = struct.unpack_from("<HI", raw, 2)
                segs = self.cell(lst)
                raw = b"".join(self.cell(struct.unpack_from("<I", segs, 4 * i)[0])[:16344] for i in range(count))
            if len(raw) < size:
                raise RegfError(f"value {name!r} is cut off")
            raw = raw[:size]
        return Value(name, kind, raw)

    def key(self, path: str) -> "Key | None":
        k = self.root
        for part in path.split("\\"):
            k = next((s for s in k.subkeys() if s.name.lower() == part.lower()), None)
            if k is None:
                return None
        return k
