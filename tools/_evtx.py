"""Reader for Windows event log files (.evtx). Own binary XML parser.

`records(data)` yields (record number, XML text). `to_xml(data)` returns one
document with every readable event and the number of unreadable records, so
a caller can report them instead of losing them silently.
"""
from __future__ import annotations

import struct
from datetime import datetime, timedelta
from xml.sax.saxutils import escape

MAGIC = b"ElfFile\0"
CHUNK = 0x10000
MAX_DEPTH = 40
_ESC = {'"': "&quot;"}
_ENTITY = {"lt": "<", "gt": ">", "amp": "&", "quot": '"', "apos": "'"}


class EvtxError(ValueError):
    """Not an event log, or a record that cannot be read."""


def _clean(s: str) -> str:
    """Characters XML 1.0 does not allow are replaced."""
    if s.isprintable():
        return s
    return "".join(c if c in "\t\n\r" or " " <= c < "\ufffe" or c > "\uffff" else "\ufffd" for c in s)


def _sid(b: bytes) -> str:
    if len(b) < 8:
        return ""
    n = b[1]
    subs = struct.unpack_from(f"<{min(n, (len(b) - 8) // 4)}I", b, 8)
    return "-".join(["S", str(b[0]), str(int.from_bytes(b[2:8], "big")), *map(str, subs)])


def _guid(b: bytes) -> str:
    a, c, d = struct.unpack_from("<IHH", b)
    return f"{{{a:08x}-{c:04x}-{d:04x}-{b[8:10].hex()}-{b[10:16].hex()}}}"


def _filetime(v: int) -> str:
    try:
        t = datetime(1601, 1, 1) + timedelta(seconds=v // 10_000_000)
    except OverflowError:
        return str(v)
    return f"{t:%Y-%m-%dT%H:%M:%S}.{v % 10_000_000:07d}Z"


_NUM = {3: "b", 4: "B", 5: "h", 6: "H", 7: "i", 8: "I", 9: "q", 10: "Q", 11: "f", 12: "d"}


def _scalar(kind: int, b: bytes) -> str:
    if kind == 1:
        return b.decode("utf-16-le", "replace").rstrip("\0")
    if kind == 2:
        return b.decode("cp1252", "replace").rstrip("\0")
    if kind in _NUM:
        v = struct.unpack("<" + _NUM[kind], b)[0]
        return repr(v) if kind > 10 else str(v)
    if kind == 13:
        return "true" if any(b) else "false"
    if kind == 14:
        return b.hex().upper()
    if kind == 15:
        return _guid(b)
    if kind in (16, 20, 21):
        return hex(int.from_bytes(b, "little"))
    if kind == 17:
        return _filetime(struct.unpack("<Q", b)[0])
    if kind == 18:
        y, mo, _, d, h, mi, s, ms = struct.unpack("<8H", b)
        return f"{y:04d}-{mo:02d}-{d:02d}T{h:02d}:{mi:02d}:{s:02d}.{ms:03d}Z"
    if kind == 19:
        return _sid(b)
    return b.hex().upper()


_SIZE = {3: 1, 4: 1, 5: 2, 6: 2, 7: 4, 8: 4, 9: 8, 10: 8, 11: 4, 12: 8, 13: 4, 15: 16, 17: 8, 18: 16, 20: 4, 21: 8}


class Sub(tuple):
    """(index, optional) placeholder of a template."""


class _Chunk:
    def __init__(self, data: bytes):
        self.d = data
        self.names: dict = {}
        self.templates: dict = {}

    def name(self, off: int) -> tuple[str, int]:
        """(name, size of its structure) at a chunk offset."""
        if off not in self.names:
            n, = struct.unpack_from("<H", self.d, off + 6)
            self.names[off] = (self.d[off + 8:off + 8 + 2 * n].decode("utf-16-le", "replace"), 10 + 2 * n)
        return self.names[off]

    def _name_ref(self, p: int) -> tuple[str, int]:
        off, = struct.unpack_from("<I", self.d, p)
        text, size = self.name(off)
        return text, p + 4 + (size if off == p + 4 else 0)

    def parts(self, p: int, end: int, depth: int = 0) -> tuple[list, int]:
        """Content of an element or fragment -> (list of str | Sub | element | instance, next offset)."""
        if depth > MAX_DEPTH:
            raise EvtxError("nested too deeply")
        d, out = self.d, []
        while p < end:
            tok = d[p]
            low = tok & 0x0F
            if tok == 0x00:
                return out, p + 1
            if low == 0x0F:
                p += 4
            elif low == 0x01:
                name, q = self._name_ref(p + 7)
                attrs = []
                if tok & 0x40:
                    q += 4
                    while d[q] & 0x0F == 0x06:
                        an, q = self._name_ref(q + 1)
                        val = []
                        while d[q] & 0x0F in (0x05, 0x08, 0x09, 0x0D, 0x0E):
                            x, q = self._leaf(q)
                            val.append(x)
                        attrs.append((an, val))
                if d[q] == 0x03:
                    out.append((name, attrs, []))
                    p = q + 1
                elif d[q] == 0x02:
                    kids, p = self.parts(q + 1, end, depth + 1)
                    out.append((name, attrs, kids))
                else:
                    raise EvtxError(f"unexpected token {d[q]:#x} after element start")
            elif low == 0x04:
                return out, p + 1
            elif low == 0x0C:
                inst, p = self.instance(p, depth)
                out.append(inst)
            elif low in (0x05, 0x07, 0x08, 0x09, 0x0D, 0x0E):
                x, p = self._leaf(p)
                out.append(x)
            elif low == 0x0A:
                _, p = self._name_ref(p + 1)
            elif low == 0x0B:
                p += 3 + 2 * struct.unpack_from("<H", d, p + 1)[0]
            else:
                raise EvtxError(f"unknown token {tok:#x}")
        return out, p

    def _leaf(self, p: int):
        d, low = self.d, self.d[p] & 0x0F
        if low == 0x05:
            n, = struct.unpack_from("<H", d, p + 2)
            return d[p + 4:p + 4 + 2 * n].decode("utf-16-le", "replace"), p + 4 + 2 * n
        if low == 0x07:
            n, = struct.unpack_from("<H", d, p + 1)
            return d[p + 3:p + 3 + 2 * n].decode("utf-16-le", "replace"), p + 3 + 2 * n
        if low == 0x08:
            return chr(struct.unpack_from("<H", d, p + 1)[0]), p + 3
        if low == 0x09:
            name, q = self._name_ref(p + 1)
            return _ENTITY.get(name, ""), q
        return Sub((struct.unpack_from("<H", d, p + 1)[0], low == 0x0E)), p + 4

    def instance(self, p: int, depth: int):
        """Template instance -> (("tpl", parts, values), next offset)."""
        off, = struct.unpack_from("<I", self.d, p + 6)
        q = p + 10
        size, = struct.unpack_from("<I", self.d, off + 20)
        if off == q:
            q += 24 + size
        if off not in self.templates:
            self.templates[off] = self.parts(off + 24, off + 24 + size, depth + 1)[0]
        n, = struct.unpack_from("<I", self.d, q)
        if n > 4096:
            raise EvtxError("too many template values")
        desc = [struct.unpack_from("<HBx", self.d, q + 4 + 4 * i) for i in range(n)]
        q += 4 + 4 * n
        vals = []
        for length, kind in desc:
            vals.append((kind, q, length))
            q += length
        return ("tpl", self.templates[off], vals), q

    # --- rendering

    def value(self, v, depth: int) -> "list[str] | None":
        """Escaped text of one value; several items for an array; None when null."""
        kind, p, n = v
        raw = self.d[p:p + n]
        if kind == 0:
            return None
        if kind == 0x21:
            if not n:
                return None
            return [self.render(self.parts(p, p + n, depth + 1)[0], [], depth + 1)]
        if kind & 0x80:
            base = kind & 0x7F
            if base == 1:
                items = raw.decode("utf-16-le", "replace").split("\0")
                items = items[:-1] if items and not items[-1] else items
            elif base == 2:
                items = [x.decode("cp1252", "replace") for x in raw.split(b"\0")[:-1]]
            elif base in _SIZE:
                w = _SIZE[base]
                items = [_scalar(base, raw[i:i + w]) for i in range(0, n - n % w, w)]
            else:
                items = [raw.hex().upper()]
            return [escape(_clean(x), _ESC) for x in items]
        if not n and kind not in (1, 2):
            return None
        return [escape(_clean(_scalar(kind, raw)), _ESC)]

    def render(self, parts: list, vals: list, depth: int = 0) -> str:
        if depth > MAX_DEPTH:
            raise EvtxError("nested too deeply")
        return "".join(self._one(x, vals, depth) for x in parts)

    def _sub(self, s: Sub, vals: list, depth: int) -> "list[str] | None":
        return self.value(vals[s[0]], depth) if s[0] < len(vals) else None

    def _one(self, x, vals: list, depth: int) -> str:
        if isinstance(x, str):
            return escape(_clean(x), _ESC)
        if isinstance(x, Sub):
            return "".join(self._sub(x, vals, depth) or [])
        if x[0] == "tpl" and len(x) == 3 and isinstance(x[2], list) and (not x[2] or isinstance(x[2][0], tuple) and isinstance(x[2][0][0], int)):
            return self.render(x[1], x[2], depth + 1)
        name, attrs, kids = x
        head = "<" + name
        for an, av in attrs:
            got = [self._sub(a, vals, depth) if isinstance(a, Sub) else [escape(_clean(a), _ESC)] for a in av]
            if any(g is not None for g in got):
                head += f' {an}="{"".join("".join(g or []) for g in got)}"'
        if len(kids) == 1 and isinstance(kids[0], Sub):
            items = self._sub(kids[0], vals, depth)
            if items and len(items) > 1:  # an array repeats its element
                return "".join(f"{head}>{i}</{name}>" for i in items)
            return f"{head}>{items[0]}</{name}>" if items else head + "/>"
        return f"{head}>{self.render(kids, vals, depth + 1)}</{name}>" if kids else head + "/>"


def records(data: bytes, errors: "list | None" = None):
    """Yields (record number, XML). Unreadable records are added to `errors`."""
    if data[:8] != MAGIC:
        raise EvtxError("not an event log file")
    errors = [] if errors is None else errors
    for base in range(0x1000, len(data), CHUNK):
        raw = data[base:base + CHUNK]
        if raw[:8] != b"ElfChnk\0":
            continue
        if len(raw) < 512:
            errors.append(f"chunk at {base:#x}: cut off")
            continue
        c = _Chunk(raw)
        free, = struct.unpack_from("<I", raw, 48)
        p, end = 512, min(free, len(raw)) if 512 <= free <= CHUNK else len(raw)
        while p + 28 <= end:
            magic, size, num = struct.unpack_from("<IIQ", raw, p)
            if magic != 0x2A2A or not 28 <= size <= CHUNK:
                if magic:
                    errors.append(f"chunk at {base:#x}: damaged after offset {p:#x}")
                break
            try:
                parts, _ = c.parts(p + 24, p + size - 4)
                yield num, c.render(parts, [])
            except (EvtxError, struct.error, IndexError, UnicodeError, RecursionError) as exc:
                errors.append(f"record {num}: {type(exc).__name__}: {exc}")
            p += size


def to_xml(data: bytes) -> tuple[str, int]:
    """(one XML document with all readable events, number of unreadable records)."""
    errors: list = []
    body = "\n".join(x for _, x in records(data, errors))
    return f"<Events>{body}</Events>", len(errors)
