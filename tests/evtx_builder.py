"""Builds small synthetic .evtx files, so no log of a real machine is needed.

One chunk, one template per distinct set of field names, values as
substitutions: the same layout Windows uses.
"""
from __future__ import annotations

import struct
from datetime import datetime, timezone

HEADER, CHUNK = 0x1000, 0x10000


def _filetime(iso: str) -> int:
    t = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    return int((t - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 10_000_000


class Builder:
    def __init__(self):
        self.buf = bytearray(512)
        self.templates: dict = {}
        self.count = 0

    # Each _x method appends at a known chunk offset, because names and
    # templates are referenced by position.

    def _name(self, out: bytearray, base: int, text: str) -> None:
        pos = base + len(out) + 4
        out += struct.pack("<I", pos) + struct.pack("<IHH", 0, 0, len(text)) + text.encode("utf-16-le") + b"\0\0"

    def _elem(self, out, base, name, attrs=(), body=None):
        """attrs: [(name, literal | (index, type))]; body: None, literal, (index, type, optional) or a callable."""
        out += bytes([0x41 if attrs else 0x01]) + b"\xff\xff" + b"\0\0\0\0"
        self._name(out, base, name)
        if attrs:
            out += b"\0\0\0\0"
            for i, (an, av) in enumerate(attrs):
                out += bytes([0x46 if i < len(attrs) - 1 else 0x06])
                self._name(out, base, an)
                self._content(out, av)
        if body is None:
            out += b"\x03"
            return
        out += b"\x02"
        if callable(body):
            body()
        else:
            self._content(out, body)
        out += b"\x04"

    @staticmethod
    def _content(out, v):
        if isinstance(v, tuple):
            out += bytes([0x0E if len(v) > 2 else 0x0D]) + struct.pack("<HB", v[0], v[1])
        else:
            out += b"\x05\x01" + struct.pack("<H", len(v)) + v.encode("utf-16-le")

    def _template(self, base: int, names: tuple) -> bytes:
        out = bytearray(b"\x0f\x01\x01\x00")

        def event():
            def system():
                self._elem(out, base, "Provider", [("Name", (0, 1))])
                self._elem(out, base, "EventID", body=(1, 6))
                self._elem(out, base, "TimeCreated", [("SystemTime", (2, 17))])
                self._elem(out, base, "Channel", body=(3, 1))
                self._elem(out, base, "Computer", body=(4, 1))
                self._elem(out, base, "Security", [("UserID", (5, 19, True))])
            self._elem(out, base, "System", body=system)

            def data():
                for i, n in enumerate(names):
                    self._elem(out, base, "Data", [("Name", n)], (6 + i, 1, True))
            self._elem(out, base, "EventData", body=data if names else None)
        self._elem(out, base, "Event", [("xmlns", "http://schemas.microsoft.com/win/2004/08/events/event")], event)
        return bytes(out) + b"\0"

    def add(self, eid: int, channel: str, provider: str = "P", computer: str = "pc1", time: str = "2026-12-23T10:00:00Z", **data) -> None:
        start = len(self.buf)
        names = tuple(data)
        rec = bytearray(b"\x0f\x01\x01\x00\x0c\x01\0\0\0\0")
        here = start + 24 + len(rec) + 4
        if names in self.templates:
            rec += struct.pack("<I", self.templates[names])
        else:
            self.templates[names] = here
            body = self._template(here + 24, names)
            rec += struct.pack("<I", here) + struct.pack("<I", 0) + b"\0" * 16 + struct.pack("<I", len(body)) + body
        u = [x.encode("utf-16-le") for x in (provider, channel, computer)]
        vals = [(1, u[0]), (6, struct.pack("<H", eid)), (17, struct.pack("<Q", _filetime(time))), (1, u[1]), (1, u[2]), (0, b"")]
        for v in data.values():
            vals.append((0, b"") if v is None else (0x81, "\0".join(v).encode("utf-16-le") + b"\0\0") if isinstance(v, list)
                        else (1, str(v).encode("utf-16-le")))
        rec += struct.pack("<I", len(vals)) + b"".join(struct.pack("<HBB", len(b), k, 0) for k, b in vals)
        rec += b"".join(b for _, b in vals) + b"\0"
        self.count += 1
        size = 24 + len(rec) + 4
        self.buf += struct.pack("<IIQQ", 0x2A2A, size, self.count, _filetime(time)) + rec + struct.pack("<I", size)

    def build(self) -> bytes:
        c = bytearray(self.buf)
        assert len(c) < CHUNK
        c[:8] = b"ElfChnk\0"
        struct.pack_into("<QQQQIII", c, 8, 1, self.count, 1, self.count, 128, len(c), len(c))
        head = bytearray(HEADER)
        head[:8] = b"ElfFile\0"
        struct.pack_into("<QQQIHHHH", head, 8, 0, 0, self.count + 1, 128, 1, 3, HEADER, 1)
        return bytes(head) + bytes(c) + b"\0" * (CHUNK - len(c))
