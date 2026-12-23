"""LZ77 with Huffman coding as used by Windows prefetch files (MS-XCA)."""
from __future__ import annotations

import struct


def huffman(data: bytes, size: int, limit: int = 64 * 1024 * 1024) -> bytes:
    """Decompress exactly `size` bytes; ValueError when the input is broken."""
    if size > limit:
        raise ValueError("declared size is too large")
    out, pos = bytearray(), 0

    def u16(p: int) -> int:
        return struct.unpack_from("<H", data, p)[0] if p + 2 <= len(data) else 0
    while len(out) < size:
        if pos + 260 > len(data):
            raise ValueError("compressed data is cut off")
        lens = [n for b in data[pos:pos + 256] for n in (b & 15, b >> 4)]
        pos += 256
        table: list[int] = []
        for bits in range(1, 16):
            for sym in range(512):
                if lens[sym] == bits:
                    table += [sym] * (1 << (15 - bits))
        if len(table) != 32768:
            raise ValueError("broken code table")
        window, extra = u16(pos) << 16 | u16(pos + 2), 16
        pos += 4
        end = min(len(out) + 65536, size)
        while len(out) < end:
            if pos > len(data) + 4:
                raise ValueError("compressed data is cut off")
            sym = table[window >> 17]
            n = lens[sym]
            window = window << n & 0xFFFFFFFF
            extra -= n
            if extra < 0:
                window |= u16(pos) << -extra
                pos += 2
                extra += 16
            if sym < 256:
                out.append(sym)
                continue
            length, bits = (sym - 256) & 15, (sym - 256) >> 4
            if length == 15:
                length = data[pos] if pos < len(data) else 0
                pos += 1
                if length == 255:
                    length = u16(pos)
                    pos += 2
                    if length == 0:
                        length = u16(pos) | u16(pos + 2) << 16
                        pos += 4
                    length -= 15
                length += 15
            length += 3
            dist = 1 << bits | (window >> (32 - bits) if bits else 0)
            window = window << bits & 0xFFFFFFFF
            extra -= bits
            if extra < 0:
                window |= u16(pos) << -extra
                pos += 2
                extra += 16
            if dist > len(out) or length < 3:
                raise ValueError("reference outside the output")
            for _ in range(min(length, size - len(out))):
                out.append(out[-dist])
    return bytes(out)
