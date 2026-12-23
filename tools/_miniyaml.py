"""A strict YAML subset reader for rules, workflows and manifests.

Supported: block and flow mappings and sequences, plain, quoted, literal
and folded scalars, comments, several documents. Refused with an error:
anchors, aliases, tags, complex keys, tabs as indentation, duplicate keys.
Anything it cannot read is an error, never a guess, so a caller can say
"unreadable" instead of "clean". Keys always stay strings (`on:` is "on").
"""
from __future__ import annotations

import re

MAX_DEPTH = 60
_INT = re.compile(r"[-+]?(?:0|[1-9]\d*)$")
_HEX = re.compile(r"0x[0-9a-fA-F]+$")
_FLOAT = re.compile(r"[-+]?(?:\d+\.\d*|\.\d+)(?:[eE][-+]?\d+)?$|[-+]?\d+[eE][-+]?\d+$")
_KEY = re.compile(r"""("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'\[\]{},#&*!|>%@`](?:[^#]|(?<=\S)#)*?)\s*:(?=\s|$)""")
_ESC = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", '"': '"', "/": "/", " ": " ", "a": "\a", "b": "\b",
        "e": "\x1b", "f": "\f", "v": "\v", "N": "\x85", "_": "\xa0"}
_HEXLEN = {"x": 2, "u": 4, "U": 8}


class YamlError(ValueError):
    """Broken YAML, or a construct outside the supported subset."""


class _Open(Exception):
    """A quoted or flow value continues on the next line."""


def _plain(s: str):
    if s in ("", "~", "null", "Null", "NULL"):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if _INT.match(s):
        return int(s)
    if _HEX.match(s):
        return int(s, 16)
    if _FLOAT.match(s):
        return float(s)
    if s[0] in "&*!%@`" or (s[0] in "|>" and len(s) > 1):
        raise YamlError(f"unsupported construct: {s[:40]!r}")
    return s


def _quoted(s: str, i: int) -> tuple[str, int]:
    q, out, i = s[i], [], i + 1
    while i < len(s):
        c = s[i]
        if c == q:
            if q == "'" and s[i + 1:i + 2] == "'":
                out.append("'")
                i += 2
                continue
            return "".join(out), i + 1
        if c == "\\" and q == '"':
            e = s[i + 1:i + 2]
            if e == "":
                raise _Open
            if e in _HEXLEN:
                h = s[i + 2:i + 2 + _HEXLEN[e]]
                try:
                    out.append(chr(int(h, 16)))
                except (ValueError, OverflowError) as exc:
                    raise YamlError(f"bad escape \\{e}{h}") from exc
                i += 2 + _HEXLEN[e]
            elif e == "\n":
                i += 2
            elif e in _ESC:
                out.append(_ESC[e])
                i += 2
            else:
                raise YamlError(f"bad escape \\{e}")
            continue
        if c == "\n":  # folded line break
            j = i
            while j < len(s) and s[j] in " \n":
                j += 1
            while out and out[-1] == " ":
                out.pop()
            breaks = s[i:j].count("\n")
            out.append(" " if breaks == 1 else "\n" * (breaks - 1))
            i = j
            continue
        out.append(c)
        i += 1
    raise _Open


def _ws(s: str, i: int) -> int:
    while i < len(s):
        if s[i] in " \n\t":
            i += 1
        elif s[i] == "#" and (i == 0 or s[i - 1] in " \n\t"):
            while i < len(s) and s[i] != "\n":
                i += 1
        else:
            break
    return i


def _flow(s: str, i: int, depth: int = 0):
    if depth > MAX_DEPTH:
        raise YamlError("nested too deeply")
    i = _ws(s, i)
    if i >= len(s):
        raise _Open
    c = s[i]
    if c in "\"'":
        return _quoted(s, i)
    if c in "[{":
        close, seq, mp = "]" if c == "[" else "}", [], {}
        i = _ws(s, i + 1)
        while True:
            if i >= len(s):
                raise _Open
            if s[i] == close:
                return (seq if c == "[" else mp), i + 1
            key, i = _flow(s, i, depth + 1)
            i = _ws(s, i)
            pair = i < len(s) and s[i] == ":"
            if pair:
                val, i = _flow_value(s, i + 1, depth)
            if c == "{":
                k = key if isinstance(key, str) else _key_text(key)
                if k in mp:
                    raise YamlError(f"duplicate key {k!r}")
                mp[k] = val if pair else None
            else:
                seq.append({_key_text(key): val} if pair else key)
            i = _ws(s, i)
            if i >= len(s):
                raise _Open
            if s[i] == ",":
                i = _ws(s, i + 1)
            elif s[i] != close:
                raise YamlError(f"expected , or {close} in {s[:40]!r}")
    j = i
    while j < len(s) and s[j] not in ",[]{}" and not (s[j] == ":" and s[j + 1:j + 2] in ("", " ", "\n", ",", "]", "}")) \
            and not (s[j] == "#" and s[j - 1] in " \n"):
        j += 1
    if j == i:
        raise YamlError(f"unexpected {s[i]!r}")
    return _plain(re.sub(r"\s*\n\s*", " ", s[i:j]).strip()), j


def _flow_value(s: str, i: int, depth: int):
    i = _ws(s, i)
    if i >= len(s):
        raise _Open
    return (None, i) if s[i] in ",]}" else _flow(s, i, depth + 1)


def _key_text(k) -> str:
    if isinstance(k, (list, dict)):
        raise YamlError("complex keys are not supported")
    return "null" if k is None else str(k).lower() if isinstance(k, bool) else str(k)


class _Reader:
    def __init__(self, lines: list[str], first: int, open_end: bool = False):
        self.lines, self.i, self.first = lines, 0, first
        self.open_end = open_end  # the file does not end with a line break

    def fail(self, msg: str):
        raise YamlError(f"line {self.first + self.i}: {msg}")

    def peek(self) -> "tuple[int, str] | None":
        while self.i < len(self.lines):
            ln = self.lines[self.i]
            body = ln.lstrip(" ")
            if not body.strip() or body.startswith("#"):
                self.i += 1
                continue
            if body[0] == "\t":
                self.fail("tab used as indentation")
            return len(ln) - len(body), body.rstrip()
        return None

    def node(self, parent: int, depth: int):
        if depth > MAX_DEPTH:
            self.fail("nested too deeply")
        p = self.peek()
        if p is None or p[0] <= parent:
            return None
        n, body = p
        if body == "-" or body.startswith("- "):
            return self.seq(n, depth)
        if body.startswith("? "):
            self.fail("complex keys are not supported")
        if body[0] not in "[{" and _KEY.match(body):
            return self.map(n, depth)
        return self.scalar(body, parent)

    def seq(self, n: int, depth: int) -> list:
        out = []
        while (p := self.peek()) and p[0] == n and (p[1] == "-" or p[1].startswith("- ")):
            rest = p[1][1:]
            if not rest.strip() or rest.lstrip().startswith("#"):
                self.i += 1
                out.append(self.node(n, depth + 1))
            elif rest.strip()[0] in "|>":
                out.append(self.block(rest.strip(), n))
            else:
                self.lines[self.i] = " " * (n + 1) + rest
                out.append(self.node(n, depth + 1))
        return out

    def map(self, n: int, depth: int) -> dict:
        out: dict = {}
        while (p := self.peek()) and p[0] == n:
            m = _KEY.match(p[1])
            if not m:
                if p[1].startswith("- "):
                    break
                self.fail(f"expected 'key: value', got {p[1][:40]!r}")
            raw = m.group(1)
            key = _quoted(raw, 0)[0] if raw[0] in "\"'" else raw
            if key in out:
                self.fail(f"duplicate key {key!r}")
            rest = p[1][m.end():].strip()
            if not rest or rest.startswith("#"):
                self.i += 1
                q = self.peek()
                if q and q[0] == n and (q[1] == "-" or q[1].startswith("- ")):
                    out[key] = self.seq(n, depth + 1)
                else:
                    out[key] = self.node(n, depth + 1)
            elif rest[0] in "|>":
                out[key] = self.block(rest, n)
            else:
                out[key] = self.scalar(rest, n)
        if p and p[0] > n:
            self.fail("unexpected indentation")
        return out

    def scalar(self, text: str, parent: int):
        """One flow, quoted or plain value that may span lines indented deeper than parent."""
        start = self.i
        self.i += 1
        if text[0] in "[{\"'":
            while True:
                try:
                    val, end = _flow(text, 0)
                    break
                except _Open:
                    if self.i >= len(self.lines):
                        self.i = start
                        self.fail("value is never closed")
                    text += "\n" + self.lines[self.i].strip()
                    self.i += 1
            tail = text[end:].strip()
            if tail and not tail.startswith("#"):
                self.i = start
                self.fail(f"unexpected text after value: {tail[:40]!r}")
            return val
        parts = [re.sub(r"\s+#.*$", "", text)]
        while parts[-1] == text or len(parts) > 1:
            blank, j = 0, self.i
            while j < len(self.lines) and not self.lines[j].strip():
                blank, j = blank + 1, j + 1
            if j >= len(self.lines):
                break
            ln = self.lines[j]
            body = ln.strip()
            if len(ln) - len(ln.lstrip(" ")) <= parent or body.startswith("#"):
                break
            if _KEY.match(body):
                self.i = j
                self.fail("mapping inside a plain value")
            parts.append("\n" * blank if blank else " ")
            parts.append(re.sub(r"\s+#.*$", "", body))
            self.i = j + 1
        return _plain("".join(parts)) if len(parts) == 1 else "".join(parts)

    def block(self, header: str, parent: int) -> str:
        m = re.match(r"([|>])([-+]?)(\d?)([-+]?)\s*(?:#.*)?$", header)
        if not m:
            self.fail(f"bad block scalar header {header!r}")
        folded, chomp = m.group(1) == ">", m.group(2) or m.group(4)
        self.i += 1
        indent, rows = (parent + int(m.group(3)) if m.group(3) else None), []
        while self.i < len(self.lines):
            ln = self.lines[self.i]
            lead = len(ln) - len(ln.lstrip(" "))
            if ln.strip():
                if lead <= max(parent, -1) or (indent is not None and lead < indent):
                    break
                indent = lead if indent is None else indent
            rows.append(ln)
            self.i += 1
        rows = [r[indent or 0:] if r.strip() or len(r) > (indent or 0) else "" for r in rows]
        tail = 0
        while rows and not rows[-1].strip():
            rows.pop()
            tail += 1
        if folded:
            text, prev_more = "", True
            for k, r in enumerate(rows):
                more = r[:1] in (" ", "\t")
                if k == 0:
                    text = r
                elif r == "":
                    text += "\n"
                elif rows[k - 1] == "":
                    text += ("\n" if more or prev_more else "") + r
                else:
                    text += ("\n" if more or prev_more else " ") + r
                if r != "":
                    prev_more = more
        else:
            text = "\n".join(rows)
        if self.open_end and self.i >= len(self.lines) and not tail:
            chomp = "-"
        if chomp == "-" or not rows:
            return text if chomp != "+" else "\n" * tail
        return text + "\n" * (1 + tail if chomp == "+" else 1)


def load_all(text: str) -> list:
    """Every document in the text."""
    docs, cur, first = [], [], 1
    lines = text.lstrip("\ufeff").replace("\r\n", "\n").split("\n")
    for no, ln in enumerate(lines + ["..."], 1):
        if re.match(r"(---|\.\.\.)(\s|$)", ln):
            if any(x.strip() and not x.lstrip().startswith(("#", "%")) for x in cur):
                r = _Reader(cur, first, open_end=no > len(lines) and lines[-1] != "")
                val = r.node(-1, 0)
                if r.peek() is not None:
                    r.fail(f"unexpected content {r.peek()[1][:40]!r}")
                docs.append(val)
            rest = ln[3:].strip()
            cur, first = ([rest] if rest and not rest.startswith("#") else []), no + 1
        else:
            cur.append(ln)
    return docs


def load(text: str):
    """The only document in the text."""
    docs = load_all(text)
    if len(docs) != 1:
        raise YamlError(f"expected one document, found {len(docs)}")
    return docs[0]
