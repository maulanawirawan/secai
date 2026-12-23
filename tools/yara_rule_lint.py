r"""[SAFETY: read-only] yara_rule_lint — YARA/YARA-X rule quality linter.

Input -> mechanism -> output:
  - Input : .yar/.yara file or directory (read-only, ZERO network,
            does not execute rules — text parsing only).
  - Mechanism: small tokenizer (comments //, /* */; text strings "…";
            hex blocks { … }; regex /…/ in the strings section) -> per-rule model
            (name, tags, meta, strings, condition) -> 10 deterministic checks.
  - Output: list of leads {rule, line, check, severity, message} + meta.

Checks (precision first — every verdict = LEAD, not a claim):
  name-syntax      (high) : rule name violates the YARA identifier rules — will not
                            compile.
  name-convention  (info) : no '_' — family convention (PREFIX_FAMILY).
  metadata-missing (info) : meta: section absent — metadata = documentation.
  string-short     (medium): string < 4 effective bytes — no 4-byte atom,
                            YARA falls back to slow verification.
  hex-repeated     (medium): all hex pairs identical (e.g. AA AA AA AA)
                            — weak atom.
  string-common    (info) : classic Windows API name/path also used by
                            packers/installers — FP-prone without unique context.
  overfit-string   (info) : > 6 strings — sign of over-fitting.
  condition-order  (medium): cheap check (filesize/uintNN/entrypoint) present
                            BUT written AFTER string matching —
                            short-circuit broken.
  read-past-eof    (info) : uintNN(offset>0) without a filesize guard in the
                            condition — reading past EOF = undefined
                            (silent false negative).
  string-ref-undefined (high) : condition references an undefined $id.

Fail-closed: unclosed quote / unbalanced braces / empty string
value = file-unparsed — recorded as a high lead "file-unparsed"
(NEVER counted as clean), for both single-file and
directory input. Exit: 0 clean; 1 findings >= --fail-on (default info);
2 input error (source missing / no .yar files).

Usage:
  python tools/yara_rule_lint.py --source rules.yar
  python tools/yara_rule_lint.py --source rules/ --json results.json --fail-on medium
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA = "secai.yara-rule-lint/1"

EXT = {".yar", ".yara"}

# Classic Windows API names/paths — packers, installers and common malware
# call them too; as a lone string they are FP-prone (written
# from general knowledge, not copied from any plugin).
FP_PRONE = frozenset({
    "virtualalloc", "virtualallocex", "virtualprotect", "virtualfree",
    "createremotethread", "writeprocessmemory", "readprocessmemory",
    "loadlibrarya", "loadlibraryw", "loadlibrary", "getprocaddress",
    "createfilea", "createfilew", "shellexecutea", "shellexecutew",
    "winexec", "creatprocessa", "createremotethreadex", "gettickcount",
    "isdebuggerpresent", "kernel32.dll", "c:\\windows\\",
})

CHEAP_RE = re.compile(r"\bfilesize\b|\buint(8|16|32)(be)?\s*\(|\bentrypoint\b")
STRING_MATCH_RE = re.compile(r"\$[A-Za-z0-9_*#?-]+|\b(any|all|\d+)\s+of\b")
UINT_RE = re.compile(r"\buint(8|16|32)(be)?\s*\(\s*(\d+)\s*\)")
HEX_TOKEN_RE = re.compile(r"\??[0-9A-Fa-f]{2}")


class ParseError(ValueError):
    """Rule cannot be parsed (unbalanced quotes/braces, etc.)."""


class Rule:
    def __init__(self, name: str, line: int, tags: list[str]) -> None:
        self.name = name
        self.line = line
        self.tags = tags
        self.has_meta = False
        self.strings: list[dict[str, Any]] = []   # {id,kind,value,line}
        self.condition = ""
        self.condition_line = 0


class Lexer:
    """Minimal YARA rule tokenizer — enough for linting (not a compiler)."""

    def __init__(self, text: str) -> None:
        self.t = text
        self.i = 0
        self.line = 1
        self.n = len(text)

    def _adv(self, k: int = 1) -> str:
        c = self.t[self.i:self.i + k]
        self.line += c.count("\n")
        self.i += k
        return c

    def _skip_ws(self, skip_comments: bool = True) -> None:
        while self.i < self.n:
            c = self.t[self.i]
            if c in " \t\r\n":
                self._adv()
            elif skip_comments and c == "/" and self.t[self.i + 1:self.i + 2] == "/":
                while self.i < self.n and self.t[self.i] != "\n":
                    self._adv()
            elif skip_comments and c == "/" and self.t[self.i + 1:self.i + 2] == "*":
                start = self.line
                self._adv(2)
                while self.i < self.n and self.t[self.i:self.i + 2] != "*/":
                    self._adv()
                if self.i >= self.n:
                    raise ParseError(f"unclosed /* comment (starts at line {start})")
                self._adv(2)
            else:
                return

    def read_string(self) -> str:
        """Read a text literal "…" — fail-closed on an unclosed quote."""
        start_line = self.line
        self._adv()  # opening quote
        out: list[str] = []
        while self.i < self.n:
            c = self._adv()
            if c == "\\" and self.i < self.n:
                out.append(c + self._adv())
                continue
            if c == '"':
                return "".join(out)
            if c == "\n":
                raise ParseError(f"quote not closed before end of line {start_line}")
            out.append(c)
        raise ParseError(f"quote not closed (starts at line {start_line})")

    def read_hex_block(self) -> str:
        """Read a hex block { … } — may be multiline, comments inside are ok."""
        start_line = self.line
        depth = 0
        out: list[str] = []
        while self.i < self.n:
            self._skip_ws()
            if self.i >= self.n:
                break
            c = self._adv()
            out.append(c)
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return "".join(out)
        raise ParseError(f"hex block {{ }} not closed (starts at line {start_line})")

    def read_regex(self) -> str:
        start_line = self.line
        self._adv()  # '/'
        out: list[str] = []
        while self.i < self.n:
            c = self._adv()
            if c == "\\" and self.i < self.n:
                out.append(c + self._adv())
                continue
            if c == "/":
                # regex modifiers (i, s, m, etc.) follow until EOL
                while self.i < self.n and self.t[self.i] not in "\r\n":
                    self._adv()
                return "".join(out)
            if c == "\n":
                raise ParseError(f"regex not closed (starts at line {start_line})")
            out.append(c)
        raise ParseError(f"regex not closed (starts at line {start_line})")


def _ident(s: str) -> str:
    return re.match(r"[A-Za-z_][A-Za-z0-9_]*", s) is not None


def parse_rules(text: str) -> list[Rule]:
    """Parse all rules — fail hard when the structure cannot be read."""
    lx = Lexer(text)
    rules: list[Rule] = []
    while True:
        lx._skip_ws()
        if lx.i >= lx.n:
            break
        c = lx.t[lx.i]
        if c == '"':                       # import "..."
            lx.read_string()
            continue
        if lx.t[lx.i:].startswith("//") or lx.t[lx.i:].startswith("/*"):
            lx._skip_ws()
            continue
        m = re.match(r"(?:global\s+|private\s+)*rule\s+([A-Za-z0-9_]+)",
                     lx.t[lx.i:])
        if not m:
            if re.match(r"(?:global\s+|private\s+)*rule(\s|$)", lx.t[lx.i:]):
                raise ParseError(f"rule name unreadable (line {lx.line})")
            # other top-level token: skip one line (e.g. import leftovers)
            nxt = lx.t.find("\n", lx.i)
            if nxt == -1:
                break
            lx._adv(nxt - lx.i)
            continue
        name = m.group(1)
        line = lx.line
        lx._adv(m.end())
        tags: list[str] = []
        lx._skip_ws()
        if lx.i < lx.n and lx.t[lx.i] == ":":
            lx._adv()
            while True:
                lx._skip_ws()
                t = re.match(r"[A-Za-z_][A-Za-z0-9_]*", lx.t[lx.i:])
                if not t:
                    break
                tags.append(t.group(0))
                lx._adv(t.end())
        lx._skip_ws()
        if lx.i >= lx.n or lx.t[lx.i] != "{":
            raise ParseError(f"rule {name}: opening brace '{{' not found (line {line})")
        lx._adv()
        rules.append(_parse_body(lx, Rule(name, line, tags)))
    return rules


def _parse_body(lx: Lexer, rule: Rule) -> Rule:
    section = ""
    seen_ids: set[str] = set()
    while True:
        lx._skip_ws()
        if lx.i >= lx.n:
            raise ParseError(f"rule {rule.name}: closing '}}' not found")
        c = lx.t[lx.i]
        if c == "}":
            lx._adv()
            return rule
        if c == '"':
            lx.read_string()
            continue
        m = re.match(r"(meta|strings|condition)\s*:", lx.t[lx.i:])
        if m:
            section = m.group(1)
            if section == "meta":
                rule.has_meta = True
            lx._adv(m.end())
            continue
        if section == "strings" and c == "$":
            sm = re.match(r"\$([A-Za-z0-9_?#*-]+)\s*=", lx.t[lx.i:])
            if not sm:
                raise ParseError(f"rule {rule.name}: string declaration unreadable "
                                 f"(line {lx.line})")
            sid, sline = sm.group(1), lx.line
            lx._adv(sm.end())
            lx._skip_ws()
            if lx.i >= lx.n:
                raise ParseError(f"rule {rule.name}: string ${sid} without a value")
            c2 = lx.t[lx.i]
            if c2 == '"':
                val = lx.read_string()
                kind = "text"
            elif c2 == "{":
                val = lx.read_hex_block()
                kind = "hex"
            elif c2 == "/":
                val = lx.read_regex()
                kind = "regex"
            else:
                raise ParseError(f"rule {rule.name}: string value ${sid} not "
                                 f"recognised (line {sline})")
            # skip modifiers to end of line ('}' = one-line rule)
            while lx.i < lx.n and lx.t[lx.i] not in "\r\n" and lx.t[lx.i] != "}":
                lx._adv()
            rule.strings.append({"id": f"${sid}", "kind": kind,
                                 "value": val, "line": sline})
            seen_ids.add(f"${sid}")
            continue
        if section == "condition":
            # collect the condition expression up to the rule's closing '}' (depth 1);
            # comments inside the condition are skipped so a '}' in a comment is not
            # taken as the closer
            start = lx.i
            cond_line = lx.line
            while lx.i < lx.n and lx.t[lx.i] != "}":
                if lx.t[lx.i] == '"':
                    lx.read_string()
                    continue
                if lx.t[lx.i] == "/" and lx.t[lx.i + 1:lx.i + 2] == "/":
                    while lx.i < lx.n and lx.t[lx.i] != "\n":
                        lx._adv()
                    continue
                if lx.t[lx.i] == "/" and lx.t[lx.i + 1:lx.i + 2] == "*":
                    lx._adv(2)
                    while lx.i < lx.n and lx.t[lx.i:lx.i + 2] != "*/":
                        lx._adv()
                    lx._adv(2)
                    continue
                lx._adv()
            rule.condition = lx.t[start:lx.i]
            rule.condition_line = cond_line
            continue
        # other token (meta modifier name, number, etc.) — skip one token
        tm = re.match(r"[A-Za-z0-9_.\-]+|\S", lx.t[lx.i:])
        lx._adv(tm.end())


def _effective_len(text: str) -> int:
    """Effective length of a text string: escape pairs count as 1 byte."""
    n = 0
    i = 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            i += 2
        else:
            i += 1
        n += 1
    return n


def _hex_pairs(block: str) -> list[str]:
    inner = block.strip().lstrip("{").rstrip("}")
    inner = re.sub(r"/\*.*?\*/", " ", inner, flags=re.S)
    return [t for t in HEX_TOKEN_RE.findall(inner)]


def lint_rule(rule: Rule) -> list[dict[str, Any]]:
    """10 deterministic checks on one rule — every verdict is a LEAD."""
    out: list[dict[str, Any]] = []

    def add(check: str, sev: str, msg: str, line: int | None = None) -> None:
        out.append({"rule": rule.name, "check": check, "severity": sev,
                    "message": msg, "line": line if line is not None else rule.line})

    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", rule.name):
        add("name-syntax", "high",
            f"rule name '{rule.name}' violates the YARA identifier rules — will not compile")
    if "_" not in rule.name:
        add("name-convention", "info",
            "name without '_' — convention targets a specific family: PREFIX_FAMILY_description")
    if not rule.has_meta:
        add("metadata-missing", "info",
            "meta: section absent — metadata (author/family/date/reference) = documentation")
    if len(rule.strings) > 6:
        add("overfit-string", "info",
            f"{len(rule.strings)} strings (> 6) — sign of over-fitting; pick the 4-6 "
            f"strongest indicators")
    defined = {s["id"] for s in rule.strings}
    for s in rule.strings:
        if s["kind"] == "text":
            eff = _effective_len(s["value"])
            if eff < 4:
                add("string-short", "medium",
                    f"{s['id']} = \"{s['value']}\" ({eff} bytes) — no 4-byte "
                    f"atom, matching falls back to slow verification", s["line"])
            if s["value"].lower() in FP_PRONE:
                add("string-common", "info",
                    f"{s['id']} common string (also used by packers/installers) — "
                    f"FP-prone; look for family-unique context", s["line"])
        elif s["kind"] == "hex":
            pairs = _hex_pairs(s["value"])
            real = [p for p in pairs if "?" not in p]
            if len(real) < 4:
                add("string-short", "medium",
                    f"{s['id']} hex block has only {len(real)} explicit bytes — "
                    f"atom < 4 byte", s["line"])
            elif real and len(set(p.upper() for p in real)) == 1:
                add("hex-repeated", "medium",
                    f"{s['id']} all bytes identical ({real[0]} repeated) — weak "
                    f"atom", s["line"])
    cond = rule.condition
    if cond.strip():
        sm = STRING_MATCH_RE.search(cond)
        cm = CHEAP_RE.search(cond)
        if sm and cm and sm.start() < cm.start():
            add("condition-order", "medium",
                "cheap check (filesize/uintNN/entrypoint) written AFTER "
                "string matching — short-circuit broken, move it to the front",
                rule.condition_line)
        if cm and "filesize" not in cond:
            offs = [int(g[2]) for g in UINT_RE.findall(cond)]
            offs = [o for o in offs if o > 0]
            if offs:
                add("read-past-eof", "info",
                    f"uintNN at offset > 0 ({', '.join(map(str, offs))}) without a "
                    f"filesize guard — reading past EOF = undefined "
                    f"(silent false negative)", rule.condition_line)
        for ref in set(re.findall(r"\$[A-Za-z0-9_?#*-]+", cond)):
            if ref not in defined and ref not in ("$*",):
                add("string-ref-undefined", "high",
                    f"condition references {ref} which is not defined in the "
                    f"strings section — will not compile", rule.condition_line)
    return out


def lint_source(text: str, filename: str) -> tuple[list[dict[str, Any]], dict]:
    """Lint one file — ParseError propagates (the caller decides)."""
    rules = parse_rules(text)
    findings: list[dict[str, Any]] = []
    for r in rules:
        for f in lint_rule(r):
            findings.append({"file": filename, **f})
    return findings, {"rules": len(rules)}


def iter_source(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    return sorted(p for p in root.rglob("*") if p.suffix.lower() in EXT and p.is_file())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="YARA/YARA-X rule quality linter (read-only, zero "
                    "network, rules are not executed).")
    ap.add_argument("--source", required=True, help=".yar/.yara file or directory")
    ap.add_argument("--fail-on", choices=["info", "medium", "high"], default="info",
                    help="exit-1 threshold (default: info = all leads)")
    ap.add_argument("--json", metavar="OUT", help="write results to a JSON file")
    args = ap.parse_args(argv)

    root = Path(args.source)
    if not root.exists():
        print(f"ERROR: source does not exist: {root}", file=sys.stderr)
        return 2

    threshold = {"info": 0, "medium": 1, "high": 2}[args.fail_on]
    findings: list[dict[str, Any]] = []
    files = iter_source(root)
    meta: dict[str, Any] = {"schema": SCHEMA, "files": 0, "rules": 0,
                            "unparsed": 0}
    if not files:
        print(f"ERROR: no {'/'.join(sorted(EXT))} files in {root}",
              file=sys.stderr)
        return 2
    for f in files:
        meta["files"] += 1
        try:
            text = f.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as e:
            findings.append({"file": str(f), "rule": "-", "check": "file-unparsed",
                             "severity": "high", "line": 0,
                             "message": f"file cannot be read: {e}"})
            meta["unparsed"] += 1
            continue
        try:
            fd, fm = lint_source(text, str(f))
        except ParseError as e:
            findings.append({"file": str(f), "rule": "-", "check": "file-unparsed",
                             "severity": "high", "line": 0,
                             "message": f"cannot be parsed (NOT assessed): {e}"})
            meta["unparsed"] += 1
            continue
        meta["rules"] += fm["rules"]
        findings.extend(fd)

    sev_rank = {"info": 0, "medium": 1, "high": 2}
    counted = [x for x in findings if sev_rank[x["severity"]] >= threshold]
    meta["findings"] = len(findings)
    meta["counted"] = len(counted)
    for x in findings:
        print(f"[{x['severity']:>6}] {x['file']}:{x['line']} {x['rule']} "
              f"{x['check']}: {x['message']}")
    print(f"SUMMARY: {meta['files']} files, {meta['rules']} rules, "
          f"{meta['unparsed']} unparsed, {len(findings)} lead "
          f"({len(counted)} >= threshold {args.fail_on})")

    if args.json:
        Path(args.json).write_text(
            json.dumps({"schema": SCHEMA, "meta": meta, "findings": findings},
                       ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 1 if counted else 0


if __name__ == "__main__":
    sys.exit(main())
