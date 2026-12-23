r"""[SAFETY: read-only] rule_convert — turns Sigma rules into KQL, SPL, EQL and
Lucene queries, and runs a rule against sample events. Own implementation,
NO network.

Niche vs existing code: sigma_rule_triage finds defects in a rule,
detection_rule_gen writes new ones. Neither converts or runs one.

Usage:
  python tools/rule_convert.py --rule r.yml --to kql [--table Events]
  python tools/rule_convert.py --rule r.yml --events sample.jsonl --expect 1

`--expect N` makes it a regression test: exit 1 when the number of matching
events is not N. Keep one sample that must match and one that must not next
to every rule.

Supported: selections (maps, lists of maps, keywords), and / or / not,
parentheses, `1 of x*`, `all of x*`, `them`; modifiers contains, startswith,
endswith, all, re (with i, m, s), cidr, cased, exists, gt, gte, lt, lte,
windash, fieldref, base64, base64offset, wide / utf16le.

Everything else is refused with a message: aggregations, correlations,
placeholders, and constructs the target language cannot
express (for example a regular expression inside an SPL search). A wrong
query that looks right would be worse than none.

The output contains no table, index or field mapping. Field names stay as
in the rule, so map them to your schema first.

Exit: 0 done; 1 --expect not met; 2 unsupported rule or input error.
"""
from __future__ import annotations

import argparse
import base64
import fnmatch
import ipaddress
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _miniyaml import YamlError, load, load_all  # noqa: E402
from _triage import InputError, load_records, read_text  # noqa: E402

MANY, ONE = object(), object()  # wildcards * and ?
COMPARE = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}
KNOWN = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "cased", "exists", "windash", "base64",
         "base64offset", "wide", "utf16le", "fieldref", *COMPARE}
DASHES = "-/\u2013\u2014\u2015"


class RuleError(ValueError):
    """The rule, or a part of it, is not supported."""


def parse(text: str) -> dict:
    try:
        doc = load(text)
    except YamlError as exc:
        raise RuleError(f"cannot read the rule: {exc}") from exc
    return check_doc(doc)


def check_doc(doc) -> dict:
    if not isinstance(doc, dict) or not isinstance(doc.get("detection"), dict):
        raise RuleError("no detection section" + (" (correlation rules are not supported)" if isinstance(doc, dict)
                                                  and "correlation" in doc else ""))
    return doc


# --- rule -> tree -----------------------------------------------------------

def pattern(s: str) -> list:
    """Sigma string -> list of literals and wildcards."""
    out, lit, i = [], "", 0
    while i < len(s):
        c = s[i]
        if c == "\\" and s[i + 1:i + 2] in ("\\", "*", "?") and i + 1 < len(s):
            lit += s[i + 1]
            i += 2
            continue
        if c in "*?":
            if lit:
                out.append(lit)
                lit = ""
            if not (c == "*" and out and out[-1] is MANY):
                out.append(MANY if c == "*" else ONE)
        else:
            lit += c
        i += 1
    return out + [lit] if lit else out


def _bytes_forms(s: str, mods: list[str]) -> list[str]:
    raw = "".join(p if isinstance(p, str) else "*" for p in pattern(s))
    data = raw.encode("utf-16-le") if {"wide", "utf16le"} & set(mods) else raw.encode()
    if "base64offset" in mods:
        cut_l, cut_r = (0, 2, 3), (None, -3, -2)
        return [base64.b64encode(b" " * i + data).decode()[cut_l[i]:cut_r[(len(data) + i) % 3]] for i in range(3)]
    if "base64" in mods:
        return [base64.b64encode(data).decode()]
    raise RuleError("wide without base64 is not supported")


def _value(field: "str | None", v, mods: list[str]):
    """One field/value pair -> tree node."""
    if v is None:
        return ("null", field)
    if "exists" in mods:
        node = ("not", ("null", field))
        return node if v else ("null", field)
    op = next((m for m in mods if m in COMPARE), None)
    if op:
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise RuleError(f"{op} needs a number")
        return ("num", field, COMPARE[op], v)
    if "fieldref" in mods:
        how = next((m for m in mods if m in ("contains", "startswith", "endswith")), "exact")
        return ("ref", field, str(v), how)
    if "cidr" in mods:
        try:
            return ("cidr", field, str(ipaddress.ip_network(str(v), strict=False)))
        except ValueError as exc:
            raise RuleError(f"bad network {v!r}") from exc
    if "re" in mods:
        flags = "".join(m for m in mods if m in "ims")
        try:
            re.compile(str(v))
        except re.error as exc:
            raise RuleError(f"bad regular expression {v!r}: {exc}") from exc
        return ("re", field, str(v), flags)
    s = str(v).lower() if isinstance(v, bool) else str(v)
    forms = [s]
    if {"base64", "base64offset", "wide", "utf16le"} & set(mods):
        forms = _bytes_forms(s, mods)
    elif "windash" in mods:
        m = re.search(r"(?<!\S)[-/](?=\w)", s)
        if m:
            forms = [s[:m.start()] + d + s[m.end():] for d in DASHES]
    nodes = []
    for f in forms:
        p = pattern(f)
        if "contains" in mods or "endswith" in mods:
            p = p if p and p[0] is MANY else [MANY, *p]
        if "contains" in mods or "startswith" in mods:
            p = p if p and p[-1] is MANY else [*p, MANY]
        nodes.append(("str", field, p, "cased" in mods or bool({"base64", "base64offset"} & set(mods))))
    return nodes[0] if len(nodes) == 1 else ("or", nodes)


def _item(key: str, v):
    field, *mods = key.split("|")
    bad = [m for m in mods if m not in KNOWN]
    if bad:
        raise RuleError(f"modifier {', '.join(bad)} is not supported")
    if isinstance(v, dict):
        raise RuleError(f"field {field!r} has a map as value")
    values = v if isinstance(v, list) else [v]
    if not values:
        raise RuleError(f"field {field!r} has an empty list")
    nodes = [_keyword(x) if not field else _value(field, x, mods) for x in values]
    return nodes[0] if len(nodes) == 1 else ("and" if "all" in mods else "or", nodes)


def _keyword(v):
    p = pattern(str(v))
    return ("str", None, [MANY, *[x for x in p]] + ([] if p and p[-1] is MANY else [MANY]) if p and p[0] is not MANY else p + [MANY], False)


def _selection(sel):
    if isinstance(sel, dict):
        if not sel:
            raise RuleError("empty selection")
        nodes = [_item(k, v) for k, v in sel.items()]
        return nodes[0] if len(nodes) == 1 else ("and", nodes)
    if isinstance(sel, list) and sel:
        nodes = [_selection(x) if isinstance(x, dict) else _keyword(x) for x in sel]
        return nodes[0] if len(nodes) == 1 else ("or", nodes)
    if isinstance(sel, (str, int, float)) and not isinstance(sel, bool):
        return _keyword(sel)
    raise RuleError("a selection must be a map or a list")


def compile_rule(rule: dict):
    det = rule["detection"]
    cond = det.get("condition")
    if isinstance(cond, list) and len(cond) == 1:
        cond = cond[0]
    if not isinstance(cond, str) or not cond.strip():
        raise RuleError("no single condition")
    if "|" in cond:
        raise RuleError("aggregation in the condition is not supported")
    sels = {k: v for k, v in det.items() if k not in ("condition", "timeframe")}
    if "timeframe" in det:
        raise RuleError("timeframe needs an aggregation, which is not supported")
    toks = re.findall(r"\(|\)|[^\s()]+", cond)
    pos = 0

    def group(names: list[str], quant: str):
        if not names:
            raise RuleError(f"no selection matches in {cond!r}")
        nodes = [_selection(sels[n]) for n in names]
        return nodes[0] if len(nodes) == 1 else ("and" if quant == "all" else "or", nodes)

    def atom():
        nonlocal pos
        if pos >= len(toks):
            raise RuleError("the condition ends too early")
        t = toks[pos]
        pos += 1
        if t == "(":
            n = expr()
            if pos >= len(toks) or toks[pos] != ")":
                raise RuleError("missing ) in the condition")
            pos += 1
            return n
        if t.lower() == "not":
            return ("not", atom())
        if t.lower() in ("1", "any", "all") and pos + 1 < len(toks) and toks[pos].lower() == "of":
            what = toks[pos + 1]
            pos += 2
            names = [k for k in sels if (what == "them" and not k.startswith("_")) or (what != "them" and fnmatch.fnmatchcase(k, what))]
            return group(names, t.lower())
        if t in sels:
            return _selection(sels[t])
        raise RuleError(f"unknown name {t!r} in the condition")

    def chain(word: str, sub):
        nonlocal pos
        nodes = [sub()]
        while pos < len(toks) and toks[pos].lower() == word:
            pos += 1
            nodes.append(sub())
        return nodes[0] if len(nodes) == 1 else (word, nodes)

    def expr():
        return chain("or", lambda: chain("and", atom))
    tree = expr()
    if pos != len(toks):
        raise RuleError(f"unexpected {toks[pos]!r} in the condition")
    return tree


# --- run on events ----------------------------------------------------------

def _regex(p: list) -> str:
    return "".join(".*" if x is MANY else "." if x is ONE else re.escape(x) for x in p)


def _leaves(x) -> list[str]:
    if isinstance(x, dict):
        return [s for v in x.values() for s in _leaves(v)]
    if isinstance(x, list):
        return [s for v in x for s in _leaves(v)]
    return [str(x)]


def _squeeze(name: str) -> str:
    return re.sub(r"[\s_]", "", name).lower()


class Fields:
    """One event with cached lookups. A field is found by its exact name,
    then without regard to case, spaces and underscores (Windows writes
    "New Value", rules say NewValue), then as a dotted path."""

    def __init__(self, event: dict):
        self.event, self._text, self._low = event, {}, {}
        self._names = None

    def text(self, field: "str | None") -> list[str]:
        if field not in self._text:
            self._text[field] = self._find(field)
        return self._text[field]

    def low(self, field: "str | None") -> list[str]:
        if field not in self._low:
            self._low[field] = [v.lower() for v in self.text(field)]
        return self._low[field]

    def _find(self, field: "str | None") -> list[str]:
        ev = self.event
        if field is None:
            return _leaves(ev)
        v = ev.get(field)
        if v is None:
            if self._names is None:
                self._names = {_squeeze(str(k)): k for k in ev}
            key = self._names.get(_squeeze(field))
            v = ev[key] if key is not None else None
        if v is None and "." in field:
            v = ev
            for part in field.split("."):
                v = v.get(part) if isinstance(v, dict) else None
        vals = v if isinstance(v, list) else [] if v is None else [v]
        return [str(x).lower() if isinstance(x, bool) else str(x) for x in vals]


def _string_test(p: list, cased: bool):
    shape, lit = _shape(p)
    if shape == "glob":
        rx = re.compile(_regex(p), re.S | (0 if cased else re.I))
        return lambda v: rx.fullmatch(v) is not None
    lit = lit if cased else lit.lower()
    if p and all(x is MANY for x in p):
        return lambda v: True
    return _literal_test(shape, (lit,))


def _literal_test(shape: str, lits: tuple):
    """One test for many literals of the same shape."""
    if shape == "exact":
        want = frozenset(lits)
        return lambda v: v in want
    if shape == "startswith":
        return lambda v: v.startswith(lits)
    if shape == "endswith":
        return lambda v: v.endswith(lits)
    if len(lits) == 1:
        one = lits[0]
        return lambda v: one in v
    rx = re.compile("|".join(map(re.escape, lits)))
    return lambda v: rx.search(v) is not None


def _on_values(field, test, low: bool):
    def run_leaf(e) -> bool:
        cache = e._low if low else e._text
        vals = cache.get(field)
        if vals is None:
            vals = e.low(field) if low else e.text(field)
        for v in vals:
            if test(v):
                return True
        return False
    return run_leaf


def _merge(nodes: list) -> list:
    """Alternatives on one field with the same shape become one test."""
    rest, groups = [], {}
    for n in nodes:
        if n[0] == "str" and not n[3]:
            shape, lit = _shape(n[2])
            if shape != "glob" and (lit or not n[2]):
                groups.setdefault((n[1], shape), []).append(lit.lower())
                continue
        rest.append(matcher(n))
    return [_on_values(f, _literal_test(shape, tuple(lits)), True) for (f, shape), lits in groups.items()] + rest


def matcher(n):
    """Tree -> function(Fields) -> bool."""
    kind = n[0]
    if kind == "and":
        subs = [matcher(x) for x in n[1]]

        def every(e) -> bool:
            for f in subs:
                if not f(e):
                    return False
            return True
        return every
    if kind == "or":
        subs = _merge(n[1])
        if len(subs) == 1:
            return subs[0]

        def some(e) -> bool:
            for f in subs:
                if f(e):
                    return True
            return False
        return some
    if kind == "not":
        sub = matcher(n[1])
        return lambda e: not sub(e)
    field = n[1]
    if kind == "null":
        return lambda e: not e.text(field)
    if kind == "str":
        low = not n[3] and _shape(n[2])[0] != "glob"
        return _on_values(field, _string_test(n[2], n[3]), low)
    if kind == "ref":
        other, test = n[2], {"exact": str.__eq__, "contains": str.__contains__, "startswith": str.startswith, "endswith": str.endswith}[n[3]]
        return lambda e: any(test(a, b) for a in e.low(field) for b in e.low(other))
    if kind == "re":
        rx = re.compile(n[2], sum({"i": re.I, "m": re.M, "s": re.S}[f] for f in n[3]))
        return lambda e: any(rx.search(v) for v in e.text(field))
    if kind == "cidr":
        net = ipaddress.ip_network(n[2])

        def inside(v: str) -> bool:
            try:
                a = ipaddress.ip_address(v)
            except ValueError:
                return False
            a = getattr(a, "ipv4_mapped", None) or a
            return a.version == net.version and a in net
        return lambda e: any(inside(v) for v in e.text(field))
    op, want = n[2], float(n[3])

    def number(v: str) -> bool:
        try:
            x = float(v)
        except ValueError:
            return False
        return {">": x > want, ">=": x >= want, "<": x < want, "<=": x <= want}[op]
    return lambda e: any(number(v) for v in e.text(field))


def evaluate(rule: dict, event: dict) -> bool:
    return matcher(compile_rule(rule))(Fields(event))


# --- tree -> query ----------------------------------------------------------

def _shape(p: list) -> tuple[str, str]:
    """(exact | contains | startswith | endswith | glob, literal)."""
    lits = [x for x in p if isinstance(x, str)]
    if not p:
        return "exact", ""
    if ONE not in p and len(lits) == 1:
        left, right = p[0] is MANY, p[-1] is MANY
        return {(True, True): "contains", (False, True): "startswith", (True, False): "endswith", (False, False): "exact"}[(left, right)], lits[0]
    return "glob", ""


class Kql:
    AND, OR, NOT = " and ", " or ", "not ({})"

    @staticmethod
    def q(s: str) -> str:
        return '@"' + s.replace('"', '""') + '"'

    @staticmethod
    def f(name: str) -> str:
        return name if re.fullmatch(r"[A-Za-z_]\w*", name) else f"['{name}']"

    def leaf(self, n) -> str:
        kind, f = n[0], "*" if n[1] is None else self.f(n[1])
        if kind == "null":
            return f"isempty({f})"
        if kind == "ref":
            return f"{f} {'=~' if n[3] == 'exact' else n[3]} {self.f(n[2])}"
        if kind == "num":
            return f"todouble({f}) {n[2]} {n[3]}"
        if kind == "cidr":
            return f'ipv{"6" if ":" in n[2] else "4"}_is_in_range(tostring({f}), "{n[2]}")'
        if kind == "re":
            return f"{f} matches regex {self.q(('(?' + n[3] + ')' if n[3] else '') + n[2])}"
        shape, lit = _shape(n[2])
        cs = n[3]
        if shape == "glob":
            return f"{f} matches regex {self.q(('' if cs else '(?i)') + '^' + _regex(n[2]) + '$')}"
        op = {"exact": "==" if cs else "=~", "contains": "contains", "startswith": "startswith", "endswith": "endswith"}[shape]
        return f"{f} {op}{'_cs' if cs and shape != 'exact' else ''} {self.q(lit)}"


class Spl:
    AND, OR, NOT = " ", " OR ", "NOT ({})"

    def leaf(self, n) -> str:
        kind, f = n[0], n[1]
        if f is not None and not re.fullmatch(r"[\w.{}]+", f):
            f = '"' + f + '"'
        if kind == "ref":
            raise RuleError("SPL: a search cannot compare two fields")
        if kind == "null":
            return f"NOT {f}=*"
        if kind == "num":
            return f"{f}{n[2]}{n[3]}"
        if kind == "cidr":
            return f'{f}="{n[2]}"'
        if kind == "re":
            raise RuleError("SPL: a regular expression cannot be part of a search expression; use the regex command by hand")
        if ONE in n[2] or any("*" in x for x in n[2] if isinstance(x, str)):
            raise RuleError("SPL: a search cannot express ? or a literal *")
        s = '"' + "".join("*" if x is MANY else x.replace("\\", "\\\\").replace('"', '\\"') for x in n[2]) + '"'
        if f is None:
            return s
        return f"{f}=CASE({s})" if n[3] else f"{f}={s}"


class Eql:
    AND, OR, NOT = " and ", " or ", "not ({})"

    def leaf(self, n) -> str:
        kind = n[0]
        if n[1] is None:
            raise RuleError("EQL: keywords without a field are not supported")
        f = n[1] if re.fullmatch(r"[A-Za-z_@][\w.]*", n[1]) else f"`{n[1]}`"
        if kind == "null":
            return f"{f} == null"
        if kind == "ref":
            raise RuleError("EQL: comparing two fields without regard to case is not supported")
        if kind == "num":
            return f"{f} {n[2]} {n[3]}"
        if kind == "cidr":
            return f'cidrMatch({f}, "{n[2]}")'

        def q(s: str) -> str:
            return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\t", "\\t")
        if kind == "re":
            if set(n[3]) - {"i"}:
                raise RuleError("EQL: only the i flag is supported for regular expressions")
            return f'{f} regex{"~" if "i" in n[3] else ""} "{q(n[2])}"'
        if any(c in x for x in n[2] if isinstance(x, str) for c in "*?"):
            raise RuleError("EQL: a literal * or ? cannot be expressed")
        s = "".join("*" if x is MANY else "?" if x is ONE else q(x) for x in n[2])
        wild = any(not isinstance(x, str) for x in n[2])
        return f'{f} {("like" if wild else "==") if n[3] else ":"} "{s}"'


class Lucene:
    AND, OR, NOT = " AND ", " OR ", "NOT ({})"

    @staticmethod
    def esc(s: str) -> str:
        if "<" in s or ">" in s:
            raise RuleError("Lucene: < and > cannot be escaped")
        return re.sub(r'([+\-=&|!(){}\[\]^"~*?:\\/ ])', r"\\\1", s)

    def leaf(self, n) -> str:
        kind = n[0]
        f = "" if n[1] is None else self.esc(n[1]) + ":"
        if kind == "null":
            return f"NOT _exists_:{self.esc(n[1])}"
        if kind == "ref":
            raise RuleError("Lucene: two fields cannot be compared")
        if kind == "num":
            return f"{f}{n[2]}{n[3]}"
        if kind == "cidr":
            return f + '"' + n[2] + '"'
        if kind == "re":
            raise RuleError("Lucene: its regular expressions follow other rules; convert this one by hand")
        if n[3]:
            raise RuleError("Lucene: case sensitivity depends on the field mapping, not on the query")
        if not n[2]:
            return f + '""'
        return f + "".join("*" if x is MANY else "?" if x is ONE else self.esc(x) for x in n[2])


TARGETS = {"kql": Kql, "spl": Spl, "eql": Eql, "lucene": Lucene}


def _render(n, t, top: bool = False) -> str:
    if n[0] in ("and", "or"):
        s = (t.AND if n[0] == "and" else t.OR).join(_render(x, t) for x in n[1])
        return s if top else f"({s})"
    if n[0] == "not":
        return t.NOT.format(_render(n[1], t, True))
    return t.leaf(n)


def convert(rule: dict, target: str, table: str = "") -> str:
    q = _render(compile_rule(rule), TARGETS[target](), True)
    if target == "kql":
        return f"{table}\n| where {q}" if table else f"| where {q}"
    if target == "eql":
        return f"{table or 'any'} where {q}"
    return q


def main(argv: "list[str] | None" = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description="Convert Sigma rules, or run them on sample events.")
    ap.add_argument("--rule", required=True, help="Sigma rule file (several documents allowed)")
    ap.add_argument("--to", choices=sorted(TARGETS), help="target query language")
    ap.add_argument("--table", default="", help="KQL table or EQL event category put in front of the query")
    ap.add_argument("--events", help="sample events: JSON, JSON lines or CSV")
    ap.add_argument("--expect", type=int, help="exit 1 unless exactly this many events match")
    ap.add_argument("--out", type=Path, help="write a JSON report")
    args = ap.parse_args(argv)
    report, code = [], 0
    try:
        if not args.to and not args.events:
            raise InputError("need --to or --events")
        docs = [check_doc(d) for d in load_all(read_text(args.rule))]
        events = load_records(args.events)[0] if args.events else []
        for r in docs:
            row: dict = {"title": r.get("title"), "id": r.get("id")}
            if args.to:
                row["query"] = convert(r, args.to, args.table)
                print(f"# {r.get('title')}\n{row['query']}\n")
            if args.events:
                hit = matcher(compile_rule(r))
                row["matched"] = [i for i, e in enumerate(events) if hit(Fields(e))]
                row["events"] = len(events)
                good = args.expect is None or len(row["matched"]) == args.expect
                code = code if good else 1
                print(f"{r.get('title')}: {len(row['matched'])} of {len(events)} events match"
                      + ("" if good else f", expected {args.expect}"))
            report.append(row)
    except (InputError, RuleError, YamlError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.out:
        args.out.write_text(json.dumps({"schema": "secai.rule-convert/1", "rules": report}, ensure_ascii=False, indent=2) + "\n",
                            encoding="utf-8")
    return code


if __name__ == "__main__":
    sys.exit(main())
