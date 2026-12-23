r"""[SAFETY: read-only] ids_rule_lint — quality linter for Snort 3 /
Suricata IDS rules (.rules files, text parsing, no engine execution, zero
network).

Input -> mechanism -> output:
  - Input : .rules/.conf/.txt files or directories (read-only, ZERO
            network — does NOT run snort/suricata, parsing only).
  - Mechanism: join '\\' continuation lines, drop '#' comments and
            non-rule configuration, parse the header (action proto src sport
            dir dst dport) + options (key[: value];) -> a per-rule model ->
            deterministic checks.
  - Output: a list of leads {rule, line, check, severity, message} + meta.

Checks (all verdicts = LEAD):
  rule-unparsed      (high) : unclosed parentheses/quotes in a rule —
                              the rule is NOT counted as clean.
  file-unparsed      (high) : parentheses still open at EOF / unfinished
                              continuation — the file is not treated as clean.
  sid-missing        (high) : no sid -> the engine rejects the rule.
  sid-duplicate      (high) : the same sid appears twice (in the same file).
  action-unknown     (high) : action outside alert/log/pass/drop/reject/
                              block/sblock/sdrop.
  msg-missing        (high) : no msg — an alert without operator context.
  msg-empty          (medium): msg: "" / whitespace.
  rev-missing        (medium): no rev — tuning is not traceable.
  no-match           (info) : no content keywords (content/pcre/
                              byte_*/http.*/tls.*/dns.*/ja3*/ssh.*) — legitimate
                              for vendor decode/metadata rules, noise-prone
                              for local rules.
  buffer-proto-mismatch (medium): http.*/tls.*/ssh.* sticky buffers on
                              proto != tcp/http, dns.* not udp/tcp/dns,
                              etc. (Snort 3 service protocols are recognised).
  priority-odd       (medium): priority not 1-4.
  threshold-broken   (high) : threshold/detection_filter without count; or
                              type both/threshold without seconds.
  any-any-open       (info) : header any any -> any any (the widest scope).
  content-without-nocase (info): mixed-case content without
                              nocase (hex/letterless payloads ignored).
  sid-reserved       (info) : sid 1-99 = the reserved range, do not use it.

Fail-closed: one broken rule = a high lead and the file is NOT counted as clean;
exit 0 only when every file is fully clean. Exit: 0 clean; 1
lead >= --fail-on (default info, following yara_rule_lint); 2 input error.

Usage:
  python tools/ids_rule_lint.py --source local.rules
  python tools/ids_rule_lint.py --source rules/ --json result.json --fail-on medium
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA = "secai.ids-rule-lint/1"
RULE_EXTS = {".rules"}

SEV_ORDER = {"info": 0, "medium": 1, "high": 2}
SEV_HIGH = "high"
SEV_MED = "medium"
SEV_INFO = "info"

KNOWN_ACTIONS = {"alert", "log", "pass", "drop", "reject", "block",
                 "sblock", "sdrop"}

# Snort 3 service protocols — a valid header has the form `action proto ( ... )`
SERVICE_PROTOS = {"http", "tls", "ssl", "dns", "ssh", "smtp", "smb", "imap",
                  "pop3", "ftp", "ftp-data", "sip", "rfb", "modbus", "dnp3",
                  "enip", "s7comm", "gtp", "dhcp", "ike", "ntp", "msn", "nbss"}

# content/detection keywords — a rule without any = header-only
CONTENT_KEYWORDS = {"content", "pcre", "byte_test", "byte_jump", "byte_extract",
                    "isdataat", "bsize", "datasize", "dsize", "base64_decode",
                    "ja3.hash", "ja3s.hash", "ja4.hash"}
CONTENT_PREFIXES = ("http.", "http_", "tls.", "dns.", "ssh.", "ja3.", "ja3s.",
                    "ja4.", "smtp.", "sip.", "mqtt.", "krb5.", "rfb.", "dns_")

# sticky buffer -> valid protos (classic protos + Snort 3 service protocols)
BUFFER_PROTO: dict[str, set[str]] = {
    "http.": {"tcp", "http"}, "http_": {"tcp", "http"},
    "tls.": {"tcp", "tls", "ssl"}, "ssh.": {"tcp", "ssh"},
    "dns.": {"udp", "tcp", "dns"}, "smtp.": {"tcp", "smtp"},
    "mqtt.": {"tcp", "mqtt"}, "krb5.": {"tcp", "udp"},
    "rfb.": {"tcp", "rfb"}, "sip.": {"udp", "tcp", "sip"},
    "icmp.": {"icmp"},
}

THR_TYPES_NEEDING_SECONDS = {"both", "threshold", "limit"}


class RuleUnparsed(ValueError):
    """One rule cannot be parsed — becomes a high lead, the file is not clean."""


def iter_rule_text(text: str) -> list[tuple[int, str]]:
    """Join '\\' continuations, drop comments & empty lines ->
    [(line_no, rule_text)]."""
    out: list[tuple[int, str]] = []
    buf = ""
    buf_line = 0
    for i, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip()
        if not buf:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            buf = line
            buf_line = i
        else:
            buf += "\n" + line
        if buf.rstrip().endswith("\\"):
            buf = buf.rstrip()[:-1].rstrip() + " "
            continue
        out.append((buf_line, buf))
        buf = ""
    if buf:
        # the continuation never finished -> becomes an unclosed rule
        out.append((buf_line, buf))
    return out


def split_options(body: str) -> list[tuple[str, str]]:
    """The '(...)' content -> a list of (key, value), aware of ';' escapes."""
    opts: list[tuple[str, str]] = []
    cur = []
    escaped = False
    in_quote = False
    for ch in body:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if ch == "\\":
            cur.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_quote = not in_quote
            cur.append(ch)
            continue
        if ch == ";" and not in_quote:
            part = "".join(cur).strip()
            if part:
                if ":" in part:
                    k, v = part.split(":", 1)
                    opts.append((k.strip(), v.strip()))
                else:
                    opts.append((part.strip(), ""))
            cur = []
            continue
        cur.append(ch)
    if in_quote:
        raise RuleUnparsed("unclosed quote")
    tail = "".join(cur).strip()
    if tail:
        raise RuleUnparsed(f"option not terminated with ';': {tail[:40]!r}")
    return opts


def parse_rule(text: str) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    """One rule -> (header dict, options). Raises RuleUnparsed.

    Valid header: 7 classic columns (action proto src sport dir dst dport) OR
    2 Snort 3 service protocol columns (action http/tls/dns/...).
    """
    text = text.strip()
    if not text.endswith(")"):
        raise RuleUnparsed("rule not terminated with ')'")
    open_idx = text.find("(")
    if open_idx < 0:
        raise RuleUnparsed("no '(' option block")
    header_part = text[:open_idx].strip()
    body = text[open_idx + 1:-1]
    header = header_part.split()
    keys = ("action", "proto", "src", "sport", "dir", "dst", "dport")
    if len(header) == 7:
        hdr = dict(zip(keys, header))
        if hdr["dir"] not in ("->", "<>", "<->"):
            raise RuleUnparsed(f"invalid direction: {hdr['dir']!r}")
    elif len(header) == 2 and header[1].lower() in SERVICE_PROTOS:
        hdr = {k: "" for k in keys}
        hdr["action"] = header[0]
        hdr["proto"] = header[1]
    else:
        raise RuleUnparsed(
            f"the header must have 7 columns (action proto src sport dir dst dport) "
            f"or 2 Snort 3 service protocol columns, got {len(header)}: "
            f"{header_part[:60]!r}")
    opts = split_options(body)
    return hdr, opts


def lint_rule(hdr: dict[str, Any], opts: list[tuple[str, str]],
              rule_no: int, sids_seen: dict[int, int]) -> list[dict[str, Any]]:
    """Deterministic checks of one rule (called after a successful parse)."""
    out: list[dict[str, Any]] = []

    def lead(check: str, sev: str, msg: str) -> None:
        out.append({"rule": rule_no, "check": check, "severity": sev,
                    "message": msg})

    action = hdr["action"].lower()
    if action not in KNOWN_ACTIONS:
        lead("action-unknown", SEV_HIGH, f"unknown action {hdr['action']!r}")

    kv = {}
    for k, v in opts:
        kv.setdefault(k.lower(), []).append(v)

    sid_vals = kv.get("sid")
    if not sid_vals or not sid_vals[0].strip():
        lead("sid-missing", SEV_HIGH, "no sid")
    else:
        try:
            sid = int(sid_vals[0].strip())
            if sid in sids_seen:
                lead("sid-duplicate", SEV_HIGH,
                     f"sid {sid} already used in rule #{sids_seen[sid]}")
            else:
                sids_seen[sid] = rule_no
            if sid < 100:
                lead("sid-reserved", SEV_INFO,
                     f"sid {sid} is in the reserved range 1-99 — change it")
        except ValueError:
            lead("sid-missing", SEV_HIGH, f"sid is not a number: {sid_vals[0]!r}")

    msgs = kv.get("msg")
    if not msgs:
        lead("msg-missing", SEV_HIGH, "no msg")
    elif not msgs[0].strip().strip('"'):
        lead("msg-empty", SEV_MED, "empty msg")

    if "rev" not in kv or not kv["rev"][0].strip():
        lead("rev-missing", SEV_MED, "no rev — rule revisions are not traceable")

    has_content = any(
        k.lower() in CONTENT_KEYWORDS or k.lower().startswith(CONTENT_PREFIXES)
        for k, _ in opts)
    if not has_content:
        lead("no-match", SEV_INFO,
             "no content/detection keywords — a header-only rule; legitimate for "
             "decode/metadata rules, noise-prone for local rules")

    proto = hdr["proto"].lower()
    for k, _ in opts:
        kl = k.lower()
        for buf, ok in BUFFER_PROTO.items():
            if kl.startswith(buf) and proto not in ok:
                lead("buffer-proto-mismatch", SEV_MED,
                     f"buffer {buf}* used on proto {proto!r} "
                     f"(valid: {sorted(ok)})")

    prio = kv.get("priority")
    if prio:
        try:
            p = int(prio[0].strip())
            if not 1 <= p <= 4:
                lead("priority-odd", SEV_MED,
                     f"priority {p} outside 1-4")
        except ValueError:
            lead("priority-odd", SEV_MED,
                 f"priority is not a number: {prio[0]!r}")

    for tk in ("threshold", "detection_filter"):
        vals = kv.get(tk)
        if not vals:
            continue
        v = vals[0].lower()
        if "count" not in v:
            lead("threshold-broken", SEV_HIGH,
                 f"{tk} without count — will not compile")
        mtype = re.search(r"type\s+([a-z_]+)", v)
        if mtype and mtype.group(1) in THR_TYPES_NEEDING_SECONDS and "seconds" not in v:
            lead("threshold-broken", SEV_MED,
                 f"{tk} type {mtype.group(1)} without seconds")

    header_open = {hdr["src"], hdr["sport"], hdr["dst"], hdr["dport"]}
    if header_open == {"any"} and all(header_open):
        lead("any-any-open", SEV_INFO,
             "header any any -> any any — the widest scope")

    # content vs nocase: nocase applies until the next content; hex payloads
    # (containing '|') / letterless ones are ignored — case is irrelevant
    pending = None
    for k, v in opts:
        kl = k.lower()
        if kl == "content":
            if pending is not None:
                lead("content-without-nocase", SEV_INFO,
                     f"content {pending!r} mixed case without nocase")
            raw = _quoted_payload(v)
            pending = raw if (raw and "|" not in raw
                              and any(c.isupper() for c in raw)
                              and any(c.islower() for c in raw)) else None
        elif kl == "nocase":
            pending = None
    if pending is not None:
        lead("content-without-nocase", SEV_INFO,
             f"content {pending!r} mixed case without nocase")
    return out


def _quoted_payload(value: str) -> str:
    """Take the payload inside the first quote of a content option value
    (Snort 3 may chain modifiers: content:"x", depth 16)."""
    v = value.strip()
    if not v.startswith('"'):
        return v
    escaped = False
    out = []
    for ch in v[1:]:
        if escaped:
            out.append(ch)
            escaped = False
            continue
        if ch == "\\":
            out.append(ch)
            escaped = True
            continue
        if ch == '"':
            break
        out.append(ch)
    return "".join(out)


def lint_source(text: str, label: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Lint one .rules file -> (findings, file meta)."""
    findings: list[dict[str, Any]] = []
    sids_seen: dict[int, int] = {}
    entries = iter_rule_text(text)
    rules = 0
    unparsed = 0
    for line_no, rule_text in entries:
        if "(" not in rule_text:
            findings.append({"rule": line_no, "check": "file-unparsed",
                             "severity": SEV_HIGH,
                             "message": f"line {line_no}: not a rule "
                                        f"(no option block): {rule_text[:50]!r}"})
            unparsed += 1
            continue
        rules += 1
        try:
            hdr, opts = parse_rule(rule_text)
        except RuleUnparsed as exc:
            findings.append({"rule": line_no, "check": "rule-unparsed",
                             "severity": SEV_HIGH,
                             "message": f"parse failed: {exc}"})
            unparsed += 1
            continue
        findings.extend(lint_rule(hdr, opts, line_no, sids_seen))
    meta = {"schema": SCHEMA, "source": label, "rules": rules,
            "unparsed_rules": unparsed}
    return findings, meta


def _iter_sources(src: Path) -> list[Path]:
    if src.is_dir():
        files = sorted(p for p in src.rglob("*")
                       if p.is_file() and p.suffix.lower() in RULE_EXTS)
        if not files:
            raise FileNotFoundError(f"no {sorted(RULE_EXTS)} files in {src}")
        return files
    if not src.is_file():
        raise FileNotFoundError(f"source not found: {src}")
    return [src]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="ids_rule_lint — Snort/Suricata rule quality linter "
                    "(read-only, zero network; #0351 #0352)")
    ap.add_argument("--source", required=True,
                    help=".rules file or directory")
    ap.add_argument("--json", dest="json_out", help="write the JSON result to a file")
    ap.add_argument("--fail-on", choices=sorted(SEV_ORDER), default="info",
                    help="threshold exit 1 (default info)")
    args = ap.parse_args(argv)

    src = Path(args.source)
    try:
        files = _iter_sources(src)
    except FileNotFoundError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2

    findings: list[dict[str, Any]] = []
    metas: list[dict[str, Any]] = []
    for f in files:
        fnds, meta = lint_source(f.read_text(encoding="utf-8", errors="replace"),
                                 f.name)
        findings.extend(fnds)
        metas.append(meta)

    result = {
        "schema": SCHEMA,
        "source": str(src),
        "files": metas,
        "findings": findings,
        "summary": {
            "files": len(files),
            "rules": sum(m["rules"] for m in metas),
            "unparsed_rules": sum(m["unparsed_rules"] for m in metas),
            "high": sum(1 for x in findings if x["severity"] == "high"),
            "medium": sum(1 for x in findings if x["severity"] == "medium"),
            "info": sum(1 for x in findings if x["severity"] == "info"),
        },
    }
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.json_out:
        Path(args.json_out).write_text(text, encoding="utf-8")
    else:
        print(text)
    thr = SEV_ORDER[args.fail_on]
    hit = any(SEV_ORDER[f["severity"]] >= thr for f in findings)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
