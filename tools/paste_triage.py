r"""[SAFETY: read-only] paste_triage — OFFLINE triage of STORED paste/dump
content (copies of leak reports, credential dumps, paste site content):
credential patterns + organisation keywords -> a priority score. Secret values
are NEVER shown in full in the output. NO network.

Scope split (NOT duplicated):
  - leak claims (sample/fingerprint/corroboration verification)
    -> leak_triage
  - secrets in git repos -> secret_history_scan / repo-secret-scan
  - secrets in binaries -> binary_strings_surface
  - IOC defang/refang from free text -> ioc_defang
  - here: stored paste/dump content -> response priority.

Input -> mechanism -> output:
  - Input : --paste FILE text (repeatable) + --keyword TERM
            (repeatable, case-insensitive: domains, project names,
            internal names). Read-only.
  - Mechanism: credential patterns (AWS AKIA keys + secrets ONLY with
            assignment context, GitHub ghp_/gho_/github_pat_ tokens,
            Slack xox[baprs]-, JWT eyJ.eyJ., header private key,
            email:password with punctuation separators, DB connections
            user:pass@, generic api_key/token with assignment context)
            -> findings per type with REDACTED SAMPLES (first 6 chars +
            length); organisation keywords are searched separately; severity
            per paste = critical when credentials+keywords, high when
            keywords only or credentials > 10, medium when
            credentials 1-10.
  - Output: JSON {schema, stats, findings, notes}; finding =
            {check, severity, paste, message} (+keyword/type/count).

Checks:
  credential-leak        (medium/high/critical): credential patterns
                         found — severity follows the combinations
                         above.
  org-keyword-hit        (info): organisation keywords appear (without
                         credentials) — worth recording for a baseline.
  binary-content-skipped (medium): the file contains NUL bytes — not
                         fully analysed, NOT treated as clean.

Fail-closed:
  - missing / unreadable file -> exit 2.
  - zero pastes read -> exit 2.
  - binary content -> binary-content-skipped (recorded, not silently dropped).
  - REDACTION is mandatory: samples at most the first 6 chars + length; full values
    never appear in findings or notes.

Anti-FP: 40-char AWS secrets ONLY with assignment context (not random 40-char
strings); email:password needs a ':' ';' '|' ',' separator (spaces alone do not count);
generic api_key needs assignment context.

Exit: 0 clean; 1 findings >= --fail-on (default medium); 2 input error.

Usage:
  python tools/paste_triage.py --paste dump1.txt --paste dump2.txt \
      --keyword corp.example.id --keyword projinternal --out triage.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.paste-triage/1"
MAX_FILE_BYTES = 16 * 1024 * 1024

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

PATTERNS: "list[tuple[str, re.Pattern[str]]]" = [
    ("aws-key-id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws-secret", re.compile(
        r"(?:aws)?_?secret_?(?:access)?_?key\s*[=:]\s*[\"']?"
        r"([0-9a-zA-Z/+=]{40})\b", re.IGNORECASE)),
    ("github-token", re.compile(r"\b(?:ghp|gho)_[0-9a-zA-Z]{36}\b|"
                                r"\bgithub_pat_[0-9a-zA-Z_]{22,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9a-zA-Z-]{10,}\b")),
    ("private-key", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("jwt-token", re.compile(
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("email-password", re.compile(
        r"[\w.+-]+@[\w-]+\.[\w.-]+\s*[:;|,]\s*(\S{6,})")),
    ("db-connection", re.compile(
        r"\b(?:mongodb|postgres(?:ql)?|mysql|redis|amqp)://"
        r"([^:/\s]+):([^@\s]+)@", re.IGNORECASE)),
    ("api-key-assignment", re.compile(
        r"\b(?:api[_-]?key|apikey|access[_-]?token|secret[_-]?token)"
        r"\s*[=:]\s*[\"']?([A-Za-z0-9_-]{20,})", re.IGNORECASE)),
]


def _redact(value: str) -> str:
    if len(value) <= 6:
        return "*" * len(value)
    return value[:6] + "..." + f"(len={len(value)})"


def analyze_paste(text: str, keywords: "list[str]") -> \
        "tuple[list[dict], dict]":
    findings: "list[dict]" = []
    stats: "dict[str, int]" = {name: 0 for name, _ in PATTERNS}
    stats["keyword_hits"] = 0
    total_creds = 0

    for name, rx in PATTERNS:
        matches = rx.findall(text)
        if not matches:
            continue
        stats[name] = len(matches)
        total_creds += len(matches)
        # take the value for redaction: group(1) when present, otherwise the match
        sample = matches[0]
        if isinstance(sample, tuple):
            sample = next((g for g in sample if g), "")
        findings.append({
            "check": "credential-leak", "severity": "medium",
            "type": name,
            "message": f"{len(matches)} credentials of type '{name}' — "
                       f"REDACTED example: {_redact(str(sample))}; "
                       "verify authenticity before mass rotation.",
        })

    hits: "list[str]" = []
    for kw in keywords:
        n = text.lower().count(kw.lower())
        if n:
            hits.append(f"{kw} (x{n})")
    if hits:
        stats["keyword_hits"] = len(hits)
        findings.append({
            "check": "org-keyword-hit", "severity": "info",
            "message": "organisation keywords found: " +
                       ", ".join(hits[:8]),
        })

    sev = None
    if total_creds and hits:
        sev = "critical"
    elif hits:
        sev = "high"
    elif total_creds > 10:
        sev = "high"
    elif total_creds:
        sev = "medium"
    if sev is not None:
        for f in findings:
            if f["check"] == "credential-leak":
                f["severity"] = sev
        findings.append({
            "check": "paste-verdict", "severity": sev,
            "message": f"paste priority: {sev.upper()} "
                       f"({total_creds} credentials, {len(hits)} organisation "
                       "keywords) — action order: verify "
                       "validity, rotate affected credentials, check usage "
                       "logs, takedown.",
        })
    return findings, stats


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline triage of stored paste/dump content, zero "
                    "network; secret values are always redacted.")
    ap.add_argument("--paste", action="append", required=True,
                    metavar="FILE", help="paste/dump content text file "
                                         "(repeatable)")
    ap.add_argument("--keyword", action="append", default=[],
                    metavar="TERM",
                    help="organisation keyword (repeatable)")
    ap.add_argument("--fail-on", default="medium",
                    choices=["info", "low", "medium", "high", "critical"])
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    findings: "list[dict]" = []
    stats: "dict[str, object]" = {"pastes": 0, "binary_skipped": 0,
                                  "total_credentials": 0,
                                  "paste_with_keywords": 0}
    for f in args.paste:
        p = Path(f)
        try:
            if not p.is_file():
                raise ValueError(f"file not found: {p}")
            if p.stat().st_size > MAX_FILE_BYTES:
                raise ValueError(f"file too large: {p}")
            raw = p.read_bytes()
        except ValueError as exc:
            print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
                  file=sys.stderr)
            return 2
        stats["pastes"] = int(stats["pastes"]) + 1
        if b"\x00" in raw[:4096]:
            stats["binary_skipped"] = int(stats["binary_skipped"]) + 1
            findings.append({
                "check": "binary-content-skipped", "severity": "medium",
                "paste": p.name,
                "message": "content contains NUL bytes (binary) — not "
                           "fully analysed; NOT treated as clean.",
            })
            continue
        text = raw.decode("utf-8", errors="replace")
        pf, ps = analyze_paste(text, args.keyword)
        for x in pf:
            x["paste"] = p.name
        findings.extend(pf)
        for k, v in ps.items():
            if k == "keyword_hits":
                if v:
                    stats["paste_with_keywords"] = \
                        int(stats["paste_with_keywords"]) + 1
            else:
                stats[k] = int(stats.get(k, 0)) + v
        stats["total_credentials"] = int(stats["total_credentials"]) + \
            sum(v for k, v in ps.items()
                if k not in ("keyword_hits",))

    if not stats["pastes"]:
        print(json.dumps({"schema": SCHEMA, "error": "zero pastes"}),
              file=sys.stderr)
        return 2

    threshold = SEV_ORDER[args.fail_on]
    hit = [x for x in findings
           if SEV_ORDER.get(x["severity"], 0) >= threshold]

    notes = [
        "LIVE monitoring (scraping Pastebin/GitHub) is not ported — the "
        "network side; store the paste content first, triage it here.",
        "leak claim verification (sample/fingerprint/corroboration) "
        "= leak_triage; this is the priority of ALREADY stored CONTENT.",
        "REDACTION is mandatory: samples at most the first 6 chars + length — full "
        "values never appear in the output; do not paste this output "
        "into public channels as-is.",
        "rotating affected credentials > deleting the paste — the values have already "
        "spread (cache/fork/mirror).",
    ]
    if stats.get("binary_skipped"):
        notes.append(f"{stats['binary_skipped']} binary files skipped in "
                     "text analysis — recorded explicitly.")

    report = {
        "schema": SCHEMA,
        "stats": stats,
        "findings": sorted(
            findings,
            key=lambda x: (-SEV_ORDER.get(x["severity"], 0),
                           x["check"], x.get("paste", ""))),
        "notes": notes,
    }
    text_out = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text_out + "\n", encoding="utf-8")
    else:
        print(text_out)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
