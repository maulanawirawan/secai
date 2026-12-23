r"""[SAFETY: read-only] aide_change_triage — OFFLINE triage of `aide
--check` reports (Linux file integrity monitoring): classifies added/
removed/changed entries by path criticality and the kind of attribute changed.

Scope split (NOT duplicated):
  - credential/appArmor etc. baselines on Windows  -> mft_scan (B08)
  - CT certificate baselines                     -> ct_baseline_diff (B10)
  - here: AIDE check text reports.

Input -> mechanism -> output:
  - Input : one `aide --check` text output file (the classic format
            "Added/Removed/Changed entries:" OR the new style "added:/"
            "removed:/changed:"), read-only.
  - Mechanism: split sections on headers + separator lines, parse
            each entry [type] path [attrs...], classify:
            critical paths (/bin,/sbin,/lib*,/boot) > /etc > /tmp & co >
            the rest; changed hash attrs (md5/sha256/sha1/sha512/etc.) =
            a CONTENT change (higher), metadata only = lower;
            compare the parsed count vs the Summary numbers (mismatch =
            fail-closed).
  - Output: JSON {schema, stats, findings, notes}; finding =
            {check, severity, kind, path, attrs, message}.

Checks:
  added-binary-path      (high): a NEW entry in bin/sbin/lib*/boot.
  removed-binary-path    (high): a bin/sbin/lib*/boot entry DELETED.
  changed-binary-path    (high): a change in bin/sbin/lib*/boot.
  changed-content-hash   (high): a hash attribute changed = content changed
                         (not just metadata).
  added-etc-path         (medium): a new file in /etc (config drift).
  added-tmp-path         (medium): a new file in /tmp,/var/tmp,/dev/shm
                         (common staging).
  changed-etc-path       (medium): an /etc change without a hash attr.
  changed-metadata       (low)  : metadata only (mtime/perm/uid/inode).
  added-path             (low)  : a new entry outside the classes above.
  removed-etc-path       (medium): an /etc entry deleted.
  summary-mismatch       (medium): the Summary numbers != the parsed count
                         (the parser missed something — fail-closed).
  entry-unparsed         (high) : entry lines that cannot be extracted
                         (fail-closed; NEVER treated as clean).

Fail-closed:
  - missing file / not text -> exit 2.
  - not AIDE output (no section headers and no Summary) -> exit 2.
  - "Looks okay" -> clean, exit 0 (an explicit AIDE report).
  - entries without a path -> entry-unparsed, other findings are still evaluated.

Anti-FP: --allow-path PREFIX (repeatable) filters legitimately changed
entries (a package update window; an operator who knows the context);
the filtered count is recorded in stats.allowed_filtered — not hidden.

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.

Usage:
  python tools/aide_change_triage.py --report aide-check.txt --out triage.json
  python tools/aide_change_triage.py --report aide-check.txt \
      --allow-path /var/log --fail-on medium
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.aide-change-triage/1"
MAX_FILE_BYTES = 16 * 1024 * 1024

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

BIN_PREFIXES = (
    "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/",
    "/usr/local/sbin/", "/boot/", "/lib/", "/lib64/", "/usr/lib/",
    "/usr/lib64/", "/usr/local/lib/", "/usr/local/lib64/",
    "/root/.ssh/",
)
# individual files (not directories) that are classically critical
BIN_FILES = ("/bin", "/sbin", "/boot", "/etc/passwd", "/etc/shadow",
             "/etc/sudoers", "/etc/group", "/etc/gshadow")
ETC_PREFIX = "/etc/"
TMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
HASH_ATTRS = {
    "md5", "sha1", "sha256", "sha512", "rmd160", "tiger", "haval",
    "crc32", "crc32b", "gost", "whirlpool", "sha3_256", "sha3_512",
    "mdouble", "shash", "norm", "sha512_256",
}
SECTION_HEADERS = {
    "added": ("added entries:", "added:"),
    "removed": ("removed entries:", "removed:"),
    "changed": ("changed entries:", "changed:"),
}


def _classify_kind(section: str, path: str, attrs: "set[str]") -> "tuple[str, int]":
    """(check, severity-map-key) for one entry."""
    p = path.rstrip("/") or "/"
    in_bin = p.startswith(BIN_PREFIXES) or p in BIN_FILES
    in_etc = p.startswith(ETC_PREFIX) or p in ("/etc",)
    in_tmp = p.startswith(TMP_PREFIXES)
    hash_changed = bool(attrs & HASH_ATTRS)

    if section == "added":
        if in_bin:
            return "added-binary-path", 3
        if in_etc:
            return "added-etc-path", 2
        if in_tmp:
            return "added-tmp-path", 2
        return "added-path", 1
    if section == "removed":
        if in_bin:
            return "removed-binary-path", 3
        if in_etc:
            return "removed-etc-path", 2
        return "removed-path", 1
    # changed: content changed (hash attr) = the strongest signal, above location
    if hash_changed:
        return "changed-content-hash", 3
    if in_bin:
        return "changed-binary-path", 3
    if in_etc:
        return "changed-etc-path", 2
    return "changed-metadata", 1


def _parse_entry_line(line: str) -> "tuple[str, set[str]] | None":
    """Return (path, attrs) or None when it cannot be extracted."""
    tokens = line.split()
    if not tokens:
        return None
    idx = 0
    if len(tokens) >= 2 and len(tokens[0]) <= 2 and tokens[0].isalpha():
        idx = 1  # the first token = the AIDE type code (f/d/l/b/c/p/r/-)
    path = tokens[idx].rstrip(":")
    if not path.startswith("/"):
        # a format without a type & without an absolute path: still try the first
        # token when it looks like a path
        if "/" in tokens[0]:
            path = tokens[0].rstrip(":")
            idx = 0
        else:
            return None
    attrs: "set[str]" = set()
    for tok in tokens[idx + 1:]:
        for part in tok.strip(",").split(","):
            part = part.strip().lower()
            if part and part != path:
                attrs.add(part)
    return path, attrs


def triage_report(text: str) -> "tuple[list[dict], dict]":
    findings: "list[dict]" = []
    stats = {
        "added": 0, "removed": 0, "changed": 0,
        "summary_counts": {}, "mismatch": [],
        "unparsed": 0, "looks_okay": False,
    }
    lines = text.splitlines()

    looks_okay = any("looks okay" in ln.lower() for ln in lines)
    stats["looks_okay"] = looks_okay

    # Summary numbers: header + NUMBER (classic "Added entries:\t2",
    # new "added: 2"); headers without a number = section markers (below).
    summary: "dict[str, int]" = {}
    for ln in lines:
        low = ln.strip().lower()
        m = re.match(r"(added|removed|changed)(?: entries)?:\s*(\d+)\s*$",
                     low)
        if m:
            summary[m.group(1)] = int(m.group(2))

    has_summary_header = any("total number of entries" in ln.lower()
                             for ln in lines)
    stats["summary_counts"] = summary

    # sections: headers change the active section; entry lines are evaluated per section
    section: "str | None" = None
    seen_sections: "set[str]" = set()

    for raw in lines:
        line = raw.strip()
        low = line.lower()
        if not line or line.startswith("#"):
            continue
        if set(line) <= {"-"}:
            continue  # separator line
        if re.match(r"(added|removed|changed)(?: entries)?:\s*(\d+)\s*$",
                    low):
            continue  # a Summary number line — not a section marker
        matched = None
        for key, variants in SECTION_HEADERS.items():
            for v in variants:
                if low.startswith(v) and (len(line) == len(v)
                                          or low[len(v)] in ": \t"):
                    matched = key
        if matched:
            section = matched
            seen_sections.add(matched)
            continue
        if low.startswith(("aide ", "start timestamp", "summary:",
                           "total number of entries",
                           "found differences", "the properties of the")):
            continue
        if section is None:
            continue  # lines outside sections: ignore (header/banner)
        parsed = _parse_entry_line(line)
        if parsed is None:
            stats["unparsed"] += 1
            findings.append({
                "check": "entry-unparsed", "severity": "high",
                "kind": section, "path": line[:120], "attrs": [],
                "message": "the entry line's path cannot be extracted "
                           "(fail-closed) — check the report format.",
            })
            continue
        path, attrs = parsed
        stats[section] += 1
        check, sevkey = _classify_kind(section, path, attrs)
        sev = {1: "low", 2: "medium", 3: "high"}[sevkey]
        msg = {
            "added-binary-path": "a NEW file in a binary/boot/"
                                 "lib directory — a new implant/lolbin candidate.",
            "removed-binary-path": "a binary/boot/lib file DELETED — could be "
                                   "integrity tampering or a package "
                                   "update (verify the context).",
            "removed-etc-path": "/etc configuration DELETED — could be "
                                "legitimate hardening or removal of a security "
                                "control (verify the context).",
            "changed-binary-path": "a binary/boot/lib entry changed — "
                                   "verify the hash vs the package manager.",
            "changed-content-hash": "the HASH attribute changed = the file content "
                                    "changed (not just metadata).",
            "added-etc-path": "a new file in /etc — configuration drift; "
                              "verify the source of the change.",
            "added-tmp-path": "a new file in tmp/dev-shm — common payload staging "
                              "(low-value but worth recording).",
            "changed-etc-path": "/etc configuration changed without a recorded "
                                "hash change.",
            "changed-metadata": "only metadata changed (mtime/perm/uid/"
                                "inode) — usually ordinary hygiene.",
            "added-path": "a new entry outside the critical classes.",
            "removed-path": "an entry deleted outside the critical classes.",
        }[check]
        findings.append({
            "check": check, "severity": sev, "kind": section,
            "path": path, "attrs": sorted(attrs), "message": msg,
        })

    # compare the Summary vs the parsed count (fail-closed)
    for key in ("added", "removed", "changed"):
        if key in summary and summary[key] != stats[key]:
            stats["mismatch"].append(
                {"kind": key, "summary": summary[key],
                 "parsed": stats[key]})
            findings.append({
                "check": "summary-mismatch", "severity": "medium",
                "kind": key, "path": "(summary)", "attrs": [],
                "message": f"the Summary mentions {summary[key]} {key} "
                           f"entries, the parser found {stats[key]} — "
                           "the report format may be a different version; NOT "
                           "treated as clean (fail-closed).",
            })

    if not seen_sections and not summary and not has_summary_header \
            and not looks_okay:
        # no recognisable markers at all
        stats["unrecognized"] = True
    return findings, stats


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline triage of 'aide --check' reports, zero network.")
    ap.add_argument("--report", required=True,
                    help="'aide --check' text output file")
    ap.add_argument("--allow-path", action="append", default=[],
                    metavar="PREFIX",
                    help="ignore entries with this path prefix (can be "
                         "repeated); recorded in stats")
    ap.add_argument("--fail-on", default="high",
                    choices=["low", "medium", "high", "critical"],
                    help="minimum severity that triggers exit 1 (default high)")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    path = Path(args.report)
    try:
        if not path.is_file():
            raise ValueError(f"file not found: {path}")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ValueError("file too large")
        text = path.read_text(encoding="utf-8", errors="replace")
    except ValueError as exc:
        print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
              file=sys.stderr)
        return 2

    findings, stats = triage_report(text)
    if stats.get("unrecognized"):
        print(json.dumps({
            "schema": SCHEMA,
            "error": "the file contains no AIDE section headers, Summary, "
                     "'added/removed/changed:' numbers, or 'Looks okay' "
                     "— probably not `aide --check` output "
                     "(fail-closed)",
        }), file=sys.stderr)
        return 2

    allow = tuple(p.strip().rstrip("/") for p in args.allow_path
                  if p.strip())
    if allow:
        kept = []
        for f in findings:
            fp = str(f["path"]).rstrip("/")
            if any(fp == a or fp.startswith(a + "/") or
                   (a in ("/tmp", "/var/tmp", "/dev/shm")
                    and fp.startswith(a + "/")) for a in allow):
                stats["allowed_filtered"] = \
                    stats.get("allowed_filtered", 0) + 1
                continue
            kept.append(f)
        findings = kept

    threshold = SEV_ORDER[args.fail_on]
    hit = [f for f in findings
           if SEV_ORDER.get(f["severity"], 0) >= threshold]
    notes = [
        "STATIC triage of AIDE reports — AIDE itself runs on the lab host "
        "(aide --init first for a baseline; a stale baseline = every finding "
        "becomes noise, cf. METHODS section 70); this tool classifies "
        "its report.",
        "severity follows the path class: binary/boot/lib critical, /etc "
        "config, tmp staging; changed hash attrs > metadata only.",
        "entries without a path and Summary mismatches are NEVER treated as "
        "clean (fail-closed).",
    ]
    if stats.get("looks_okay"):
        notes.append("the report says 'Looks okay' — AIDE explicitly "
                     "states there are no differences.")
    if stats.get("allowed_filtered"):
        notes.append(f"{stats['allowed_filtered']} entries filtered via "
                     "--allow-path — the filter is recorded, not hidden.")

    report = {
        "schema": SCHEMA,
        "stats": stats,
        "findings": sorted(
            findings,
            key=lambda f: (-SEV_ORDER.get(f["severity"], 0),
                           f["path"], f["check"])),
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
