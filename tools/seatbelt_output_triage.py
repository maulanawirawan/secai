r"""[SAFETY: read-only] seatbelt_output_triage — wave-9 OFFLINE triage of
Seatbelt-style host enumeration output (console with
`====== <command> ======` sections): summarises host configuration that opens
privesc/persistence paths from permitted enumeration results. Section-aware
parser from scratch, pure stdlib, no network. A different scope from
win_audit_coverage (audit coverage) and linux_privesc_audit (Linux).

Signals per artefact (all deterministic from the data):
  - sb-autologon-creds   : autologon section contains a filled-in
                           DefaultPassword= — plaintext credentials (high).
  - sb-alwayselevated    : AlwaysInstallElevated = 1 in BOTH hives
                           for MSI privesc (in one hive only = lead)
                           (high/medium).
  - sb-uac-weak          : EnableLUA=0 (UAC off) or
                           LocalAccountTokenFilterPolicy=1 (UAC remote
                           bypass) (medium).
  - sb-lsa-unprotected   : LSA Protection/RunAsPPL not active
                           (medium — credentials can be extracted).
  - sb-admin-context     : section localgroup/localgroupmemberships
                           places the active user in BUILTIN\
                           Administrators (context, low).
Score = number of signals; >= 3 high, == 2 medium, == 1 low, 0 info. Enum
with a safe configuration (no markers) -> 0 signals (zero-FP).

Fail-closed: text without any enum-style `======` section markers
-> exit 2; missing file -> exit 2. Findings = LEAD (the host may be a lab/
hardened under a different policy).

Usage:
  python tools/seatbelt_output_triage.py --file sb.txt --out o.json
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.seatbelt-output-triage/1"

_RE_CTX = re.compile(r"^={3,}\s*\S.*={3,}\s*$", re.M)
_RE_SECTION = re.compile(r"^={3,}\s*([^\r\n=]+?)\s*={3,}\s*$", re.M)

_RE_AUTOLOGON_PW = re.compile(
    r"DefaultPassword\s*[:=]\s*(\S+)", re.I)
_RE_AIE = re.compile(
    r"AlwaysInstallElevated\s*[:=]?\s*(\d+)", re.I)
_RE_UAC = re.compile(
    r"EnableLUA\s*[:=]?\s*(0x)?(0|1)|LocalAccountTokenFilterPolicy"
    r"\s*[:=]?\s*(0x)?(1)\b", re.I)
_RE_LSA = re.compile(
    r"RunAsPPL\s*[:=]?\s*(0x)?0\b|LSA Protection\s*[:=]?\s*(not|off|0)",
    re.I)
_RE_ADMIN = re.compile(
    r"BUILTIN\\\\?Administrators", re.I)


def _sections(text: str) -> "list[tuple[str, str]]":
    out: "list[tuple[str, str]]" = []
    heads = list(_RE_SECTION.finditer(text))
    for i, m in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        out.append((m.group(1).lower(), text[m.end():end]))
    return out


def triage_text(text: str) -> dict:
    """Triage Seatbelt-style enum output -> result dict. Raises ValueError
    when there is no section context."""
    if not _RE_CTX.search(text):
        raise ValueError("text contains no host-enum-style "
                         "`====== ... ======` section markers")
    sections = dict(_sections(text))

    signals: "list[str]" = []
    evidence: dict[str, str] = {}

    def find_section(*needles: str) -> str:
        for name, body in sections.items():
            if all(n in name for n in needles):
                return body
        return ""

    auto = find_section("autologon")
    if auto and "DefaultUserName" in auto:
        m = _RE_AUTOLOGON_PW.search(auto)
        if m and m.group(1).strip("\"\x27"):
            signals.append("sb-autologon-creds")
            evidence["autologon"] = ("DefaultPassword filled in (%d chars, "
                                     "content not printed)"
                                     % len(m.group(1)))

    aie = _RE_AIE.findall(text)
    ones = [v for v in aie if v in ("1", "0x1")]
    if len(aie) >= 2 and len(ones) == len(aie):
        signals.append("sb-alwayselevated")
        evidence["alwayselevated"] = "1 in %d hives (full MSI privesc)" \
                                     % len(aie)
    elif len(ones) == 1:
        signals.append("sb-alwayselevated")
        evidence["alwayselevated"] = ("1 in 1 hive (lead — both hives "
                                      "are required for full MSI privesc)")

    for name, b in sections.items():
        if "uac" in name or "tokenfilter" in name:
            m = _RE_UAC.search(b)
            if m and (m.group(2) == "0" or m.group(4)):
                signals.append("sb-uac-weak")
                evidence.setdefault("uac", m.group(0)[:60])
                break

    for name, b in sections.items():
        if "lsa" in name or "ppl" in name:
            m = _RE_LSA.search(b)
            if m:
                signals.append("sb-lsa-unprotected")
                evidence.setdefault("lsa", m.group(0)[:60])
                break

    for name, b in sections.items():
        if ("localgroup" in name or "administrators" in name) and \
                _RE_ADMIN.search(b):
            signals.append("sb-admin-context")
            evidence.setdefault("admin-group",
                                name[:60] + " contains BUILTIN\\"
                                "Administrators member")
            break

    seen: set[str] = set()
    signals = [s for s in signals if not (s in seen or seen.add(s))]

    score = len(signals)
    severity = ("high" if score >= 3 else
                "medium" if score == 2 else
                "low" if score == 1 else "info")
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    counts[severity] = 1
    return {
        "schema": SCHEMA,
        "score": score,
        "severity": severity,
        "signals": signals,
        "evidence": evidence,
        "sections": sorted(sections.keys())[:40],
        "severity_counts": counts,
        "finding_count": 1 if score > 0 else 0,
        "findings": ([{"type": "host-enum-posture", "severity": severity,
                       "signals": signals,
                       "evidence": evidence}] if score > 0 else []),
        "clean_count": 0 if score > 0 else 1,
        "note": "the host enum may come from a legitimate hardening check — confirm "
                "with the host owner; the DefaultPassword value is NEVER "
                "printed into evidence",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True,
                    help="Seatbelt-style host enum output")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    path = Path(args.file)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        result = triage_text(text)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    line = json.dumps(result, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(line, encoding="utf-8")
    else:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
