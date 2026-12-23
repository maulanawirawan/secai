r"""[SAFETY: read-only] scom_artifact_triage — wave-6 OFFLINE triage of
System Center Operations Manager (SCOM) artefacts for signs of
credentials that can be extracted/decrypted offline (tool reference
"SCOMDecrypt" from a reference library — SCOM SecureData blobs can be
decrypted with the machine key; this tool DETECTS the artefacts, it does not
decrypt them; code built from scratch, pure stdlib, no network).

Artefact sources: Management Pack XML / registry exports / command lines /
logs that mention SCOM.

Signals per file (all deterministic from the data):
  - scom-securedata-blob   : <SecureData>/<SecureString>/
    <SecureStorageId> elements in MP XML — encrypted credential blobs that
    are offline decryption targets (needs the machine key, out of scope).
  - scom-plaintext-password: <Password>/<UserName> fields filled with plain
    text (no encryption) in the artefact — live secrets, priority.
  - scom-runas-registry    : path registry Microsoft Operations Manager
    with a RunAs/SecureStorage component.
  - scom-decrypt-usage     : commands/artefacts that USE a decryption tool
    (SCOMDecrypt, Get-SCOMRunAsAccount + export) — attacker context
    or credential operations.
  - scom-runas-mp          : <RunAsAccount>/<RunAsProfile> elements in
    MP XML — the MP uses credentials (context, not a standalone finding).
Score = number of signals; >= 3 high, == 2 medium, == 1 low, 0 info. SCOM
text (monitoring docs) WITHOUT credential artefacts -> 0 signals (clean,
zero-FP).

Fail-closed: file without any SCOM context ("scom" / "Microsoft Operations
Manager" / "Operations Manager") -> exit 2; missing
file -> exit 2. Findings = LEAD (legitimate MP RunAs exports exist in deployment
pipelines — confirm with the artefact owner).

Usage:
  python tools/scom_artifact_triage.py --file mp.xml --out result.json
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.scom-artifact-triage/1"

_RE_CTX = re.compile(
    r"\bscom\b|SCOMDecrypt|Get-SCOM|Microsoft Operations Manager"
    r"|Operations Manager|System\s*Center", re.I)
_RE_SECURE = re.compile(
    r"<\s*(?:SecureData|SecureString|SecureStorageId|SecureReference)\b",
    re.I)
_RE_PLAIN_PW = re.compile(
    r"<\s*(?:Password)\s*>\s*([^<\s][^<]{0,180}?)\s*<\s*/\s*Password\s*>",
    re.I)
_RE_RUNAS_REG = re.compile(
    r"Microsoft\s+Operations\s+Manager[^;\r\n]{0,160}"
    r"(RunAs|SecureStorage|Config\.\d+)", re.I)
_RE_DECRYPT = re.compile(
    r"\bSCOMDecrypt\b|"
    r"Get-SCOMRunAsAccount[^;\r\n]{0,120}(export|dump|Out-File|ConvertTo-)",
    re.I)
_RE_RUNAS_MP = re.compile(
    r"<\s*(?:RunAsAccount|RunAsProfile|SecureInput)\b", re.I)


def triage_text(text: str) -> dict:
    """Triage SCOM artefacts -> result dict. Raises ValueError when there is no
    SCOM context."""
    if not _RE_CTX.search(text):
        raise ValueError("artefact contains no SCOM context — not a "
                         "target for this triage")

    signals: "list[str]" = []
    evidence: dict[str, str] = {}

    m = _RE_SECURE.search(text)
    if m:
        signals.append("scom-securedata-blob")
        evidence["blob"] = m.group(0)

    m = _RE_PLAIN_PW.search(text)
    if m:
        signals.append("scom-plaintext-password")
        val = m.group(1)
        evidence["plaintext-pw"] = ("<filled, %d chars, content not printed>"
                                    % len(val))

    if _RE_RUNAS_REG.search(text):
        signals.append("scom-runas-registry")
        evidence["runas-reg"] = _RE_RUNAS_REG.search(text).group(0)[:140]

    m = _RE_DECRYPT.search(text)
    if m:
        signals.append("scom-decrypt-usage")
        evidence["decrypt"] = m.group(0)[:140]

    if _RE_RUNAS_MP.search(text):
        signals.append("scom-runas-mp")
        evidence["runas-mp"] = _RE_RUNAS_MP.search(text).group(0)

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
        "severity_counts": counts,
        "finding_count": 1 if score > 0 else 0,
        "findings": ([{"type": "scom-credential-exposure",
                       "severity": severity,
                       "signals": signals,
                       "evidence": evidence}] if score > 0 else []),
        "clean_count": 0 if score > 0 else 1,
        "note": "SecureData blobs need the machine key (DPAPI/host registry) "
                "to decrypt — this tool only detects that the "
                "artefacts exist; legitimate MP RunAs exports exist in deployment pipelines",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True,
                    help="MP XML / registry export / SCOM command log")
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
