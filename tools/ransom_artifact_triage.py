r"""[AUDIT: read-only] ransom_artifact_triage — OFFLINE triage of ransomware
artifacts from a COLLECTED file list + ransom note content: variant
hints from extensions, ransom-note file names, IOCs in notes, the encryption
time window and per-directory mass-encryption concentration.

Explicit neighbouring domains (do not move them here):
  - cmdline vssadmin/bcdedit/wbadmin (T1490) = sysmon_triage /
    lolbin_scan / win_persist_triage — this tool does NOT parse process
    logs, only file names in the manifest;
  - PE entropy / packers = packer_scan;
  - malicious documents (maldoc/pdf) = maldoc_triage / pdf_triage;
  - PEM private key blocks = repo_secret_scan (only summarised in summary);
  - Windows event timelines = win_*_triage; this tool uses manifest
    mtimes, not event logs.

Input -> mechanism -> output:
  - Input : --listing FILE (REQUIRED) — JSON {"files": [...]} or array:
            entries {"path": str, "size"?: int, "mtime"?: ISO-8601/epoch};
            OR a text list with one path per line (no mtime — the window
            cannot be computed and is recorded as a limitation). Also:
            --note FILE (repeatable) — ransom note file (text).
  - Mechanism: per-file extension classification -> note name pattern
            matching -> IOC extraction from note content (bitcoin/monero/onion/
            email) -> time window per extension -> per-directory
            aggregation for mass-encryption concentration.
  - Output: findings {check, severity, object, field, message} + summary
            (counts, variants, window, collected IOCs) + notes + errors;
            exit 1 when findings >= --fail-on (default medium), exit 2
            when the listing is missing/JSON corrupt.

Checks (every verdict = LEAD for triage, not a family conclusion):
  variant-extension-match    (high)  : extension in the family-specific
                                       table (e.g. .lockbit, .akira);
                                       generic extensions (.enc etc.)
                                       DELIBERATELY not in the table (anti-FP)
  ransom-note-filename       (medium): file name with a COMPOUND note pattern
                                       (readme-FOR-decrypt, how_to_-
                                       restore, ransom, !!!..., #...#;
                                       plain README.md/txt and
                                       "decryptor" are NOT hit — anti-FP)
  note-content-ransom-iocs   (medium): note content contains onion OR
                                       crypto addresses (BTC/XMR); email
                                       alone does NOT flag (anti-FP)
  mass-encrypted-files       (medium): >= --min-mass files with the same
                                       generic extension in ONE directory
                                       (whitelist via --allow-ext)
Fail-closed: listing entries without a path / unparsable mtime -> errors +
            not counted as clean; binary note -> error, not silent;
            absent note -> error (explicit argument).

Usage:
  python tools/ransom_artifact_triage.py --listing files.json \
      --note note1.txt --note note2.html
  python tools/ransom_artifact_triage.py --listing paths.txt \
      --min-mass 50 --fail-on high
Exit: 0 done clean; 1 findings fail the threshold; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "secai.ransom-artifact-triage/1"
MAX_NOTE_BYTES = 1024 * 1024

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}

# FAMILY-SPECIFIC extensions (publicly known, No More Ransom /
# vendor advisories). Generic extensions (.enc/.crypt etc.) are deliberately outside
# this table so they do not trigger FPs — they are handled by the mass-encryption check.
VARIANT_EXT = {
    ".lockbit": "LockBit",
    ".lockbit3": "LockBit 3.0",
    ".blackcat": "BlackCat/ALPHV",
    ".alphv": "BlackCat/ALPHV",
    ".royal": "Royal",
    ".akira": "Akira",
    ".clop": "Cl0p",
    ".cl0p": "Cl0p",
    ".conti": "Conti",
    ".ryuk": "Ryuk",
    ".revil": "REvil/Sodinokibi",
    ".sodinokibi": "REvil/Sodinokibi",
    ".maze": "Maze",
    ".phobos": "Phobos",
    ".dharma": "Dharma/CrySIS",
    ".cerber": "Cerber",
    ".stop": "STOP/Djvu",
    ".hive": "Hive",
    ".blackbasta": "Black Basta",
    ".play": "Play",
    ".mallox": "Mallox",
    ".monti": "Monti",
    ".babuk": "Babuk",
    ".cuba": "Cuba",
    ".medusalocker": "MedusaLocker",
    ".wcry": "WannaCry",
    ".wnry": "WannaCry",
    ".cryptolocker": "CryptoLocker",
    ".globe": "Globe",
    ".onion": "Dharma/Onion-family",
    ".wallet": "Wallet-family",
    ".enigma": "Enigma",
    ".kraken": "Kraken",
    ".faust": "Faust",
    ".chifr": "Chaos/Chifr",
}

# GENERIC encrypted extensions: evaluated only via mass concentration,
# not per file (a single legitimate .enc means nothing).
GENERIC_EXT = {".encrypted", ".locked", ".crypted", ".crypt", ".enc"}

# Ransom-note file name patterns (applied to the lowercase basename).
# Anti-FP: the token MUST be compound (README_FOR_DECRYPT, not plain
# README.md), "decryptor" is excluded (legitimate decryption tools), "recovery_plan"
# is not hit (recover followed by a letter, not a separator).
NOTE_NAME_PATTERNS = (
    r"decrypt(?!or)",
    r"ransom",
    r"how[-_]?to[-_]?(decrypt|restore|recover)",
    r"(^|[^a-z0-9])(restore|recover)[-_. ]",
    r"your[-_]?files",
    r"^!",  # style "!!!READ_ME!!!.txt" / "!!!-WARNING-!!!"
    r"^#[a-z0-9#]+(\.[a-z0-9.]+)?$",  # style "#RECOVERY#.txt" / "###READ_IT###"
    # plain "readme/read_me" only with a dropper extension (not .md/.txt
    # project documents):
    r"read[_-]?me.*\.(hta|lnk|vbs|js|url)$",
)

RE_BTC_LEGACY = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
RE_BTC_BECH32 = re.compile(r"\bBC1[A-Z0-9]{8,61}\b", re.IGNORECASE)
RE_XMR = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
RE_ONION = re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.IGNORECASE)
RE_EMAIL = re.compile(
    r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")


def _parse_mtime(raw) -> "datetime | None":
    """ISO-8601 or numeric epoch -> aware UTC datetime; None when absent.
    Raises ValueError when the format cannot be parsed (fail-closed)."""
    if raw is None:
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return datetime.fromtimestamp(float(raw), tz=timezone.utc)
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        if text.isdigit():
            return datetime.fromtimestamp(float(text), tz=timezone.utc)
        norm = text.replace("Z", "+00:00")
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    raise ValueError(f"mtime of odd type: {type(raw).__name__}")


def _read_listing(path: Path, errors: "list[str]") -> "list[dict]":
    """Read the manifest -> list of entries {path, size?, mtime?} (text/JSON).
    When the JSON is corrupt -> ValueError (caller exits 2)."""
    raw = path.read_text(encoding="utf-8", errors="strict")
    stripped = raw.lstrip()
    entries: "list[dict]" = []
    if stripped[:1] in ("{", "["):
        data = json.loads(raw)
        if isinstance(data, dict):
            data = data.get("files", data.get("entries"))
            if data is None:
                raise ValueError("JSON object without a 'files'/'entries' key")
        if not isinstance(data, list):
            raise ValueError("JSON listing must be an array or a 'files' object")
        for i, item in enumerate(data):
            if isinstance(item, str):
                item = {"path": item}
            if not isinstance(item, dict) or not str(item.get("path", "")):
                errors.append(
                    f"listing: entry #{i} without 'path' — skipped "
                    "(not counted as clean)")
                continue
            entries.append(item)
        return entries
    for i, line in enumerate(raw.splitlines(), 1):
        p = line.strip()
        if not p or p.startswith("#"):
            continue
        entries.append({"path": p})
    return entries


def _match_note_name(basename: str) -> "str | None":
    low = basename.lower()
    for pat in NOTE_NAME_PATTERNS:
        if re.search(pat, low):
            return pat
    return None


def analyze_note(text: str) -> dict:
    """Extract ransom-class IOCs from note content (no network)."""
    return {
        "bitcoin": sorted(set(RE_BTC_LEGACY.findall(text))
                          | set(RE_BTC_BECH32.findall(text))),
        "monero": sorted(set(RE_XMR.findall(text))),
        "onion": sorted(set(RE_ONION.findall(text))),
        "emails": sorted(set(RE_EMAIL.findall(text))),
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--listing", type=Path, required=True,
                    metavar="FILE",
                    help="manifest JSON {'files':[...]} / array / "
                         "text path list")
    ap.add_argument("--note", type=Path, action="append", default=[],
                    metavar="FILE", help="ransom note (repeatable)")
    ap.add_argument("--min-mass", type=int, default=25, metavar="N",
                    help="generic extension concentration threshold per "
                         "directory (default 25)")
    ap.add_argument("--allow-ext", action="append", default=[],
                    metavar="EXT",
                    help="extension excluded from the mass check (repeatable, "
                         "with dot: .enc)")
    ap.add_argument("--allow-check", action="append", default=[],
                    metavar="NAME", help="skipped check (deliberate, recorded)")
    ap.add_argument("--fail-on", choices=SEVERITY_ORDER, default="medium")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)

    errors: "list[str]" = []
    findings: "list[dict]" = []
    notes_out: "list[str]" = []

    def add(check, severity, obj, field, message):
        if check in args.allow_check:
            return
        findings.append({"check": check, "severity": severity,
                         "object": obj, "field": field,
                         "message": message})

    if not args.listing.is_file():
        print(json.dumps({
            "schema": SCHEMA,
            "error": f"listing missing/not a file: {args.listing} — "
                     "fail-closed",
        }), file=sys.stderr)
        return 2

    try:
        entries = _read_listing(args.listing, errors)
    except (ValueError, UnicodeDecodeError) as exc:
        print(json.dumps({
            "schema": SCHEMA,
            "error": f"listing cannot be parsed: {exc} — fail-closed",
        }), file=sys.stderr)
        return 2

    allow_ext = {e.lower() if e.startswith(".") else f".{e.lower()}"
                 for e in args.allow_ext}

    variant_hits: "dict[str, dict]" = {}
    generic_by_dir: "dict[tuple, dict[str, int]]" = {}
    window: "dict[str, dict]" = {}
    mtimes_total = 0

    for item in entries:
        p = str(item["path"]).replace("\\", "/")
        norm = p.lower()
        fname = norm.rsplit("/", 1)[-1]
        dot = fname.rfind(".")
        ext = fname[dot:] if dot > -1 and dot != len(fname) - 1 else ""

        if ext in VARIANT_EXT:
            variant = VARIANT_EXT[ext]
            bucket = variant_hits.setdefault(
                variant, {"ext": ext, "count": 0,
                          "first": None, "last": None, "example": p})
            bucket["count"] += 1
        if ext in GENERIC_EXT and ext not in allow_ext:
            parent = tuple(p.rsplit("/", 1)[:-1]) or ("<root>",)
            generic_by_dir.setdefault(parent, {})
            generic_by_dir[parent][ext] = \
                generic_by_dir[parent].get(ext, 0) + 1
        mt_raw = item.get("mtime")
        if mt_raw is not None and ext in (VARIANT_EXT.keys()
                                          | GENERIC_EXT):
            try:
                dt = _parse_mtime(mt_raw)
            except ValueError as exc:
                errors.append(f"{p}: mtime unparsable ({exc}) — "
                              "not counted for the window")
                continue
            if dt is None:
                continue
            mtimes_total += 1
            if ext in VARIANT_EXT:
                variant = VARIANT_EXT[ext]
                bucket = variant_hits.setdefault(
                    variant, {"ext": ext, "count": 0, "first": None,
                              "last": None, "example": p})
                if bucket["first"] is None or dt < bucket["first"]:
                    bucket["first"] = dt
                if bucket["last"] is None or dt > bucket["last"]:
                    bucket["last"] = dt

    # findings: variants
    for variant in sorted(variant_hits):
        b = variant_hits[variant]
        add("variant-extension-match", "high", b["example"],
            f"ext={b['ext']}",
            f"{b['count']} files with extension '{b['ext']}' = hint of "
            f"family {variant} — LEAD: confirm with note content/samples, "
            "extensions can be borrowed by other families")

    # findings: mass-encryption concentration
    for parent, exts in sorted(generic_by_dir.items()):
        for ext, count in sorted(exts.items()):
            if count >= args.min_mass:
                add("mass-encrypted-files", "medium",
                    "/".join(parent) or "<root>", f"ext={ext}",
                    f"{count} '{ext}' files in one directory "
                    f"(>= --min-mass {args.min_mass}) = mass encryption "
                    "pattern — LEAD; generic extensions are also used by legitimate "
                    "tools (whitelist with --allow-ext if so)")

    # notes
    iocs = {"bitcoin": set(), "monero": set(), "onion": set(),
            "emails": set()}
    notes_read = 0
    note_names: "set[str]" = set()
    if not args.note:
        notes_out.append("no --note given — note content check "
                         "skipped (file names in the listing are still checked)")
    for np in args.note:
        if not np.is_file():
            print(json.dumps({
                "schema": SCHEMA,
                "error": f"note missing/not a file: {np} — "
                         "fail-closed",
            }), file=sys.stderr)
            return 2
        note_names.add(np.name.lower())
        data = np.read_bytes()
        if b"\x00" in data[:4096]:
            errors.append(f"{np.name}: looks binary (NUL byte) — content "
                          "not analysed, name still recorded")
        else:
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                text = data.decode("utf-8", errors="replace")
            notes_read += 1
            found = analyze_note(text)
            for k in iocs:
                iocs[k] |= set(found[k])
            if found["onion"] or found["bitcoin"] or found["monero"]:
                add("note-content-ransom-iocs", "medium", np.name,
                    "note-ioc",
                    f"note contains: "
                    + ", ".join(
                        f"{k}={len(v)}" for k, v in found.items() if v)
                    + " — IOCs collected in the iocs section of the report")
        pat = _match_note_name(np.name)
        if pat:
            add("ransom-note-filename", "medium", np.name,
                f"pattern={pat}",
                "--note argument has a ransom-note name pattern")

    # file names with a note pattern in the listing (outside --note)
    seen_note_paths: "set[str]" = set()
    for item in entries:
        p = str(item["path"]).replace("\\", "/")
        fname = p.rsplit("/", 1)[-1]
        if fname.lower() in note_names:
            continue  # already reported as --note (avoid duplicates)
        if fname in seen_note_paths:
            continue
        if _match_note_name(fname):
            seen_note_paths.add(fname)
            ext = fname.lower().rsplit(".", 1)[-1]
            sev = "medium"
            add("ransom-note-filename", sev, p, "name-pattern",
                "file with a ransom-note name pattern"
                + (" (.hta = dropper note, often executed by the user)"
                   if ext == "hta" else "")
                + " — check its content")

    # encryption window in summary
    window_out = {}
    for variant, b in sorted(variant_hits.items()):
        if b["first"] and b["last"]:
            window_out[variant] = {
                "ext": b["ext"], "count": b["count"],
                "first": b["first"].isoformat(),
                "last": b["last"].isoformat(),
                "span_minutes": round(
                    (b["last"] - b["first"]).total_seconds() / 60.0, 1),
            }
    if entries and mtimes_total == 0 and not window_out:
        notes_out.append("listing without mtime (or text mode) — encryption "
                         "time window cannot be computed")

    threshold = SEVERITY_ORDER[args.fail_on]
    hit = any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold
              for f in findings)
    if args.allow_check:
        notes_out.append(f"check filtered: {', '.join(sorted(args.allow_check))}")
    if args.allow_ext:
        notes_out.append(f"extensions whitelisted for the mass check: "
                         f"{', '.join(sorted(allow_ext))}")
    notes_out.extend([
        "static audit of a COLLECTED manifest + notes — not a "
        "live host result; reliability follows acquisition completeness",
        "every verdict = triage LEAD, not a ransomware family "
        "conclusion — final identification via samples + notes + combined IOCs",
        "generic extensions (.enc/.crypt etc.) are deliberately not in the variant "
        "table (anti-FP) — evaluated via mass concentration only",
        "live runbook (Volatility, ID Ransomware online, cleanup) "
        "= outside the tool — the internal reference holds it",
    ])

    report = {
        "schema": SCHEMA,
        "summary": {
            "files_scanned": len(entries),
            "dirs_seen": len({tuple(str(i["path"]).replace("\\", "/")
                                    .rsplit("/", 1)[:-1]) or ("<root>",)
                              for i in entries}),
            "notes_read": notes_read,
            "files_with_mtime_used": mtimes_total,
            "variants": {v: variant_hits[v]["count"]
                         for v in sorted(variant_hits)},
            "encryption_window": window_out,
            "iocs": {k: sorted(v) for k, v in iocs.items()},
            "findings": len(findings),
            "by_severity": {
                sev: sum(1 for f in findings if f["severity"] == sev)
                for sev in ("high", "medium", "low")
            },
        },
        "findings": sorted(
            findings,
            key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0),
                           f["object"], f["check"])),
        "notes": notes_out,
        "errors": errors,
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
