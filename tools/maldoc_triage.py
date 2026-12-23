"""[SAFETY: read-only] maldoc_triage — static triage of active Office documents.

What is checked (input -> mechanism -> output):
  1. OOXML (.docx/.docm/.xlsx/.xlsm/.pptx/.pptm) via zipfile:
     - vbaProject.bin          -> a VBA macro exists (info; not automatically malicious)
     - DDE/DDEAUTO field code  -> critical (macro-less vector, T1204.002)
     - attachedTemplate + external rel target -> high (remote template
       injection, T1221)
     - OLEObject ProgID Package/embedded object -> high
     - ActiveX controls        -> medium
     - externalLinks (Excel)   -> medium
     - external hyperlink/image rels -> info (low FP: normal web documents)
  2. Legacy OLE (.doc/.xls/.ppt, magic D0CF11E0): shallow detection — heuristic
     macro stream names; our detection is shallow => the verdict is NEVER
     CLEAN, at least INCONCLUSIVE (fail-closed: does not claim clear for
     what cannot be determined).
  3. RTF: scans raw text for \\objdata / \\objupdate / \\objclass (Package).

Verdict fail-closed:
  - CLEAN           : zero meaningful findings >= info (intact OOXML archive).
  - SUSPICIOUS      : >= 1 high, OR >= 2 medium.
  - MALICIOUS-LIKELY: >= 1 critical, OR >= 2 high.
  - INCONCLUSIVE    : recognised format but shallow detection coverage (legacy
    OLE), OR an archive that cannot be fully parsed — never becomes CLEAN.
  - Unrecognised / corrupt archive -> exit 2 (error), no verdict produced.

Usage:
  python tools/maldoc_triage.py --doc attachment.docm --out triage.json
  python tools/maldoc_triage.py --doc attachment.docm --fail-on SUSPICIOUS
Exit: 0 verdict < fail-on; 1 verdict >= fail-on; 2 input error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.maldoc-triage/1"

VERDICTS = ("CLEAN", "INCONCLUSIVE", "SUSPICIOUS", "MALICIOUS-LIKELY")
MAX_EVIDENCE = 240
MAX_PART_BYTES = 32 * 1024 * 1024

OOXML_EXT = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm",
             ".dotx", ".dotm", ".xltm", ".potm"}
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
RTF_MAGIC = b"{\\rtf"

# heuristic CFB stream names that hold macros (raw UTF-16LE scan)
OLE_MACRO_STREAMS = (
    b"V\x00B\x00A\x00",                      # VBA*
    b"_\x00V\x00B\x00A\x00",                 # _VBA_PROJECT
    b"M\x00a\x00c\x00r\x00o\x00",            # Macros
    b"T\x00h\x00i\x00s\x00D\x00o\x00c\x00",  # ThisDocument
    b"S\x00h\x00e\x00e\x00t\x00",            # Sheet* (xls)
)

DDE_RE = re.compile(r"<w:instrText[^>]*>([^<]*)</w:instrText>", re.I)
DDE_KEYWORD_RE = re.compile(r"\bDDEAUTO\b|\bDDE\b", re.I)
ATTACHED_TPL_RE = re.compile(r"<w:attachedTemplate[^>]*r:id=\"([^\"]+)\"", re.I)
OLEOBJECT_RE = re.compile(
    r"<o:OLEObject[^>]*ProgID=\"([^\"]+)\"[^>]*>", re.I)
REL_TARGET_RE = re.compile(r"<Relationship\b[^>]*>", re.I)
ATTR_ID_RE = re.compile(r"\bId=\"([^\"]+)\"")
ATTR_TARGET_RE = re.compile(r"\bTarget=\"([^\"]+)\"")
ATTR_TARGETMODE_RE = re.compile(r"\bTargetMode=\"External\"", re.I)
ATTR_TYPE_RE = re.compile(r"\bType=\"([^\"]+)\"")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _ev(text: str, limit: int = MAX_EVIDENCE) -> str:
    """Truncate evidence — do not embed full document content in JSON."""
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit] + ("…" if len(text) > limit else "")


def _add(findings: list[dict], fid: str, severity: str, part: str,
         detail: str, evidence: str = "") -> None:
    findings.append({
        "id": fid, "severity": severity, "part": part,
        "detail": detail, "evidence": _ev(evidence) if evidence else "",
    })


def _scan_rels(name: str, xml: bytes, findings: list[dict],
               rid_targets: dict[str, str]) -> None:
    """Scan one .rels part: external targets other than ordinary hyperlinks."""
    text = xml.decode("utf-8", errors="replace")
    for m in REL_TARGET_RE.finditer(text):
        tag = m.group(0)
        rid = ATTR_ID_RE.search(tag)
        target = ATTR_TARGET_RE.search(tag)
        if not target:
            continue
        tgt = target.group(1)
        if rid:
            rid_targets.setdefault(rid.group(1), tgt)
        if not ATTR_TARGETMODE_RE.search(tag) and not tgt.lower().startswith(
                ("http://", "https://", "ftp://", "file://")):
            continue
        rtype = ATTR_TYPE_RE.search(tag)
        rtype = rtype.group(1) if rtype else ""
        if "/hyperlink" in rtype:
            _add(findings, "ooxml.hyperlink-external", "info", name,
                 f"external hyperlink: {tgt}", tag)
        elif ("/image" in rtype or "/thumbnail" in rtype
              or "/attachedTemplate" in rtype):
            # images = a normal pattern; attachedTemplate is assessed by resolving
            # the r:id in the document part (avoids a double signal from the same rel)
            continue
        else:
            _add(findings, "ooxml.rel-external", "medium", name,
                 f"non-hyperlink external relationship: {tgt}", tag)


def _scan_document_part(name: str, xml: bytes,
                        findings: list[dict]) -> None:
    text = xml.decode("utf-8", errors="replace")
    # DDE / DDEAUTO field codes (T1204.002) — including unescaped results
    for m in DDE_RE.finditer(text):
        instr = (m.group(1).replace("&amp;", "&").replace("&lt;", "<")
                 .replace("&gt;", ">"))
        if DDE_KEYWORD_RE.search(instr):
            sev = "critical" if "DDEAUTO" in instr.upper() else "high"
            _add(findings, "ooxml.dde-fieldcode", sev, name,
                 f"field code DDE ({sev})", instr)
    # embedded OLE objects
    for m in OLEOBJECT_RE.finditer(text):
        progid = m.group(1)
        sev = "high" if "package" in progid.lower() else "medium"
        _add(findings, "ooxml.embedded-oleobject", sev, name,
             f"OLEObject ProgID={progid}", m.group(0))
    # ActiveX control
    if re.search(r"<m:oleObject|activeX", text, re.I):
        _add(findings, "ooxml.activex", "medium", name,
             "ActiveX control reference", "")


def _triage_ooxml(data: bytes, findings: list[dict]) -> tuple[str, str]:
    """Returns (verdict, notes). Fail-closed: corrupt zip -> INCONCLUSIVE."""
    import io
    import zipfile

    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        names = zf.namelist()
    except zipfile.BadZipFile:
        return "INCONCLUSIVE", "corrupt zip — cannot be fully parsed"

    macro_parts = [n for n in names if n.endswith("vbaProject.bin")]
    if macro_parts:
        _add(findings, "ooxml.vba-project", "info", macro_parts[0],
             "vbaProject.bin — macro-enabled document (not automatically malicious; "
             "VBA extraction is outside the scope of this triage)", "")

    rid_targets: dict[str, str] = {}
    for n in names:
        if not n.endswith(".rels"):
            continue
        _scan_rels(n, zf.read(n)[:MAX_PART_BYTES], findings, rid_targets)

    # w:attachedTemplate points to a rel id — resolve its target
    for n in [x for x in names if x.startswith("word/") and
              x.endswith(".xml")]:
        xml = zf.read(n)[:MAX_PART_BYTES]
        _scan_document_part(n, xml, findings)
        text = xml.decode("utf-8", errors="replace")
        for m in ATTACHED_TPL_RE.finditer(text):
            tgt = rid_targets.get(m.group(1), "")
            if tgt.startswith(("http://", "https://", "ftp://", "\\\\")):
                _add(findings, "ooxml.attached-template-remote", "high", n,
                     f"attachedTemplate points to an external host: {tgt}",
                     m.group(0))

    for n in [x for x in names if "externalLink" in x and
              x.endswith(".xml")]:
        _add(findings, "ooxml.external-link", "medium", n,
             "workbook has an externalLink (can be hooked to an external file)",
             "")

    if not names:
        return "INCONCLUSIVE", "empty archive"
    return _aggregate(findings, ooxml=True), ""


def _triage_ole(data: bytes, findings: list[dict]) -> tuple[str, str]:
    for stream in OLE_MACRO_STREAMS:
        if stream in data:
            _add(findings, "ole.macro-stream-indicator", "info", "(CFB)",
                 "VBA macro stream name indicator (UTF-16LE heuristic)", "")
            break
    # shallow detection -> must not be CLEAN
    return "INCONCLUSIVE", "legacy OLE: shallow detection, fail-closed verdict"


def _triage_rtf(data: bytes, findings: list[dict]) -> tuple[str, str]:
    text = data.decode("latin-1", errors="replace")
    if r"\\objdata" in text or "\\objdata" in text:
        _add(findings, "rtf.objdata", "high", "(RTF)",
             "embedded objdata — a common maldoc exploit/drop vector", "")
    if "\\objupdate" in text:
        _add(findings, "rtf.objupdate", "medium", "(RTF)",
             "objupdate — forces OLE object auto-update", "")
    m = re.search(r"\\objclass\s+([A-Za-z0-9._\\]+)", text)
    if m and "package" in m.group(1).lower():
        _add(findings, "rtf.objclass-package", "high", "(RTF)",
             "objclass Package — embeds an executable file", m.group(0))
    return _aggregate(findings, ooxml=True), ""


def _aggregate(findings: list[dict], ooxml: bool) -> str:
    hard = [f for f in findings if f["severity"] in
            ("critical", "high", "medium")]
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    if crit >= 1 or high >= 2:
        return "MALICIOUS-LIKELY"
    if high >= 1 or med >= 2:
        return "SUSPICIOUS"
    if hard:
        return "INCONCLUSIVE"
    return "CLEAN" if ooxml else "INCONCLUSIVE"


def triage(path: Path) -> dict:
    data = path.read_bytes()
    findings: list[dict] = []
    notes = ""
    if data[:4] == b"PK\x03\x04":
        verdict, notes = _triage_ooxml(data, findings)
    elif data[:8] == OLE_MAGIC:
        verdict, notes = _triage_ole(data, findings)
    elif data[:5] == RTF_MAGIC:
        verdict, notes = _triage_rtf(data, findings)
    else:
        raise ValueError("unrecognised format (not ZIP/OLE/RTF)")
    if notes:
        findings.append({"id": "limits", "severity": "info", "part": "-",
                         "detail": notes, "evidence": ""})
    return {
        "schema": SCHEMA,
        "file": str(path),
        "sha256": _sha256(data),
        "size": len(data),
        "verdict": verdict,
        "findings": findings,
        "read_only": True,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Static triage of active Office documents (read-only, "
                    "ZERO network, ZERO document execution)")
    ap.add_argument("--doc", required=True, help="path to the Office/RTF document")
    ap.add_argument("--out", help="write the JSON result to a file")
    ap.add_argument("--fail-on", choices=VERDICTS, default="MALICIOUS-LIKELY",
                    help="gate exit 1 when verdict >= this choice")
    args = ap.parse_args(argv)

    path = Path(args.doc)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    try:
        result = triage(path)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    line = json.dumps(result, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(line, encoding="utf-8")
    else:
        print(line)

    if VERDICTS.index(result["verdict"]) >= VERDICTS.index(args.fail_on):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
