"""[SAFETY: read-only] pdf_triage — static triage of malicious PDFs.

Mechanism (pdfid-style keyword counting + pdf-parser-style stream content):
  - counts active keywords: /JavaScript /JS /OpenAction /AA /Launch
    /EmbeddedFile /URI /RichMedia /SubmitForm /GoToE /XFA /AcroForm
    /JBIG2Decode / Decrypt (encrypted objects)
  - decompresses FlateDecode streams and rescans inside them
    (JS payloads hidden in compressed streams)
  - /OpenAction or /AA pointing to JavaScript = automatic execution vector
  - counts objects (obj/endobj), the %PDF header, EOF marker

Verdict fail-closed:
  - CLEAN           : valid header, zero active keywords (inside & outside streams).
  - SUSPICIOUS      : >= 2 active keywords, OR a single high-risk keyword.
  - MALICIOUS-LIKELY: OpenAction/AA + JavaScript together, OR >= 1 critical
                      (Launch/EmbeddedFile with JS, RichMedia), OR
                      >= 4 active keywords.
  - INCONCLUSIVE    : encrypted PDF, broken header, or streams that cannot be
                      fully decompressed — never claims CLEAN.
  - Not a PDF -> exit 2.

Usage:
  python tools/pdf_triage.py --pdf attachment.pdf --out triage.json
  python tools/pdf_triage.py --pdf attachment.pdf --fail-on SUSPICIOUS
Exit: 0 verdict < fail-on; 1 verdict >= fail-on; 2 input error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import zlib
from pathlib import Path

SCHEMA = "secai.pdf-triage/1"

VERDICTS = ("CLEAN", "INCONCLUSIVE", "SUSPICIOUS", "MALICIOUS-LIKELY")
MAX_EVIDENCE = 240
MAX_STREAM_BYTES = 16 * 1024 * 1024

# keyword -> risk. critical = active execution/junk vectors that are almost
# always hostile when combined; high = needs context; info.
KEYWORDS: dict[str, str] = {
    "/JavaScript": "high",
    "/JS": "high",
    "/OpenAction": "critical",
    "/AA": "high",
    "/Launch": "critical",
    "/EmbeddedFile": "high",
    "/RichMedia": "critical",
    "/SubmitForm": "medium",
    "/URI": "medium",
    "/GoToE": "medium",
    "/GoToR": "medium",
    "/XFA": "medium",
    "/AcroForm": "info",
    "/JBIG2Decode": "high",   # JBIG2 decoder CVE history (Ebola 2010)
    "/Encrypt": "info",       # encrypted -> INCONCLUSIVE
}

STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.S)
FLATE_RE = re.compile(rb"/Filter\s*/FlateDecode")
OBJ_RE = re.compile(rb"\b(\d+)\s+\d+\s+obj\b")
ENDOBJ_RE = re.compile(rb"\bendobj\b")
EOF_RE = re.compile(rb"%%EOF")


def _ev(text: str, limit: int = MAX_EVIDENCE) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit] + ("…" if len(text) > limit else "")


def _count_keywords(data: bytes) -> dict[str, int]:
    """Count parameterised keywords (not comments/irrelevant strings —
    the pdfid approach: count literal occurrences)."""
    return {kw: len(re.findall(re.escape(kw.encode()) + rb"(?![A-Za-z0-9])",
                               data)) for kw in KEYWORDS}


def _extract_flate(data: bytes) -> tuple[bytes, int]:
    """Decompress all FlateDecode streams; returns (combined, failed)."""
    chunks: list[bytes] = []
    failed = 0
    for m in STREAM_RE.finditer(data[:MAX_STREAM_BYTES * 4]):
        body = m.group(1)
        # only try streams close to a FlateDecode declaration
        head = data[max(0, m.start() - 512):m.start()]
        if not FLATE_RE.search(head):
            continue
        try:
            chunks.append(zlib.decompress(body))
        except zlib.error:
            # some streams use a raw RFC-1951 header
            try:
                chunks.append(zlib.decompressobj(-15).decompress(body))
            except zlib.error:
                failed += 1
                continue
    if len(b"".join(chunks)) > MAX_STREAM_BYTES:
        chunks = [b"".join(chunks)[:MAX_STREAM_BYTES]]
    return b"".join(chunks), failed


def _add(findings: list[dict], fid: str, severity: str, detail: str,
         evidence: str = "") -> None:
    findings.append({"id": fid, "severity": severity, "detail": detail,
                     "evidence": _ev(evidence) if evidence else ""})


def _verdict(counts: dict[str, int], findings: list[dict],
             decrypt: bool, failed_streams: int,
             header_ok: bool) -> str:
    if decrypt:
        _add(findings, "pdf.encrypted", "info",
             "PDF is encrypted — content cannot be analysed (fail-closed)")
        return "INCONCLUSIVE"
    if not header_ok:
        _add(findings, "pdf.header-invalid", "high",
             "invalid %PDF header at the start of the file")
        return "INCONCLUSIVE"

    active = {kw: n for kw, n in counts.items()
              if n > 0 and KEYWORDS[kw] != "info"}
    total = sum(active.values())

    open_action = counts.get("/OpenAction", 0) > 0
    aa = counts.get("/AA", 0) > 0
    js = counts.get("/JavaScript", 0) + counts.get("/JS", 0)
    crit_combos: list[str] = []
    if (open_action or aa) and js > 0:
        crit_combos.append("OpenAction/AA + JavaScript — automatic execution")
    if counts.get("/Launch", 0) > 0:
        crit_combos.append("/Launch — external launch from a PDF")
    if counts.get("/RichMedia", 0) > 0:
        crit_combos.append("/RichMedia — active Flash/embedded media")

    for combo in crit_combos:
        _add(findings, "pdf.critical-combo", "critical", combo)
    if failed_streams:
        _add(findings, "pdf.stream-undecodable", "info",
             f"{failed_streams} FlateDecode streams failed to decompress "
             "(fail-closed: content not checked)")

    if crit_combos or total >= 4:
        return "MALICIOUS-LIKELY"
    if total >= 2:
        return "SUSPICIOUS"
    if total == 1:
        kw, n = max(active.items(), key=lambda kv: kv[1])
        _add(findings, "pdf.keyword-single", KEYWORDS[kw],
             f"single active keyword: {kw} x{n}")
        if KEYWORDS[kw] in ("critical", "high"):
            return "SUSPICIOUS"
        return "INCONCLUSIVE"
    if failed_streams:
        # there is unchecked content — do not claim CLEAN
        return "INCONCLUSIVE"
    return "CLEAN"


def triage(path: Path) -> dict:
    data = path.read_bytes()
    if data[:1024].find(b"%PDF-") == -1:
        raise ValueError("not a PDF (no %PDF- header)")

    counts = _count_keywords(data)
    findings: list[dict] = []

    # scan the compressed stream content once, merge the counts
    flat, failed = _extract_flate(data)
    flat_counts = _count_keywords(flat) if flat else {}
    for kw, n in flat_counts.items():
        if n and KEYWORDS.get(kw) != "info":
            counts[kw] = counts.get(kw, 0) + n
            if kw in ("/JavaScript", "/JS"):
                _add(findings, "pdf.js-in-stream", "high",
                     "JavaScript found INSIDE a compressed stream",
                     flat[max(0, flat.find(kw.encode()) - 40):]
                     .decode("latin-1", errors="replace")[:120])

    decrypt = counts.get("/Encrypt", 0) > 0
    header_ok = data[:7] == b"%PDF-1."
    verdict = _verdict(counts, findings, decrypt, failed, header_ok)

    nobj = len(OBJ_RE.findall(data))
    nend = len(ENDOBJ_RE.findall(data))
    return {
        "schema": SCHEMA,
        "file": str(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "header_ok": header_ok,
        "objects": nobj,
        "endobj": nend,
        "has_eof": bool(EOF_RE.search(data[-2048:])),
        "encrypted": decrypt,
        "keyword_counts": counts,
        "verdict": verdict,
        "findings": findings,
        "read_only": True,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Static triage of malicious PDFs (read-only, ZERO network)")
    ap.add_argument("--pdf", required=True, help="path to the PDF file")
    ap.add_argument("--out", help="write the JSON result to a file")
    ap.add_argument("--fail-on", choices=VERDICTS, default="MALICIOUS-LIKELY",
                    help="gate exit 1 when verdict >= this choice")
    args = ap.parse_args(argv)

    path = Path(args.pdf)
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
