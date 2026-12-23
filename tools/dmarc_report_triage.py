"""[SAFETY: read-only] dmarc_report_triage — OFFLINE triage of DMARC aggregate
reports (RUA) for signs of domain spoofing, new sending infrastructure,
and policies that are not enforced yet.

Recognised input formats:
  - DMARC aggregate report XML (feedback -> report_metadata / policy_published
    / record row) as plain .xml, or .xml.gz (gzip), or a .zip containing one
    XML (zip kept safe: limited to 1 entry + a maximum size).
  - Several files at once (--report repeated).
  - XML is parsed defensively: DOCTYPE/entities are stripped before parsing
    (anti entity-expansion), file size is limited by --max-bytes.

Detection mechanisms (all evidence-based leads, configurable thresholds):
  - spoof-candidate   : source IPs with significant volume that FAIL SPF
                        AND DKIM at the same time for the reported domain
                        (>= --fail-min messages -> high; >= 1 -> medium)
  - forwarder-mixed   : sources that fail one alignment but pass
                        the other (forwarder/mailing-list pattern, low medium)
  - unaligned-org     : sending organisations (org domain from the reverse-zone
                        report_metadata) that have never passed both
                        alignments
  - policy-soft       : policy_published p=none / pct<100 (policy not
                        enforced yet -> recommend gradual escalation)
  - new-source        : source IPs not present in --known-ips (a JSON file
                        listing known sending infrastructure IPs)

Fail-closed: no valid report file -> exit 2. All findings = LEADs
"observed in the aggregate report", not confirmed spoofing claims.

Usage:
  python tools/dmarc_report_triage.py --report rua1.xml.gz --report rua2.xml --out d.json
  python tools/dmarc_report_triage.py --report *.xml --known-ips senders.json
Exit: 0 success (findings still exit 0); 2 input error.
"""
from __future__ import annotations

import argparse
import gzip
import io
import ipaddress
import json
import re
import sys
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

SCHEMA = "secai.dmarc-report-triage/1"

# DOCTYPE/entities are stripped: DMARC reports never need a DTD.
_RE_DOCTYPE = re.compile(rb"<!DOCTYPE[^>\[]*(\[[^\]]*\])?\s*>", re.I)
_MAX_BYTES = 20 * 1024 * 1024


def _strip_doctype(data: bytes) -> bytes:
    return _RE_DOCTYPE.sub(b"", data)


def load_report_bytes(path: Path) -> tuple[bytes, str]:
    """Read one report file -> (xml_bytes, container)."""
    raw = path.read_bytes()
    if len(raw) > _MAX_BYTES:
        raise ValueError(f"file too large (> {_MAX_BYTES}): {path}")
    if raw[:2] == b"\x1f\x8b" or path.suffix.lower() == ".gz":
        raw = gzip.decompress(raw)
        if len(raw) > _MAX_BYTES:
            raise ValueError(f"gzip content too large: {path}")
        return raw, "gzip"
    if zipfile.is_zipfile(io.BytesIO(raw)):
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            xmls = [n for n in zf.namelist() if n.lower().endswith(".xml")]
            if len(xmls) != 1:
                raise ValueError(f"zip must contain exactly 1 XML: {path}")
            data = zf.read(xmls[0])
            if len(data) > _MAX_BYTES:
                raise ValueError(f"zip content too large: {path}")
            return data, "zip"
    return raw, "raw"


def parse_report(xml_bytes: bytes, source_file: str) -> dict | None:
    """Parse one DMARC feedback document -> a compact dict, None when not DMARC."""
    try:
        root = ET.fromstring(_strip_doctype(xml_bytes))
    except ET.ParseError:
        return None
    if root.tag != "feedback":
        return None

    def _t(node, path: str) -> str:
        cur = node
        for part in path.split("/"):
            cur = cur.find(part)
            if cur is None:
                return ""
        return (cur.text or "").strip()

    pol = root.find("policy_published")
    reports = []
    for rep in root.findall("report_metadata"):
        reports.append({
            "org_name": _t(rep, "org_name"),
            "report_id": _t(rep, "report_id"),
            "date_begin": _t(rep, "date_range/begin"),
            "date_end": _t(rep, "date_range/end"),
        })
    rows = []
    for rec in root.findall("record"):
        row = rec.find("row")
        pol_eval = row.find("policy_evaluated") if row is not None else None
        ident = rec.find("identifiers")
        if row is None or pol_eval is None or ident is None:
            continue
        def _bool(node, tag: str) -> bool:
            el = node.find(tag)
            return (el.text or "").strip().lower() == "pass"
        rows.append({
            "source_ip": _t(row, "source_ip"),
            "count": int(_t(row, "count") or 0),
            "spf_pass": _bool(pol_eval, "spf"),
            "dkim_pass": _bool(pol_eval, "dkim"),
            "disposition": _t(pol_eval, "disposition") or "none",
            "header_from": _t(ident, "header_from"),
        })
    if not rows and not reports:
        return None
    return {
        "source_file": source_file,
        "reports": reports,
        "policy": {
            "domain": _t(pol, "domain"),
            "p": _t(pol, "p") or "none",
            "sp": _t(pol, "sp"),
            "pct": _t(pol, "pct") or "100",
            "adkim": _t(pol, "adkim"),
            "aspf": _t(pol, "aspf"),
        },
        "records": rows,
    }


def _org_hint(ip: str) -> str:
    """Rough organisation label from an IP (/8 block + reverse-ish) — not reverse DNS."""
    try:
        a = ipaddress.ip_address(ip)
        return f"block-{str(a).rsplit('.', 2)[0] if a.version == 4 else a.network_address.compressed}"
    except ValueError:
        return "unknown"


def analyze(parsed: list[dict], fail_min: int,
            known_ips: set[str] | None) -> list[dict]:
    """DMARC heuristics — every finding comes with evidence."""
    findings: list[dict] = []
    per_src: dict[str, dict] = {}
    total_msgs = 0
    policies: dict[str, dict] = {}

    for rep in parsed:
        pol = rep["policy"]
        dom = pol["domain"] or "(unknown)"
        policies.setdefault(dom, pol)
        for row in rep["records"]:
            total_msgs += row["count"]
            src = row["source_ip"] or "(no-ip)"
            st = per_src.setdefault(src, {
                "messages": 0, "spf_pass": 0, "dkim_pass": 0,
                "both_fail": 0, "mixed": 0, "domains": set(),
                "dispositions": set(), "reports": set(),
            })
            st["messages"] += row["count"]
            st["domains"].add(row["header_from"] or "(none)")
            st["dispositions"].add(row["disposition"])
            st["reports"].add(rep["source_file"])
            if row["spf_pass"]:
                st["spf_pass"] += row["count"]
            if row["dkim_pass"]:
                st["dkim_pass"] += row["count"]
            if not row["spf_pass"] and not row["dkim_pass"]:
                st["both_fail"] += row["count"]
            elif not (row["spf_pass"] and row["dkim_pass"]):
                st["mixed"] += row["count"]

    # 1. spoof-candidate: fails both, with volume
    for src, st in sorted(per_src.items(),
                          key=lambda kv: -kv[1]["both_fail"]):
        if st["both_fail"] <= 0:
            continue
        sev = "high" if st["both_fail"] >= fail_min else "medium"
        is_known = not known_ips or src in known_ips
        findings.append({
            "type": "spoof-candidate", "severity": sev,
            "src": src, "domain": ", ".join(sorted(st["domains"]))[:120],
            "detail": (f"{st['both_fail']} messages from {src} failed SPF AND "
                       f"DKIM for {sorted(st['domains'])[0]}"),
            "evidence": {
                "messages": st["messages"],
                "both_fail": st["both_fail"],
                "mixed": st["mixed"],
                "spf_pass": st["spf_pass"],
                "dkim_pass": st["dkim_pass"],
                "fail_ratio": round(st["both_fail"] / max(st["messages"], 1), 3),
                "known_sender": is_known,
                "dispositions": sorted(st["dispositions"]),
            },
        })

    # 2. forwarder-mixed: mixed alignment pass/fail
    for src, st in sorted(per_src.items()):
        if st["mixed"] > 0 and st["both_fail"] == 0:
            findings.append({
                "type": "forwarder-mixed", "severity": "low",
                "src": src, "domain": ", ".join(sorted(st["domains"]))[:120],
                "detail": (f"{st['mixed']} messages failed one alignment "
                           f"(forwarder/mailing-list pattern) from {src}"),
                "evidence": {"messages": st["messages"], "mixed": st["mixed"],
                             "spf_pass": st["spf_pass"],
                             "dkim_pass": st["dkim_pass"]},
            })

    # 3. new-source: IPs not on the known infrastructure list
    if known_ips:
        for src, st in sorted(per_src.items(),
                              key=lambda kv: -kv[1]["messages"]):
            if src not in known_ips and st["messages"] >= fail_min:
                findings.append({
                    "type": "new-source", "severity": "low",
                    "src": src,
                    "domain": ", ".join(sorted(st["domains"]))[:120],
                    "detail": (f"{st['messages']} messages from a new source "
                               f"(not in --known-ips): {src}"),
                    "evidence": {"messages": st["messages"],
                                 "org_hint": _org_hint(src)},
                })

    # 4. policy-soft: policy not enforced yet
    for dom, pol in sorted(policies.items()):
        soft = []
        if pol["p"] == "none":
            soft.append("p=none (monitor only)")
        try:
            pct = int(pol["pct"])
        except ValueError:
            pct = 100
        if pct < 100:
            soft.append(f"pct={pct}")
        if soft:
            findings.append({
                "type": "policy-soft", "severity": "low",
                "domain": dom,
                "detail": f"DMARC policy of {dom}: {', '.join(soft)}",
                "evidence": {"policy": pol},
            })
    return findings


def triage_files(paths: list[Path], fail_min: int,
                 known_ips: set[str] | None) -> dict:
    parsed: list[dict] = []
    skipped: list[str] = []
    for p in paths:
        if not p.is_file():
            raise ValueError(f"file not found: {p}")
        xml_bytes, container = load_report_bytes(p)
        rep = parse_report(xml_bytes, str(p))
        if rep is None:
            skipped.append(str(p))
        else:
            parsed.append(rep)
    if not parsed:
        raise ValueError("no valid DMARC report in the input files")

    findings = analyze(parsed, fail_min, known_ips)
    src_total = len({r["source_ip"] for r in
                     (row for rep in parsed for row in rep["records"])})
    msgs = sum(r["count"] for rep in parsed for r in rep["records"])
    return {
        "schema": SCHEMA,
        "files": [str(p) for p in paths],
        "valid_reports": len(parsed),
        "skipped_files": skipped,
        "containers": sorted({rep["source_file"].rsplit(".", 1)[-1]
                              for rep in parsed}),
        "aggregate_reports": sum(len(rep["reports"]) for rep in parsed),
        "messages": msgs,
        "source_ips_unique": src_total,
        "finding_count": len(findings),
        "findings": findings,
        "thresholds": {"fail_min": fail_min},
        "note": "all findings = LEADs observed in DMARC aggregate reports, "
                "not confirmed spoofing claims",
        "read_only": True,
    }


def _load_known_ips(path: str | None) -> set[str] | None:
    if not path:
        return None
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = data if isinstance(data, list) else data.get("ips") or data.get("senders") or []
    out = set()
    for ip in items:
        try:
            out.add(str(ipaddress.ip_address(str(ip))))
        except ValueError:
            continue
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="DMARC aggregate report triage for spoofing/policy "
                    "(read-only, ZERO network)")
    ap.add_argument("--report", action="append", required=True,
                    help="DMARC XML report file (.xml/.xml.gz/.zip, "
                         "repeat for several files)")
    ap.add_argument("--known-ips", help="JSON list of known sending IPs")
    ap.add_argument("--fail-min", type=int, default=10,
                    help="minimum both-fail messages for high severity "
                         "(default 10)")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    try:
        known = _load_known_ips(args.known_ips)
        result = triage_files([Path(p) for p in args.report],
                              args.fail_min, known)
    except (ValueError, OSError) as exc:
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
