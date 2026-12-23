r"""[SAFETY: read-only] nessus_report_triage — wave-7 OFFLINE aggregation
of Nessus v2 (.nessus XML) vulnerability scan reports:
summarises findings per host/severity, flags critical findings, computes
the density of high findings, and records the credentialed-scan status (parser
xml.etree from scratch, pure stdlib, no network).

Input structure (Nessus v2):
  <NessusClientData_v2><Report><ReportHost name="...">
    <HostProperties><tag name="HOST_START">...</tag>
    <tag name="Credentialed_Scan">true|false</tag>...</HostProperties>
    <ReportItem severity="0..4" pluginID=".." pluginName=".." />

Signals per report (all deterministic from the data):
  - scan-critical-present : >= 1 severity 4 (critical) finding.
  - scan-high-dense       : average severity 3 findings per host >=
                            --min-high (default 5) — open surface.
  - scan-uncredentialed   : Credentialed_Scan=false flag (or
                            missing) — limited scan depth (a caveat
                            for every low severity that shows up).
  - scan-many-hosts       : >= --many hosts scanned (default 50) —
                            large environment context.
Score = number of signals; >= 3 high, == 2 medium, == 1 low, 0 info. Report
that is healthy (no critical, low high-per-host, credentialed=true) ->
0 signals (zero-FP).

Fail-closed: the file is not a .nessus XML (root NessusClientData_v2/
ReportHost) -> exit 2; missing file -> exit 2.
Findings = LEAD — the severity belongs to the original scanner, not our verification;
check the scan date (HOST_START evidence) before acting.

Usage:
  python tools/nessus_report_triage.py --file report.nessus --out r.json
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

SCHEMA = "secai.nessus-report-triage/1"

SEV_NAMES = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}


def _host_tags(host: ET.Element) -> dict:
    tags: dict[str, str] = {}
    props = host.find("HostProperties")
    if props is not None:
        for tag in props.findall("tag"):
            name = (tag.get("name") or "").strip()
            if name:
                tags[name] = (tag.text or "").strip()
    return tags


def triage_text(text: str, *, min_high: int = 5, many: int = 50) -> dict:
    """Triage a .nessus report -> result dict. Raises ValueError when it is
    not a valid Nessus XML."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError("invalid XML: %s" % exc)

    hosts = root.findall(".//ReportHost")
    if not hosts and not root.findall(".//Report"):
        raise ValueError("XML is not a Nessus v2 report (no "
                         "ReportHost/Report)")

    signals: "list[str]" = []
    evidence: dict[str, str] = {}
    sev_counts = {0: 0, 1: 0, 2: 0, 3: 0, 4: 0}
    host_high: dict[str, int] = {}
    uncredentialed = 0
    host_start_min = None
    critical_items: "list[str]" = []

    for host in hosts:
        hname = host.get("name") or ""
        tags = _host_tags(host)
        if tags.get("HOST_START"):
            hs = tags["HOST_START"]
            host_start_min = hs if host_start_min is None else min(
                host_start_min, hs)
        if str(tags.get("Credentialed_Scan", "false")).lower() != "true":
            uncredentialed += 1
        n_high = 0
        for item in host.findall("ReportItem"):
            try:
                sev = int(item.get("severity", "0"))
            except ValueError:
                sev = 0
            sev = max(0, min(4, sev))
            sev_counts[sev] += 1
            if sev == 3:
                n_high += 1
            if sev == 4:
                critical_items.append(
                    "%s: %s" % (hname or "?",
                                item.get("pluginName", ""))[:120])
        host_high[hname or "?"] = n_high

    total_high = sev_counts[3]
    avg_high = total_high / len(hosts) if hosts else 0.0

    if sev_counts[4]:
        signals.append("scan-critical-present")
        evidence["critical"] = "; ".join(critical_items[:5])[:300]
        evidence["critical-count"] = str(sev_counts[4])
    if avg_high >= min_high:
        signals.append("scan-high-dense")
        evidence["avg-high-per-host"] = "%.1f" % avg_high
        evidence["total-high"] = str(total_high)
    if uncredentialed:
        signals.append("scan-uncredentialed")
        evidence["uncredentialed-hosts"] = "%d/%d" % (
            uncredentialed, len(hosts))
    if len(hosts) >= many:
        signals.append("scan-many-hosts")
        evidence["host-count"] = str(len(hosts))

    seen: set[str] = set()
    signals = [s for s in signals if not (s in seen or seen.add(s))]

    n_signals = len(signals)
    severity = ("high" if n_signals >= 3 else
                "medium" if n_signals == 2 else
                "low" if n_signals == 1 else "info")
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    counts[severity] = 1
    return {
        "schema": SCHEMA,
        "score": n_signals,
        "severity": severity,
        "signals": signals,
        "evidence": evidence,
        "host_count": len(hosts),
        "severity_totals": {SEV_NAMES[k]: v for k, v in sev_counts.items()},
        "avg_high_per_host": round(avg_high, 2),
        "scan_start": host_start_min,
        "severity_counts": counts,
        "finding_count": 1 if n_signals > 0 else 0,
        "findings": ([{"type": "scan-report-aggregate", "severity": severity,
                       "signals": signals,
                       "evidence": evidence}] if n_signals > 0 else []),
        "clean_count": 0 if n_signals > 0 else 1,
        "note": "the severity belongs to the original scanner (not verification); scans "
                "without credentials tend to miss many findings — "
                "the uncredentialed flag is a caveat; check the scan date",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True, help=".nessus export (XML v2)")
    ap.add_argument("--min-high", type=int, default=5,
                    help="threshold for average high findings per host (default 5)")
    ap.add_argument("--many", type=int, default=50,
                    help="scan-many-hosts threshold (default 50)")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    path = Path(args.file)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        result = triage_text(text, min_high=args.min_high, many=args.many)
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
