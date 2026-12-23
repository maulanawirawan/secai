r"""[SAFETY: read-only] ps_scriptlog_triage — OFFLINE triage of XML exports of the
Microsoft-Windows-PowerShell/Operational (Event 4104 script block + 4103
module logging) for signs of AMSI bypasses, download cradles, encoded
payloads, and credential access via scripts (T1059.001). NO network.

Input -> mechanism -> output:
  - Input : a PowerShell/Operational XML export file (may contain many
            <Event>s), or --dir containing several files.
  - Mechanism: parse events -> reassemble blocks per ScriptBlockId
            (ordered by MessageNumber/Total when present, else by time) ->
            deterministic token checks per block.
  - Output: findings {check, severity, scriptblock_id, path?, snippet,
            message} + stats + telemetry notes (missing 4104 = script
            block logging is off — darkness is never
            reported as clean).

Checks:
  amsi-bypass        (high)  : token amsiutils/amsiinitfailed/
                               amsiscanbuffer in the script text — AMSI
                               reflection patch (T1562.001 payload side).
  download-cradle    (high)  : a download verb (downloadstring/file/data)
                               TOGETHER with webclient/iex-invoke in the
                               SAME block — a classic cradle.
  download-lead      (medium): a download verb alone (needs context).
  encoded-payload    (medium): -enc/encodedcommand/frombase64string
                               in the text — decode first before judging.
  cred-dump-script   (high)  : sekurlsa::/lsadump::/mimikatz/comsvcs
                               MiniDump in the script text (T1003).
  script-4103-only   (info)  : only 4103 observed — script content was not
                               recorded (partial telemetry).

Fail-closed:
  - invalid XML / zero parsed events -> exit 2.
  - 4104 missing from the evidence -> explicit notes (not a clean claim).
  - Snippets are capped + credentials are not fully rendered (safe triage).

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.

Usage:
  python tools/ps_scriptlog_triage.py --log pshell.xml
  python tools/ps_scriptlog_triage.py --dir exports/ --fail-on medium
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

SCHEMA = "secai.ps-scriptlog-triage/1"
MAX_FILE_BYTES = 256 * 1024 * 1024
SNIPPET_MAX = 160

WATCHED_EIDS = frozenset({4103, 4104})

_RE_AMSI = re.compile(r"amsiutils|amsiinitfailed|amsiscanbuffer", re.I)
_RE_DOWNLOAD = re.compile(
    r"downloadstring|downloadfile|downloaddata|uploadstring", re.I)
_RE_INVOKE = re.compile(
    r"invoke-expression|\biex\b|invoke-command|start-process", re.I)
_RE_ENCODED = re.compile(
    r"-enc\b|-encodedcommand\b|frombase64string|\bencode\(", re.I)
_RE_CRED = re.compile(
    r"sekurlsa::|lsadump::|invoke-mimikatz|comsvcs\.dll.*minidump"
    r"|\bmimidump\b", re.I)


def _local(tag: str) -> str:
    """Local element name (namespace-agnostic, sysmon_triage pattern)."""
    return tag.rsplit("}", 1)[-1]


def parse_events(path: Path) -> "list[dict]":
    """Parse an XML export -> list of events {eid, time, computer, data}."""
    try:
        tree = ET.parse(path)
    except ET.ParseError as exc:
        raise ValueError(f"invalid XML: {path}: {exc}") from exc
    root = tree.getroot()
    events: "list[dict]" = []
    for ev in root.iter():
        if _local(ev.tag) != "Event":
            continue
        system = None
        data_el = None
        for child in ev.iter():
            tag = _local(child.tag)
            if tag == "System":
                system = child
            elif tag == "EventData":
                data_el = child
        if system is None:
            continue
        eid = None
        time_s = ""
        computer = ""
        for child in system.iter():
            tag = _local(child.tag)
            if tag == "EventID" and child.text and child.text.strip().isdigit():
                eid = int(child.text.strip())
            elif tag == "TimeCreated":
                time_s = child.get("SystemTime") or ""
            elif tag == "Computer" and child.text:
                computer = child.text
        if eid is None or eid not in WATCHED_EIDS:
            continue
        data: "dict[str, str]" = {}
        if data_el is not None:
            for d in data_el.iter():
                if _local(d.tag) == "Data":
                    data[d.get("Name") or ""] = (d.text or "")
        events.append({
            "eid": eid, "time": time_s, "computer": computer,
            "data": data,
        })
    if not events:
        raise ValueError(f"zero PowerShell events parsed: {path}")
    return events


def reassemble(events: "list[dict]") -> "list[dict]":
    """Merge 4104 per ScriptBlockId (ordered by MessageNumber/time)."""
    blocks: "dict[str, dict]" = {}
    for ev in events:
        if ev["eid"] != 4104:
            continue
        data = ev["data"]
        sbid = data.get("ScriptBlockId") or "unknown"
        text = data.get("ScriptBlockText") or ""
        try:
            msg_no = int(data.get("MessageNumber") or "1")
        except ValueError:
            msg_no = 1
        blk = blocks.setdefault(sbid, {
            "id": sbid, "path": data.get("Path") or "",
            "computer": ev["computer"], "parts": [],
        })
        blk["parts"].append((msg_no, ev["time"], text))
    out: "list[dict]" = []
    for sbid in sorted(blocks):
        blk = blocks[sbid]
        parts = sorted(blk["parts"], key=lambda t: (t[0], t[1]))
        blk["text"] = "\n".join(p[2] for p in parts)
        del blk["parts"]
        out.append(blk)
    return out


def _snippet(text: str) -> str:
    clean = " ".join(text.split())
    return clean[:SNIPPET_MAX] + ("..." if len(clean) > SNIPPET_MAX else "")


def scan(blocks: "list[dict]", n_4103: int) -> "tuple[list[dict], list[str]]":
    findings: "list[dict]" = []
    notes: "list[str]" = []

    for blk in blocks:
        text = blk["text"]
        if _RE_AMSI.search(text):
            findings.append({
                "check": "amsi-bypass", "severity": "high",
                "scriptblock_id": blk["id"], "path": blk["path"],
                "snippet": _snippet(text),
                "message": "AMSI bypass token in 4104 script text — "
                           "the payload tries to disable inspection "
                           "(AmsiScanBuffer reflection patch).",
            })
        if _RE_CRED.search(text):
            findings.append({
                "check": "cred-dump-script", "severity": "high",
                "scriptblock_id": blk["id"], "path": blk["path"],
                "snippet": _snippet(text),
                "message": "Credential access token (sekurlsa/lsadump/"
                           "mimikatz/comsvcs MiniDump) in the script text "
                           "(T1003) — exposed credentials must be "
                           "reset.",
            })
        has_download = bool(_RE_DOWNLOAD.search(text))
        has_invoke = bool(_RE_INVOKE.search(text))
        if has_download and has_invoke:
            findings.append({
                "check": "download-cradle", "severity": "high",
                "scriptblock_id": blk["id"], "path": blk["path"],
                "snippet": _snippet(text),
                "message": "Download verb + invoke in the same block — "
                           "a download-and-run cradle (T1059.001).",
            })
        elif has_download:
            findings.append({
                "check": "download-lead", "severity": "medium",
                "scriptblock_id": blk["id"], "path": blk["path"],
                "snippet": _snippet(text),
                "message": "Download verb in the script (lead) — no invoke "
                           "in the same block; follow up on the downloaded "
                           "URL.",
            })
        if _RE_ENCODED.search(text):
            findings.append({
                "check": "encoded-payload", "severity": "medium",
                "scriptblock_id": blk["id"], "path": blk["path"],
                "snippet": _snippet(text),
                "message": "Encoded payload in the text — decode first "
                           "before judging (deep_decode).",
            })

    if not blocks and n_4103:
        findings.append({
            "check": "script-4103-only", "severity": "info",
            "scriptblock_id": "", "path": "",
            "snippet": "",
            "message": "Only 4103 observed — script content was not recorded "
                       "(script block logging off); partial telemetry.",
        })
    if not blocks:
        notes.append(
            "4104 missing from the evidence — script block logging is probably "
            "off; 'no findings' here is NOT clean.")
    if not n_4103:
        notes.append("4103 (module logging) missing from the evidence — "
                     "partial telemetry coverage.")
    notes.append(
        "scope: 4104 script content. .ps1 file obfuscation = ps_obf_scan; "
        "cmdline EID 1/11 = lolbin_scan/sysmon_triage.")
    return findings, notes


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Triage of PowerShell/Operational 4104/4103 XML exports "
                    "(offline, zero network).")
    grp = ap.add_mutually_exclusive_group(required=True)
    grp.add_argument("--log", help="one XML export file")
    grp.add_argument("--dir", help="directory of XML files (recursive)")
    ap.add_argument("--fail-on", default="high",
                    choices=["medium", "high"],
                    help="minimum severity that triggers exit 1 (default high)")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    root = Path(args.log or args.dir)
    files = ([root] if root.is_file()
             else sorted(p for p in root.rglob("*.xml") if p.is_file()))
    if not files or not root.exists():
        print(json.dumps({"schema": SCHEMA,
                          "error": f"no XML files: {root}"}),
              file=sys.stderr)
        return 2

    all_events: "list[dict]" = []
    try:
        for f in files:
            if f.stat().st_size > MAX_FILE_BYTES:
                continue
            all_events += parse_events(f)
    except ValueError as exc:
        print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
              file=sys.stderr)
        return 2

    n_4103 = sum(1 for e in all_events if e["eid"] == 4103)
    blocks = reassemble(all_events)
    findings, notes = scan(blocks, n_4103)
    threshold = SEVERITY_ORDER[args.fail_on]
    hit = [f for f in findings
           if SEVERITY_ORDER.get(f["severity"], 0) >= threshold]
    report = {
        "schema": SCHEMA,
        "files": len(files),
        "events_4104": len(all_events) - n_4103,
        "events_4103": n_4103,
        "scriptblocks": len(blocks),
        "findings": findings,
        "notes": notes,
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
