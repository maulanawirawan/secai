r"""[AUDIT: read-only] killswitch_triage — OFFLINE triage of collected
telemetry against a database of ransomware kill-switch indicators
(mutexes/named pipes, kill-switch domains), plus rendering of a mutex "vaccination"
manifest & sinkhole candidates.

Source premise extracted: some ransomware families CHECK
external conditions before encrypting (kill switches) — a named mutex already
exists, a certain domain RESOLVES (WannaCry-style), a marker key/file
exists. Detection side: the appearance of those indicators in collected telemetry
is a strong lead that "ransomware X is/was trying to run"; the
defence side: pre-creating the mutex (vaccination) and registering/sinkholing the domain
activates its kill switch. Both are deterministic and OFFLINE
(not a malware detonation tool — dynamic sandboxes stay outside this class).

Explicit scope split:
  - dns_log_triage   : DNS DGA/entropy/beacon/volume (pattern analysis);
    this tool ONLY does EXACT DOMAIN matching from the DB (zero-FP) — generic
    patterns stay in dns_log_triage's scope.
  - sysmon_triage    : general process/access EID triage; this tool focuses on
    EID 17/18 (PipeCreated/Connected) + cmdline/scriptblock for
    named mutex/pipe indicators from the DB.
  - packer_scan/win_persist_triage: the binary/persistence side, not
    kill-switch.

Input -> mechanism -> output:
  - Input : --events FILE  — a Windows Event XML export (Sysmon/
            PowerShell; one file may hold many <Event> blocks). Fields
            read: EventID 17/18 -> PipeName; EventID 1 ->
            CommandLine; EventID 4104 -> ScriptBlockText.
            --dns FILE    — a text DNS query log (free-form lines; domain
            tokens are extracted from each line, qname=xxx is supported too).
            --db FILE     — an extra indicator DB (JSON), APPENDED to the
            built-in seed; dedup (family,type,value).
  - Mechanism: EXACT/exotic-substring matching — mutex/pipe names
    are matched exactly (\??\ prefix normalised, case-insensitive)
    on PipeName, and as substrings on CommandLine/ScriptBlockText
    (exotic DB strings; practical FPs are zero); kill-switch domains are matched
    EXACTLY case-insensitive (without a trailing dot) on DNS tokens.
            Registry/file indicators are counted as
    "no-channel" (reported, NEVER treated as clean).
  - Output: findings.json (secai contract) + vaccination_manifest
    (mutexes to pre-create per family) + sinkhole_candidates
    (domains); meta counts parsed events/lines, no-channel
    indicators, built-in vs extra DB.

Verdict: a match = proof the string EXISTS in the collected artefacts ->
status confirmed, verdict L2 REPRODUCED (line/event evidence; an
"active attack" claim needs context, not L3). Values are never printed
in full when they look like credentials (all DB indicators are public).

Fail-closed: missing file / XML & logs not parseable at all ->
exit 2; broken event blocks are counted in meta, not silently dropped;
without --events and --dns -> exit 2 (no telemetry = no
conclusion).

Usage:
  python tools/killswitch_triage.py --events sysmon.xml --out f.json
  python tools/killswitch_triage.py --dns queries.log --db ext.json
Exit: 0 clean (with notes), 1 matches present, 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from findings import make_finding, write_findings  # noqa: E402

SCHEMA = "secai.killswitch-triage/1"
MAX_FILE_BYTES = 16 * 1024 * 1024

# Built-in seed — public IOC constants (concept attribution #0691, source skill
# Apache-2.0; mutex/domain strings = public technical facts
# quoted by the skill + albertzsigovits malware-mutex). MINIMAL, not
# comprehensive.
SEED_DB = {
    "families": [
        {"family": "WannaCry", "indicators": [
            {"type": "mutex", "value": "Global\\MsWinZonesCacheCounterMutexA"},
            {"type": "mutex", "value": "Global\\MsWinZonesCacheCounterMutexB"},
            {"type": "domain",
             "value": "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com"},
            {"type": "domain",
             "value": "fferfsodp9ifjaposdfjhgosurijfaewrwergwea.com"},
        ]},
        {"family": "Conti", "indicators": [
            {"type": "mutex", "value": "Global\\kasKDJSAFJauisiudUASIIQWUA82"},
        ]},
        {"family": "Ryuk", "indicators": [
            {"type": "mutex", "value": "Global\\YOURPRODUCT_MUTEX"},
        ]},
        {"family": "Maze", "indicators": [
            {"type": "mutex", "value": "Global\\JhbGjhBsSQjz"},
        ]},
    ]
}

IND_TYPES = ("mutex", "pipe", "domain", "registry", "file")
CHANNEL_TYPES = ("mutex", "pipe", "domain")

RE_DOMAIN_TOKEN = re.compile(
    r"(?=.{4,253}\b)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9]"
    r"(?:[a-z0-9-]*[a-z0-9])?)+\b",
    re.I,
)
RE_QNAME = re.compile(r"qname=([a-z0-9.\-]+)", re.I)

RE_EVENT_BLOCK = re.compile(r"<Event\b.*?</Event>", re.S | re.I)
RE_XML_UNESCAPE = re.compile(r"&(lt|gt|quot|apos);")


def _xml_unescape(text: str) -> str:
    """Unescape basic XML entities (amp last, safe order)."""
    table = {"lt": "<", "gt": ">", "quot": '"', "apos": "'"}
    out = RE_XML_UNESCAPE.sub(lambda m: table[m.group(1)], text)
    return out.replace("&amp;", "&")


def _data_field(xml: str, name: str) -> str:
    """Take the value of <Data Name="name">...</Data> (Windows Event
    XML convention); self-closing = an empty string."""
    m = re.search(
        r"<Data\s+Name=[\"']" + re.escape(name) + r"[\"']\s*/?>"
        r"(?:(.*?)</Data>)?", xml, re.S | re.I)
    if not m:
        return ""
    return _xml_unescape(m.group(1) or "").strip()


def _tag_text(xml: str, tag: str) -> str:
    """Take the text of the first <Tag> (no xml.etree dependency so
    semi-broken event blocks can still be scanned per regex)."""
    pat = re.compile(
        r"<" + tag + r"(?:\s[^>]*)?>(.*?)</" + tag + r">", re.S | re.I)
    m = pat.search(xml)
    if not m:
        return ""
    return _xml_unescape(m.group(1)).strip()


def _norm_obj_name(value: str) -> str:
    """Normalise kernel object names: drop the Windows device-path prefix."""
    v = value.strip().strip('"')
    for pref in ("\\??\\", "\\\\.\\", "\\Device\\"):
        if v.lower().startswith(pref.lower()):
            v = v[len(pref):]
    return v.lower()


def load_db(extra_path: str | None) -> tuple[list[dict], dict]:
    """Merge the seed + the extra DB; the same family = overwritten (replace).
    Returns (entries, meta). Entry: {family, type, value}."""
    families: dict[str, list[dict]] = {}
    meta = {"seed_families": 0, "extra_families": 0,
            "extra_invalid": 0, "dup_dropped": 0}
    for fam in SEED_DB["families"]:
        families[fam["family"]] = list(fam["indicators"])
        meta["seed_families"] += 1
    if extra_path:
        raw = Path(extra_path).read_bytes()
        if len(raw) > MAX_FILE_BYTES:
            raise SystemExit(2)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise SystemExit(2)
        if not isinstance(data, dict) or not isinstance(
                data.get("families"), list):
            raise SystemExit(2)
        for fam in data["families"]:
            if (not isinstance(fam, dict) or not fam.get("family")
                    or not isinstance(fam.get("indicators"), list)):
                meta["extra_invalid"] += 1
                continue
            families[fam["family"]] = [
                ind for ind in fam["indicators"]
                if isinstance(ind, dict) and ind.get("type") in IND_TYPES
                and isinstance(ind.get("value"), str) and ind["value"]
            ]
            meta["extra_families"] += 1
    entries: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for family, inds in families.items():
        for ind in inds:
            # dedup per (type, value) across families — the same value twice
            # = two noise findings for one event; the first family
            # (the seed) wins
            key = (ind["type"], ind["value"].lower())
            if key in seen:
                meta["dup_dropped"] += 1
                continue
            seen.add(key)
            entries.append({
                "family": family,
                "type": ind["type"],
                "value": ind["value"],
            })
    return entries, meta


def parse_dns_file(path: str) -> tuple[list[str], dict]:
    """Extract domain tokens from free-form DNS log lines (deterministic)."""
    raw = Path(path).read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        raise SystemExit(2)
    text = raw.decode("utf-8", "replace")
    domains: list[str] = []
    meta = {"lines": 0, "binary": False}
    if "\x00" in text[:8192]:
        meta["binary"] = True
        return [], meta
    for line in text.splitlines():
        meta["lines"] += 1
        if not line.strip():
            continue
        hit = ""
        m = RE_QNAME.search(line)
        if m:
            hit = m.group(1)
        else:
            for tok in RE_DOMAIN_TOKEN.findall(line):
                # the longest domain token in a line = the qname candidate
                if len(tok) > len(hit):
                    hit = tok
        if hit:
            hit = hit.strip(".").lower()
            if "." in hit:
                domains.append(hit)
    return domains, meta


def parse_events_file(path: str) -> tuple[list[dict], dict]:
    """Parse Windows XML <Event> blocks; returns observations per event."""
    raw = Path(path).read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        raise SystemExit(2)
    text = raw.decode("utf-8", "replace")
    events: list[dict] = []
    meta = {"blocks": 0, "events_parsed": 0, "unparsed": 0,
            "binary": False}
    if "\x00" in text[:8192]:
        meta["binary"] = True
        return [], meta
    for block in RE_EVENT_BLOCK.finditer(text):
        meta["blocks"] += 1
        xml = block.group(0)
        eid_raw = _tag_text(xml, "EventID")
        try:
            eid = int(eid_raw)
        except ValueError:
            meta["unparsed"] += 1
            continue
        ev: dict = {"eid": eid, "idx": meta["blocks"] - 1}
        if eid in (17, 18):
            ev["pipe_name"] = _data_field(xml, "PipeName")
        elif eid in (1, 4688):
            ev["command_line"] = _data_field(xml, "CommandLine") or \
                _data_field(xml, "NewProcessName")
        elif eid == 4104:
            ev["script_block"] = _data_field(xml, "ScriptBlockText")
        else:
            continue
        meta["events_parsed"] += 1
        events.append(ev)
    if meta["blocks"] == 0:
        # not a Windows XML export at all -> input error (fail-closed)
        raise SystemExit(2)
    return events, meta


def match(events: list[dict], domains: list[str],
          entries: list[dict]) -> tuple[list[dict], dict]:
    """Match the DB vs telemetry. Returns (matches, notes_meta)."""
    matches: list[dict] = []
    no_channel = []
    domain_set = set(domains)
    for ent in entries:
        typ, val = ent["type"], ent["value"]
        if typ not in CHANNEL_TYPES:
            no_channel.append(ent)
            continue
        if typ == "domain":
            want = val.strip(".").lower()
            if want in domain_set:
                matches.append({"channel": "dns", "type": typ,
                                "family": ent["family"], "value": val,
                                "mode": "exact"})
            continue
        # mutex/pipe: PipeName exact; cmdline/scriptblock substring
        want = _norm_obj_name(val)
        for ev in events:
            if ev.get("pipe_name"):
                if _norm_obj_name(ev["pipe_name"]) == want:
                    matches.append({"channel": "event", "type": typ,
                                    "family": ent["family"], "value": val,
                                    "mode": "pipe-exact",
                                    "event_idx": ev["idx"],
                                    "eid": ev["eid"]})
            hay = ev.get("command_line") or ev.get("script_block") or ""
            if hay and want in _norm_obj_name(hay):
                matches.append({"channel": "event", "type": typ,
                                "family": ent["family"], "value": val,
                                "mode": "cmd-substring",
                                "event_idx": ev["idx"],
                                "eid": ev["eid"]})
    return matches, {"indicators_without_channel": len(no_channel),
                     "no_channel_types": sorted({e["type"] for e in no_channel})}


def build_output(matches: list[dict], entries: list[dict],
                 dns_meta: dict, ev_meta: dict, db_meta: dict,
                 db_extra: str | None) -> tuple[list[dict], dict]:
    findings: list[dict] = []
    for m in matches:
        where = (f"domain exact-match di log DNS"
                 if m["channel"] == "dns"
                 else f"EID {m.get('eid')} event#{m.get('event_idx')} "
                      f"mode {m['mode']}")
        findings.append(make_finding(
            tool="killswitch_triage",
            title=f"kill-switch {m['type']} of family {m['family']}",
            severity="high",
            description=(
                f"Ransomware kill-switch indicator of {m['family']} "
                f"({m['type']}: {m['value']}) found in telemetry "
                f"({where}). An exact/exotic match vs the DB — a strong lead "
                f"that 'this family is running/trying'; verify the context "
                f"(process, host, time) before responding."),
            recommendation=(
                "Confirm the source host/process; if real: isolate it "
                "before mass encryption. Defence side: mutexes of this type "
                "can be pre-created (vaccination), domains of this type can "
                "be sinkholed — see vaccination_manifest."),
            file_path=None,
            param=m["value"],
            status="confirmed",
            evidence_kind="artifact-match",
            verdict=2,
            confidence=0.85,
            finding_class="detection",
            extra={"family": m["family"], "type": m["type"],
                   "channel": m["channel"], "mode": m["mode"]},
        ))
    manifest = {
        "mutexes_to_precreate": sorted({
            e["value"] for e in entries
            if e["type"] in ("mutex", "pipe")
        }),
        "sinkhole_candidates": sorted({
            e["value"] for e in entries if e["type"] == "domain"
        }),
        "note": ("mutexes do not survive a reboot — re-apply at startup; "
                 "vaccination = a SUPPLEMENTARY layer, not the main defence "
                 "(not every family has a kill switch)"),
    }
    meta = {
        "schema": SCHEMA,
        "db_seed_families": db_meta["seed_families"],
        "db_extra_families": db_meta["extra_families"],
        "db_extra_invalid": db_meta["extra_invalid"],
        "db_dup_dropped": db_meta["dup_dropped"],
        "db_source": "seed+extra" if db_extra else "seed",
        "events_meta": ev_meta,
        "dns_meta": dns_meta,
        "db_indicators": len(entries),
        "indicators_without_channel": None,  # filled in by the caller
        "no_channel_types": None,
        "matches": len(matches),
        "verdict_note": "L2 REPRODUCED — the string is proven to exist in the artefacts",
    }
    meta["vaccination_manifest"] = manifest
    return findings, meta


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="ransomware kill-switch triage (offline, DB-based)")
    ap.add_argument("--events", help="Windows XML export (Sysmon/PS)")
    ap.add_argument("--dns", help="DNS query log (text)")
    ap.add_argument("--db", help="extra indicator DB JSON (append)")
    ap.add_argument("--out", default="findings.json")
    args = ap.parse_args(argv)

    if not args.events and not args.dns:
        print("[killswitch_triage] no --events/--dns: no "
              "telemetry -> no conclusion (fail-closed)",
              file=sys.stderr)
        return 2

    try:
        entries, db_meta = load_db(args.db)
    except (SystemExit, OSError):
        print("[killswitch_triage] invalid --db (not a JSON DB of "
              "families/indicators or too large)", file=sys.stderr)
        return 2

    events: list[dict] = []
    ev_meta: dict = {}
    domains: list[str] = []
    dns_meta: dict = {}
    ok = False
    if args.events:
        try:
            events, ev_meta = parse_events_file(args.events)
            ok = True
        except (SystemExit, OSError):
            print(f"[killswitch_triage] --events {args.events} could not "
                  "be parsed as Windows XML (fail-closed)",
                  file=sys.stderr)
            return 2
    if args.dns:
        try:
            domains, dns_meta = parse_dns_file(args.dns)
            ok = True
        except (SystemExit, OSError):
            print(f"[killswitch_triage] --dns {args.dns} unreadable "
                  "or too large (fail-closed)",
                  file=sys.stderr)
            return 2
    if not ok:
        return 2

    matches, nc_meta = match(events, domains, entries)
    findings, meta = build_output(matches, entries, dns_meta, ev_meta,
                                  db_meta, args.db)
    meta["indicators_without_channel"] = nc_meta["indicators_without_channel"]
    meta["no_channel_types"] = nc_meta["no_channel_types"]
    write_findings(args.out, findings, meta)
    if matches:
        print(f"[killswitch_triage] {len(matches)} kill-switch matches "
              f"-> {args.out}")
        return 1
    print(f"[killswitch_triage] clean ({len(entries)} DB indicators, "
          f"{ev_meta.get('events_parsed', 0)} event + "
          f"{len(domains)} DNS queries scanned) -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
