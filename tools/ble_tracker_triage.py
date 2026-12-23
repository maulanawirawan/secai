r"""[SAFETY: read-only] ble_tracker_triage — OFFLINE triage of Bluetooth Low
Energy scan logs for unknown location trackers travelling along
with a person (AirTag/Find My, SmartTag, Tile, Chipolo, Google's Find
My Device network). NO network and no radio: it only reads logs that
were already recorded (nRF Connect CSV, bluetoothctl/btmon, scanner app
exports, or your own JSON/JSONL).

Input: --scan FILE (repeatable; one file = one session/location, or a
`location`/`session` column per row). Recognised columns (flexible
names, case-insensitive):
  time|timestamp|ts        ISO-8601 or epoch (seconds/milliseconds)
  address|mac|addr|id      advertising address/identity
  rssi                     optional
  manufacturer|mfg|manufacturer_data   hex, may start with a company id
                           little-endian (4c00...) or a dict {"76": "12.."}
  company|company_id       optional when mfg has no company id
  service_uuids|uuids      list/text of 16-bit UUIDs
  service_data|svc_data    hex or a dict {uuid: hex}
  location|session|place   optional location label

Classification (from the advertisement shape, not the name):
  apple-findmy-separated : Apple (0x004C) type 0x12 full length —
                           a Find My device SEPARATED from its owner
                           (someone else's AirTag being carried along)
  apple-findmy-nearby    : Apple type 0x12 short form (owner nearby)
  samsung-smarttag       : service data UUID 0xFD5A
  tile                   : UUID 0xFEED/0xFEEC
  chipolo                : UUID 0xFE33
  google-fmdn            : service data 0xFEAA frame 0x40/0x41

Checks (verdict = LEAD):
  tracker-following (high)  : the same tracker (separated/ third-party tag)
                              seen for >= --min-span minutes
                              OR at >= 2 different locations
  tracker-recurring (medium): the same tracker in >= 2 separate recordings
                              > 5 minutes apart but below the following threshold
  tracker-nearby    (low)   : a tracker seen once (common in crowded places)

Honestly reported limits: AirTag/SmartTag addresses rotate (up to
daily) so one tracker can show up as several IDs; the absence of
findings is no guarantee that there is no tracker (tags can be silent/out of range).

Exit: 0 no findings >= --fail-on; 1 findings >= --fail-on (default
high); 2 input error (zero BLE records parsed).

Usage:
  python tools/ble_tracker_triage.py --scan home.csv --scan office.csv
  python tools/ble_tracker_triage.py --scan walk.jsonl --min-span 20
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

SCHEMA = "secai.ble-tracker-triage/1"
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
MAX_BYTES = 256 * 1024 * 1024
APPLE = 0x004C
FOLLOWING_CLASSES = frozenset({"apple-findmy-separated", "samsung-smarttag",
                               "tile", "chipolo", "google-fmdn"})
UUID_CLASSES = {"fd5a": "samsung-smarttag", "feed": "tile",
                "feec": "tile", "fe33": "chipolo"}
HEX_RE = re.compile(r"[^0-9a-fA-F]")
UUID16_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{4})\b|0000([0-9a-fA-F]{4})"
                       r"-0000-1000-8000-00805f9b34fb", re.I)

FIELD_ALIASES = {
    "time": ("time", "timestamp", "ts", "date", "datetime"),
    "address": ("address", "mac", "addr", "id", "device", "bdaddr"),
    "rssi": ("rssi",),
    "mfg": ("manufacturer", "mfg", "manufacturer_data", "manufacturerdata",
            "mfr_data"),
    "company": ("company", "company_id", "companyid"),
    "uuids": ("service_uuids", "uuids", "services", "serviceuuids"),
    "svc": ("service_data", "svc_data", "servicedata"),
    "location": ("location", "session", "place", "site"),
}


@dataclass
class Sighting:
    when: dt.datetime | None
    address: str
    klass: str
    location: str
    rssi: str = ""


@dataclass
class Track:
    klass: str
    address: str
    sightings: list[Sighting] = field(default_factory=list)


def _hex(value) -> str:
    return HEX_RE.sub("", str(value or "")).lower()


def _get(row: dict, key: str):
    low = {str(k).strip().lower(): v for k, v in row.items()}
    for alias in FIELD_ALIASES[key]:
        if alias in low and low[alias] not in (None, ""):
            return low[alias]
    return None


def parse_time(value) -> dt.datetime | None:
    if value in (None, ""):
        return None
    s = str(value).strip()
    if re.fullmatch(r"\d{9,13}(?:\.\d+)?", s):
        t = float(s)
        if t > 1e11:
            t /= 1000.0
        return dt.datetime.fromtimestamp(t, tz=dt.timezone.utc)
    try:
        d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def uuid16(key) -> str:
    """'fd5a' | '0xFD5A' | '0000fd5a-0000-1000-8000-00805f9b34fb' -> 'fd5a'"""
    h = _hex(key)
    if len(h) == 32 and h.endswith("00001000800000805f9b34fb"):
        return h[4:8]
    return h[-4:]


def classify(row: dict) -> str | None:
    mfg = _get(row, "mfg")
    company = _get(row, "company")
    payloads: list[tuple[int | None, str]] = []
    if isinstance(mfg, dict):
        for k, v in mfg.items():
            try:
                cid = int(str(k), 0) if not str(k).isdigit() else int(k)
            except ValueError:
                cid = None
            payloads.append((cid, _hex(v)))
    elif mfg:
        h = _hex(mfg)
        cid = None
        if company not in (None, ""):
            try:
                cid = int(str(company), 0)
            except ValueError:
                cid = None
        elif len(h) >= 4:
            cid = int(h[2:4] + h[0:2], 16)  # company id little-endian
            h = h[4:]
        payloads.append((cid, h))
    for cid, h in payloads:
        if cid == APPLE and h.startswith("12"):
            length = int(h[2:4], 16) if len(h) >= 4 else 0
            return ("apple-findmy-separated" if length >= 0x19
                    else "apple-findmy-nearby")
    svc = _get(row, "svc")
    svc_items: list[tuple[str, str]] = []
    if isinstance(svc, dict):
        svc_items = [(uuid16(k), _hex(v)) for k, v in svc.items()]
    elif svc:
        h = _hex(svc)
        if len(h) >= 4:  # uuid16 little-endian at the front
            svc_items = [(h[2:4] + h[0:2], h[4:])]
    for uuid, data in svc_items:
        if uuid == "feaa" and data[:2] in ("40", "41"):
            return "google-fmdn"
        if uuid in UUID_CLASSES:
            return UUID_CLASSES[uuid]
    uuids = _get(row, "uuids")
    if uuids:
        text = " ".join(uuids) if isinstance(uuids, list) else str(uuids)
        for m in UUID16_RE.finditer(text):
            u = (m.group(1) or m.group(2) or "").lower()
            if u in UUID_CLASSES:
                return UUID_CLASSES[u]
    return None


def load_rows(path: Path) -> list[dict]:
    if not path.is_file():
        raise ValueError(f"file not found: {path}")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"file too large: {path}")
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    s = text.lstrip()
    if s.startswith("["):
        data = json.loads(s)
        return [r for r in data if isinstance(r, dict)]
    if s.startswith("{"):
        rows = []
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    rows.append(obj)
        return rows
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    return [dict(r) for r in csv.DictReader(io.StringIO(text),
                                            dialect=dialect)]


def analyze(tracks: dict[tuple[str, str], Track], min_span: int
            ) -> list[dict]:
    findings = []
    for (klass, addr), tr in sorted(tracks.items()):
        times = sorted(s.when for s in tr.sightings if s.when)
        span = ((times[-1] - times[0]).total_seconds() / 60) if \
            len(times) >= 2 else 0.0
        locations = sorted({s.location for s in tr.sightings if s.location})
        base = {"tracker": klass, "address": addr,
                "sightings": len(tr.sightings),
                "span_minutes": round(span, 1), "locations": locations,
                "first_seen": times[0].isoformat() if times else None,
                "last_seen": times[-1].isoformat() if times else None}
        follows = klass in FOLLOWING_CLASSES
        if follows and (span >= min_span or len(locations) >= 2):
            findings.append({
                "check": "tracker-following", "severity": "high",
                "message": f"{klass} {addr} seen {len(tr.sightings)}x "
                           f"over {span:.0f} minutes at {len(locations) or 1}"
                           " location(s) — may be travelling with you; check bags/"
                           "vehicles, enable tracker alerts on your phone",
                **base})
        elif follows and span > 5:
            findings.append({
                "check": "tracker-recurring", "severity": "medium",
                "message": f"{klass} {addr} seen repeatedly over "
                           f"{span:.0f} minutes (below the {min_span} threshold)",
                **base})
        else:
            findings.append({
                "check": "tracker-nearby", "severity": "low",
                "message": f"{klass} {addr} seen — normal in crowded "
                           "places if only once", **base})
    return findings


def main(argv: "list[str] | None" = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(
        description="OFFLINE triage of BLE scan logs for unknown location "
                    "trackers — read-only.")
    ap.add_argument("--scan", type=Path, action="append", required=True)
    ap.add_argument("--min-span", type=int, default=30,
                    help="minimum minutes for 'following' (default 30)")
    ap.add_argument("--fail-on", choices=["low", "medium", "high"],
                    default="high")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    tracks: dict[tuple[str, str], Track] = {}
    total = classified = 0
    no_time = 0
    try:
        for path in args.scan:
            for row in load_rows(path):
                total += 1
                addr = str(_get(row, "address") or "").strip().lower()
                klass = classify(row)
                if not addr or not klass:
                    continue
                classified += 1
                when = parse_time(_get(row, "time"))
                if when is None:
                    no_time += 1
                loc = str(_get(row, "location") or path.stem)
                tr = tracks.setdefault((klass, addr), Track(klass, addr))
                tr.sightings.append(Sighting(when, addr, klass, loc,
                                             str(_get(row, "rssi") or "")))
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if total == 0:
        print("error: zero BLE records parsed", file=sys.stderr)
        return 2
    findings = analyze(tracks, args.min_span)
    notes = ["AirTag/SmartTag addresses rotate: one tracker can show up "
             "as several IDs; no findings is no guarantee of being tracker-free"]
    if no_time:
        notes.append(f"{no_time} tracker records without a valid time: "
                     "duration cannot be computed for those records")
    report = {"schema": SCHEMA,
              "stats": {"records": total, "tracker_records": classified,
                        "trackers": len(tracks),
                        "findings": len(findings)},
              "verdict": "lead" if any(RANK[f["severity"]] >= 2
                                       for f in findings) else
              "no-following-tracker",
              "findings": findings, "notes": notes}
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    if args.json or args.out:
        print(text)
    else:
        for f in findings:
            print(f"[{f['severity'].upper():6}] {f['check']}: {f['message']}")
        print(f"-- {total} records, {len(tracks)} trackers; "
              f"verdict={report['verdict']}")
        for n in notes:
            print(f"note: {n}")
    return 1 if any(RANK[f["severity"]] >= RANK[args.fail_on]
                    for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
