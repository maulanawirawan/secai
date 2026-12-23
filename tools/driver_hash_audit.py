"""[SAFETY: read-only] driver_hash_audit — OFFLINE check of Windows kernel
drivers against known vulnerable and abused ones (bring-your-own-vulnerable-
driver attacks). NO network; drivers are read, never loaded.

Inputs:
  --dir DIR     driver files (*.sys), e.g. a copy of System32\\drivers
  --list FILE   CSV or JSON export with a name or path column and, if
                available, SHA256, Version and signature Status
  --rules FILE  the platform's recommended driver block rules, XML form
                (SiPolicy). Optional but strongly advised.

Checks:
  blocked-driver-hash   (critical) hash is on the block rules
  known-abused-hash     (critical) hash is named in a CVE record
  blocked-driver-name   (high) name and version are on the block rules; the
                        rules also ask for a certain signer, which is not
                        verified here
  known-abused-driver   (high) name matches a driver with a CVE for kernel
                        access; the original name inside the file is compared
                        as well, so a renamed copy is found
  driver-in-user-path   (high) loaded from a profile, temp or shared folder
  unsigned-driver       (medium) the export says it is not signed

A name match is a lead: some vendors shipped a fixed driver under the same
name. Versions are compared only where the CVE record states the fixed one.
The built-in list (assets/intel/abused-drivers.json) is short and comes from
CVE records. Without --rules, "nothing found" means "not on that short
list", which the report says.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.

Usage:
  python tools/driver_hash_audit.py --dir C:/Windows/System32/drivers
  Get-CimInstance Win32_SystemDriver | Select Name,PathName | Export-Csv d.csv
  python tools/driver_hash_audit.py --list d.csv --rules blockrules.xml
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
import xml.etree.ElementTree as ET
from functools import lru_cache
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, load_records, read_text, run  # noqa: E402

SCHEMA = "secai.driver-hash-audit/1"
LIST = Path(__file__).resolve().parents[1] / "assets" / "intel" / "abused-drivers.json"
USER_PATH = re.compile(r"\\(users|temp|tmp|programdata|public|perflogs|\$recycle\.bin)\\", re.I)
MAX_DRIVER = 128 * 1024 * 1024


@lru_cache(maxsize=1)
def known() -> tuple[dict, list]:
    doc = json.loads(LIST.read_text(encoding="utf-8"))
    return doc["names"], sorted(doc["sha256"])


def _ver(s) -> "tuple[int, ...] | None":
    m = re.match(r"\s*(\d+(?:[.,]\s*\d+){1,3})", str(s or ""))
    if not m:
        return None
    v = tuple(int(x) for x in re.split(r"[.,]\s*", m.group(1)))
    return v + (0,) * (4 - len(v))


def pe_facts(data: bytes) -> "dict | None":
    """Hashes, version and original name of a PE file; None when it is not one."""
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0" or len(data) < pe + 24 + 160:
        return None
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic not in (0x10B, 0x20B):
        return None
    check, sec = opt + 64, opt + (128 if magic == 0x10B else 144)
    off, size = struct.unpack_from("<II", data, sec)
    end = off if size and off <= len(data) else len(data)
    image = data[:check] + data[check + 4:sec] + data[sec + 8:end] + (data[end + size:] if end != len(data) else b"")
    image += b"\0" * (-len(data) % 8 if end == len(data) else 0)  # signing pads the file to 8 bytes
    out = {"sha256": hashlib.sha256(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
           "image_sha256": hashlib.sha256(image).hexdigest(), "image_sha1": hashlib.sha1(image).hexdigest(),
           "version": None, "original": None, "signed": bool(size)}
    i = data.find(b"\xbd\x04\xef\xfe")
    if i >= 0 and len(data) >= i + 16:
        ms, ls = struct.unpack_from("<II", data, i + 8)
        out["version"] = f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
    key = "OriginalFilename\0".encode("utf-16-le")
    i = data.find(key)
    if i >= 0:
        text = data[i + len(key):i + len(key) + 520].decode("utf-16-le", "ignore").lstrip("\0").split("\0")[0]
        out["original"] = text.strip() or None
    return out


def load_rules(path: str) -> tuple[dict, list[dict]]:
    """SiPolicy XML -> ({hash: rule name}, [{file, low, high, name}])."""
    text = read_text(path)
    if "<!DOCTYPE" in text:
        raise InputError(f"XML with a DTD is refused: {path}")
    try:
        root = ET.fromstring(re.sub(r"^\s*<\?xml[^>]*\?>", "", text))
    except ET.ParseError as exc:
        raise InputError(f"invalid XML: {path}: {exc}") from exc
    hashes, names = {}, []
    for el in root.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag not in ("Deny", "FileAttrib"):
            continue
        label = el.get("FriendlyName") or el.get("ID") or "rule"
        if el.get("Hash"):
            hashes[el.get("Hash").lower()] = label
        elif el.get("FileName") and el.get("FileName") != "*":
            names.append({"file": el.get("FileName").lower(), "low": _ver(el.get("MinimumFileVersion")),
                          "high": _ver(el.get("MaximumFileVersion")), "name": label})
    if not hashes and not names:
        raise InputError(f"no deny rules in {path}; the SiPolicy XML form is expected")
    return hashes, names


def judge(d: dict, rules: "tuple[dict, list] | None") -> list[dict]:
    """One driver {label, names, path, hashes, version, status} -> findings."""
    names_known, hashes_known = known()
    out, label = [], d["label"]
    if rules:
        hit = next((rules[0][h] for h in d["hashes"] if h in rules[0]), None)
        if hit:
            return [finding("blocked-driver-hash", "critical", f"{label} is on the block rules by hash ({hit})", driver=label)]
    h = next((x for x in d["hashes"] if x in hashes_known), None)
    if h:
        return [finding("known-abused-hash", "critical", f"{label} has a hash named in a CVE record ({h[:16]}…)", driver=label)]
    v = _ver(d["version"])
    if rules:
        for r in rules[1]:
            if r["file"] in d["names"] and not (v and r["high"] and v > r["high"]) and not (v and r["low"] and v < r["low"]):
                out.append(finding("blocked-driver-name", "high" if v else "medium", f"{label} (version {d['version'] or 'unknown'}) "
                                   f"matches the block rule {r['name']!r}; the signer is not verified here", driver=label))
                break
    n = next((x for x in d["names"] if x in names_known), None)
    if n and not out:
        k = names_known[n]
        if not (k.get("fixed") and v and v >= _ver(k["fixed"])):
            shown = f" (original name {n})" if n not in label.lower() else ""
            out.append(finding("known-abused-driver", "high", f"{label}{shown}: {k['what']}, {k['cve']}", driver=label, cve=k["cve"]))
    if d["path"] and USER_PATH.search(d["path"]):
        out.append(finding("driver-in-user-path", "high", f"{label} is loaded from {d['path']}", driver=label))
    if re.search(r"not\s*signed|unsigned|hashmismatch|nottrusted", str(d["status"] or ""), re.I):
        out.append(finding("unsigned-driver", "medium", f"{label}: signature status {d['status']}", driver=label))
    return out


def _col(r: dict, *names: str) -> str:
    low = {re.sub(r"[\s_]", "", str(k)).lower(): v for k, v in r.items()}
    return next((str(low[n]).strip() for n in names if low.get(n)), "")


def collect(args):
    rules = load_rules(args.rules) if args.rules else None
    drivers, unreadable = [], 0
    if args.dir:
        root = Path(args.dir)
        files = sorted(p for p in root.rglob("*") if p.suffix.lower() == ".sys") if root.is_dir() else []
        if not files:
            raise InputError(f"no .sys files in {args.dir}")
        for p in files:
            try:
                f = pe_facts(p.read_bytes()) if p.stat().st_size <= MAX_DRIVER else None
            except OSError:
                f = None
            if f is None:
                unreadable += 1
                continue
            drivers.append({"label": p.name, "names": {p.name.lower(), (f["original"] or "").lower()} - {""}, "path": "",
                            "hashes": [f["image_sha256"], f["image_sha1"], f["sha256"], f["sha1"]], "version": f["version"], "status": ""})
    if args.list:
        for r in load_records(args.list)[0]:
            path = _col(r, "pathname", "path", "imagepath", "fullname", "drivermodulename", "imageloaded")
            name = _col(r, "name", "drivername", "modulename", "displayname")
            if not path and not name:
                continue
            base = re.split(r"[\\/]", path.strip('"'))[-1] if path else name
            hs = _col(r, "sha256", "hash", "hashes", "sha1", "authentihash")
            drivers.append({"label": base or name, "names": {base.lower(), name.lower(), name.lower() + ".sys"} - {"", ".sys"},
                            "path": path, "hashes": [h.lower() for h in re.findall(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40})\b", hs)],
                            "version": _col(r, "fileversion", "version"), "status": _col(r, "status", "signaturestatus", "signature")})
    if not drivers:
        raise InputError("no drivers found; give --dir with .sys files or --list with a Name or PathName column")
    findings = [f for d in drivers for f in judge(d, rules)]
    notes = []
    if not rules:
        notes.append(f"no block rules given: only {len(known()[0])} names and {len(known()[1])} hashes from CVE records were compared")
    if unreadable:
        notes.append(f"{unreadable} .sys file(s) could not be read as drivers; their state is unknown")
    if args.list and not any(d["hashes"] for d in drivers):
        notes.append("the list has no hashes: a renamed driver cannot be recognised; prefer --dir")
    return findings, {"drivers": len(drivers), "unreadable": unreadable,
                      "block_rules": len(rules[0]) + len(rules[1]) if rules else 0}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--dir", help="directory with .sys files")
        ap.add_argument("--list", help="CSV or JSON export of installed drivers")
        ap.add_argument("--rules", help="recommended driver block rules (SiPolicy XML)")
    return run(argv, doc="Offline check for vulnerable and abused Windows drivers.", schema=SCHEMA,
               configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
