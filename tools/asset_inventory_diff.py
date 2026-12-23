"""[SAFETY: read-only] asset_inventory_diff — OFFLINE comparison of two
inventories: what you think you have, and what was seen. NO network.

Niche vs existing code: lan_watch watches one network over time,
asset_criticality_score rates known assets. This tool reconciles two lists
from different sources, whatever their column order.

Input: --known FILE and --seen FILE, CSV or JSON. An asset is recognised by the
first column both lists have, in this order: serial number, MAC address, host
name (without its domain), IP address.

Checks: unknown-asset (high; seen, but in no inventory), missing-asset (medium;
in the inventory, but not seen), changed-asset (medium; a shared column such as
operating system, owner or IP differs), duplicate-asset (low).

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, load_records, run  # noqa: E402

SCHEMA = "secai.asset-inventory-diff/1"
KEYS = (("serial", ("serial", "serialnumber", "serialno")), ("mac", ("mac", "macaddress", "physicaladdress", "hwaddr")),
        ("host", ("hostname", "host", "name", "computername", "device", "devicename", "fqdn")), ("ip", ("ip", "ipaddress", "ipv", "address")))
IGNORE = {"lastseen", "firstseen", "lastscan", "timestamp", "time", "date", "id", "notes", "comment", "source"}


def _k(s) -> str:
    return re.sub(r"[^a-z]", "", str(s).lower())


def _norm(kind: str, v) -> str:
    s = str(v or "").strip().lower()
    if kind == "mac":
        return re.sub(r"[^0-9a-f]", "", s)
    return s.split(".")[0] if kind == "host" and not re.fullmatch(r"[\d.]+", s) else s


def load(path: str) -> list[dict]:
    return [{_k(k): str(v or "").strip() for k, v in r.items()} for r in load_records(path)[0]]


def collect(args):
    a, b = load(args.known), load(args.seen)
    ca, cb = set().union(*a), set().union(*b)
    key = next(((kind, next(n for n in names if n in ca), next(n for n in names if n in cb)) for kind, names in KEYS
                if set(names) & ca and set(names) & cb), None)
    if not key:
        raise InputError("the two lists share no serial, MAC, host name or IP column")
    kind, ka, kb = key
    out, index, skipped = [], [{}, {}], 0
    for side, (rows, col) in enumerate(((a, ka), (b, kb))):
        for r in rows:
            v = _norm(kind, r.get(col))
            if not v:
                skipped += 1
            elif v in index[side]:
                out.append(finding("duplicate-asset", "low", f"{r.get(col)} appears twice in the {'seen' if side else 'known'} list"))
            else:
                index[side][v] = r
    known, seen = index
    if not known or not seen:
        raise InputError(f"no usable {kind} values in one of the lists")
    alias = {n: k for k, names in KEYS for n in names}
    for v in sorted(seen.keys() - known.keys()):
        extra = ", ".join(f"{k} {x}" for k, x in seen[v].items() if x and k != kb and k not in IGNORE)
        out.append(finding("unknown-asset", "high", f"{seen[v][kb]} is in no inventory" + (f" ({extra[:160]})" if extra else "")))
    for v in sorted(known.keys() - seen.keys()):
        out.append(finding("missing-asset", "medium", f"{known[v][ka]} was not seen"))
    for v in sorted(known.keys() & seen.keys()):
        x = {alias.get(k, k): (alias.get(k, ""), val) for k, val in known[v].items()}
        y = {alias.get(k, k): (alias.get(k, ""), val) for k, val in seen[v].items()}
        diff = [f"{k}: {x[k][1]} is now {y[k][1]}" for k in sorted(x.keys() & y.keys() - IGNORE - {kind})
                if x[k][1] and y[k][1] and _norm(x[k][0], x[k][1]) != _norm(y[k][0], y[k][1])]
        if diff:
            out.append(finding("changed-asset", "medium", f"{known[v][ka]}: {'; '.join(diff)}"))
    notes = [f"{skipped} row(s) have no {kind} and were not compared"] if skipped else []
    return out, {"known": len(known), "seen": len(seen), "compared_by": kind}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--known", required=True, help="inventory you maintain (CSV or JSON)")
        ap.add_argument("--seen", required=True, help="what a scan, a switch or a management system saw (CSV or JSON)")
    return run(argv, doc="Offline comparison of two asset inventories.", schema=SCHEMA, configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
