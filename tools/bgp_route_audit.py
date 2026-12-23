"""[SAFETY: read-only] bgp_route_audit — OFFLINE check of announced routes
against route origin authorisations (RPKI) and against your own list of
prefixes. NO network.

Inputs:
  --routes FILE  announcements, JSON or CSV with prefix, origin (AS number)
                 and optionally path
  --roas FILE    validated authorisations as RPKI validators export them:
                 {"roas": [{"asn", "prefix", "maxLength"}]} or CSV
  --own FILE     your prefixes: {"203.0.113.0/24": [64500], ...}

Checks:
  origin-not-authorised (high)  an authorisation covers the prefix, but not for
                                this network
  prefix-too-specific (high)    right network, but longer than allowed
  own-prefix-other-origin (critical), more-specific-of-own-prefix (critical)
                                the shapes of a hijack
  own-prefix-missing (medium)   not in the announcements
  authorisation-wider-than-used (low)  maxLength allows longer prefixes than
                                you announce; someone who forges your number
                                at the end of a path can use that

A route without any authorisation is counted as not found. That is normal
for a large part of the internet and no finding. One set of announcements
is one point of view: a hijack may be visible only elsewhere.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import ipaddress
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, load_json, load_records, run  # noqa: E402

SCHEMA = "secai.bgp-route-audit/1"


def _asn(v) -> "int | None":
    s = str(v).strip().upper().removeprefix("AS")
    return int(s) if s.isdigit() else None


def _net(v):
    try:
        return ipaddress.ip_network(str(v).strip(), strict=False)
    except ValueError:
        return None


def _pick(r: dict, *names):
    low = {str(k).lower().replace(" ", "").replace("_", ""): v for k, v in r.items()}
    return next((low[n] for n in names if low.get(n) not in (None, "")), None)


def load_roas(path: str) -> dict:
    doc = load_json(path) if str(path).lower().endswith(".json") else None
    rows = doc["roas"] if isinstance(doc, dict) and isinstance(doc.get("roas"), list) else load_records(path)[0]
    out = defaultdict(list)
    for r in rows:
        n, a = _net(_pick(r, "prefix", "ipprefix")), _asn(_pick(r, "asn", "origin"))
        if n is None or a is None:
            continue
        m = _pick(r, "maxlength", "max")
        out[n].append((a, int(m) if str(m or "").isdigit() else n.prefixlen))
    if not out:
        raise InputError(f"no authorisations in {path}")
    return out


def covering(net, table: dict):
    """Entries of the table for the prefix and everything above it."""
    for length in range(net.prefixlen, -1, -1):
        yield from ((sup, x) for sup in [net.supernet(new_prefix=length)] for x in table.get(sup, ()))


def collect(args):
    roas = load_roas(args.roas)
    recs, _ = load_records(args.routes)
    routes, bad = [], 0
    for r in recs:
        path = _pick(r, "path", "aspath")
        hops = path.split() if isinstance(path, str) else path or []
        n, a = _net(_pick(r, "prefix", "network")), _asn(_pick(r, "origin", "asn", "originas") or (hops[-1] if hops else ""))
        if n is None or a is None:
            bad += 1
        else:
            routes.append((n, a))
    if not routes:
        raise InputError("no readable routes (prefix and origin are needed)")
    out, stats = [], Counter()
    for n, a in sorted(set(routes), key=lambda x: (x[0].version, x[0], x[1])):
        cover = list(covering(n, roas))
        if not cover:
            stats["not_found"] += 1
        elif any(a == ra and n.prefixlen <= mx for _, (ra, mx) in cover):
            stats["valid"] += 1
        else:
            stats["invalid"] += 1
            same = [mx for _, (ra, mx) in cover if ra == a]
            if same:
                out.append(finding("prefix-too-specific", "high", f"{n} from AS{a}: only up to /{max(same)} is authorised", prefix=str(n)))
            else:
                allowed = ", ".join(sorted({f"AS{ra}" for _, (ra, _m) in cover}))
                out.append(finding("origin-not-authorised", "high", f"{n} from AS{a}: authorised is {allowed}", prefix=str(n)))
    if args.own:
        own = load_json(args.own)
        if not isinstance(own, dict) or not own:
            raise InputError("--own must be an object {prefix: [AS numbers]}")
        seen = defaultdict(set)
        for n, a in routes:
            seen[n].add(a)
        for text, asns in own.items():
            net = _net(text)
            mine = {_asn(x) for x in (asns if isinstance(asns, list) else [asns])}
            if net is None or None in mine:
                raise InputError(f"--own: cannot read {text!r}")
            for a in sorted(seen.get(net, set()) - mine):
                out.append(finding("own-prefix-other-origin", "critical", f"{net} is announced by AS{a}, not by you", prefix=str(net)))
            if not seen.get(net, set()) & mine:
                out.append(finding("own-prefix-missing", "medium", f"{net} is not announced by you in this data", prefix=str(net)))
            longest = net.prefixlen
            for n, asn_set in seen.items():
                if n.version == net.version and n != net and n.subnet_of(net):
                    for a in sorted(asn_set - mine):
                        out.append(finding("more-specific-of-own-prefix", "critical", f"{n} from AS{a} lies inside your {net} and wins the traffic",
                                           prefix=str(n)))
                    if asn_set & mine:
                        longest = max(longest, n.prefixlen)
            wide = [mx for ra, mx in roas.get(net, ()) if ra in mine and mx > longest]
            if wide:
                out.append(finding("authorisation-wider-than-used", "low", f"{net}: authorised up to /{max(wide)}, announced up to /{longest}",
                                   prefix=str(net)))
    notes = [f"{bad} row(s) could not be read and were not judged"] if bad else []
    return out, {"routes": len(set(routes)), "valid": stats["valid"], "invalid": stats["invalid"], "not_found": stats["not_found"]}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--routes", required=True, help="announcements (JSON or CSV: prefix, origin)")
        ap.add_argument("--roas", required=True, help="validated authorisations (JSON or CSV: asn, prefix, maxLength)")
        ap.add_argument("--own", help="your prefixes and AS numbers (JSON object)")
    return run(argv, doc="Offline check of route announcements against RPKI authorisations.", schema=SCHEMA, configure=configure,
               collect=collect)


if __name__ == "__main__":
    sys.exit(main())
