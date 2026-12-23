r"""[SAFETY: read-only] blocklist_export — turns indicator sets (TSV/STIX/MISP/
text, the spyware_ioc_triage parser engine) into ready-to-deploy blocklists:
hosts, dnsmasq, unbound, RPZ (BIND/PowerDNS), Adblock/AdGuard, plain domain
lists, IP lists, STIX 2.1 bundles, and MISP events. NO network;
it only writes the requested output files.

Why separate from triage: triage answers "has this indicator ever been
seen on the device?"; a blocklist prevents the NEXT contact at the router,
Pi-hole, resolver, or proxy.

Safety rules (against wrong blocks):
  - The `vuln-driver` tier (legitimate software that is abused) and
    `reclaimable` (domains that may have changed hands) never go into
    DNS blocklists; `historical` only with --include-historical.
  - --exclude FILE: a list of domains/IPs that must not be blocked (e.g. your own
    CDN); an excluded parent domain also protects its children.
  - Child domains are dropped when their parent domain is already blocked (formats
    that block subdomains: dnsmasq, unbound, rpz, adblock); hosts still
    writes every name because hosts files do not know wildcards.
  - Values that fail validation (private/loopback IPs, single-label TLDs,
    common public domains in --protect) are denied and recorded.

Exit: 0 success; 2 input error (zero exportable indicators, unknown
format, output file could not be written).

Usage:
  python tools/blocklist_export.py --format dnsmasq --out spy.conf
  python tools/blocklist_export.py --iocs extra.json --format hosts \
      --format rpz --out-dir blocklists/ --exclude allow.txt
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spyware_ioc_triage as sit  # noqa: E402

SCHEMA = "secai.blocklist-export/1"
NEVER_DNS_TIERS = frozenset({"vuln-driver", "reclaimable"})
FORMATS = ("hosts", "dnsmasq", "unbound", "rpz", "adblock", "domains",
           "ips", "stix", "misp")
EXT = {"hosts": "hosts.txt", "dnsmasq": "dnsmasq.conf",
       "unbound": "unbound.conf", "rpz": "rpz.zone",
       "adblock": "adblock.txt", "domains": "domains.txt",
       "ips": "ips.txt", "stix": "stix.json", "misp": "misp.json"}
# shared domains that must not be blocked even when they appear in an indicator set
DEFAULT_PROTECT = frozenset({
    "google.com", "googleapis.com", "gstatic.com", "apple.com",
    "icloud.com", "microsoft.com", "windows.com", "live.com",
    "cloudflare.com", "amazonaws.com", "akamaihd.net", "facebook.com",
    "whatsapp.net", "github.com", "wordpress.com", "azureedge.net",
    "cloudfront.net", "fastly.net"})
NS = uuid.UUID("6f3c2c8e-6d1b-4b3e-9a0e-5d9c4b0a7e21")


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or
                ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def covered_by(domain: str, pool: set[str]) -> str | None:
    labels = domain.split(".")
    for i in range(1, len(labels) - 1):
        parent = ".".join(labels[i:])
        if parent in pool:
            return parent
    return None


def load_excludes(paths: list[Path]) -> set[str]:
    out: set[str] = set()
    for p in paths:
        for line in p.read_text(encoding="utf-8", errors="replace"
                                ).splitlines():
            v = sit.refang(line.split("#", 1)[0].strip()).lower().rstrip(".")
            if v:
                out.add(v)
    return out


def select(ioc: sit.IocSet, include_historical: bool, excludes: set[str],
           protect: set[str]) -> tuple[dict, dict, list[dict], list[str]]:
    """-> (domains, ips, hashes, notes). domains/ips: value -> Indicator."""
    notes: list[str] = []
    rejected: dict[str, int] = {}

    def reject(reason: str) -> None:
        rejected[reason] = rejected.get(reason, 0) + 1

    domains: dict[str, sit.Indicator] = {}
    for d, ind in ioc.by_type.get("domain", {}).items():
        if ind.tier in NEVER_DNS_TIERS:
            reject(f"tier {ind.tier}")
            continue
        if ind.tier == "historical" and not include_historical:
            reject("historical tier (use --include-historical)")
            continue
        if "." not in d:
            reject("single-label TLD")
            continue
        if d in excludes or covered_by(d, excludes):
            reject("--exclude")
            continue
        if d in protect or covered_by(d, protect):
            reject("protected shared domain")
            continue
        domains[d] = ind
    ips: dict[str, sit.Indicator] = {}
    for v, ind in ioc.by_type.get("ip", {}).items():
        if ind.tier in NEVER_DNS_TIERS or (ind.tier == "historical" and
                                           not include_historical):
            reject(f"tier {ind.tier}")
            continue
        if v in excludes:
            reject("--exclude")
            continue
        if not is_public_ip(v):
            reject("private/loopback/reserved IP")
            continue
        ips[v] = ind
    hashes = [{"type": t, "value": v, "tier": ind.tier, "source": ind.source}
              for t in ("sha256", "sha1", "md5")
              for v, ind in ioc.by_type.get(t, {}).items()]
    for reason, n in sorted(rejected.items()):
        notes.append(f"{n} indicators not exported: {reason}")
    return domains, ips, hashes, notes


def collapse(domains: set[str]) -> set[str]:
    return {d for d in domains if not covered_by(d, domains)}


def header(fmt: str, n: int, comment: str) -> list[str]:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return [f"{comment} secai blocklist_export ({fmt}) — {n} entries — "
            f"{stamp}",
            f"{comment} Indicators = LEAD; blocking prevents contact, it is not "
            "proof of infection."]


def render(fmt: str, domains: dict, ips: dict, hashes: list[dict],
           sources: list[str]) -> str:
    dset = set(domains)
    if fmt == "hosts":
        rows = sorted(dset)
        return "\n".join(header(fmt, len(rows), "#") +
                         [f"0.0.0.0 {d}" for d in rows]) + "\n"
    if fmt == "dnsmasq":
        rows = sorted(collapse(dset))
        return "\n".join(header(fmt, len(rows), "#") +
                         [f"address=/{d}/0.0.0.0" for d in rows] +
                         [f"address=/{d}/::" for d in rows]) + "\n"
    if fmt == "unbound":
        rows = sorted(collapse(dset))
        return "\n".join(header(fmt, len(rows), "#") + ["server:"] +
                         [f'    local-zone: "{d}." always_nxdomain'
                          for d in rows]) + "\n"
    if fmt == "rpz":
        rows = sorted(collapse(dset))
        serial = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d%H")
        out = header(fmt, len(rows), ";") + [
            "$TTL 300",
            f"@ IN SOA localhost. root.localhost. {serial} 3600 600 "
            "86400 300",
            "@ IN NS localhost."]
        for d in rows:
            out += [f"{d} CNAME .", f"*.{d} CNAME ."]
        for ip in sorted(ips, key=lambda x: ipaddress.ip_address(x)):
            a = ipaddress.ip_address(ip)
            if a.version == 4:
                out.append("32." + ".".join(reversed(ip.split("."))) +
                           ".rpz-ip CNAME .")
        return "\n".join(out) + "\n"
    if fmt == "adblock":
        rows = sorted(collapse(dset))
        return "\n".join(header(fmt, len(rows), "!") +
                         [f"||{d}^" for d in rows]) + "\n"
    if fmt == "domains":
        rows = sorted(dset)
        return "\n".join(header(fmt, len(rows), "#") + rows) + "\n"
    if fmt == "ips":
        rows = sorted(ips, key=lambda x: ipaddress.ip_address(x))
        return "\n".join(header(fmt, len(rows), "#") + rows) + "\n"
    if fmt == "stix":
        now = dt.datetime.now(dt.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S.000Z")
        objs = []

        def ind_obj(pattern: str, value: str, tier: str) -> dict:
            return {"type": "indicator", "spec_version": "2.1",
                    "id": f"indicator--{uuid.uuid5(NS, pattern)}",
                    "created": now, "modified": now, "valid_from": now,
                    "name": value, "pattern": pattern,
                    "pattern_type": "stix", "labels": [tier],
                    "indicator_types": ["malicious-activity"]}
        for d, ind in sorted(domains.items()):
            objs.append(ind_obj(f"[domain-name:value = '{d}']", d, ind.tier))
        for ip, ind in sorted(ips.items()):
            kind = "ipv6-addr" if ":" in ip else "ipv4-addr"
            objs.append(ind_obj(f"[{kind}:value = '{ip}']", ip, ind.tier))
        names = {"sha256": "SHA-256", "sha1": "SHA-1", "md5": "MD5"}
        for h in hashes:
            objs.append(ind_obj(
                f"[file:hashes.'{names[h['type']]}' = '{h['value']}']",
                h["value"], h["tier"]))
        bundle = {"type": "bundle",
                  "id": f"bundle--{uuid.uuid5(NS, ','.join(sources))}",
                  "objects": objs}
        return json.dumps(bundle, indent=2) + "\n"
    if fmt == "misp":
        attrs = []
        for d, ind in sorted(domains.items()):
            attrs.append({"type": "domain", "category": "Network activity",
                          "value": d, "to_ids": True,
                          "comment": f"tier {ind.tier}"})
        for ip, ind in sorted(ips.items()):
            attrs.append({"type": "ip-dst", "category": "Network activity",
                          "value": ip, "to_ids": True,
                          "comment": f"tier {ind.tier}"})
        for h in hashes:
            attrs.append({"type": h["type"], "category":
                          "Payload delivery", "value": h["value"],
                          "to_ids": True, "comment": f"tier {h['tier']}"})
        ev = {"Event": {"info": "secai blocklist_export: " +
                        ", ".join(sources), "threat_level_id": "2",
                        "analysis": "2", "distribution": "0",
                        "date": dt.date.today().isoformat(),
                        "Attribute": attrs}}
        return json.dumps(ev, indent=2) + "\n"
    raise ValueError(f"unknown format: {fmt}")


def main(argv: "list[str] | None" = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(
        description="Export indicator sets to DNS/IP blocklists and STIX/MISP "
                    "— offline, zero network.")
    ap.add_argument("--iocs", type=Path, action="append", default=[])
    ap.add_argument("--no-default-iocs", action="store_true")
    ap.add_argument("--format", action="append", choices=FORMATS,
                    required=True, help="repeatable")
    ap.add_argument("--out", type=Path, help="output file (one format)")
    ap.add_argument("--out-dir", type=Path,
                    help="output directory (several formats)")
    ap.add_argument("--exclude", type=Path, action="append", default=[])
    ap.add_argument("--protect", default="",
                    help="CSV of extra shared domains that must not be blocked")
    ap.add_argument("--include-historical", action="store_true")
    ap.add_argument("--json", action="store_true",
                    help="print a JSON summary")
    args = ap.parse_args(argv)
    formats = list(dict.fromkeys(args.format))
    if args.out and len(formats) > 1:
        print("error: --out is only for one format; use --out-dir",
              file=sys.stderr)
        return 2
    ioc_paths = list(args.iocs)
    if (not args.no_default_iocs or not ioc_paths) and \
            sit.DEFAULT_IOCS.is_file():
        ioc_paths.insert(0, sit.DEFAULT_IOCS)
    try:
        ioc, notes = sit.load_iocs(ioc_paths)
        excludes = load_excludes(args.exclude)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    protect = set(DEFAULT_PROTECT) | {
        p.strip().lower() for p in args.protect.split(",") if p.strip()}
    domains, ips, hashes, sel_notes = select(
        ioc, args.include_historical, excludes, protect)
    notes += sel_notes
    if not domains and not ips and not hashes:
        print("error: zero exportable indicators", file=sys.stderr)
        return 2
    sources = [p.name for p in ioc_paths]
    written: dict[str, dict] = {}
    for fmt in formats:
        text = render(fmt, domains, ips, hashes, sources)
        entries = sum(1 for line in text.splitlines()
                      if line and not line.startswith(("#", ";", "!")))
        if args.out:
            dest = args.out
        elif args.out_dir:
            args.out_dir.mkdir(parents=True, exist_ok=True)
            dest = args.out_dir / f"secai-{EXT[fmt]}"
        else:
            dest = None
        if dest is not None:
            try:
                dest.write_text(text, encoding="utf-8", newline="\n")
            except OSError as exc:
                print(f"error: failed to write {dest}: {exc}", file=sys.stderr)
                return 2
            written[fmt] = {"path": str(dest), "lines": entries}
        else:
            sys.stdout.write(text)
            written[fmt] = {"path": "-", "lines": entries}
    summary = {"schema": SCHEMA, "stats": {
        "indicators": ioc.count(), "domains": len(domains),
        "domains_collapsed": len(collapse(set(domains))), "ips": len(ips),
        "hashes": len(hashes)}, "outputs": written, "notes": notes}
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    elif args.out or args.out_dir:
        for fmt, w in written.items():
            print(f"{fmt}: {w['path']} ({w['lines']} lines)")
        for n in notes:
            print(f"note: {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
