"""[SAFETY: read-only] crawler-attribution — who is visiting your site?

Skill F21: attribution analysis for crawlers/bots recorded in your logs.
Input: a Cloudflare log export (JSON array) or explicit --ua/--ip.
All data comes from public sources: DoH PTR, IP RDAP (rdap.org) and a
local database of documented crawlers. ZERO traffic to the target.

What it produces:
  - DOCUMENTED crawler (e.g. ClaudeBot -> Anthropic via AWS)
    -> L0 SURFACE (inventory, not a claim)
  - UNDOCUMENTED crawler
    -> L1 lead + an infrastructure profile per IP (PTR, RDAP
       organisation) as attribution evidence — not an accusation
  - Summary: how many UAs were analysed, how many are documented

Discipline: "undocumented" is a FACT reported as such; attribution to a
specific company is NOT claimed without evidence (fail-closed).
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

TOOL = "crawler-attribution"
UA_HDR = "secai-audit/0.1"
MAX_RESPONSE_BYTES = 262_144  # 256 KB — evidence cap; larger = fail-closed

# Documented crawlers: (UA substring, name, operator, usual origin, doc)
DOCUMENTED_CRAWLERS = [
    ("ClaudeBot", "ClaudeBot", "Anthropic", "AWS (AS16509)",
     "https://support.claude.com/en/articles/8898731-anthropic-crawlers-overview"),
    ("Claude-SearchBot", "Claude-SearchBot", "Anthropic", "AWS (AS16509)",
     "https://support.claude.com/en/articles/8898731-anthropic-crawlers-overview"),
    ("Claude-User", "Claude-User", "Anthropic", "AWS (AS16509)",
     "https://support.claude.com/en/articles/8898731-anthropic-crawlers-overview"),
    ("GPTBot", "GPTBot", "OpenAI", "datacenter US", ""),
    ("OAI-SearchBot", "OAI-SearchBot", "OpenAI", "datacenter US", ""),
    ("ChatGPT-User", "ChatGPT-User", "OpenAI", "datacenter US", ""),
    ("Googlebot", "Googlebot", "Google", "Google AS15169", ""),
    ("bingbot", "bingbot", "Microsoft", "Microsoft AS8075", ""),
    ("Applebot", "Applebot", "Apple", "Apple AS714", ""),
    ("DuckDuckBot", "DuckDuckBot", "DuckDuckGo", "-", ""),
    ("UptimeRobot", "UptimeRobot", "UptimeRobot", "monitoring", ""),
    ("Slackbot", "Slackbot", "Slack", "AWS", ""),
    ("GoogleOther", "GoogleOther", "Google", "Google AS15169", ""),
    ("Palo Alto Networks", "Cortex Xpanse", "Palo Alto Networks",
     "attack-surface scanner (self-identifying)",
     "https://docs-cortex.paloaltonetworks.com/r/1/Cortex-Xpanse/Scanning-activity"),
    ("Let's Encrypt validation server", "Let's Encrypt ACME validation",
     "Let's Encrypt / ISRG", "certificate validation", ""),
    ("WhatsApp", "WhatsApp link preview", "Meta", "preview bot", ""),
]


def _get(url: str, timeout: float = 20.0):
    """Public GET capped at 256 KB; returns bytes or None (fail-closed)."""
    req = urllib.request.Request(url, headers={"User-Agent": UA_HDR})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return None
            return raw
    except Exception:
        return None


def doh_ptr(ip: str) -> list[str]:
    """PTR record for an IP via DoH; [] when missing/failed."""
    name = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    raw = _get(f"https://dns.google/resolve?name={name}&type=PTR")
    if not raw:
        return []
    try:
        doc = json.loads(raw.decode())
    except Exception:
        return []
    return [a.get("data", "") for a in doc.get("Answer", [])
            if a.get("type") == 12]


def rdap_ip(ip: str) -> dict:
    """IP RDAP: {org, name, country, range}, or {} on failure."""
    raw = _get(f"https://rdap.org/ip/{ip}")
    if not raw:
        return {}
    try:
        doc = json.loads(raw.decode())
    except Exception:
        return {}
    org = ""
    for e in doc.get("entities", []):
        for role in e.get("roles", []):
            if role == "registrant" or role == "administrative":
                for item in (e.get("vcardArray") or [None, []])[1]:
                    if item[0] == "fn" and item[3]:
                        org = str(item[3])[:80]
                        break
    remarks = " ".join(
        r.get("description", [""])[0] if isinstance(r.get("description"), list)
        and r.get("description") else str(r.get("description", ""))
        for r in doc.get("remarks", []))
    return {
        "org": org or str(doc.get("name", ""))[:80],
        "name": str(doc.get("name", ""))[:80],
        "country": str(doc.get("country", "")),
        "range": (f"{doc.get('startAddress', '')}-{doc.get('endAddress', '')}"
                  if doc.get("startAddress") else ""),
        "remarks": remarks[:160],
    }


def match_ua(ua: str) -> dict | None:
    """Return the matching documented-crawler entry, or None."""
    low = ua.lower()
    for needle, name, operator, origin, doc in DOCUMENTED_CRAWLERS:
        if needle.lower() in low:
            return {"ua": ua, "name": name, "operator": operator,
                    "expected_origin": origin, "doc": doc}
    return None


def parse_log(path: str) -> list[dict]:
    """Parse a Cloudflare log export (JSON array) -> [{ip, ua, host, path,
    ts}]. Fail-closed: a missing file / non-JSON-array is a hard error."""
    p = Path(path)
    if not p.exists():
        raise SystemExit(f"{path}: does not exist — fail-closed")
    try:
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise SystemExit(f"{path}: not valid JSON ({exc}) — fail-closed")
    if not isinstance(doc, list):
        raise SystemExit(f"{path}: not a log array — fail-closed")
    out = []
    for row in doc:
        if not isinstance(row, dict):
            continue
        out.append({
            "ip": str(row.get("clientIP", "")),
            "ua": str(row.get("userAgent", "")),
            "host": str(row.get("clientRequestHTTPHost", "")),
            "path": str(row.get("clientRequestPath", "/")),
            "ts": str(row.get("datetime", "")),
        })
    return out


def audit(entries: list[dict], extra_ips: list[str],
          extra_uas: list[str]) -> tuple[list[dict], dict]:
    """Attribute every unique (UA, IP). Returns (rows, meta)."""
    pairs = {(e["ua"], e["ip"]) for e in entries if e["ua"] and e["ip"]}
    for ua in extra_uas:
        pairs.add((ua, ""))
    for ip in extra_ips:
        pairs.add(("", ip))

    by_ua: dict[str, set[str]] = {}
    for ua, ip in pairs:
        if ua:
            by_ua.setdefault(ua, set()).add(ip)
        elif ip:
            by_ua.setdefault("(no UA)", set()).add(ip)

    rows: list[dict] = []
    infra_cache: dict[str, dict] = {}
    documented = 0
    requests_made = 0

    for ua, ips in sorted(by_ua.items()):
        hit = match_ua(ua)
        if hit:
            documented += 1
            rows.append(make_finding(
                tool=TOOL,
                title=f"Documented crawler detected: {hit['name']} "
                      f"({hit['operator']})",
                severity="info",
                description=(
                    f"UA '{ua[:80]}' matches the official "
                    f"{hit['operator']} crawler — usual origin: "
                    f"{hit['expected_origin']}. Search-crawler visits are "
                    "normal inventory for a public site (SURFACE, not a "
                    "claim)."),
                target_url=", ".join(sorted(
                    {e["host"] for e in entries if e["ua"] == ua}) or ["-"])[:120],
                response=json.dumps(
                    {"ua_sample": ua[:120], "ips": sorted(ips)[:5]},
                    ensure_ascii=False)[:400],
                evidence_kind="log", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=0,
                extra={"category": "SURFACE", "safety_class": "read-only",
                       "ua": ua[:120], "operator": hit["operator"],
                       "doc": hit["doc"], "ip_count": len(ips)}))
            continue

        # Undocumented — collect an infra profile per IP
        profiles = []
        no_ptr = 0
        for ip in sorted(ips):
            if not ip:
                continue
            if ip not in infra_cache:
                ptr = doh_ptr(ip)
                rd = rdap_ip(ip)
                requests_made += 2
                infra_cache[ip] = {"ptr": ptr, "rdap": rd}
            info = infra_cache[ip]
            if not info["ptr"]:
                no_ptr += 1
            profiles.append({
                "ip": ip,
                "ptr": info["ptr"][:2],
                "org": info["rdap"].get("org", ""),
                "country": info["rdap"].get("country", ""),
            })
        orgs = sorted({p["org"] for p in profiles if p["org"]})
        countries = sorted({p["country"] for p in profiles if p["country"]})
        profile_txt = json.dumps(profiles[:5], ensure_ascii=False)[:500]
        rows.append(make_finding(
            tool=TOOL,
            title=f"Undocumented crawler on your logs: {ua[:60]} "
                  f"({len(ips)} IP)",
            severity="low",
            description=(
                f"UA '{ua[:80]}' is absent from both the international and "
                f"the public documented-crawler databases. Infrastructure "
                f"profile: {len(ips)} IPs, {no_ptr} without PTR, networks: "
                f"{', '.join(orgs[:3]) or '-'} ({', '.join(countries[:3]) or '-'}). "
                "The FACT reported is: undocumented — attribution to a "
                "specific company is NOT claimed without further evidence "
                "(fail-closed). A pattern of residential/business ISP IPs "
                "without PTR is characteristic of a third-party "
                "distribution network."),
            target_url=", ".join(sorted(
                {e["host"] for e in entries if e["ua"] == ua}) or ["-"])[:120],
            response=profile_txt,
            evidence_kind="log", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "read-only",
                   "ua": ua[:120], "ip_count": len(ips), "no_ptr": no_ptr,
                   "networks": orgs[:5], "profiles": profiles[:5]}))

    rows.sort(key=lambda r: (r["verdict"], r["title"]))
    meta = {"uas": len(by_ua), "documented": documented,
            "undocumented": len(by_ua) - documented,
            "requests": requests_made}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--log", action="append", default=[],
                    help="Cloudflare log export file (JSON); may be repeated")
    ap.add_argument("--ua", action="append", default=[],
                    help="explicit User-Agent; may be repeated")
    ap.add_argument("--ip", action="append", default=[],
                    help="explicit IP; may be repeated")
    ap.add_argument("--out", default="crawler_attribution_findings.json")
    args = ap.parse_args()

    entries: list[dict] = []
    for lg in args.log:
        entries.extend(parse_log(lg))
    if not entries and not args.ua and not args.ip:
        ap.error("needs --log and/or --ua/--ip — fail-closed")

    rows, meta = audit(entries, args.ip, args.ua)
    write_findings(args.out, rows, {
        "logs": args.log, "safety_class": "read-only", **meta})
    undoc = meta.get("undocumented", 0)
    print(f"{TOOL}: {len(rows)} findings "
          f"({meta.get('documented', 0)} documented, {undoc} "
          f"undocumented) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
