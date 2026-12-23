"""[SAFETY: read-only] shadow_saas_scan — OFFLINE: which outside AI, file
sharing, text sharing and tunnel services show up in your proxy or DNS logs?
NO network.

Niche vs existing code: dns_log_triage looks for tunnels and malware in DNS
data. This tool looks for ordinary services nobody approved.

Input: --log FILE (repeatable): CSV or JSON with a host or URL column, or any
text log that contains host names. --approved FILE lists the domains that are
allowed, one per line. --domains FILE adds services:
{"ai-service": ["example.ai"]}.

Checks: unapproved-ai-service (medium), unapproved-tunnel (high),
unapproved-file-sharing (medium), unapproved-text-sharing (medium). One finding
per service, with the number of requests, the users and the bytes sent when
the log has them.

A name matches only as a whole or as a parent domain, so notexample.com is not
example.com. A visit does not say what was sent.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, load_json, load_records, read_text, run, windows_text  # noqa: E402

SCHEMA = "secai.shadow-saas-scan/1"
LIST = Path(__file__).resolve().parents[1] / "assets" / "intel" / "saas-domains.json"
SEVERITY = {"tunnel": "high"}
HOST = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b", re.I)


def _col(r: dict, *names) -> str:
    low = {re.sub(r"[^a-z]", "", str(k).lower()): v for k, v in r.items()}
    return next((str(low[n]) for n in names if low.get(n) not in (None, "")), "")


def rows_of(path: str) -> list[tuple[str, str, int]]:
    """(host, user or client, bytes sent)."""
    text = windows_text(path)
    first = next((x for x in text.splitlines() if x.strip()), "")
    if first.lstrip()[:1] in "[{" or re.search(r"(^|[,;\t])\"?(host|url|domain|query|cshost|desthost)\"?([,;\t]|$)", first.lower().replace("_", "").replace("-", "")):
        out = []
        for r in load_records(path)[0]:
            h = HOST.search(_col(r, "host", "url", "domain", "query", "cshost", "desthost", "destinationhost", "queryname"))
            sent = _col(r, "bytesout", "bytessent", "sentbytes", "csbytes", "requestbytes")
            if h:
                out.append((h.group(1).lower(), _col(r, "user", "username", "clientip", "client", "srcip", "sourceip"), int(sent) if sent.isdigit() else 0))
        return out
    out = []
    for ln in text.splitlines():
        who = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", ln)
        for h in {m.group(1).lower() for m in HOST.finditer(ln)}:
            out.append((h, who.group(0) if who else "", 0))
    return out


def service(host: str, table: dict) -> "str | None":
    parts = host.rstrip(".").split(".")
    return next((d for i in range(len(parts) - 1) for d in [".".join(parts[i:])] if d in table), None)


def collect(args):
    doc = json.loads(LIST.read_text(encoding="utf-8"))
    for f in args.domains:
        extra = load_json(f)
        if not isinstance(extra, dict):
            raise InputError("--domains must be an object {kind: [domains]}")
        for k, v in extra.items():
            if isinstance(v, list):
                doc.setdefault(k, []).extend(map(str, v))
    table = {d.lower(): kind for kind, ds in doc.items() if isinstance(ds, list) for d in ds}
    allowed = {}
    for f in args.approved:
        allowed |= {x.strip().lower(): 1 for x in read_text(f).splitlines() if x.strip() and not x.startswith("#")}
    rows = [r for f in args.log for r in rows_of(f)]
    if not rows:
        raise InputError("no host names found in the logs")
    count, users, sent = Counter(), defaultdict(set), Counter()
    for host, who, n in rows:
        d = service(host, table)
        if d and not service(host, allowed):
            count[d] += 1
            sent[d] += n
            if who:
                users[d].add(who)
    out = []
    for d, n in sorted(count.items()):
        u = sorted(users[d])
        out.append(finding(f"unapproved-{table[d]}", SEVERITY.get(table[d], "medium"), f"{d}: {n} request(s)" + (f" by {len(u)} user(s) or client(s)" if u else "")
                           + (f", {sent[d]} bytes sent" if sent[d] else ""), service=d, requests=n, users=u[:20], bytes_sent=sent[d]))
    return out, {"rows": len(rows), "services_known": len(table)}, []


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--log", action="append", required=True, help="proxy or DNS log (repeatable)")
        ap.add_argument("--approved", action="append", default=[], help="file with allowed domains (repeatable)")
        ap.add_argument("--domains", action="append", default=[], help="more services, JSON {kind: [domains]} (repeatable)")
    return run(argv, doc="Offline search for unapproved outside services in logs.", schema=SCHEMA, configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
