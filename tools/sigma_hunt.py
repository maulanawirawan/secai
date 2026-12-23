"""[SAFETY: read-only] sigma_hunt — runs Sigma rules directly on Windows event
logs: .evtx files as Windows writes them, or XML and JSON exports. Own log
reader, own rule engine, standard library only, NO network.

Niche vs existing code: rule_convert turns a rule into a query for another
system, and the triage tools have fixed checks. This tool needs no other
system and takes any number of rules.

Usage:
  python tools/sigma_hunt.py --log Security.evtx --rules rules/windows
  python tools/sigma_hunt.py --log evidence/ --rules my.yml --min-level high

secai ships no rules. Point --rules at your own rules or at a copy of a rule
collection, and mind its licence.

A rule is tried only on the log it was written for. Categories follow
Sysmon event numbers; process_creation also accepts Security event 4688
(NewProcessName is read as Image, ParentProcessName as ParentImage), and
Sysmon-only fields are then missing. What was not evaluated is always said:
rules for other products, with unknown log sources, with unsupported syntax,
and rules whose log was not in the input.

A hit means the rule matched, not that the machine is compromised; the
verdict stays "lead". One finding per rule, with the number of events, the
first and last time, and one sample event.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _miniyaml import YamlError, load_all  # noqa: E402
from _triage import InputError, RANK, finding, load_win_events, read_text, run  # noqa: E402
from rule_convert import Fields, RuleError, check_doc, compile_rule, matcher  # noqa: E402

SCHEMA = "secai.sigma-hunt/1"
SYSMON = "microsoft-windows-sysmon/operational"
_MW = "microsoft-windows-"
# category -> [(channel, event numbers)]
CATEGORY = {
    "process_creation": [(SYSMON, {1}), ("security", {4688})], "file_change": [(SYSMON, {2})], "network_connection": [(SYSMON, {3})],
    "sysmon_status": [(SYSMON, {4, 16})], "process_termination": [(SYSMON, {5})], "driver_load": [(SYSMON, {6})], "image_load": [(SYSMON, {7})],
    "create_remote_thread": [(SYSMON, {8})], "raw_access_thread": [(SYSMON, {9})], "process_access": [(SYSMON, {10})],
    "file_event": [(SYSMON, {11})], "registry_add": [(SYSMON, {12})], "registry_delete": [(SYSMON, {12})], "registry_set": [(SYSMON, {13})],
    "registry_rename": [(SYSMON, {14})], "registry_event": [(SYSMON, {12, 13, 14})], "create_stream_hash": [(SYSMON, {15})],
    "pipe_created": [(SYSMON, {17, 18})], "wmi_event": [(SYSMON, {19, 20, 21})], "dns_query": [(SYSMON, {22})],
    "file_delete": [(SYSMON, {23, 26})], "clipboard_capture": [(SYSMON, {24})], "process_tampering": [(SYSMON, {25})],
    "file_block_executable": [(SYSMON, {27})], "file_block_shredding": [(SYSMON, {28})], "file_executable_detected": [(SYSMON, {29})],
    "sysmon_error": [(SYSMON, {255})],
    "ps_module": [(_MW + "powershell/operational", {4103}), ("powershellcore/operational", {4103})],
    "ps_script": [(_MW + "powershell/operational", {4104}), ("powershellcore/operational", {4104})],
    "ps_classic_start": [("windows powershell", {400})], "ps_classic_provider_start": [("windows powershell", {600})],
    "ps_classic_script": [("windows powershell", {800})],
}
# service -> channels
SERVICE = {
    "security": ["security"], "system": ["system"], "application": ["application"], "sysmon": [SYSMON],
    "powershell": [_MW + "powershell/operational", "powershellcore/operational"], "powershell-classic": ["windows powershell"],
    "taskscheduler": [_MW + "taskscheduler/operational"], "wmi": [_MW + "wmi-activity/operational"],
    "windefend": [_MW + "windows defender/operational"], "bits-client": [_MW + "bits-client/operational"],
    "firewall-as": [_MW + "windows firewall with advanced security/firewall"], "ntlm": [_MW + "ntlm/operational"],
    "applocker": [_MW + "applocker/" + x for x in ("exe and dll", "msi and script", "packaged app-deployment", "packaged app-execution")],
    "codeintegrity-operational": [_MW + "codeintegrity/operational"], "dns-client": [_MW + "dns client events/operational"],
    "dns-server": ["dns server"], "dns-server-analytic": [_MW + "dns-server/analytical"],
    "printservice-admin": [_MW + "printservice/admin"], "printservice-operational": [_MW + "printservice/operational"],
    "smbclient-security": [_MW + "smbclient/security"], "smbclient-connectivity": [_MW + "smbclient/connectivity"],
    "smbserver-connectivity": [_MW + "smbserver/connectivity"], "ldap": [_MW + "ldap-client/debug"],
    "appxdeployment-server": [_MW + "appxdeploymentserver/operational"], "appxpackaging-om": [_MW + "appxpackaging/operational"],
    "appmodel-runtime": [_MW + "appmodel-runtime/admin"], "shell-core": [_MW + "shell-core/operational"],
    "security-mitigations": [_MW + "security-mitigations/kernel mode", _MW + "security-mitigations/user mode"],
    "terminalservices-localsessionmanager": [_MW + "terminalservices-localsessionmanager/operational"],
    "lsa-server": [_MW + "lsa/operational"], "capi2": [_MW + "capi2/operational"], "openssh": ["openssh/operational"],
    "certificateservicesclient-lifecycle-system": [_MW + "certificateservicesclient-lifecycle-system/operational"],
    "driver-framework": [_MW + "driverframeworks-usermode/operational"], "diagnosis-scripted": [_MW + "diagnosis-scripted/operational"],
    "iis-configuration": [_MW + "iis-configuration/operational"], "msexchange-management": ["msexchange management"],
}
RENAME_4688 = {"Image": "NewProcessName", "ParentImage": "ParentProcessName", "User": "SubjectUserName", "ProcessId": "NewProcessId",
               "ParentProcessId": "ProcessId", "IntegrityLevel": "MandatoryLabel"}
LEVEL = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}


def sources(rule: dict) -> "list[tuple[str, set | None]] | None":
    """[(channel, event numbers or None)]; None when the log source is unknown."""
    ls = rule.get("logsource") if isinstance(rule.get("logsource"), dict) else {}
    cat, svc = ls.get("category"), ls.get("service")
    if cat:
        return CATEGORY.get(cat)
    if svc:
        return [(c, None) for c in SERVICE[svc]] if svc in SERVICE else None
    return [("*", None)] if ls.get("product") == "windows" else None


def load_rules(path: str, min_level: str) -> tuple[list[dict], dict]:
    p = Path(path)
    files = sorted(x for x in p.rglob("*") if x.suffix.lower() in (".yml", ".yaml")) if p.is_dir() else [p] if p.is_file() else []
    if not files:
        raise InputError(f"no rule files in {path}")
    out, count = [], {"rules_other_product": 0, "rules_unknown_source": 0, "rules_unsupported": 0, "rules_below_level": 0}
    for f in files:
        try:
            docs = load_all(read_text(f))
        except (YamlError, InputError):
            count["rules_unsupported"] += 1
            continue
        for doc in docs:
            if not isinstance(doc, dict) or "detection" not in doc and "correlation" not in doc:
                continue
            sev = LEVEL.get(str(doc.get("level") or "medium").lower(), "medium")
            ls = doc.get("logsource") if isinstance(doc.get("logsource"), dict) else {}
            if ls.get("product") not in (None, "windows"):
                count["rules_other_product"] += 1
                continue
            if RANK[sev] < RANK[min_level]:
                count["rules_below_level"] += 1
                continue
            try:
                src = sources(check_doc(doc))
                if src is None:
                    count["rules_unknown_source"] += 1
                    continue
                out.append({"title": str(doc.get("title") or f.stem), "id": str(doc.get("id") or f.stem), "severity": sev, "sources": src,
                            "tags": [str(t) for t in doc.get("tags") or []], "match": matcher(compile_rule(doc))})
            except (RuleError, TypeError, AttributeError):
                count["rules_unsupported"] += 1
    return out, count


def as_fields(e: dict, for_4688: bool = False) -> Fields:
    ev = {"EventID": e["eid"], "Channel": e["channel"], "Computer": e["host"], "Provider_Name": e["provider"], **e["data"]}
    if for_4688:
        ev = {**ev, **{new: ev[old] for new, old in RENAME_4688.items() if old in e["data"]}}
    return Fields(ev)


def hunt(events: list[dict], rules: list[dict]) -> tuple[list[dict], int, set]:
    """-> (findings, rules without any event of their log, missing channels)."""
    by: dict = defaultdict(lambda: defaultdict(list))
    for e in events:
        by[e["channel"].lower()][e["eid"]].append(e)
    cache: dict = {}
    out, idle, missing = [], 0, set()
    for r in rules:
        hits, seen = [], False
        for channel, eids in ([(c, None) for c in by] if r["sources"][0][0] == "*" else r["sources"]):
            for eid in (eids if eids is not None else list(by.get(channel, {}))):
                rows = by.get(channel, {}).get(eid) or []
                key = (channel, eid)
                if rows and key not in cache:
                    cache[key] = [as_fields(e, channel == "security" and eid == 4688) for e in rows]
                seen = seen or bool(rows)
                hits += [e for e, f in zip(rows, cache.get(key, ())) if r["match"](f)]
        if not seen:
            idle += 1
            missing.add(r["sources"][0][0])
            continue
        if hits:
            times = sorted(e["time"] for e in hits if e["time"])
            s = hits[0]
            out.append(finding(r["id"], r["severity"], f"{r['title']}: {len(hits)} event(s) on {', '.join(sorted({e['host'] for e in hits})[:5])}",
                               title=r["title"], events=len(hits), first=times[0] if times else None, last=times[-1] if times else None,
                               tags=r["tags"], sample={"EventID": s["eid"], "Channel": s["channel"], "Time": s["time"],
                                                       **{k: v[:400] for k, v in list(s["data"].items())[:30]}}))
    return out, idle, missing


def collect(args):
    files = []
    for item in args.log:
        p = Path(item)
        found = sorted(x for x in p.rglob("*") if x.suffix.lower() in (".evtx", ".xml", ".json", ".jsonl")) if p.is_dir() else [p]
        if not found:
            raise InputError(f"no event logs in {p}")
        files += found
    events, empty = [], []
    for f in files:
        try:
            events += load_win_events(f)
        except InputError as exc:
            if len(files) == 1:
                raise
            empty.append(f"{f.name}: {exc}")
    if not events:
        raise InputError("no readable events: " + "; ".join(empty[:5]))
    rules = []
    stats: dict = {"events": len(events), "logs": len(files) - len(empty)}
    for item in args.rules:
        got, count = load_rules(item, args.min_level)
        rules += got
        for k, v in count.items():
            stats[k] = stats.get(k, 0) + v
    if not rules:
        raise InputError("none of the rules can run on Windows event logs")
    findings, idle, missing = hunt(events, rules)
    stats.update(rules_run=len(rules) - idle, rules_without_events=idle)
    notes = []
    if idle:
        notes.append(f"{idle} rule(s) without events: these logs are not in the input: " + ", ".join(sorted(missing)[:12]))
    if stats["rules_unknown_source"] or stats["rules_unsupported"]:
        notes.append(f"{stats['rules_unknown_source']} rule(s) have an unknown log source and {stats['rules_unsupported']} use unsupported syntax; "
                     "they were not evaluated")
    if empty:
        notes.append(f"{len(empty)} log(s) unreadable or empty, their content is unknown: " + "; ".join(empty[:5]))
    return findings, stats, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--log", action="append", required=True, help=".evtx, XML or JSON log, or a directory (repeatable)")
        ap.add_argument("--rules", action="append", required=True, help="Sigma rule file or directory (repeatable)")
        ap.add_argument("--min-level", choices=["info", "low", "medium", "high", "critical"], default="low",
                        help="skip rules below this level (default: low)")
    return run(argv, doc="Run Sigma rules on Windows event logs, without any other software.", schema=SCHEMA, configure=configure,
               collect=collect)


if __name__ == "__main__":
    sys.exit(main())
