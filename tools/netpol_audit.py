r"""[AUDIT: read-only] netpol_audit — OFFLINE audit of Kubernetes
NetworkPolicy manifests (networking.k8s.io/v1, upstream/CNI-portable): a
static linter that answers "which east-west segmentation posture is HOLLOW"
before apply / from a GitOps repo.

Input -> mechanism -> output:
  - Input   : --source FILE/DIR (YAML subset or JSON, loader pattern of
              k8s_rbac_audit.parse_documents) + --expect-ns (namespace
              that MUST have a policy; empty = inferred from the policies
              seen) + --fail-on.
  - Mechanism: extract NetworkPolicies (single object / List.items /
              array), normalise YAML-subset parser artifacts (inline
              '{}' -> empty map), group per namespace, deterministic
              per-policy and per-namespace checks.
  - Output  : findings {check, severity, namespace, policy, direction,
              message} + summary + notes.

Checks (k8s semantics encoded explicitly):
  deny-all-noop          (high)   : empty podSelector WITHOUT policyTypes
                                     AND without rules — the policy
                                     enforces nothing (spec
                                     inference: no ingress/egress key,
                                     policyTypes are not inferred) —
                                     a "deny-all" that is silently dead
  allow-all-rule         (high)   : an ingress rule without/with empty from, or
                                     egress without/with empty to = allows
                                     every source/destination
  allow-all-peer         (high)   : peer namespaceSelector {} (all
                                     namespaces) or an empty peer {}
  select-all-on-select-  (high)   : peer podSelector {} on a policy
  all                               with an empty podSelector = the policy
                                     covers ALL pods + a rule allowing
                                     all namespace pods = the deny baseline
                                     loses completely for that direction
  allow-all-pods         (medium) : peer podSelector {} on a policy
                                     with a specific podSelector (wide,
                                     but limited to the selected pods)
  policytypes-mismatch   (high)   : egress/ingress rules exist but are not
                                     in the explicit policyTypes — the rules
                                     are DEAD (not enforced)
  policytypes-missing    (medium) : policyTypes not explicit
                                     (spec inference; drift across CNIs)
  no-policy-namespace    (high)   : a namespace in --expect-ns without
                                     any policy at all
  deny-ingress-missing   (medium) : a namespace seen with policies
                                     but no ingress deny
                                     baseline (empty podSelector +
                                     policyTypes Ingress)
  deny-egress-missing    (medium) : same for the egress direction
  dns-egress-missing     (medium) : a namespace has Egress policies but
                                     not a single rule
                                     allows port 53 UDP/TCP
                                     (discovery breaks; teams usually
                                     "fix" it with allow-all = undone)
  wide-open-ipblock      (medium) : ipBlock 0.0.0.0/0 or ::/0 without
                                     except (egress to the whole internet /
                                     ingress from every IP)
  metadata-egress-       (medium) : wide-open ipBlock without except
  exposed                           169.254.169.254/32 and
                                     100.100.100.200/32 — SSRF path to
                                     cloud metadata (cf. section 109
                                     docs/PORT-AGENT-METHODS.md)
  ipblock-cidr-invalid   (medium) : invalid cidr (fail-closed, not
                                     ignored)

Fail-closed: source missing / no recognised NetworkPolicy ->
exit 2; unparsable files are recorded in unparsed and NOT silently
treated as clean. Verifying real enforcement (the CNI actually
rejects) = kubectl run test-pod in an authorised lab — outside the tool.

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from k8s_rbac_audit import parse_documents  # noqa: E402

SCHEMA = "secai.netpol-audit/1"
MAX_FILE_BYTES = 4 * 1024 * 1024
SCAN_EXT = {".yaml", ".yml", ".json"}

# "Everything" CIDRs that mark an allow-world rule.
WIDE_CIDRS = {"0.0.0.0/0", "::/0"}
# cloud metadata endpoints that must be excepted on wide-open egress
# (AWS/GCP 169.254.169.254, Azure 100.100.100.200).
METADATA_EXCEPTS = {"169.254.169.254/32", "100.100.100.200/32"}

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


def _empty_map(v: object) -> bool:
    """Empty map — including YAML-subset parser artifacts: inline
    ``{}`` arrives as the string '{}', a key without a value arrives as
    {} (not None: parser null -> {}). k8s semantics: an empty selector
    = matches ALL."""
    if v is None:
        return True
    if isinstance(v, dict):
        return len(v) == 0
    if isinstance(v, str) and v.strip() == "{}":
        return True
    return False


def _targets_all_pods(spec: dict) -> bool:
    """An empty/absent podSelector = the policy applies to ALL pods in
    its namespace."""
    return _empty_map(spec.get("podSelector"))


def _peer_class(peer: object) -> str:
    """Classify one from/to peer:
    'all'     = every source/destination (empty peer, nsSelector {},
                nsSelector {} + podSelector {})
    'ns-all'  = all pods of this namespace (podSelector {} without nsSelector)
    'ip'      = ipBlock
    'scoped'  = specific / unrecognised selector"""
    if _empty_map(peer):
        return "all"
    if not isinstance(peer, dict):
        return "scoped"
    if "ipBlock" in peer:
        return "ip"
    ns = peer.get("namespaceSelector")
    ps = peer.get("podSelector")
    ns_present = "namespaceSelector" in peer
    ns_all = ns_present and _empty_map(ns)
    ps_all = "podSelector" in peer and _empty_map(ps)
    if ns_present and ns_all and (ps is None or ps_all):
        return "all"
    if ns_all and ps is not None and not ps_all:
        return "scoped"  # nsSelector {} + a specific podSelector
    if not ns_present and ps_all:
        return "ns-all"
    return "scoped"


def _effective_types(spec: dict) -> "set[str]":
    """Effective policy types: explicit policyTypes, or the public spec
    inference (Ingress if spec.ingress exists, Egress if
    spec.egress exists). Empty/absent keys are NOT inferred."""
    pt = spec.get("policyTypes")
    if isinstance(pt, list) and pt:
        return {str(t).strip() for t in pt if str(t).strip()}
    out: "set[str]" = set()
    if isinstance(spec.get("ingress"), list):
        out.add("Ingress")
    if isinstance(spec.get("egress"), list):
        out.add("Egress")
    return out


def _ports_allow(rule: dict, port_num: int, port_name: str) -> bool:
    """Whether one rule allows a given port: absent ports = all
    ports; a port entry matches when the number OR the name matches (named port,
    e.g. 'dns'), protocol ignored (absent = TCP+UDP)."""
    ports = rule.get("ports")
    if ports is None:
        return True
    if not isinstance(ports, list):
        return True
    for p in ports:
        if not isinstance(p, dict):
            continue
        raw = p.get("port")
        if raw is None:
            return True  # entry without a port = all
        # the YAML-subset parser returns scalars as strings ('53')
        try:
            if int(str(raw).strip().strip("'\"")) == port_num:
                return True
        except (TypeError, ValueError):
            pass
        if isinstance(raw, str) and raw.strip().lower() == port_name:
            return True
    return False


def _load_docs(source: Path) -> "tuple[list[dict], list[str]]":
    """Load manifests from a file/dir (k8s_podsec_audit loader pattern)."""
    if source.is_file():
        files = [source]
    elif source.is_dir():
        files = sorted(p for p in source.rglob("*")
                       if p.is_file() and p.suffix.lower() in SCAN_EXT)
        if not files:
            raise ValueError(f"no {sorted(SCAN_EXT)} files "
                             f"in {source}")
    else:
        raise ValueError(f"source does not exist: {source}")

    docs: "list[dict]" = []
    unparsed: "list[str]" = []
    for f in files:
        try:
            if f.stat().st_size > MAX_FILE_BYTES:
                unparsed.append(f"{f}: too large")
                continue
            docs.extend(parse_documents(
                f.read_text(encoding="utf-8", errors="replace")))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            unparsed.append(f"{f}: {exc}")
    return docs, unparsed


def _extract_policies(docs: "list[dict]") -> "list[dict]":
    """Get NetworkPolicies from a single object / List.items / array."""
    out: "list[dict]" = []
    for d in docs:
        if not isinstance(d, dict):
            continue
        if d.get("kind") == "NetworkPolicy":
            out.append(d)
        elif d.get("kind") == "List" and isinstance(d.get("items"), list):
            out.extend(i for i in d["items"] if isinstance(i, dict)
                       and i.get("kind") == "NetworkPolicy")
    return out


def _norm_excepts(block: dict) -> "list[str]":
    exc = block.get("except")
    if not isinstance(exc, list):
        return []
    return [str(e).strip() for e in exc if str(e).strip()]


def _cidr_valid(cidr: str) -> bool:
    try:
        ipaddress.ip_network(cidr, strict=False)
        return True
    except ValueError:
        return False


def audit_policy(pol: dict) -> "list[dict]":
    """Deterministic checks for one NetworkPolicy (per policy)."""
    findings: "list[dict]" = []
    spec = pol.get("spec") if isinstance(pol.get("spec"), dict) else {}
    meta = pol.get("metadata", {}) if isinstance(pol.get("metadata"),
                                                 dict) else {}
    name = str(meta.get("name", "?"))
    ns = str(meta.get("namespace", "default"))

    def add(check: str, severity: str, direction: str, msg: str) -> None:
        findings.append({"check": check, "severity": severity,
                         "namespace": ns, "policy": name,
                         "direction": direction, "message": msg})

    targets_all = _targets_all_pods(spec)
    etypes = _effective_types(spec)
    has_pt = bool(etypes) and isinstance(spec.get("policyTypes"), list) \
        and bool(spec.get("policyTypes"))

    # ---- policyTypes
    if not isinstance(spec.get("policyTypes"), list) \
            or not spec.get("policyTypes"):
        if "ingress" not in spec and "egress" not in spec:
            add("deny-all-noop", "high", "-",
                "empty podSelector WITHOUT policyTypes AND without "
                "ingress/egress rules — spec inference adds no "
                "policyTypes at all so the policy does NOT enforce "
                "anything; a 'default-deny' that is silently dead. Write "
                "explicit policyTypes: [Ingress, Egress] (no rules = "
                "deny everything).")
        else:
            add("policytypes-missing", "medium", "-",
                "policyTypes not explicit — the spec is inferred from the "
                "ingress/egress keys; explicit = anti-drift across CNIs "
                "(and marks an explicit deny intent).")

    for direction, rules_key in (("ingress", "ingress"),
                                 ("egress", "egress")):
        rules = spec.get(rules_key)
        cap = direction.capitalize()
        rules_list = rules if isinstance(rules, list) else None
        if rules_list and cap not in etypes:
            add("policytypes-mismatch", "high", direction,
                f"{len(rules_list)} {direction} rules exist in the spec but "
                f"'{cap}' is not in policyTypes — the rules are DEAD (not "
                "enforced; traffic in this direction is not controlled).")
        if not rules_list:
            continue
        for ri, rule in enumerate(rules_list):
            if not isinstance(rule, dict):
                continue
            peer_key = "from" if direction == "ingress" else "to"
            peers = rule.get(peer_key)
            if peers is None or (isinstance(peers, list)
                                 and not peers):
                add("allow-all-rule", "high", direction,
                    f"rule #{ri}: '{peer_key}' "
                    f"{'absent' if peers is None else 'empty'} — "
                    f"per spec it matches ALL sources/destinations (allow-world).")
                continue
            for pi, peer in enumerate(peers):
                klass = _peer_class(peer)
                if klass == "all":
                    add("allow-all-peer", "high", direction,
                        f"rule #{ri} peer #{pi}: empty selector / "
                        "namespaceSelector {} = source/destination not "
                        "restricted.")
                elif klass == "ns-all":
                    if targets_all:
                        add("select-all-on-select-all", "high",
                            direction,
                            f"rule #{ri} peer #{pi}: podSelector {{}} on a "
                            "policy with an empty podSelector — the policy "
                            "covers ALL namespace pods and the rule "
                            "allows ALL pods = the deny baseline for "
                            f"{direction} loses completely.")
                    else:
                        add("allow-all-pods", "medium", direction,
                            f"rule #{ri} peer #{pi}: podSelector {{}} — "
                            "all namespace pods are allowed to the selected "
                            "pods (wide; review the intent).")
                elif klass == "ip":
                    block = peer.get("ipBlock")
                    if not isinstance(block, dict):
                        continue
                    cidr = str(block.get("cidr", "")).strip()
                    if not cidr or not _cidr_valid(cidr):
                        add("ipblock-cidr-invalid", "medium", direction,
                            f"rule #{ri} peer #{pi}: ipBlock cidr "
                            f"'{cidr}' is invalid (traffic will not be "
                            "matched; fail-closed).")
                        continue
                    excepts = _norm_excepts(block)
                    if cidr in WIDE_CIDRS:
                        if not excepts:
                            add("wide-open-ipblock", "medium", direction,
                                f"rule #{ri} peer #{pi}: ipBlock {cidr} "
                                "without except — "
                                f"{direction} to/from every IP.")
                            if direction == "egress" and not (
                                METADATA_EXCEPTS & set(excepts)):
                                add("metadata-egress-exposed", "medium",
                                    direction,
                                    f"rule #{ri} peer #{pi}: egress "
                                    f"{cidr} without except "
                                    f"{sorted(METADATA_EXCEPTS)} — pod "
                                    "can reach cloud metadata "
                                    "(SSRF -> credentials).")
                        elif direction == "egress" and not (
                                METADATA_EXCEPTS & set(excepts)):
                            add("metadata-egress-exposed", "medium",
                                direction,
                                f"rule #{ri} peer #{pi}: egress {cidr} "
                                "has except but does NOT close "
                                f"{sorted(METADATA_EXCEPTS)} — the "
                                "cloud metadata path stays open.")
    return findings


def audit_namespaces(policies: "list[dict]",
                     expect_ns: "list[str]") -> "list[dict]":
    """Per-namespace checks: baseline deny, DNS egress, expected coverage."""
    findings: "list[dict]" = []
    by_ns: "dict[str, list[dict]]" = {}
    for pol in policies:
        spec = pol.get("spec") if isinstance(pol.get("spec"), dict) \
            else {}
        meta = pol.get("metadata", {}) if isinstance(pol.get("metadata"),
                                                     dict) else {}
        ns = str(meta.get("namespace", "default"))
        by_ns.setdefault(ns, []).append(pol)

    def add(check: str, severity: str, ns: str, msg: str) -> None:
        findings.append({"check": check, "severity": severity,
                         "namespace": ns, "policy": "-",
                         "direction": "-", "message": msg})

    for ns in sorted(expect_ns):
        if ns not in by_ns:
            add("no-policy-namespace", "high", ns,
                "namespace in --expect-ns without any NetworkPolicy "
                "at all — east-west is not controlled.")

    for ns, pols in sorted(by_ns.items()):
        has_deny_in = any(
            _targets_all_pods(p.get("spec", {})
                              if isinstance(p.get("spec"), dict) else {})
            and "Ingress" in _effective_types(
                p.get("spec", {}) if isinstance(p.get("spec"), dict)
                else {})
            for p in pols)
        has_deny_eg = any(
            _targets_all_pods(p.get("spec", {})
                              if isinstance(p.get("spec"), dict) else {})
            and "Egress" in _effective_types(
                p.get("spec", {}) if isinstance(p.get("spec"), dict)
                else {})
            for p in pols)
        if not has_deny_in:
            add("deny-ingress-missing", "medium", ns,
                f"{len(pols)} policies in this namespace but no "
                "ingress deny baseline (empty podSelector + "
                "policyTypes Ingress) — pods without a specific policy "
                "accept traffic from anywhere.")
        if not has_deny_eg:
            add("deny-egress-missing", "medium", ns,
                f"{len(pols)} policies in this namespace but no "
                "egress deny baseline (empty podSelector + "
                "policyTypes Egress) — pods without a specific policy can "
                "go out anywhere.")

        # DNS: a namespace that starts restricting egress must have a
        # port 53 path (internal reference Step 2; discovery breaks without it).
        egress_restricted = any(
            "Egress" in _effective_types(
                p.get("spec", {}) if isinstance(p.get("spec"), dict)
                else {})
            for p in pols)
        if egress_restricted:
            dns_ok = False
            for p in pols:
                spec = p.get("spec") if isinstance(p.get("spec"), dict) \
                    else {}
                rules = spec.get("egress")
                if not isinstance(rules, list):
                    continue
                for rule in rules:
                    if isinstance(rule, dict) and \
                            _ports_allow(rule, 53, "dns"):
                        dns_ok = True
                        break
                if dns_ok:
                    break
            if not dns_ok:
                add("dns-egress-missing", "medium", ns,
                    "namespace has Egress policies but not a single "
                    "rule allows port 53 (UDP/TCP or "
                    "named 'dns' or a rule without ports) — service "
                    "discovery breaks; an 'allow-all' workaround usually "
                    "follows and undoes the egress posture.")
    return findings


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Audit offline manifest Kubernetes NetworkPolicy "
                    "(upstream v1) — default-deny/egress posture, zero "
                    "network.")
    ap.add_argument("--source", required=True,
                    help="manifest file or directory (YAML subset/JSON)")
    ap.add_argument("--expect-ns", default="",
                    help="namespaces that MUST have a policy, comma-"
                         "separated (empty = inferred from the policies seen)")
    ap.add_argument("--fail-on", default="high",
                    choices=["low", "medium", "high"])
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    expect_ns = [n.strip() for n in args.expect_ns.split(",") if n.strip()]

    try:
        docs, unparsed = _load_docs(Path(args.source))
    except (ValueError, OSError) as exc:
        print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
              file=sys.stderr)
        return 2

    policies = _extract_policies(docs)
    if not policies:
        print(json.dumps({"schema": SCHEMA, "error":
                          "no recognised NetworkPolicy "
                          "(fail-closed — empty evidence is not 'clean')"}),
              file=sys.stderr)
        return 2

    findings: "list[dict]" = []
    for pol in policies:
        findings += audit_policy(pol)
    findings += audit_namespaces(policies, expect_ns)

    threshold = SEVERITY_ORDER[args.fail_on]
    hit = [f for f in findings
           if SEVERITY_ORDER.get(f["severity"], 0) >= threshold]
    ns_seen = sorted({str((p.get("metadata") or {}).get("namespace",
                                                   "default"))
                      for p in policies})
    summary = {
        "policies_audited": len(policies),
        "namespaces": ns_seen,
        "expect_ns": expect_ns,
        "findings": len(findings),
        "by_severity": {
            s: sum(1 for f in findings if f["severity"] == s)
            for s in ("high", "medium", "low")
        },
        "unparsed": unparsed,
    }
    notes = [
        "static audit of upstream networking.k8s.io/v1 NetworkPolicies — "
        "CRD vendor (Calico GlobalNetworkPolicy/Tier, Cilium "
        "CiliumNetworkPolicy) out of scope; neighbouring domains: RBAC = "
        "k8s_rbac_audit, spec pod PSS = k8s_podsec_audit, log API "
        "running server = k8s_audit_triage.",
        "k8s semantics encoded: rules without/with empty from|to, empty "
        "peers, namespaceSelector {} = allow all; absent ports = "
        "all ports; empty policyTypes are NOT inferred (noop policy); "
        "empty podSelector = ALL namespace pods.",
        "podSelector matchExpressions are treated as scoped — matching "
        "selectors vs real workload labels needs cluster data (enforcement "
        "verification = kubectl test-pod in an authorised lab, ops).",
        "ipBlock except is matched on the exact CIDR string (169.254.169.254"
        "/32, 100.100.100.200/32) — CIDR subsets/supersets are not "
        "counted.",
    ]
    if unparsed:
        notes.append("some files/objects could not be parsed — the result does NOT "
                     "claim 'clean' for files that failed "
                     "to be read (fail-closed).")
    report = {
        "schema": SCHEMA,
        "summary": summary,
        "findings": sorted(
            findings,
            key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0),
                           f["namespace"], f["policy"], f["check"])),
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
