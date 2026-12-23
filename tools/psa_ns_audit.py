r"""[AUDIT: read-only] psa_ns_audit — OFFLINE audit of Pod Security
Admission (PSA) labels on Namespace manifests + AdmissionConfiguration
(PodSecurityConfiguration): a static linter that answers "which namespaces
are NOT being enforced / are misconfigured" before apply / from a GitOps
repo GitOps.

Input -> mechanism -> output:
  - Input   : --source FILE/DIR (YAML subset or JSON, loader pattern of
              k8s_rbac_audit.parse_documents) + --min-enforce (level
              minimum for non-system namespaces) + --system-namespaces
              (additional system namespace names) + --fail-on.
  - Mechanism: extract kind Namespace and kind AdmissionConfiguration
              (single object / List.items / array), read labels with the
              pod-security.kubernetes.io/* prefix and the PodSecurity plugin,
              deterministic checks.
  - Output  : findings {check, severity, object, field, message} +
              summary + notes.

Checks per Namespace:
  psa-no-labels          (high)   : non-system namespace WITHOUT any
                                     PSA label — PSA does not touch it
  psa-not-enforced       (medium) : only audit/warn (no enforce) —
                                     rollout stopped at the dry stage
  psa-enforce-privileged (high)   : enforce=privileged di namespace
                                     non-system
  psa-enforce-below-     (medium) : enforce weaker than
  minimum                           --min-enforce (non-system)
  psa-value-invalid      (high/   : label value is not privileged/
                         medium)  baseline/restricted (enforce=high —
                                     admission error; audit/warn=medium)
  psa-label-unknown-     (medium) : PSA-prefixed label with an unknown
  suffix                            suffix (typo = silently inert)
  psa-version-unpinned   (low)    : enforce without enforce-version
                                     (floats with cluster upgrades)
  psa-version-invalid    (medium) : enforce-version is not vN.N/latest
  psa-mode-inconsistent  (low)    : audit/warn WEAKER than enforce

AdmissionConfiguration checks (PodSecurity plugin):
  psa-plugin-missing     (medium) : admission config file present but
                                     the PodSecurity plugin is not registered
  psa-config-malformed   (high)   : PodSecurity plugin without a
                                     configuration valid
  psa-defaults-missing   (medium) : cluster default enforce not set
                                     (only labelled namespaces are
                                     protected)
  psa-defaults-invalid   (medium) : default value is not a valid level
  psa-defaults-below-    (medium) : default weaker than
  minimum                           --min-enforce
  psa-exempt-namespace-  (medium) : exemptions.namespaces contains
  unknown                           namespaces outside the system list
                                     (exempt = unbounded, owner required)
  psa-exempt-usernames   (low)    : exemptions.usernames not empty
  psa-exempt-runtime-    (low)    : exemptions.runtimeClasses not
  classes                            empty

Fail-closed: source missing / no recognised Namespace or
AdmissionConfiguration -> exit 2; unparsable files are
recorded in unparsed and NOT silently treated as clean. LIVE
LIVE (kubectl label --dry-run=server, events FailedCreate, apa pod
running that violate) = cluster checks — outside the tool.

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from k8s_rbac_audit import parse_documents  # noqa: E402

SCHEMA = "secai.psa-ns-audit/1"
MAX_FILE_BYTES = 4 * 1024 * 1024
SCAN_EXT = {".yaml", ".yml", ".json"}

PREFIX = "pod-security.kubernetes.io/"
KNOWN_SUFFIX = {"enforce", "enforce-version", "audit", "audit-version",
                "warn", "warn-version"}
LEVELS = {"privileged": 0, "baseline": 1, "restricted": 2}
VERSION_RE = re.compile(r"^v\d+\.\d+$|^latest$")
# the three built-in Kubernetes namespaces (extend via --system-namespaces).
DEFAULT_SYSTEM_NS = ["kube-system", "kube-public", "kube-node-lease"]

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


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


def _extract(docs: "list[dict]") -> "tuple[list[dict], list[dict]]":
    """Get Namespaces and AdmissionConfigurations from a single object /
    List.items / array."""
    nss: "list[dict]" = []
    adm: "list[dict]" = []
    for d in docs:
        if not isinstance(d, dict):
            continue
        kind = d.get("kind")
        if kind == "Namespace":
            nss.append(d)
        elif kind == "AdmissionConfiguration":
            adm.append(d)
        elif kind == "List" and isinstance(d.get("items"), list):
            for i in d["items"]:
                if not isinstance(i, dict):
                    continue
                if i.get("kind") == "Namespace":
                    nss.append(i)
                elif i.get("kind") == "AdmissionConfiguration":
                    adm.append(i)
    return nss, adm


def audit_namespace(ns_doc: dict, system_ns: "set[str]",
                    min_level: int) -> "list[dict]":
    findings: "list[dict]" = []
    meta = ns_doc.get("metadata", {}) if isinstance(ns_doc.get("metadata"),
                                                    dict) else {}
    name = str(meta.get("name", "?"))
    labels = meta.get("labels") if isinstance(meta.get("labels"), dict) \
        else {}

    def add(check: str, severity: str, field: str, msg: str) -> None:
        findings.append({"check": check, "severity": severity,
                         "object": f"Namespace/{name}", "field": field,
                         "message": msg})

    psa: "dict[str, str]" = {}
    for k, v in labels.items():
        ks = str(k)
        if ks.startswith(PREFIX):
            suffix = ks[len(PREFIX):]
            if suffix not in KNOWN_SUFFIX:
                add("psa-label-unknown-suffix", "medium", ks,
                    f"PSA-prefixed label with suffix '{suffix}' is not "
                    "recognised — a typo is silently inert (that wrong label "
                    "is never applied by PSA).")
                continue
            psa[suffix] = str(v).strip()

    is_system = name in system_ns

    enforce_raw = psa.get("enforce")
    enforce_lvl: "int | None" = None
    if enforce_raw is None:
        if is_system:
            pass  # system namespaces commonly have no labels; recorded in notes
        elif "audit" in psa or "warn" in psa:
            add("psa-not-enforced", "medium", "enforce",
                "audit/warn is set but enforce is NOT — rollout "
                "stopped at the dry stage; violations are only recorded, "
                "never rejected.")
        else:
            add("psa-no-labels", "high", "pod-security.kubernetes.io/*",
                "non-system namespace without any PSA label — Pod "
                "Security Admission does not touch this namespace "
                "(pods with any privilege are accepted).")
    elif enforce_raw not in LEVELS:
        add("psa-value-invalid", "high", "enforce",
            f"value '{enforce_raw}' is not a valid level "
            f"{sorted(LEVELS)} — admission error on pod create "
            "(values are case-sensitive lowercase).")
    else:
        enforce_lvl = LEVELS[enforce_raw]
        if enforce_raw == "privileged" and not is_system:
            add("psa-enforce-privileged", "high", "enforce",
                "enforce=privileged in a non-system namespace — no "
                "PSS restriction at all (candidate unless it is an explicitly "
                "registered system namespace).")
        elif enforce_lvl < min_level and not is_system:
            add("psa-enforce-below-minimum", "medium", "enforce",
                f"enforce={enforce_raw} weaker than the requested "
                f"minimum ({min_level}) — raise it or register the "
                "namespace as an owned exception.")

    for mode in ("audit", "warn"):
        raw = psa.get(mode)
        if raw is None:
            continue
        if raw not in LEVELS:
            add("psa-value-invalid", "medium", mode,
                f"value '{raw}' is not a valid level {sorted(LEVELS)} — "
                "this mode's control is off (case-sensitive lowercase).")
        elif enforce_lvl is not None and LEVELS[raw] < enforce_lvl:
            add("psa-mode-inconsistent", "low", mode,
                f"{mode}={raw} WEAKER than enforce="
                f"{enforce_raw} — the watcher is not aligned with the rejecter "
                "(e.g. admitted via another check but warn stays silent).")

    vraw = psa.get("enforce-version")
    if enforce_raw is not None and vraw is None:
        add("psa-version-unpinned", "low", "enforce-version",
            "enforce without enforce-version — the level follows 'latest' on "
            "cluster upgrades (a new version = check definitions may change).")
    if vraw is not None and not VERSION_RE.match(vraw):
        add("psa-version-invalid", "medium", "enforce-version",
            f"value '{vraw}' is not vN.N or 'latest' format — the version "
            "label is not readable by admission.")
    return findings


def audit_admission(adm_doc: dict, system_ns: "set[str]",
                    min_level: int) -> "list[dict]":
    findings: "list[dict]" = []
    name = str((adm_doc.get("metadata") or {}).get("name", "?")) \
        if isinstance(adm_doc.get("metadata"), dict) else "?"

    def add(check: str, severity: str, field: str, msg: str) -> None:
        findings.append({"check": check, "severity": severity,
                         "object": f"AdmissionConfiguration/{name}",
                         "field": field, "message": msg})

    plugins = adm_doc.get("plugins")
    if not isinstance(plugins, list) or not plugins:
        add("psa-config-malformed", "high", "plugins",
            "plugins is not a populated list — the admission config file "
            "cannot be evaluated (fail-closed).")
        return findings
    psa_plugin = None
    for pl in plugins:
        if isinstance(pl, dict) and str(pl.get("name", "")) == "PodSecurity":
            psa_plugin = pl
    if psa_plugin is None:
        add("psa-plugin-missing", "medium", "plugins",
            "admission config without the 'PodSecurity' plugin — the cluster "
            "PSA default is not wired (only labelled namespaces are "
            "protected).")
        return findings

    conf = psa_plugin.get("configuration")
    if not isinstance(conf, dict) or not conf:
        add("psa-config-malformed", "high", "configuration",
            "PodSecurity plugin without a valid configuration — defaults/"
            "exemptions unreadable (fail-closed).")
        return findings

    defaults = conf.get("defaults") if isinstance(conf.get("defaults"),
                                                  dict) else {}
    if not defaults or "enforce" not in defaults:
        add("psa-defaults-missing", "medium", "defaults.enforce",
            "cluster default enforce not set — namespaces WITHOUT "
            "PSA labels are not protected at all (fill defaults.enforce "
            "in PodSecurityConfiguration).")
    else:
        val = str(defaults.get("enforce")).strip()
        if val not in LEVELS:
            add("psa-defaults-invalid", "medium", "defaults.enforce",
                f"value '{val}' is not a valid level {sorted(LEVELS)}.")
        elif LEVELS[val] < min_level:
            add("psa-defaults-below-minimum", "medium",
                "defaults.enforce",
                f"default enforce={val} weaker than the requested "
                f"minimum ({min_level}) — namespaces without labels "
                "inherit this weak posture.")

    exempt = conf.get("exemptions") if isinstance(conf.get("exemptions"),
                                                  dict) else {}
    ns_list = exempt.get("namespaces") if isinstance(
        exempt.get("namespaces"), list) else []
    for raw in ns_list:
        n = str(raw).strip()
        if n and n not in system_ns:
            add("psa-exempt-namespace-unknown", "medium",
                "exemptions.namespaces",
                f"'{n}' outside the list of known system namespaces "
                "— exempt = admission WITHOUT limits for that namespace "
                "(owner + justification required; register it as a system "
                "namespace if legitimate).")
    if isinstance(exempt.get("usernames"), list) \
            and exempt.get("usernames"):
        add("psa-exempt-usernames", "low", "exemptions.usernames",
            f"{len(exempt.get('usernames'))} usernames exempted from "
            "PSA — review periodically (those accounts can create any pod).")
    if isinstance(exempt.get("runtimeClasses"), list) \
            and exempt.get("runtimeClasses"):
        add("psa-exempt-runtimeclasses", "low", "exemptions.runtimeClasses",
            f"{len(exempt.get('runtimeClasses'))} runtimeClass di-exempt "
            "— special runtimes can bring pods outside PSS.")
    return findings


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline audit of Pod Security Admission labels on "
                    "Namespace manifests + AdmissionConfiguration, zero "
                    "network.")
    ap.add_argument("--source", required=True,
                    help="manifest file or directory (YAML subset/JSON)")
    ap.add_argument("--min-enforce", default="baseline",
                    choices=["privileged", "baseline", "restricted"],
                    help="minimum enforce level for non-system "
                         "namespaces (default baseline)")
    ap.add_argument("--system-namespaces", default="",
                    help="additional system namespaces (comma-separated) "
                         "excluded from the enforce/minimum checks")
    ap.add_argument("--fail-on", default="high",
                    choices=["low", "medium", "high"])
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    system_ns = set(DEFAULT_SYSTEM_NS) | {
        n.strip() for n in args.system_namespaces.split(",") if n.strip()}
    min_level = LEVELS[args.min_enforce]

    try:
        docs, unparsed = _load_docs(Path(args.source))
    except (ValueError, OSError) as exc:
        print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
              file=sys.stderr)
        return 2

    nss, adm = _extract(docs)
    if not nss and not adm:
        print(json.dumps({"schema": SCHEMA, "error":
                          "no recognised Namespace / AdmissionConfiguration "
                          "(fail-closed — empty evidence is not "
                          "'clean')"}), file=sys.stderr)
        return 2

    findings: "list[dict]" = []
    for d in nss:
        findings += audit_namespace(d, system_ns, min_level)
    for d in adm:
        findings += audit_admission(d, system_ns, min_level)

    threshold = SEVERITY_ORDER[args.fail_on]
    hit = [f for f in findings
           if SEVERITY_ORDER.get(f["severity"], 0) >= threshold]
    summary = {
        "namespaces_audited": len(nss),
        "admission_configs_audited": len(adm),
        "min_enforce": args.min_enforce,
        "system_namespaces": sorted(system_ns),
        "findings": len(findings),
        "by_severity": {
            s: sum(1 for f in findings if f["severity"] == s)
            for s in ("high", "medium", "low")
        },
        "unparsed": unparsed,
    }
    notes = [
        "static audit of PSA labels on Namespace manifests + "
        "AdmissionConfiguration (GitOps) — pod spec vs PSS profile = "
        "k8s_podsec_audit (B22), RBAC = k8s_rbac_audit, NetworkPolicy "
        "= netpol_audit (B23), running API server logs = "
        "k8s_audit_triage.",
        "PSA label values are case-sensitive lowercase (privileged/baseline/"
        "restricted); version = vN.N or latest.",
        "default system namespaces = the three Kubernetes built-ins "
        "(kube-system, kube-public, kube-node-lease); extend via "
        "--system-namespaces when the env has more (e.g. calico-system, "
        "gatekeeper-system, monitoring).",
        "LIVE evaluation (kubectl label --dry-run=server, events "
        "FailedCreate, running pods violating a new level) = "
        "cluster checks — outside the tool.",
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
                           f["object"], f["check"])),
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
