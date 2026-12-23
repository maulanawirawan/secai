r"""[AUDIT: read-only] k8s_podsec_audit — OFFLINE audit of Kubernetes pod
specs against the Pod Security Standards (Baseline / Restricted):
a static manifest linter that answers "which workloads FAIL level X"
before apply / from a GitOps repo.

Input -> mechanism -> output:
  - Input   : --source FILE/DIR (YAML subset or JSON, loader pattern of
              k8s_rbac_audit.parse_documents) + --profile
              restricted (default) | baseline.
  - Mechanism: extract the pod spec from workloads (Pod, Deployment,
              StatefulSet, DaemonSet, ReplicaSet, Job -> .spec.template
              .spec; CronJob -> .spec.jobTemplate.spec.template.spec;
              List.items recursed) then deterministic checks per
              container + pod-level.
  - Output  : findings {check, severity, workload, container, field,
              message} + summary + notes.

Checks (minimum level where the check applies — every BASELINE check is also
a RESTRICTED violation):
  privileged            (high)   : container .privileged=true
  host-pid/ipc          (high)   : pod hostPID/hostIPC=true
  host-network          (medium) : pod hostNetwork=true
  host-path-volume      (high)   : volume hostPath
  host-port             (medium) : containerPort hostPort set
  disallowed-cap-add    (high)   : cap outside the Baseline allowlist
                                   (SYS_ADMIN, NET_ADMIN, etc.)
  proc-mount            (medium) : procMount != Default
  unsafe-sysctl         (medium) : sysctl outside the Baseline safe list
  selinux-custom-type   (medium) : seLinuxOptions.type set (custom)
  apparmor-unconfined   (low)    : explicit AppArmor unconfined
  volume-type           (medium) : [RESTRICTED] volume type outside the
                                   allowlist (configMap, csi, secret,
                                   dst.)
  allow-priv-esc        (high)   : [RESTRICTED] allowPrivilegeEscalation
                                   true or NOT set explicitly
  cap-drop-all-missing  (high)   : [RESTRICTED] capabilities.drop
                                   does not contain ALL
  restricted-cap-add    (high)   : [RESTRICTED] add other than
                                   NET_BIND_SERVICE
  run-as-non-root       (high/   : [RESTRICTED] runAsNonRoot false
                          medium)  (high) or not set at either
                                   pod or container level (medium)
  run-as-user-root      (high)   : [RESTRICTED] runAsUser: 0
  seccomp-profile       (high/   : [RESTRICTED] seccompProfile.type
                          medium)  Unconfined (high) or not set
                                   at pod or container level (medium)

Fail-closed: source missing / no recognised workload -> exit 2;
unparsable files are recorded in unparsed and NOT silently treated as
clean. PSA namespace enforce/audit/warn (labels) and exempt-namespace
exceptions = live-cluster checks, recorded in notes.

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from k8s_rbac_audit import parse_documents  # noqa: E402

SCHEMA = "secai.k8s-podsec-audit/1"
MAX_FILE_BYTES = 4 * 1024 * 1024
SCAN_EXT = {".yaml", ".yml", ".json"}

WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet",
                  "ReplicaSet", "Job", "CronJob"}

# capabilities that MAY STILL be added at the Baseline level (PSS list).
BASELINE_CAP_ADD = {
    "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL",
    "MKNOD", "NET_BIND_SERVICE", "NET_RAW", "SETFCAP", "SETGID",
    "SETPCAP", "SETUID", "SYS_CHROOT",
}
# the only cap that may be added at the Restricted level.
RESTRICTED_CAP_ADD = {"NET_BIND_SERVICE"}
# volume types allowed by Restricted.
RESTRICTED_VOLUME_TYPES = {
    "configMap", "csi", "downwardAPI", "emptyDir", "ephemeral",
    "persistentVolumeClaim", "projected", "secret",
}
# sysctls considered safe by Baseline.
SAFE_SYSCTLS = {
    "kernel.shm_rmid_forced",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.ping_group_range",
}

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


def _bool_or_none(v: object) -> "bool | None":
    """Boolean normalisation: the YAML subset parser returns a string
    scalar ('true'), JSON returns bool. Tri-state when not
    set / unrecognised."""
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        low = v.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return None


def _num(v: object) -> "int | None":
    """Number from a bool/string/int scalar (hostPort, runAsUser)."""
    try:
        return int(str(v).strip().strip("'\""))
    except (TypeError, ValueError):
        return None


def _load_workloads(source: Path) -> "tuple[list[dict], list[str]]":
    """Load manifests from a file/dir and extract the pod spec per workload."""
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

    workloads: "list[dict]" = []

    def kind_name(d: dict) -> str:
        return f"{d.get('kind', '?')}/{d.get('metadata', {}).get('name', '?')}"

    def visit(d: dict) -> None:
        if not isinstance(d, dict):
            return
        kind = d.get("kind")
        if kind == "List" and isinstance(d.get("items"), list):
            for item in d["items"]:
                visit(item)
            return
        if kind not in WORKLOAD_KINDS:
            return
        spec = _pod_spec(d)
        if spec is None:
            unparsed.append(f"{kind_name(d)}: pod spec not found")
            return
        workloads.append({"ref": kind_name(d), "spec": spec})

    for d in docs:
        if isinstance(d, dict):
            visit(d)

    if not workloads:
        raise ValueError("no recognised pod workload "
                         "(fail-closed — empty evidence is not 'clean')")
    return workloads, unparsed


def _pod_spec(d: dict) -> "dict | None":
    """Get the pod spec according to kind; None when the structure is unrecognised."""
    spec = d.get("spec")
    if not isinstance(spec, dict):
        return None
    kind = d.get("kind")
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job = spec.get("jobTemplate")
        tpl = (job or {}).get("spec", {}).get("template", {}) \
            if isinstance(job, dict) else {}
        ps = tpl.get("spec")
        return ps if isinstance(ps, dict) else None
    # Deployment/StatefulSet/DaemonSet/ReplicaSet/Job
    tpl = spec.get("template", {})
    ps = tpl.get("spec") if isinstance(tpl, dict) else None
    return ps if isinstance(ps, dict) else None


def audit_workload(ref: str, spec: dict, profile: str) -> "list[dict]":
    findings: "list[dict]" = []

    def add(check: str, severity: str, container: str | None,
            field: str, msg: str) -> None:
        findings.append({"check": check, "severity": severity,
                         "workload": ref, "container": container,
                         "field": field, "message": msg})

    restricted = (profile == "restricted")

    # ---- pod level (Baseline)
    host_pid = _bool_or_none(spec.get("hostPID"))
    host_ipc = _bool_or_none(spec.get("hostIPC"))
    if host_pid is True or host_ipc is True:
        which = "+".join(w for w, v in (("hostPID", host_pid),
                                        ("hostIPC", host_ipc))
                         if v is True)
        add("host-pid/ipc", "high", None, which,
            f"{which}=true — the pod shares the host process/IPC namespace "
            "(Baseline forbids; can see and kill host processes).")
    if _bool_or_none(spec.get("hostNetwork")) is True:
        add("host-network", "medium", None, "hostNetwork",
            "hostNetwork=true — the pod uses the host network stack "
            "(bypasses NetworkPolicy; direct host ports).")

    volumes = spec.get("volumes") or []
    for v in volumes:
        if not isinstance(v, dict):
            continue
        if "hostPath" in v:
            add("host-path-volume", "high", None,
                f"volumes[{v.get('name', '?')}]",
                "hostPath volume — host filesystem access from the pod "
                "(Baseline forbids; classic escape path).")
        elif restricted:
            vtypes = set(v) - {"name"}
            if vtypes and not (vtypes & RESTRICTED_VOLUME_TYPES):
                add("volume-type", "medium", None,
                    f"volumes[{v.get('name', '?')}]",
                    f"volume type {sorted(vtypes)} not allowed by "
                    "Restricted (only configMap/csi/downwardAPI/"
                    "emptyDir/ephemeral/pvc/projected/secret).")

    sysctls = spec.get("securityContext", {}).get("sysctls") or []
    for sc in sysctls:
        if isinstance(sc, dict) and sc.get("name") not in SAFE_SYSCTLS:
            add("unsafe-sysctl", "medium", None,
                f"sysctl[{sc.get('name', '?')}]",
                "sysctl outside the Baseline safe list — can affect "
                "the host kernel / node network.")

    pod_non_root = _bool_or_none(
        (spec.get("securityContext") or {}).get("runAsNonRoot"))
    pod_seccomp = (spec.get("securityContext") or {}) \
        .get("seccompProfile", {})
    if not isinstance(pod_seccomp, dict):
        pod_seccomp = {}

    containers = list(spec.get("containers") or [])
    containers += list(spec.get("initContainers") or [])
    containers += list(spec.get("ephemeralContainers") or [])
    if not containers:
        add("no-containers", "medium", None, "containers",
            "pod spec without any assessable container — unusual "
            "structure, check manually.")
    for c in containers:
        if not isinstance(c, dict):
            continue
        cname = c.get("name", "?")
        sc = c.get("securityContext") or {}
        if not isinstance(sc, dict):
            sc = {}

        # ---- Baseline checks
        if _bool_or_none(sc.get("privileged")) is True:
            add("privileged", "high", cname, "securityContext.privileged",
                "privileged=true — the container has almost no isolation "
                "(all host devices, seccomp disabled).")
        for port in c.get("ports") or []:
            if isinstance(port, dict) and _num(port.get("hostPort")):
                add("host-port", "medium", cname, "hostPort",
                    f"hostPort={port.get('hostPort')} — binds a host "
                    "port; pod scheduling is limited to certain nodes.")
        caps = (sc.get("capabilities") or {}) if isinstance(
            sc.get("capabilities"), dict) else {}
        for cap in caps.get("add") or []:
            cap_u = str(cap).upper().removeprefix("CAP_")
            if cap_u not in BASELINE_CAP_ADD:
                add("disallowed-cap-add", "high", cname,
                    f"capabilities.add[{cap_u}]",
                    f"{cap_u} outside the Baseline allowlist — risky linux "
                    "capability; reduce to what is really "
                    "needed.")
        if (sc.get("procMount") or "Default") != "Default":
            add("proc-mount", "medium", cname, "procMount",
                f"procMount={sc.get('procMount')} — exposes raw /proc "
                "(Baseline allows only Default).")
        sel = (sc.get("seLinuxOptions") or {}) if isinstance(
            sc.get("seLinuxOptions"), dict) else {}
        if sel.get("type"):
            add("selinux-custom-type", "medium", cname,
                f"seLinuxOptions.type[{sel['type']}]",
                "custom SELinux type — Baseline only allows the default "
                "types (S0/SPC_t per PSS version).")
        aa = sc.get("appArmorProfile") or {}
        if isinstance(aa, dict) and aa.get("type") == "Unconfined":
            add("apparmor-unconfined", "low", cname, "appArmorProfile",
                "explicit AppArmor Unconfined — no confinement "
                "profile (Restricted forbids).")

        # ---- Restricted-only checks
        if restricted:
            ape = _bool_or_none(sc.get("allowPrivilegeEscalation"))
            if ape is True:
                add("allow-priv-esc", "high", cname,
                    "allowPrivilegeEscalation",
                    "allowPrivilegeEscalation=true — setuid/new caps "
                    "allowed; Restricted requires an explicit false.")
            elif ape is None:
                add("allow-priv-esc", "high", cname,
                    "allowPrivilegeEscalation",
                    "allowPrivilegeEscalation NOT set — Restricted "
                    "requires an explicit false (runtime default may be "
                    "true).")
            drop = {str(d).upper().removeprefix("CAP_")
                    for d in caps.get("drop") or []}
            if "ALL" not in drop:
                add("cap-drop-all-missing", "high", cname,
                    "capabilities.drop",
                    "capabilities.drop does not contain ALL — Restricted "
                    "requires drop ALL then selective add.")
            for cap in caps.get("add") or []:
                cap_u = str(cap).upper().removeprefix("CAP_")
                if cap_u not in RESTRICTED_CAP_ADD:
                    add("restricted-cap-add", "high", cname,
                        f"capabilities.add[{cap_u}]",
                        f"add {cap_u} — Restricted only allows "
                        "NET_BIND_SERVICE.")
            ranr = _bool_or_none(
                sc["runAsNonRoot"]) if "runAsNonRoot" in sc else pod_non_root
            if ranr is False:
                add("run-as-non-root", "high", cname, "runAsNonRoot",
                    "runAsNonRoot=false — the container may run as "
                    "root (Restricted forbids).")
            elif ranr is None:
                add("run-as-non-root", "medium", cname, "runAsNonRoot",
                    "runAsNonRoot not set at container or "
                    "pod level — Restricted requires an explicit true "
                    "(nothing prevents the root user).")
            pod_run_user = _num((spec.get("securityContext") or {})
                                .get("runAsUser")) \
                if "runAsUser" not in sc else None
            effective_uid = _num(sc["runAsUser"]) if "runAsUser" in sc \
                else pod_run_user
            if effective_uid == 0:
                add("run-as-user-root", "high", cname, "runAsUser",
                    "runAsUser=0 — explicit root UID (Restricted "
                    "forbids).")
            scc = sc.get("seccompProfile")
            scc = scc if isinstance(scc, dict) else pod_seccomp
            stype = scc.get("type")
            if stype == "Unconfined":
                add("seccomp-profile", "high", cname, "seccompProfile",
                    "seccompProfile.type=Unconfined — no syscall "
                    "filter (Restricted forbids).")
            elif stype is None:
                add("seccomp-profile", "medium", cname, "seccompProfile",
                    "seccompProfile not set at container or "
                    "pod level — Restricted requires RuntimeDefault/"
                    "Localhost.")
            elif stype not in ("RuntimeDefault", "Localhost"):
                add("seccomp-profile", "high", cname, "seccompProfile",
                    f"seccompProfile.type={stype} unrecognised — "
                    "only RuntimeDefault/Localhost are valid.")
    return findings


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline audit of Kubernetes pod specs vs Pod Security "
                    "Standards (Baseline/Restricted), zero network.")
    ap.add_argument("--source", required=True,
                    help="manifest file or directory (YAML subset/JSON)")
    ap.add_argument("--profile", default="restricted",
                    choices=["baseline", "restricted"],
                    help="target PSS profile (default "
                         "restricted — answers 'what fails "
                         "Restricted')")
    ap.add_argument("--fail-on", default="high",
                    choices=["low", "medium", "high"])
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    try:
        workloads, unparsed = _load_workloads(Path(args.source))
    except (ValueError, OSError) as exc:
        print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
              file=sys.stderr)
        return 2

    findings: "list[dict]" = []
    for w in workloads:
        findings += audit_workload(w["ref"], w["spec"], args.profile)

    threshold = SEVERITY_ORDER[args.fail_on]
    hit = [f for f in findings
           if SEVERITY_ORDER.get(f["severity"], 0) >= threshold]
    summary = {
        "profile": args.profile,
        "workloads_audited": len(workloads),
        "findings": len(findings),
        "by_severity": {
            s: sum(1 for f in findings if f["severity"] == s)
            for s in ("high", "medium", "low")
        },
        "unparsed": unparsed,
    }
    notes = [
        "static audit of pod definitions only — PSA namespace labels "
        "(enforce/audit/warn), exempt exceptions and RUNTIME "
        "violations (drift, exec) = cluster checks; the runtime log side "
        "is served by k8s_audit_triage, the RBAC side by k8s_rbac_audit.",
        "checks follow the public Pod Security Standards spec; "
        "'NOT set' findings under Restricted are deterministic "
        "against the profile (not guessing runtime behaviour).",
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
                           f["workload"], f["container"] or "",
                           f["check"])),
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
