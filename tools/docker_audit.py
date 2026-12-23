r"""[SAFETY: read-only] docker_audit — OFFLINE audit of Docker configuration
(Dockerfile, daemon.json, docker-compose.yml) against CIS Docker Benchmark-class
hardening controls. NO network, NO docker daemon.

Input -> mechanism -> output:
  - Input : --dockerfile, --daemon (daemon.json), --compose (yml) —
            at least one. Multi-stage Dockerfiles are understood (stage =
            per FROM; USER is assessed on the LAST stage).
  - Mechanism: line-based linter (Dockerfile/compose, stdlib, no
            PyYAML — simple key patterns) + JSON parser (daemon.json;
            invalid JSON = fail-closed exit 2).
  - Output: findings {check, severity, file, line, message} + notes
            (checks that need a live daemon are recorded explicitly).

Dockerfile checks:
  base-latest-tag     (medium): FROM with the latest tag / no tag.
  base-not-digest-pin (medium): FROM with a specific tag but no @sha256:.
  runs-as-root        (high)  : last stage without USER, or USER
                                root/0.
  curl-sh-install     (high)  : RUN curl|wget ... | sh/bash (supply
                                chain install-time).
  secret-in-env       (high)  : ENV/ARG named password/secret/token/
                                api_key/private_key with a value.
  add-remote          (medium): ADD from a URL (use COPY for local files).
  sudo-in-run         (medium): RUN sudo (messy root layer).
  healthcheck-missing (low)   : no HEALTHCHECK.

daemon.json checks:
  remote-api-plaintext (high) : tcp:// hosts without active TLS.
  icc-enabled          (medium): explicit "icc": true.
  insecure-registries  (medium): non-empty list (plaintext registries).
  live-restore-off     (low)  : explicit "live-restore": false.
  log-unbounded        (low)  : json-file without max-size.
  no-new-privileges-off(low)  : explicit false.
  userland-proxy-on    (low)  : explicit true.

compose checks:
  privileged-service   (high) : privileged: true.
  host-namespace       (medium): network_mode/pid/ipc: host; cap_add
                                SYS_ADMIN.

Fail-closed: unreadable file / zero targets / invalid daemon.json ->
exit 2. Checks that need a live daemon (unix sock file audit, swarm mode)
are recorded in notes, not inferred from darkness.

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.

Usage:
  python tools/docker_audit.py --dockerfile Dockerfile
  python tools/docker_audit.py --daemon daemon.json --fail-on medium
  python tools/docker_audit.py --dockerfile D --daemon d.json --compose c.yml
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.docker-audit/1"
MAX_FILE_BYTES = 4 * 1024 * 1024

_SECRET_NAME = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key)", re.I)
_RE_CURL_SH = re.compile(
    r"\b(curl|wget)\b[^|&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.I)
_RE_FROM = re.compile(r"^\s*FROM\s+(\S+)(?:\s+AS\s+(\S+))?\s*$", re.I)
_RE_USER = re.compile(r"^\s*USER\s+(\S+)\s*$", re.I)
_RE_RUN = re.compile(r"^\s*RUN\s+(.*)$", re.I)
_RE_ENV = re.compile(r"^\s*(ENV|ARG)\s+(.*)$", re.I)
_RE_ADD = re.compile(r"^\s*ADD\s+(\S+)", re.I)
_RE_SUDO = re.compile(r"\bsudo\b")
_RE_HEALTHCHECK = re.compile(r"^\s*HEALTHCHECK\b", re.I)

_COMPOSE_KEYS = ("privileged", "network_mode", "pid", "ipc", "cap_add")


def _read(path: Path) -> "list[str]":
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ValueError(f"unreadable: {path}: {exc}") from exc
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise ValueError(f"exceeds size limit: {path}")
    return text.splitlines()


def _unwrap_continuation(lines: "list[str]") -> "list[tuple[int, str]]":
    """Join Dockerfile lines with backslash continuation (original numbers)."""
    out: "list[tuple[int, str]]" = []
    buf = ""
    start = 0
    for i, line in enumerate(lines, 1):
        if buf:
            buf = buf[:-1] + " " + line.strip()
        else:
            start = i
            buf = line
        if buf.rstrip().endswith("\\"):
            continue
        if buf.strip():
            out.append((start, buf))
        buf = ""
    if buf.strip():
        out.append((start, buf))
    return out


# ------------------------------------------------------- Dockerfile
def audit_dockerfile(path: Path) -> "list[dict]":
    lines = _read(path)
    findings: "list[dict]" = []

    def add(check: str, severity: str, lineno: int, msg: str) -> None:
        findings.append({"check": check, "severity": severity,
                         "file": str(path), "line": lineno, "message": msg})

    stages = _unwrap_continuation(lines)
    # Start index of the last stage.
    from_idx = [i for i, (_, l) in enumerate(stages)
                if _RE_FROM.match(l)]
    has_healthcheck = any(_RE_HEALTHCHECK.match(l)
                          for _, l in stages)
    if not from_idx:
        add("no-from-found", "medium", 1,
            "No FROM instruction — not a valid Dockerfile?")
    else:
        last_stage = from_idx[-1]
        final_user = None
        for _, line in stages[last_stage + 1:]:
            m = _RE_USER.match(line)
            if m:
                final_user = m.group(1).lower()
        if final_user in (None, "root", "0"):
            add("runs-as-root", "high", 1,
                "The last stage does not set a non-root USER "
                "(CIS Docker: create a dedicated user) — container escape = "
                "root di host namespace.")
        # Base image of the last stage (and all stages).
        for i, (lineno, line) in enumerate(stages):
            m = _RE_FROM.match(line)
            if not m:
                continue
            base = m.group(1)
            if base.lower() == "scratch":
                continue
            digest = "@sha256:" in base
            tag = base.rsplit(":", 1)[1] if ":" in base else None
            if digest:
                continue
            if tag in (None, "latest"):
                add("base-latest-tag", "medium", lineno,
                    f"FROM '{base}' — latest/no tag: the build is not "
                    "reproducible, the base can change silently.")
            else:
                add("base-not-digest-pin", "medium", lineno,
                    f"FROM '{base}' — pin the digest @sha256: for "
                    "reproducibility & base image integrity.")

    for lineno, line in stages:
        m = _RE_RUN.match(line)
        if m and _RE_CURL_SH.search(m.group(1)):
            add("curl-sh-install", "high", lineno,
                "RUN curl|wget piped to sh — third-party code is executed "
                "at build time without verification; pin versions + verify hashes.")
        if m and _RE_SUDO.search(m.group(1)):
            add("sudo-in-run", "medium", lineno,
                "RUN sudo — fragmented layers with root rights; run "
                "build steps as the right user.")
        m = _RE_ENV.match(line)
        if m:
            body = m.group(2)
            for part in body.split():
                name = part.split("=", 1)[0]
                value = part.split("=", 1)[1] if "=" in part else ""
                if _SECRET_NAME.search(name) and value and \
                        not value.startswith("$"):
                    add("secret-in-env", "high", lineno,
                        f"{m.group(1)} {name} holds a literal value — "
                        "the secret is stored in the image layers/history; use a "
                        "secret manager / mount runtime.")
        m = _RE_ADD.match(line)
        if m and re.match(r"^https?://", m.group(1), re.I):
            add("add-remote", "medium", lineno,
                "ADD from a URL — does not verify checksums & cannot "
                "be cached; use COPY + explicit verification.")

    if not has_healthcheck:
        add("healthcheck-missing", "low", 1,
            "No HEALTHCHECK — the orchestrator cannot tell whether the "
            "process is still healthy.")
    return findings


# ------------------------------------------------------- daemon.json
def audit_daemon(path: Path) -> "list[dict]":
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ValueError(f"unreadable: {path}: {exc}") from exc
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise ValueError(f"exceeds size limit: {path}")
    try:
        cfg = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid daemon.json: {exc}") from exc
    if not isinstance(cfg, dict):
        raise ValueError("daemon.json is not a JSON object")
    findings: "list[dict]" = []

    def add(check: str, severity: str, msg: str) -> None:
        findings.append({"check": check, "severity": severity,
                         "file": str(path), "line": None,
                         "message": msg})

    hosts = cfg.get("hosts") or []
    if isinstance(hosts, str):
        hosts = [hosts]
    tcp_hosts = [h for h in hosts if isinstance(h, str)
                 and h.startswith("tcp://")]
    tls_active = bool(cfg.get("tlsverify")) or bool(cfg.get("tls"))
    if tcp_hosts and not tls_active:
        add("remote-api-plaintext", "high",
            f"Daemon listens on {tcp_hosts} without TLS — a plaintext remote Docker API "
            "= remote RCE for anyone who gets onto the "
            "network; use tlsverify + a CA.")
    if cfg.get("icc") is True:
        add("icc-enabled", "medium",
            "icc: true — all containers can reach each other without filtering "
            "(CIS: icc=false + explicit inter-container policies).")
    ins_reg = cfg.get("insecure-registries") or []
    if ins_reg:
        add("insecure-registries", "medium",
            f"insecure-registries {ins_reg} — images pulled via "
            "plaintext/weakly verified (MITM can swap images).")
    if cfg.get("live-restore") is False:
        add("live-restore-off", "low",
            "live-restore: false — a daemon restart kills running "
            "containers (operational resilience).")
    if cfg.get("no-new-privileges") is False:
        add("no-new-privileges-off", "low",
            "no-new-privileges: false — new setuid/caps are allowed "
            "inside containers.")
    if cfg.get("userland-proxy") is True:
        add("userland-proxy-on", "low",
            "userland-proxy: true — the userland docker-proxy is active in front of "
            "published ports (wider surface, NAT hairpinning).")
    log_driver = cfg.get("log-driver", "json-file")
    log_opts = cfg.get("log-opts") or {}
    if log_driver == "json-file" and "max-size" not in log_opts:
        add("log-unbounded", "low",
            "log-driver json-file without max-size — container logs "
            "grow without limit (disk DoS).")
    return findings


# ------------------------------------------------------- compose
def audit_compose(path: Path) -> "list[dict]":
    lines = _read(path)
    findings: "list[dict]" = []

    def add(check: str, severity: str, lineno: int, msg: str) -> None:
        findings.append({"check": check, "severity": severity,
                         "file": str(path), "line": lineno,
                         "message": msg})

    for i, raw in enumerate(lines, 1):
        line = raw.strip()
        if line.startswith("#"):
            continue
        m = re.match(r"^privileged:\s*true\b", line, re.I)
        if m:
            add("privileged-service", "high", i,
                "privileged: true — the container has almost no isolation "
                "(host device access); limit it to the capabilities needed.")
        m = re.match(r"^(network_mode|pid|ipc):\s*host\b", line, re.I)
        if m:
            add("host-namespace", "medium", i,
                f"'{m.group(1)}: host' — the container shares the host "
                "namespace (network/processes/IPC are visible and can be "
                "manipulated).")
        if re.match(r"^cap_add:", line, re.I):
            if re.search(r"\bSYS_ADMIN\b", line):
                add("host-namespace", "medium", i,
                    "cap_add SYS_ADMIN — almost equivalent to privileged; "
                    "review the minimal capabilities.")
    return findings


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Docker configuration audit (Dockerfile/daemon.json/"
                    "compose), offline, zero network.")
    ap.add_argument("--dockerfile", default=None)
    ap.add_argument("--daemon", default=None)
    ap.add_argument("--compose", default=None)
    ap.add_argument("--fail-on", default="high",
                    choices=["low", "medium", "high"],
                    help="minimum severity that triggers exit 1 (default high)")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    if not (args.dockerfile or args.daemon or args.compose):
        ap.error("need at least one of: --dockerfile / --daemon / --compose")

    findings: "list[dict]" = []
    try:
        if args.dockerfile:
            findings += audit_dockerfile(Path(args.dockerfile))
        if args.daemon:
            findings += audit_daemon(Path(args.daemon))
        if args.compose:
            findings += audit_compose(Path(args.compose))
    except ValueError as exc:
        print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
              file=sys.stderr)
        return 2

    threshold = SEVERITY_ORDER[args.fail_on]
    hit = [f for f in findings
           if SEVERITY_ORDER.get(f["severity"], 0) >= threshold]
    notes = [
        "static audit of configuration files — runtime compliance (drift, "
        "package managers in running containers, docker.sock access) needs "
        "daemon/EDR telemetry, not assessed from files.",
        "severities follow CIS Docker-class hardening controls; "
        "the environment context (dev vs production) decides the remediation "
        "priority.",
    ]
    report = {
        "schema": SCHEMA,
        "findings": sorted(
            findings,
            key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0),
                           f["file"], f.get("line") or 0, f["check"])),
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
