"""[SAFETY: read-only] infra-config-audit: audits LOCAL deployment
configuration (docker-compose, Dockerfile, nginx, .env.example). ZERO requests.

2026-10 audit (Rimpa white-box escalation): manual review findings (host ports
published on 0.0.0.0, default credentials, missing nginx security headers,
verification switches turned off) can all be detected from configuration
files without touching the network. This skill formalises those checks.

Zero-FP: only rules with a clear mechanism (e.g. a non-localhost port in
compose `ports:`; privileged: true; autoindex on; old TLS). Ambiguous items
go to meta, not findings.

Usage (via orchestrator: needs=source):
  python skills/infra_config_audit.py --source <path> --out f.json
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from findings import make_finding, write_findings  # noqa: E402

MAX_FILES = 400
NGINX_HEADERS = ["Strict-Transport-Security", "X-Content-Type-Options",
                 "X-Frame-Options", "Referrer-Policy"]


def _local_port_exposed(value: str) -> bool:
    """ports: '8080:80' / '0.0.0.0:8080:80' / '[::]:80' => published outward."""
    host_side = value.split(":")[0] if value.count(":") >= 1 else ""
    host_side = host_side.strip("[]")
    return host_side not in ("127.0.0.1", "::1", "localhost", "")


def _looks_like_real_secret(value: str) -> bool:
    if len(value) < 12:
        return False
    if re.search(r"(?i)(your_|<[^>]+>|\{\{|\$\{|changeme|example|dummy|"
                 r"xxxxx|redacted|replace)", value):
        return False
    # a mix of letters + special characters/digits with a reasonable length
    return bool(re.search(r"[A-Za-z]", value) and
                re.search(r"[0-9\-_!@#$%^&*+/.=]", value))


def audit(source: str) -> tuple[list[dict], dict]:
    root = Path(source)
    if not root.is_dir():
        return [], {"ok": False, "error": f"path does not exist: {source}"}
    rows: list[dict] = []
    scanned: list[str] = []

    def add(rel: str, line: int, title: str, desc: str, sev: str = "medium"):
        # contract guard: no bare return (the ast walk covers nested functions)
        if len(rows) < 100:
            rows.append(make_finding(
                tool="infra-config-audit",
                title=title, severity=sev,
                description=desc,
                recommendation="Fix the configuration before a production release.",
                target_url=f"file:{rel}#{line}",
                evidence_kind="file-manifest",
                finding_class="posture",
                confidence=0.85,
                status="unconfirmed",
                lab_only=False,
                extra={"category": "INFRA-CONFIG", "safety_class": "read-only",
                       "requests": 0},
            ))

    # ── docker-compose*.yml ─────────────────────────────────────────
    for p in sorted(root.rglob("docker-compose*.yml"))[:MAX_FILES // 4]:
        rel = p.relative_to(root).as_posix()
        scanned.append(rel)
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        in_ports = False
        for i, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if re.match(r"^\s*ports:\s*$", line):
                in_ports = True
                continue
            if in_ports and s.startswith("- "):
                val = s[2:].strip().strip('"').strip("'")
                if ":" in val and _local_port_exposed(val):
                    add(rel, i,
                        f"Host port published on a public interface ({val}) in {rel}",
                        "The ports mapping does not bind 127.0.0.1/::1: the "
                        "container service is reachable directly from outside the host, "
                        "bypassing nginx/the edge.")
                in_ports = False
            elif in_ports and s and not s.startswith("- "):
                in_ports = False
            if re.search(r"\bprivileged:\s*true\b", line):
                add(rel, i, f"Container privileged: true in {rel}",
                    "A privileged container has almost no isolation: equal to "
                    "host root access if compromised.", "high")
            if re.search(r"\bnetwork_mode:\s*host\b", line):
                add(rel, i, f"network_mode: host in {rel}",
                    "The container shares the host network: network separation is lost.")
            m = re.search(r"(?i)(POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|"
                          r"MONGO_INITDB_ROOT_PASSWORD|REDIS_PASSWORD)\s*:\s*(\S+)",
                          line)
            if m and not m.group(2).startswith(("${", '"${', "'${")) \
                    and _looks_like_real_secret(m.group(2)):
                add(rel, i, f"Database credential written directly in {rel}",
                    "A password value is hard-coded in the configuration file (not "
                    "a variable reference): it ends up in the git history.")

    # ── nginx*.conf ─────────────────────────────────────────────────
    for p in sorted(root.rglob("nginx*.conf"))[:MAX_FILES // 4]:
        rel = p.relative_to(root).as_posix()
        scanned.append(rel)
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if re.search(r"\bautoindex\s+on\b", s):
                add(rel, i, f"autoindex on in {rel}",
                    "Open directory listing: the file structure is exposed too.")
            if re.search(r"ssl_protocols\b.*(SSLv3|TLSv1\.0|TLSv1\.1)", s):
                add(rel, i, f"Outdated TLS protocol enabled in {rel}",
                    "TLSv1.0/1.1/SSLv3 are no longer secure; restrict to TLSv1.2+.")
        for header in NGINX_HEADERS:
            if not re.search(rf"add_header\s+{header}\b", text):
                add(rel, 0, f"Security header {header} not set in {rel}",
                    "The basic header was not found in the nginx configuration.",
                    "info")

    # ── .env.example / .env.sample ──────────────────────────────────
    for p in sorted(root.rglob(".env.*"))[:MAX_FILES // 4]:
        if p.name in (".env.example", ".env.sample", ".env.template"):
            rel = p.relative_to(root).as_posix()
            scanned.append(rel)
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                m = re.match(
                    r"(?i)(?:[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)[A-Z0-9_]*)"
                    r"\s*=\s*(\S+)", line)
                if m and _looks_like_real_secret(m.group(1)):
                    add(rel, i,
                        f"A value that looks like a real credential in {rel}",
                        "An example file should be empty/placeholders: a real "
                        "value here risks being committed.")

    meta = {"ok": True, "source": str(root), "scanned": scanned,
            "findings": len(rows), "requests": 0,
            "safety_class": "read-only"}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--source", required=True, help="local source path")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    rows, meta = audit(args.source)
    if not meta.get("ok"):
        print(f"DENIED: {meta.get('error')} (fail-closed)", file=sys.stderr)
        return 2
    write_findings(args.out, rows, meta)
    print(f"infra-config-audit: {len(meta['scanned'])} configuration files, "
          f"{len(rows)} findings -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
