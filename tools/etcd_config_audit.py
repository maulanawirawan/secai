r"""[SAFETY: read-only] etcd_config_audit — security configuration audit of etcd
& Kubernetes encryption-at-rest from the available configuration files (static pod
manifests, process argument dumps, EncryptionConfiguration). ZERO network,
read-only, pure stdlib.

Input (one or more; the other sides are recorded explicitly as absent):
  --etcd-manifest      static pod etcd (kubeadm: kind Pod, container
                       command/args), OR raw process argument text
                       (`ps aux` / unit file) — flag `--flag=value` /
                       `--flag value` / bare booleans are scanned.
  --apiserver-manifest kube-apiserver static pod OR argument text.
  --encryption-config  file EncryptionConfiguration YAML (apiserver).

Checks (configuration facts, each with a source-line poc):
  etcd   : listen-client-urls/listen-peer-urls use http:// (HIGH,
           transport plaintext); client-cert-auth / peer-client-cert-auth
           absent or false (HIGH — etcd without mTLS = anyone on the
           control plane can read Secrets); auto-tls / peer-auto-tls
           true (HIGH — automatic certificates without identity validation);
           trusted-ca-file / peer-trusted-ca-file absent while cert-auth
           is on (MEDIUM); cert-file absent with an https listener (MEDIUM);
           enable-v2 true (LOW — v2 API deprecated, wider
           surface).
  apisrv : etcd-servers has a non-https:// entry (HIGH); etcd-servers
           absent (MEDIUM — coverage unverified, recorded);
           etcd-cafile/etcd-certfile/etcd-keyfile absent with an https
           server (MEDIUM, merged); encryption-provider-config absent
           (HIGH — Secrets plaintext at rest, default upstream).
  encfg  : resources must include "secrets"; FIRST provider identity
           (HIGH — writes stay plaintext even with the config installed);
           known encryption providers (kms/aescbc/aesgcm/secretbox) =
           pass; identity AFTER an encryption provider = info (legitimate
           read-migration fallback); foreign providers are COUNTED (fail-closed);
           key length verified (aescbc 16, aesgcm 16/24/32,
           secretbox 32 bytes base64-decoded) — KEY VALUES are NEVER
           output (length redaction only, in the spirit of the secret tools).

Verdict: configuration facts proven from source lines -> status
confirmed, evidence_kind "arithmetic", verdict L3, poc = flag/redaction.

Fail-closed: file missing / NO recognised flag from any
input -> exit 2 (empty evidence is not "clean"). Failed document parses
are counted as unparsed in meta.

Usage:
  python tools/etcd_config_audit.py --etcd-manifest etcd-pod.yaml \\
      --apiserver-manifest ka-pod.yaml --encryption-config enc.yaml \\
      --out f.json
Exit: 0 clean, 1 findings, 2 input error.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "tools"))
from findings import make_finding, write_findings  # noqa: E402
from k8s_rbac_audit import parse_documents  # noqa: E402

SCHEMA = "secai.etcd-config-audit/1"
MAX_FILE_BYTES = 8 * 1024 * 1024

ETCD_FLAGS = {
    "listen-client-urls", "listen-peer-urls", "client-cert-auth",
    "peer-client-cert-auth", "trusted-ca-file", "peer-trusted-ca-file",
    "cert-file", "key-file", "peer-cert-file", "peer-key-file",
    "auto-tls", "peer-auto-tls", "enable-v2", "data-dir",
}
APISERVER_FLAGS = {
    "etcd-servers", "etcd-cafile", "etcd-certfile", "etcd-keyfile",
    "encryption-provider-config",
}
# valid key lengths (bytes, base64-decoded) per encryption provider
KEY_LENGTHS = {"aescbc": {16}, "aesgcm": {16, 24, 32},
               "secretbox": {32}}
KNOWN_PROVIDERS = {"kms", "aescbc", "aesgcm", "secretbox", "identity"}

_TOKEN_FLAG_RE = re.compile(r"^--([a-z][a-z0-9.\-]*)(?:=(.*))?$")

_BOOLEAN_FLAGS = {"client-cert-auth", "peer-client-cert-auth", "auto-tls",
                  "peer-auto-tls", "enable-v2"}


def extract_flags_text(text: str) -> dict[str, str]:
    """Scan flags from raw text (`--flag=value`, `--flag value`,
    bare booleans). A following token starting with `--` is NOT swallowed
    as a value (bare boolean). Token-based — reliable for kubeadm
    command/args lines as well as `ps` output."""
    out: dict[str, str] = {}
    tokens = text.split()
    i = 0
    while i < len(tokens):
        m = _TOKEN_FLAG_RE.match(tokens[i])
        if m:
            name = m.group(1)
            if name in ETCD_FLAGS or name in APISERVER_FLAGS:
                val = m.group(2)
                if val is None:
                    nxt = tokens[i + 1] if i + 1 < len(tokens) else None
                    if nxt is not None and not nxt.startswith("--"):
                        val = nxt
                        i += 1
                if val is None:
                    val = "true" if name in _BOOLEAN_FLAGS else ""
                out[name] = val.strip("\"'")
        i += 1
    return out


def extract_flags_manifest(doc: dict) -> dict[str, str]:
    """Collect flags from a static pod manifest (containers[].command/args,
    space-separated per item, kubeadm style)."""
    text_parts: list[str] = []
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return {}
    containers = spec.get("containers")
    if not isinstance(containers, list):
        return {}
    for c in containers:
        if not isinstance(c, dict):
            continue
        for key in ("command", "args"):
            items = c.get(key)
            if isinstance(items, list):
                text_parts.extend(str(x) for x in items)
            elif isinstance(items, str):
                text_parts.append(items)
    return extract_flags_text(" ".join(text_parts))


def _bool(v: str | None) -> bool | None:
    if v is None or v == "":
        return None
    low = v.strip().lower()
    if low in ("true", "1", "yes"):
        return True
    if low in ("false", "0", "no"):
        return False
    return None


def _urls(v: str | None) -> list[str]:
    return [u.strip() for u in (v or "").split(",") if u.strip()]


def audit_etcd(flags: dict[str, str], src: str) -> list[tuple[str, str, str]]:
    """Return a list (severity, title, poc) for the etcd side."""
    out: list[tuple[str, str, str]] = []

    def poc_of(name: str) -> str:
        return f"{src}: --{name}={flags.get(name, '<absent>')}"

    for url_flag in ("listen-client-urls", "listen-peer-urls"):
        urls = _urls(flags.get(url_flag))
        for u in urls:
            if u.startswith("http://"):
                out.append((
                    "high",
                    f"etcd {url_flag} plaintext http:// ({u})",
                    poc_of(url_flag)))
    cca = _bool(flags.get("client-cert-auth"))
    if cca is not True:
        out.append((
            "high",
            "etcd client-cert-auth not enabled"
            + (" (false)" if cca is False else " (flag absent)"),
            poc_of("client-cert-auth")))
    pcca = _bool(flags.get("peer-client-cert-auth"))
    if pcca is not True:
        out.append((
            "high",
            "etcd peer-client-cert-auth not enabled"
            + (" (false)" if pcca is False else " (flag absent)"),
            poc_of("peer-client-cert-auth")))
    for auto in ("auto-tls", "peer-auto-tls"):
        if _bool(flags.get(auto)) is True:
            out.append((
                "high",
                f"etcd {auto}=true — automatic certificates without a verified "
                "CA",
                poc_of(auto)))
    if cca is True and not flags.get("trusted-ca-file"):
        out.append((
            "medium",
            "etcd client-cert-auth enabled without trusted-ca-file — "
            "client identities not validated by a CA",
            poc_of("trusted-ca-file")))
    if pcca is True and not flags.get("peer-trusted-ca-file"):
        out.append((
            "medium",
            "etcd peer-client-cert-auth enabled without peer-trusted-ca-file",
            poc_of("peer-trusted-ca-file")))
    has_https = any(u.startswith("https://")
                    for u in _urls(flags.get("listen-client-urls")))
    if has_https and not flags.get("cert-file"):
        out.append((
            "medium",
            "etcd https listener without cert-file (server TLS incomplete)",
            poc_of("cert-file")))
    if _bool(flags.get("enable-v2")) is True:
        out.append((
            "low",
            "etcd enable-v2=true — v2 API deprecated, wider surface "
            "without need",
            poc_of("enable-v2")))
    return out


def audit_apiserver(flags: dict[str, str],
                    src: str) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []

    def poc_of(name: str) -> str:
        return f"{src}: --{name}={flags.get(name, '<absent>')}"

    servers = _urls(flags.get("etcd-servers"))
    if not servers:
        out.append((
            "medium",
            "kube-apiserver etcd-servers absent — etcd transport not "
            "verified from this configuration",
            poc_of("etcd-servers")))
    else:
        bad = [u for u in servers if not u.startswith("https://")]
        if bad:
            out.append((
                "high",
                f"kube-apiserver etcd-servers non-https: {', '.join(bad)}",
                poc_of("etcd-servers")))
        else:
            missing = [f for f in ("etcd-cafile", "etcd-certfile",
                                   "etcd-keyfile") if not flags.get(f)]
            if missing:
                out.append((
                    "medium",
                    "kube-apiserver to etcd https without "
                    + "/".join(missing),
                    poc_of("etcd-servers")))
    if not flags.get("encryption-provider-config"):
        out.append((
            "high",
            "kube-apiserver without encryption-provider-config — Secrets "
            "stored as PLAINTEXT in etcd (default upstream)",
            poc_of("encryption-provider-config")))
    return out


def audit_encryption_config(doc: dict, src: str) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    if str(doc.get("kind", "")) != "EncryptionConfiguration":
        return [( "medium",
                  f"{src}: document is not an EncryptionConfiguration "
                  f"(kind={doc.get('kind', '?')})",
                  f"{src}: kind={doc.get('kind', '?')}")]
    resources = doc.get("resources")
    if not isinstance(resources, list) or not resources:
        return [(("medium"), f"{src}: EncryptionConfiguration without "
                             "resources — encrypts nothing",
                 f"{src}: resources=<absent>")]
    secret_covered = False
    for ridx, r in enumerate(resources):
        if not isinstance(r, dict):
            continue
        names = r.get("resources")
        names = names if isinstance(names, list) else []
        providers = r.get("providers")
        providers = providers if isinstance(providers, list) else []
        if "secrets" in [str(n).strip() for n in names]:
            secret_covered = True
        for pidx, p in enumerate(providers):
            if not isinstance(p, dict) or not p:
                out.append(("medium",
                            f"{src}: provider index {pidx} unparsable "
                            "(fail-closed)",
                            f"{src}: resources[{ridx}].providers[{pidx}]"))
                continue
            pname = next(iter(p.keys()))
            cfg = p[pname]
            if pname == "identity":
                if pidx == 0 and len(providers) > 0:
                    out.append((
                        "high",
                        f"{src}: FIRST provider identity — Secrets are still "
                        "WRITTEN AS PLAINTEXT even with the config installed "
                        "(identity is only valid as a fallback AFTER an "
                        "encryption provider for read migration)",
                        f"{src}: resources[{ridx}].providers[0]=identity"))
                else:
                    out.append((
                        "info",
                        f"{src}: identity fallback after an encryption "
                        "provider (legitimate read-migration pattern)",
                        f"{src}: resources[{ridx}].providers[{pidx}]="
                        "identity"))
                continue
            if pname not in KNOWN_PROVIDERS:
                out.append((
                    "medium",
                    f"{src}: unknown provider '{pname}' — COUNTED, "
                    "not silently skipped",
                    f"{src}: resources[{ridx}].providers[{pidx}]={pname}"))
                continue
            if pname == "kms":
                # kms: key lives in external KMS — length not verified
                continue
            keys = (cfg or {}).get("keys")
            if not isinstance(keys, list) or not keys:
                out.append((
                    "medium",
                    f"{src}: provider {pname} without keys",
                    f"{src}: resources[{ridx}].providers[{pidx}].keys"
                    "=<absent>"))
                continue
            for k in keys:
                if not isinstance(k, dict):
                    continue
                kname = str(k.get("name", "?"))
                secret_b64 = k.get("secret")
                try:
                    raw = base64.b64decode(str(secret_b64), validate=True)
                    length = len(raw)
                except (binascii.Error, TypeError, ValueError):
                    out.append((
                        "medium",
                        f"{src}: key {pname}/{kname} is not valid base64",
                        f"{src}: key={kname} secret=<redacted,not-b64>"))
                    continue
                if length not in KEY_LENGTHS[pname]:
                    out.append((
                        "medium",
                        f"{src}: key {pname}/{kname} length {length} "
                        f"bytes (valid: {sorted(KEY_LENGTHS[pname])})",
                        f"{src}: key={kname} decoded_len={length} "
                        "value=<redacted>"))
    if not secret_covered:
        out.append((
            "high",
            f"{src}: EncryptionConfiguration does not cover the resource "
            "'secrets' — Secrets stay plaintext",
            f"{src}: resources={[r.get('resources') for r in resources
                                 if isinstance(r, dict)]}"))
    return out


def load_input(path: Path) -> tuple[list[dict[str, str]], list[str], list[dict]]:
    """Load a file -> (list of flag dicts per source, unparsed notes,
    raw EncryptionConfiguration documents). Flags are scanned from RAW
    TEXT (the YAML subset parser splits `- --flag=v` at the first ':' —
    a flag regex is more reliable for kubeadm command/args forms);
    EncryptionConfiguration still goes via parse_documents (needs structure)."""
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"{path}: too large")
    text = path.read_text(encoding="utf-8", errors="replace")
    flags_dicts: list[dict[str, str]] = []
    unparsed: list[str] = []
    enc_docs: list[dict] = []
    try:
        docs = parse_documents(text)
    except (ValueError, json.JSONDecodeError) as exc:
        docs = []
        unparsed.append(f"{path}: YAML subset failed: {exc}")
    for d in docs:
        if isinstance(d, dict) and \
                str(d.get("kind", "")) == "EncryptionConfiguration":
            enc_docs.append(d)
    f = extract_flags_text(text)
    if f:
        flags_dicts.append(f)
    elif not enc_docs:
        unparsed.append(f"{path}: no recognised etcd/apiserver flags")
    return flags_dicts, unparsed, enc_docs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="[SAFETY: read-only] etcd_config_audit — audit "
                    "of etcd configuration + encryption-at-rest from "
                    "configuration files (ZERO network)")
    ap.add_argument("--etcd-manifest", default=None)
    ap.add_argument("--apiserver-manifest", default=None)
    ap.add_argument("--encryption-config", default=None)
    ap.add_argument("--out", default="etcd_config_audit_findings.json")
    args = ap.parse_args(argv)

    inputs: list[tuple[str, Path]] = []
    if args.etcd_manifest:
        inputs.append(("etcd", Path(args.etcd_manifest)))
    if args.apiserver_manifest:
        inputs.append(("apiserver", Path(args.apiserver_manifest)))
    if args.encryption_config:
        inputs.append(("enc", Path(args.encryption_config)))
    if not inputs:
        print("[etcd_config_audit] no --etcd-manifest/"
              "--apiserver-manifest/--encryption-config: no "
              "conclusion (fail-closed)", file=sys.stderr)
        return 2
    for _, p in inputs:
        if not p.is_file():
            print(f"[etcd_config_audit] file not found: {p} "
                  "(fail-closed)", file=sys.stderr)
            return 2

    findings: list[dict] = []
    unparsed: list[str] = []
    recognized = 0
    etcd_seen = apiserver_seen = enc_seen = False
    for side, p in inputs:
        try:
            flags_list, notes, enc_docs = load_input(p)
        except (OSError, ValueError) as exc:
            print(f"[etcd_config_audit] {exc} (fail-closed)",
                  file=sys.stderr)
            return 2
        unparsed.extend(notes)
        for f in flags_list:
            if side in ("etcd", "apiserver"):
                etcd_flags = {k: v for k, v in f.items() if k in ETCD_FLAGS}
                api_flags = {k: v for k, v in f.items()
                             if k in APISERVER_FLAGS}
                if etcd_flags:
                    etcd_seen = True
                    recognized += 1
                    for sev, title, poc in audit_etcd(etcd_flags, str(p)):
                        findings.append(_mk(sev, title, poc, str(p)))
                if api_flags:
                    apiserver_seen = True
                    recognized += 1
                    for sev, title, poc in audit_apiserver(api_flags,
                                                           str(p)):
                        findings.append(_mk(sev, title, poc, str(p)))
        for d in enc_docs:
            enc_seen = True
            recognized += 1
            for sev, title, poc in audit_encryption_config(d, str(p)):
                findings.append(_mk(sev, title, poc, str(p)))

    if recognized == 0:
        print(f"[etcd_config_audit] 0 configurations recognised from "
              f"{len(inputs)} inputs ({len(unparsed)} unparsed) — no "
              "conclusion (fail-closed)", file=sys.stderr)
        return 2

    meta = {
        "schema": SCHEMA,
        "inputs": [str(p) for _, p in inputs],
        "etcd_side": etcd_seen,
        "apiserver_side": apiserver_seen,
        "encryption_config": enc_seen,
        "unparsed": unparsed,
        "note": "static configuration audit; direct etcd-content verification "
                "(etcdctl hexdump) & backup snapshots = live ops outside "
                "this tool",
    }
    write_findings(args.out, findings, meta)
    if findings:
        hi = sum(1 for f in findings if f["severity"] == "high")
        print(f"[etcd_config_audit] {len(findings)} findings "
              f"({hi} high) -> {args.out}")
        return 1
    print(f"[etcd_config_audit] configuration clean per the available checks "
          f"(etcd={etcd_seen}, apiserver={apiserver_seen}, "
          f"enc={enc_seen}) -> {args.out}")
    return 0


def _mk(severity: str, title: str, poc: str, file_path: str) -> dict:
    return make_finding(
        tool="etcd-config-audit",
        title=title,
        severity=severity,
        description=title,
        recommendation=(
            "Align with the kubeadm/CIS baseline: two-way etcd mTLS "
            "(client+peer cert-auth with an explicit CA), https listeners, "
            "EncryptionConfiguration with a non-identity encryption provider "
            "covering secrets; test direct etcdctl reads only in a lab"),
        poc=poc,
        evidence_kind="arithmetic",
        finding_class="weakness" if severity in ("high", "medium")
                      else "observation",
        confidence=1.0,
        status="confirmed",
        verdict=2,
        extra={"schema": SCHEMA},
        file_path=file_path,
    )


if __name__ == "__main__":
    sys.exit(main())
