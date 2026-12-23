"""[SAFETY: read-only] vpn_config_audit — OFFLINE audit of WireGuard, OpenVPN
and IPsec (ipsec.conf) configurations. NO network.

Niche vs existing code: skills/beyondtrust_posture and the banner skills look
at VPN products from outside. This tool reads your own configuration.

Checks
  WireGuard: server-accepts-any-source (high; a peer of a listening host may
    use every address), overlapping-peers (medium; one peer can take over the
    addresses of another), no-preshared-key (info)
  OpenVPN: server-certificate-not-checked (high; any client certificate of the
    same CA can pose as the server), client-certificate-optional (high),
    weak-cipher, weak-integrity, old-tls-version, compression-on (medium),
    control-channel-open (low), management-port-open (high),
    shared-certificates-allowed (low)
  IPsec: weak-cipher (high), aggressive-mode (high), old-key-exchange
    (medium), shared-key-login (medium)

Keys never appear in the output. Settings that are absent fall back to the
default of the installed version, which this tool cannot know.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, run, windows_text  # noqa: E402

SCHEMA = "secai.vpn-config-audit/1"
WEAK_CIPHER = re.compile(r"\b(none|bf-cbc|blowfish\w*|des(-\w+)*|3des\w*|des3|rc2\S*|rc4\S*|cast5?\S*|null\w*|seed\S*)\b", re.I)
WEAK_IKE = re.compile(r"\b(3des|des|null|md5|modp(768|1024|1536)|rc4|cast128|blowfish\d*)\b", re.I)


def audit_wireguard(text: str) -> list[dict]:
    sections, cur = [], None
    for ln in text.splitlines():
        ln = re.sub(r"[#;].*$", "", ln).strip()
        if re.fullmatch(r"\[(Interface|Peer)\]", ln, re.I):
            cur = {"_": ln.strip("[]").lower()}
            sections.append(cur)
        elif "=" in ln and cur is not None:
            k, _, v = ln.partition("=")
            k = k.strip().lower()
            cur[k] = f"{cur[k]}, {v.strip()}" if k in cur else v.strip()
    peers = [s for s in sections if s["_"] == "peer"]
    server = any("listenport" in s for s in sections if s["_"] == "interface")
    out, seen = [], []
    for i, p in enumerate(peers, 1):
        nets = []
        for a in filter(None, re.split(r"\s*,\s*", p.get("allowedips", ""))):
            try:
                nets.append(ipaddress.ip_network(a, strict=False))
            except ValueError:
                raise InputError(f"peer {i}: bad AllowedIPs {a!r}") from None
        if server and len(peers) > 1 and any(n.prefixlen == 0 for n in nets):
            out.append(finding("server-accepts-any-source", "high", f"peer {i}: AllowedIPs covers every address on a host that serves several peers"))
        else:
            for n in nets:
                for j, o in seen:
                    if n.version == o.version and n.overlaps(o):
                        out.append(finding("overlapping-peers", "medium", f"peers {j} and {i}: {o} and {n} overlap; the last one wins the traffic"))
            seen += [(i, n) for n in nets]
        if "presharedkey" not in p:
            out.append(finding("no-preshared-key", "info", f"peer {i}: no preshared key (an extra protection against later quantum attacks)"))
    return out


def audit_openvpn(text: str) -> list[dict]:
    opts: dict[str, list[str]] = {}
    for ln in re.sub(r"<(\w[\w-]*)>.*?</\1>", r"\1 [inline]", text, flags=re.S).splitlines():
        ln = re.sub(r"(^|\s)[#;].*$", "", ln).strip()
        if ln:
            k, _, v = ln.partition(" ")
            opts.setdefault(k.lstrip("-").lower(), []).append(v.strip())
    client = "client" in opts or "tls-client" in opts
    out = []
    if client and not ({"remote-cert-tls", "verify-x509-name", "remote-cert-eku", "peer-fingerprint"} & set(opts)):
        out.append(finding("server-certificate-not-checked", "high", "neither remote-cert-tls nor verify-x509-name is set"))
    if not client and ("client-cert-not-required" in opts or any(v.split()[:1] in (["none"], ["optional"]) for v in opts.get("verify-client-cert", []))):
        out.append(finding("client-certificate-optional", "high", "clients may connect without a certificate; the password is the only protection"))
    for k in ("cipher", "data-ciphers", "ncp-ciphers", "data-ciphers-fallback"):
        for v in opts.get(k, []):
            bad = [c for c in v.split(":") if WEAK_CIPHER.search(c)]
            if bad:
                out.append(finding("weak-cipher", "high", f"{k} allows {', '.join(bad)}"))
    for v in opts.get("auth", []):
        if v.upper() in ("NONE", "MD5", "SHA1", "MD4"):
            out.append(finding("weak-integrity", "high" if v.lower() == "none" else "medium", f"auth {v}"))
    for v in opts.get("tls-version-min", []):
        if v.split()[:1] in (["1.0"], ["1.1"]):
            out.append(finding("old-tls-version", "medium", f"tls-version-min {v}"))
    if any(k in opts and not (k == "compress" and opts[k] == ["migrate"]) and opts[k] != ["no"] for k in ("comp-lzo", "compress")):
        out.append(finding("compression-on", "medium", "compression together with encryption can leak content"))
    if not {"tls-auth", "tls-crypt", "tls-crypt-v2"} & set(opts):
        out.append(finding("control-channel-open", "low", "no tls-crypt or tls-auth: anyone can start a handshake"))
    for v in opts.get("management", []):
        host = v.split()[0] if v else ""
        if host not in ("127.0.0.1", "localhost", "::1", "unix") and not host.startswith("/") and " unix" not in v:
            out.append(finding("management-port-open", "high", f"management interface listens on {host}"))
    if "duplicate-cn" in opts:
        out.append(finding("shared-certificates-allowed", "low", "duplicate-cn: several clients may share one certificate, so none can be told apart"))
    return out


def audit_ipsec(text: str) -> list[dict]:
    conns, cur, defaults = [], None, {}
    for ln in text.splitlines():
        body = re.sub(r"#.*$", "", ln).rstrip()
        m = re.match(r"conn (\S+)", body)
        if m:
            cur = {"_": m.group(1)}
            conns.append(cur)
        elif body.startswith((" ", "\t")) and "=" in body and cur is not None:
            k, _, v = body.strip().partition("=")
            cur[k.strip().lower()] = v.strip().strip('"')
        elif body.strip():
            cur = None
    out = []
    for c in conns:
        if c["_"] == "%default":
            defaults = c
    for c in conns:
        if c["_"] == "%default" and len(conns) > 1:
            continue
        c = {**defaults, **c}
        n = f"conn {c['_']}"
        for k in ("ike", "esp", "phase2alg", "ah"):
            bad = sorted({m.group(0) for m in WEAK_IKE.finditer(c.get(k, "").replace("-", " ").replace(",", " "))})
            if bad:
                out.append(finding("weak-cipher", "high", f"{n}: {k} allows {', '.join(bad)}"))
        if c.get("aggressive") == "yes" or c.get("aggrmode") == "yes":
            out.append(finding("aggressive-mode", "high", f"{n}: aggressive mode exposes a hash of the shared key"))
        if c.get("keyexchange") == "ikev1" or c.get("ikev2") in ("no", "never"):
            out.append(finding("old-key-exchange", "medium", f"{n}: IKE version 1"))
        if {c.get("authby"), c.get("leftauth"), c.get("rightauth")} & {"secret", "psk"}:
            out.append(finding("shared-key-login", "medium", f"{n}: a shared key instead of certificates"))
    return out


def _kind(text: str) -> "str | None":
    if re.search(r"^\s*\[(Interface|Peer)\]", text, re.M | re.I) and re.search(r"^\s*(PrivateKey|PublicKey)\s*=", text, re.M | re.I):
        return "wireguard"
    if re.search(r"^conn \S+", text, re.M):
        return "ipsec"
    if re.search(r"^\s*(client|tls-client|server\s+\d|remote\s+\S+|dev\s+(tun|tap))", text, re.M):
        return "openvpn"
    return None


def collect(args):
    out, kinds = [], []
    for p in args.config:
        if not Path(p).is_file():
            raise InputError(f"file not found: {p}")
        text = windows_text(p)
        kind = _kind(text)
        if not kind:
            raise InputError(f"{p}: not recognised as WireGuard, OpenVPN or ipsec.conf")
        kinds.append(kind)
        for f in {"wireguard": audit_wireguard, "openvpn": audit_openvpn, "ipsec": audit_ipsec}[kind](text):
            out.append({**f, "file": Path(p).name, "message": f"{Path(p).name}: {f['message']}"})
    return out, {"files": len(kinds), "kinds": sorted(set(kinds))}, []


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--config", action="append", required=True, help="configuration file (repeatable)")
    return run(argv, doc="Offline audit of VPN configurations.", schema=SCHEMA, configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
