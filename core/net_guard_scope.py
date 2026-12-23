"""Scope check + anti-rebinding IP pinning for net_guard (Phase 2-C).

Design (docs/CONTROLLED-NETWORK.md §6):
  - scope file JSON: {"domains": [...], "ips": [...], "cidrs": [...]}
    owned by the runner; env SECAI_NET_SCOPE_FILE points at that file.
  - NO env/file -> the old behaviour (budget only) — fully compatible.
  - scope ACTIVE -> default-DENY: connections only to matching hosts
    (exact/suffix domain, IP literal, CIDR), and the check HAPPENS
    BEFORE resolution — DNS for hosts outside the scope is never sent.
  - anti-rebinding: a hostname that passes the scope is resolved ONCE via
    getaddrinfo, the result is re-verified against the scope (for
    IP/CIDR mode), then the connection is MADE TO THAT SOCKADDR (pin) —
    the HTTP library never re-resolves at connect().
  - fail-closed: scope env set but the file is missing/corrupt = deny-all
    (every connection rejected, a scope-deny audit line recorded).

Honest limit: guards the process's own mistakes (not an adversarial sandbox),
same as the budget. The system resolver is called directly by this module
(UDP DNS does not go through the patched socket — not counted against the budget).
"""
from __future__ import annotations

import ipaddress
import json
import socket
from pathlib import Path

SCOPE_ENV = "SECAI_NET_SCOPE_FILE"


class Scope:
    """Loaded scope. deny_all = broken contract (fail-closed)."""

    def __init__(self, domains: list[str], ips: list[str],
                 nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
                 deny_all: bool = False):
        self.domains = [d.lower().rstrip(".") for d in domains]
        self.ips = {str(ipaddress.ip_address(i)) for i in ips}
        self.nets = nets
        self.deny_all = deny_all

    @classmethod
    def deny_all(cls) -> "Scope":
        return cls([], [], [], deny_all=True)

    def host_allowed(self, host: str) -> bool:
        if self.deny_all:
            return False
        h = str(host).lower().rstrip(".")
        for d in self.domains:
            if h == d or h.endswith("." + d):
                return True
        if _is_ip(h):
            ip = ipaddress.ip_address(h)
            if str(ip) in self.ips:
                return True
            for net in self.nets:
                if ip in net:
                    return True
        return False

    def sockaddr_allowed(self, sockaddr: tuple) -> bool:
        if self.deny_all:
            return False
        if not self.ips and not self.nets:
            return True  # domain-based scope: resolved IPs are free
        host = sockaddr[0] if isinstance(sockaddr, tuple) else str(sockaddr)
        return self.host_allowed(host)


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def load_scope(scope_file: str | Path) -> Scope:
    """Load the scope file; missing/corrupt file = Scope.deny_all (fail-closed)."""
    try:
        doc = json.loads(Path(scope_file).read_text(encoding="utf-8"))
        domains = [str(d).lower() for d in doc.get("domains", [])]
        ips = [str(i) for i in doc.get("ips", [])]
        nets = [ipaddress.ip_network(c, strict=False)
                for c in doc.get("cidrs", [])]
        return Scope(domains, ips, nets)
    except Exception:
        return Scope.deny_all()


def resolve_pin(host: str, port: int, scope: Scope) -> tuple | None:
    """Resolve ONCE + verify the scope + return the chosen sockaddr.

    None = rejected (host outside the scope, or no in-scope result).
    This is the core of anti-rebinding: the caller (net_guard) connects TO THE SOCKADDR
    from this resolution — not to the hostname — so a second resolution by the
    HTTP library does not happen.
    """
    if _is_ip(host):
        return (host, port) if scope.host_allowed(host) else None
    if not scope.host_allowed(host):
        return None
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except OSError:
        return None
    for _fam, _typ, _proto, _canon, sa in infos:
        if scope.sockaddr_allowed(sa):
            return (sa[0], sa[1]) if len(sa) >= 2 else None
    return None


def udp_pin(host: str, port: int, scope: Scope) -> tuple | None:
    """Same as resolve_pin for SOCK_DGRAM (sendto)."""
    if _is_ip(host):
        return (host, port) if scope.host_allowed(host) else None
    if not scope.host_allowed(host):
        return None
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_UDP)
    except OSError:
        return None
    for _fam, _typ, _proto, _canon, sa in infos:
        if scope.sockaddr_allowed(sa):
            return (sa[0], sa[1]) if len(sa) >= 2 else None
    return None
