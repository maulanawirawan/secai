"""[Phase 2-B][SAFETY: local-only] net_guard — controlled network engine
(tested skeleton). Enforces the request budget BEFORE a connection is sent
for Python skill processes.

Concept: the Rust runner injects env SECAI_NET_GUARD=1 + a budget file +
an audit file, and loads this module via sitecustomize (PYTHONPATH). Every
connection attempt (TCP connect / UDP sendto) goes through an atomic budget check:
exhausted/missing/corrupt = rejected BEFORE connect() — fail-closed.

Honest limit: guards the process's own mistakes, NOT an adversarial sandbox
(see docs/CONTROLLED-NETWORK.md §3).
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

GUARD_ENV = "SECAI_NET_GUARD"
BUDGET_ENV = "SECAI_NET_BUDGET_FILE"
AUDIT_ENV = "SECAI_NET_AUDIT"
SCOPE_ENV = "SECAI_NET_SCOPE_FILE"  # Phase 2-C: scope check + IP pin

try:
    from net_guard_scope import (  # noqa: E402  (core/ di sys.path)
        Scope, load_scope, resolve_pin, udp_pin)
except ImportError:  # imported as core.net_guard (sitecustomize)
    from core.net_guard_scope import (  # noqa: E402
        Scope, load_scope, resolve_pin, udp_pin)

_installed = False
_uninstaller = None


def try_take(budget_file: str | Path, n: int = 1) -> int | None:
    """Take n tokens from the atomic budget file ({limit, used}).
    Returns the new used value; None = rejected (exhausted / missing file /
    corrupt / bad limit). Atomic via write-tmp + os.replace."""
    bf = Path(budget_file)
    if not bf.exists():
        return None
    try:
        doc = json.loads(bf.read_text(encoding="utf-8"))
        limit = int(doc["limit"])
        used = int(doc["used"])
    except Exception:
        return None
    if limit < 0 or used < 0 or used + n > limit:
        return None
    tmp = bf.with_suffix(bf.suffix + f".tmp{os.getpid()}"
                         f".{threading.get_ident()}")
    try:
        tmp.write_text(json.dumps({"limit": limit, "used": used + n}),
                       encoding="utf-8")
        os.replace(tmp, bf)  # atomic (Windows + POSIX)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except Exception:
            pass
        return None
    return used + n


def _audit(audit_file: str | Path, entry: dict) -> None:
    """Append one JSONL line — an audit failure must NOT kill the
    skill at this point (the budget rejects, not the log); but if the
    audit file cannot be written, the runner sees an empty/missing log
    and flags the skill (next phase)."""
    try:
        p = Path(audit_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass


def install(budget_file: str | Path, audit_file: str | Path,
            scope: "Scope | None" = None):
    """Install the socket patch. Returns uninstall() (for tests).
    Idempotent — installing twice does not stack patches.
    scope (Phase 2-C): None = budget only (old behaviour); Scope =
    default-deny + pin-IP anti-rebinding (net_guard_scope)."""
    global _installed, _uninstaller
    if _installed and _uninstaller is not None:
        return _uninstaller

    orig_connect = socket.socket.connect
    orig_connect_ex = socket.socket.connect_ex
    orig_sendto = socket.socket.sendto
    orig_create = socket.create_connection

    def _scope_check(kind: str, address) -> tuple[bool, object]:
        """(allowed, pinned_sockaddr|None). Deny = BEFORE resolution
        (DNS for hosts outside the scope is never sent). Pin = the single
        resolution result — anti-rebinding (Phase 2-C)."""
        if scope is None or not isinstance(address, tuple):
            return True, None
        host = address[0] if address else ""
        if not isinstance(host, str) or not host:
            return True, None
        port = address[1] if len(address) > 1 else 0
        if _is_ip_literal(host):
            if not scope.host_allowed(host):
                _audit(audit_file, {"ts": round(time.time(), 3),
                                    "pid": os.getpid(),
                                    "kind": "scope-deny",
                                    "address": str(address),
                                    "allowed": False,
                                    "budget_used": None,
                                    "reason": "scope"})
                return False, None
            return True, None  # a real IP literal — no pin needed
        if not scope.host_allowed(host):
            _audit(audit_file, {"ts": round(time.time(), 3),
                                "pid": os.getpid(),
                                "kind": "scope-deny",
                                "address": str(address),
                                "allowed": False,
                                "budget_used": None,
                                "reason": "scope"})
            return False, None
        pin = (udp_pin(host, port, scope)
               if kind == "udp-sendto"
               else resolve_pin(host, port, scope))
        if pin is None:
            _audit(audit_file, {"ts": round(time.time(), 3),
                                "pid": os.getpid(),
                                "kind": "scope-deny",
                                "address": str(address),
                                "allowed": False,
                                "budget_used": None,
                                "reason": "resolve-out-of-scope"})
            return False, None
        return True, pin

    def _is_ip_literal(text: str) -> bool:
        try:
            ipaddress.ip_address(text)
            return True
        except ValueError:
            return False

    def _gate(kind: str, address, pinned: object = None):
        """True = may proceed; False = rejected (budget)."""
        used = try_take(budget_file)
        allowed = used is not None
        _audit(audit_file, {
            "ts": round(time.time(), 3), "pid": os.getpid(),
            "kind": kind, "address": str(pinned or address),
            "allowed": allowed,
            "budget_used": used,
        })
        return allowed

    def guarded_connect(self, address):
        allowed, pinned = _scope_check("tcp-connect", address)
        if not allowed:
            raise OSError(10061 if sys.platform == "win32" else 111,
                          "secai net-guard: scope deny/broken contract "
                          f"(rejected before resolve) -> {address!r}")
        if not _gate("tcp-connect", address, pinned):
            raise OSError(10061 if sys.platform == "win32" else 111,
                          "secai net-guard: budget exhausted/contract missing "
                          f"(rejected before connect) -> {address!r}")
        return orig_connect(self, pinned if pinned is not None else address)

    def guarded_connect_ex(self, address):
        allowed, pinned = _scope_check("tcp-connect-ex", address)
        if not allowed:
            return 10061 if sys.platform == "win32" else 111
        if not _gate("tcp-connect-ex", address, pinned):
            return 10061 if sys.platform == "win32" else 111
        return orig_connect_ex(self, pinned if pinned is not None else address)

    def guarded_sendto(self, data, address=None, *args, **kwargs):
        allowed, pinned = _scope_check("udp-sendto", address)
        if not allowed:
            raise OSError(10065 if sys.platform == "win32" else 101,
                          "secai net-guard: scope deny/broken contract "
                          f"(rejected before resolve) -> {address!r}")
        target = pinned if pinned is not None else address
        if address is not None and not _gate("udp-sendto", address, pinned):
            raise OSError(10065 if sys.platform == "win32" else 101,
                          "secai net-guard: budget exhausted/contract missing "
                          f"(rejected before sendto) -> {address!r}")
        return orig_sendto(self, data, target, *args, **kwargs)

    def guarded_create_connection(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
                                  source_address=None):
        # create_connection calls getaddrinfo then socket().connect —
        # still gated here so it fails fast + is recorded once;
        # the real connect inside it is NOT gated again (the raw socket
        # created by create_connection uses the already patched
        # connect — so the token is taken once here, not twice).
        allowed, pinned = _scope_check("tcp-create-connection", address)
        if not allowed:
            raise OSError(10061 if sys.platform == "win32" else 111,
                          "secai net-guard: scope deny/broken contract "
                          f"(rejected before resolve) -> {address!r}")
        if not _gate("tcp-create-connection", address, pinned):
            raise OSError(10061 if sys.platform == "win32" else 111,
                          "secai net-guard: budget exhausted/contract missing "
                          f"(rejected before connect) -> {address!r}")
        # open the connection without passing the connect gate again (TO THE PIN when present)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
            sock.settimeout(timeout)
        try:
            _bypass_orig_connect = orig_connect
            _bypass_orig_connect(
                sock, pinned if pinned is not None else address)
        except Exception:
            sock.close()
            raise
        return sock

    socket.socket.connect = guarded_connect
    socket.socket.connect_ex = guarded_connect_ex
    socket.socket.sendto = guarded_sendto
    socket.create_connection = guarded_create_connection

    def uninstall():
        global _installed, _uninstaller
        # Identity guard: restore ONLY when the attribute is still our patch.
        # If another party (e.g. a test patch) overwrote this patch,
        # leave it to the new owner — without this,
        # an uninstall inside the external patch would restore the
        # WRONG function (patch exit then restores a stale guarded one).
        if socket.socket.connect is guarded_connect:
            socket.socket.connect = orig_connect
        if socket.socket.connect_ex is guarded_connect_ex:
            socket.socket.connect_ex = orig_connect_ex
        if socket.socket.sendto is guarded_sendto:
            socket.socket.sendto = orig_sendto
        if socket.create_connection is guarded_create_connection:
            socket.create_connection = orig_create
        _installed = False
        _uninstaller = None

    _installed = True
    _uninstaller = uninstall
    return uninstall


def auto_install_from_env() -> bool:
    """Used by sitecustomize: install the guard when the runner env is present.
    Returns True when the guard is installed. Fail-closed: GUARD env active
    but budget/audit incomplete -> still install with an empty contract
    (missing budget file = every connection rejected)."""
    if os.environ.get(GUARD_ENV) != "1":
        return False
    budget = os.environ.get(BUDGET_ENV, "")
    audit = os.environ.get(AUDIT_ENV, "")
    scope_path = os.environ.get(SCOPE_ENV, "")
    scope = load_scope(scope_path) if scope_path else None
    install(budget or "<no-budget-contract>",
            audit or os.devnull, scope)
    # Guard-installed evidence marker: the first audit line has
    # kind="guard-install". The runner (later phase 2-B) treats a skill
    # as running WITHOUT the guard when this line is absent -> hard-fail
    # (two-layer fail-closed, docs/CONTROLLED-NETWORK.md §3).
    if audit:
        _audit(audit, {"ts": round(time.time(), 3), "pid": os.getpid(),
                       "kind": "guard-install", "address": "-",
                       "allowed": True, "budget_used": None})
    return True
