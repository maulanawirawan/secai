"""Suite-wide test isolation.

`sys.argv` is process-global. Several tests drive a CLI's argument-less
main() by assigning sys.argv, and one restored it to a fixed value
instead of the original (tests/test_fp_regression.py), which made
tests/test_f37_ops.py::ReportPackProgramsTest::test_empty_selection_exit
fail whenever it ran AFTER that file (reproduced: reversed file order,
2026-11-20 — see docs/KNOWN-ISSUES.md). Snapshotting and restoring argv
around every test removes the whole class of order dependence without
editing any existing test.

No test may use the network. Fourteen did without anyone noticing: a mock
that was never active because of a misplaced bracket, a preflight that was
not replaced. They passed online and offline, asked third parties on every
run, and could fail for reasons outside the repository.
"""
from __future__ import annotations

import errno
import ipaddress
import os
import socket
import sys

import pytest


@pytest.fixture(autouse=True)
def _isolate_sys_argv():
    saved = list(sys.argv)
    try:
        yield
    finally:
        sys.argv[:] = saved


def _address(host):
    """The IP address in host, or None when it is a name."""
    text = host.decode() if isinstance(host, bytes) else str(host)
    try:
        return ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return None


def _this_computer(host) -> bool:
    ip = _address(host)
    if ip is not None:
        return ip.is_loopback or ip.is_unspecified
    return host in (None, "", b"", "localhost", socket.gethostname())


@pytest.fixture(autouse=True)
def _no_network():
    """Refuse every connection and every name lookup that leaves this
    computer, and fail the test afterwards: the code under test may well
    swallow the error. Child processes are not covered."""
    tried: list[str] = []
    why = "tests may not use the network"

    def guarded(method):
        real = getattr(socket.socket, method)

        def call(self, *args):
            peer = args[-1]  # connect(address), sendto(data[, flags], address)
            if isinstance(peer, tuple) and not _this_computer(peer[0]):
                tried.append(str(peer[0]))
                raise OSError(errno.ENETUNREACH, why)
            return real(self, *args)
        return call

    lookup = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        if _address(host) is None and not _this_computer(host):
            tried.append(str(host))
            raise socket.gaierror(socket.EAI_NONAME, why)
        return lookup(host, *args, **kwargs)

    with pytest.MonkeyPatch.context() as mp:
        for var in list(os.environ):  # a proxy on this computer would hide it
            if var.lower() in ("http_proxy", "https_proxy", "all_proxy"):
                mp.delenv(var)
        for method in ("connect", "connect_ex", "sendto"):
            mp.setattr(socket.socket, method, guarded(method))
        mp.setattr(socket, "getaddrinfo", getaddrinfo)
        yield
    assert not tried, f"this test reached for the network: {sorted(set(tried))}"
