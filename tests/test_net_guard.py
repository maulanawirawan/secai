"""Phase 2-B — net_guard: budget enforcement BEFORE connecting (skeleton).

Every test uses a local 127.0.0.1 server and ALWAYS uninstalls the patch in
finally — a global patch must not leak into other tests.
"""
from __future__ import annotations

import io
import json
import socket
import subprocess
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

import net_guard  # noqa: E402


class EchoServer:
    """Local TCP listener that counts the connections ACTUALLY accepted."""

    def __init__(self):
        self.accepted = 0
        self._srv = socket.socket()
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(5)
        self.port = self._srv.getsockname()[1]
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def _loop(self):
        self._srv.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.accepted += 1
            conn.close()

    def close(self):
        self._stop.set()
        self._t.join(timeout=2)
        self._srv.close()

    def wait_accepted(self, n: int, timeout: float = 3.0) -> int:
        """Poll until n connections are accepted or timeout — avoids a race
        assert vs thread accept."""
        import time
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.accepted >= n:
                break
            time.sleep(0.02)
        return self.accepted


class NetGuardTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.dir = Path(tempfile.mkdtemp())
        self.budget = self.dir / "budget.json"
        self.audit = self.dir / "audit.jsonl"
        self.budget.write_text(json.dumps({"limit": 2, "used": 0}),
                               encoding="utf-8")

    def tearDown(self):
        # uninstall exists — the patch must not leak into other tests
        pass  # uninstall is called explicitly in every test (finally)

    def _audit_rows(self) -> list[dict]:
        if not self.audit.exists():
            return []
        return [json.loads(l) for l in
                self.audit.read_text(encoding="utf-8").splitlines() if l]

    def test_enough_budget_connect_passes_and_recorded(self):
        srv = EchoServer()
        un = net_guard.install(self.budget, self.audit)
        try:
            s = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
            s.close()
            self.assertEqual(srv.wait_accepted(1), 1)
            rows = self._audit_rows()
            self.assertEqual(len(rows), 1)
            self.assertTrue(rows[0]["allowed"])
            self.assertEqual(rows[0]["kind"], "tcp-create-connection")
            self.assertEqual(
                json.loads(self.budget.read_text(encoding="utf-8"))["used"], 1)
        finally:
            un()
            srv.close()

    def test_budget_exhausted_rejected_before_connect(self):
        srv = EchoServer()
        un = net_guard.install(self.budget, self.audit)
        try:
            # token 1: passes
            s = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
            s.close()
            # token 2: used up
            s = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
            s.close()
            self.assertEqual(srv.wait_accepted(2), 2)
            # token 3: DENIED — the server does NOT receive a 3rd connection
            with self.assertRaises(OSError):
                socket.create_connection(("127.0.0.1", srv.port), timeout=3)
            self.assertEqual(srv.wait_accepted(2), 2)  # still 2 = denied BEFORE connect
            self.assertEqual(
                json.loads(self.budget.read_text(encoding="utf-8"))["used"], 2)
        finally:
            un()
            srv.close()

    def test_missing_budget_file_fail_closed(self):
        srv = EchoServer()
        self.budget.unlink()
        un = net_guard.install(self.budget, self.audit)
        try:
            with self.assertRaises(OSError):
                socket.create_connection(("127.0.0.1", srv.port), timeout=3)
            self.assertEqual(srv.accepted, 0)
        finally:
            un()
            srv.close()

    def test_corrupt_budget_file_fail_closed(self):
        srv = EchoServer()
        self.budget.write_text("{not json", encoding="utf-8")
        un = net_guard.install(self.budget, self.audit)
        try:
            with self.assertRaises(OSError):
                socket.create_connection(("127.0.0.1", srv.port), timeout=3)
            self.assertEqual(srv.accepted, 0)
        finally:
            un()
            srv.close()

    def test_udp_sendto_counted(self):
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.bind(("127.0.0.1", 0))
        rx.settimeout(3)
        rxport = rx.getsockname()[1]
        un = net_guard.install(self.budget, self.audit)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.sendto(b"ping", ("127.0.0.1", rxport))  # token 1
            data, _ = rx.recvfrom(1024)
            self.assertEqual(data, b"ping")
            socket.create_connection  # no-op to keep the linter happy
            # token 2, then denied
            s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s2.sendto(b"p2", ("127.0.0.1", rxport))
            rx.recvfrom(1024)
            s3 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            with self.assertRaises(OSError):
                s3.sendto(b"p3", ("127.0.0.1", rxport))
        finally:
            un()
            rx.close()

    def test_connect_ex_returns_error_not_raise(self):
        srv = EchoServer()
        self.budget.write_text(json.dumps({"limit": 1, "used": 1}),
                               encoding="utf-8")  # used up right away
        un = net_guard.install(self.budget, self.audit)
        try:
            s = socket.socket()
            rc = s.connect_ex(("127.0.0.1", srv.port))
            self.assertNotEqual(rc, 0)
            import time
            time.sleep(0.3)  # give it a chance in case it (wrongly) gets through
            self.assertEqual(srv.accepted, 0)
            s.close()
        finally:
            un()
            srv.close()

    def test_install_idempotent_and_uninstall_clean(self):
        srv = EchoServer()
        un1 = net_guard.install(self.budget, self.audit)
        un2 = net_guard.install(self.budget, self.audit)
        try:
            self.assertIs(un1, un2)  # does not stack patches
        finally:
            un1()
        # after uninstall: connections are free, no new audit rows
        before = len(self._audit_rows())
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
        s.close()
        self.assertEqual(len(self._audit_rows()), before)
        self.assertEqual(srv.wait_accepted(1), 1)
        srv.close()

    def test_sitecustomize_fires_via_subprocess_env(self):
        """Runner-like integration: a Python subprocess with
        SECAI_NET_GUARD=1 + PYTHONPATH root + tools/net_guard must
        be gated (budget used up -> connect denied)."""
        self.budget.write_text(json.dumps({"limit": 0, "used": 0}),
                               encoding="utf-8")
        code = (
            "import socket, sys\n"
            "try:\n"
            "    socket.create_connection(('127.0.0.1', 9), timeout=1)\n"
            "    print('LEAK')\n"
            "except OSError as e:\n"
            "    print('BLOCKED', 'net-guard' in str(e))\n")
        env = {
            "PATH": __import__("os").environ["PATH"],
            "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", ""),
            "SECAI_NET_GUARD": "1",
            "SECAI_NET_BUDGET_FILE": str(self.budget),
            "SECAI_NET_AUDIT": str(self.audit),
            "PYTHONPATH": f"{ROOT}{__import__('os').pathsep}{ROOT / 'tools' / 'net_guard'}",
        }
        proc = subprocess.run([sys.executable, "-c", code],
                              capture_output=True, text=True, timeout=30,
                              env=env)
        self.assertIn("BLOCKED True", proc.stdout,
                      f"stdout={proc.stdout!r} stderr={proc.stderr!r}")


if __name__ == "__main__":
    unittest.main()
