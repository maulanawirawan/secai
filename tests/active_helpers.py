"""Loopback server and in-process runner shared by the active-skill tests."""
from __future__ import annotations

import io
import json
import os
import sys
import threading
import urllib.parse
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in ("core", "skills", "tools"):
    if str(ROOT / _p) not in sys.path:
        sys.path.insert(0, str(ROOT / _p))


class Req:
    def __init__(self, h: BaseHTTPRequestHandler):
        self.method, self.target = h.command, h.path
        parts = urllib.parse.urlsplit(h.path)
        self.path, self.query = parts.path, parts.query
        self.args = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        self.headers = {k.lower(): v for k, v in h.headers.items()}
        self.body = h.rfile.read(int(h.headers.get("Content-Length") or 0))
        self.form = dict(urllib.parse.parse_qsl(self.body.decode("latin-1"), keep_blank_values=True)) \
            if "urlencoded" in self.headers.get("content-type", "") else {}
        self.cookies = dict(c.strip().split("=", 1) for c in self.headers.get("cookie", "").split(";")
                            if "=" in c)


@contextmanager
def serve(app):
    """app(Req) -> (status, headers list, body str|bytes); yields (base url, request log)."""
    log: list[Req] = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _go(self):
            r = Req(self)
            log.append(r)
            status, headers, body = app(r)
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _go

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}", log
    finally:
        srv.shutdown()
        srv.server_close()


def run_skill(module, argv: list[str], out: Path, lab: bool = True):
    """-> (exit code, findings, meta, stderr)."""
    env = {k: v for k, v in os.environ.items() if k not in ("LAB", "LAB_REMOTE_ACK")}
    if lab:
        env["LAB"] = "1"
    err = io.StringIO()
    with mock.patch.dict(os.environ, env, clear=True), redirect_stderr(err), \
            redirect_stdout(io.StringIO()):
        code = module.main([*argv, "--out", str(out)])
    if not out.exists():
        return code, [], {}, err.getvalue()
    doc = json.loads(out.read_text(encoding="utf-8"))
    from findings import validate_finding
    for f in doc["findings"]:
        assert validate_finding(f) == [], f["title"]
    return code, doc["findings"], doc.get("data", doc.get("meta", {})), err.getvalue()


def proven(rows: list[dict]) -> list[dict]:
    return [r for r in rows if r["verdict"] >= 3]
