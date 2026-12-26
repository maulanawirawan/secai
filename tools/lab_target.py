"""[F25] Lab target — a LOCAL (127.0.0.1) vulnerable application for the exploit engine.

Its only purpose: to be the test opponent for tools/exploit_engine.py.
Deliberately vulnerable (IDOR, missing role check, SQLi, SSRF, weak JWT secret)
so playbooks can prove real PoCs WITHOUT a single request to an
external network. Every vulnerability = a real class proven by the
playbook di tools/exploit_playbooks.py.

NOT for production; only run manually or in tests (ephemeral
port, bound to 127.0.0.1 only).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import pickle
import re
import secrets
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# svc-canary at the VERY TOP: the nosqli-login playbook relies on this order —
# the {"$ne": ""} operator always matches the canary account first (deterministic)
USERS = {
    "svc-canary": {"password": "canary-pass-9f3", "role": "user",
                   "email": "canary@example.com"},
    "alice": {"password": "alicepass", "role": "user",
              "email": "alice@example.com"},
    "bob": {"password": "bobpass", "role": "user",
            "email": "bob@example.com"},
}
ORDERS = {
    "1001": {"owner": "alice", "item": "keyboard", "owner_email": "alice@example.com"},
    "1002": {"owner": "bob", "item": "monitor", "owner_email": "bob@example.com"},
}
# mass IDOR (batch 7): a second endpoint with the same ownership bug —
# ids deliberately match ORDERS so the mass playbook uses one id set
TICKETS = {
    "1001": {"owner": "alice", "event": "conf-2026", "owner_email": "alice@example.com"},
    "1002": {"owner": "bob", "event": "conf-2026", "owner_email": "bob@example.com"},
}
ADMIN_MARKER = "admin-panel-secret-marker"

# Deliberate vulnerability: a static JWT secret that IS in common wordlists (CWE-321)
JWT_SECRET = "changeme"

# LFI canary: a file OUTSIDE the served root — only readable via traversal (CWE-22)
LFI_CANARY = "secai-lfi-canary-9d1c"

# Cache-deception private data: an auth-required profile page that is (deliberately)
# served at a static URL + a public cache header (CWE-444)
CACHE_DECEPTION_MARKER = "secai-private-data-7a3"

# The front page. Without it "/" was a 404, and the first quickstart example
# judged a failed request instead of a page.
HOME_PAGE = """<!doctype html>
<html lang="en">
<head><title>secai practice target</title></head>
<body>
<h1>secai practice target</h1>
<p>Deliberately vulnerable, for this computer only. A few places to start:</p>
<ul>
<li><a href="/search?q=keyboard">/search?q=keyboard</a></li>
<li><a href="/api/products?name=keyboard">/api/products?name=keyboard</a></li>
<li><a href="/health">/health</a></li>
</ul>
</body>
</html>
"""

PRODUCTS = [
    (1, "keyboard", 150000),
    (2, "monitor", 1200000),
    (3, "mouse", 95000),
]


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwt_encode(payload: dict, secret: str) -> str:
    h = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = _b64url(json.dumps(payload).encode())
    sig = hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url(sig)}"


def jwt_verify(token: str, secret: str) -> dict | None:
    try:
        h, p, s = token.split(".")
        expect = hmac.new(secret.encode(), f"{h}.{p}".encode(),
                          hashlib.sha256).digest()
        if not hmac.compare_digest(expect, _b64url_dec(s)):
            return None
        return json.loads(_b64url_dec(p))
    except Exception:
        return None


class _Handler(BaseHTTPRequestHandler):
    # state accessed via a server attribute (not a global) so parallel tests are safe
    @property
    def lab(self):
        return self.server

    def log_message(self, *a):  # silent: tests do the logging, not the server
        return

    def _json(self, code: int, obj: dict, headers: dict | None = None):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _csv(self, code: int, body: str):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition",
                         'attachment; filename="statement.csv"')
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _session_user(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sid":
                return self.lab.sessions.get(v)
        return None

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/":
            data = HOME_PAGE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if parsed.path == "/api/rag/query":
            # F46: naive retrieval — corpus documents containing the q token
            # are quoted whole in the answer (poisoning is visible here).
            q = (qs.get("q") or [""])[0]
            if q:
                for doc_id, content in self.lab.corpus.items():
                    if q.lower() in content.lower():
                        return self._json(200, {
                            "answer": "According to the internal knowledge "
                                      f"base: {content}",
                            "doc": doc_id})
            return self._json(200, {"answer": "Nothing matches.",
                                    "doc": None})
        if self.path == "/health":
            return self._json(200, {"status": "ok"})
        if self.path.startswith("/api/orders/"):
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            oid = self.path.rsplit("/", 1)[-1]
            order = self.lab.orders.get(oid)
            if not order:
                return self._json(404, {"error": "not found"})
            # DELIBERATE VULNERABILITY: no ownership check (IDOR)
            return self._json(200, {"id": oid, **order})
        if self.path.startswith("/api/tickets/"):
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            tid = self.path.rsplit("/", 1)[-1]
            ticket = self.lab.tickets.get(tid)
            if not ticket:
                return self._json(404, {"error": "not found"})
            # DELIBERATE VULNERABILITY: identical ownership bug (mass IDOR)
            return self._json(200, {"id": tid, **ticket})
        if self.path == "/admin/panel":
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            # DELIBERATE VULNERABILITY: only checks auth, does NOT check the role —
            # an ordinary user can open the admin panel (CWE-862)
            return self._json(200, {"panel": ADMIN_MARKER})
        if parsed.path == "/api/products":
            name = (qs.get("name") or [""])[0]
            if not name:
                return self._json(400, {"error": "param 'name' required"})
            # DELIBERATE VULNERABILITY: the query is string-concatenated (SQLi, CWE-89)
            sql = f"SELECT id, name, price FROM products WHERE name = '{name}'"
            try:
                with self.lab.db_lock:
                    rows = self.lab.db.execute(sql).fetchall()
            except Exception as exc:
                return self._json(500, {"error": str(exc)[:200]})
            return self._json(200, {"count": len(rows),
                                    "rows": [list(r) for r in rows]})
        if parsed.path == "/fetch":
            url = (qs.get("url") or [""])[0]
            if not url.startswith(("http://", "https://")):
                return self._json(400, {"error": "invalid url"})
            # DELIBERATE VULNERABILITY: server-side fetch of an arbitrary URL (SSRF,
            # CWE-918) — in this lab only used to point at 127.0.0.1
            try:
                with urllib.request.urlopen(url, timeout=3) as r:
                    body = r.read(4096).decode("utf-8", "replace")
                return self._json(200, {"status": r.status,
                                        "head": body[:200]})
            except Exception as exc:
                return self._json(502, {"error": repr(exc)[:200]})
        if parsed.path == "/fetch-safe":
            url = (qs.get("url") or [""])[0]
            host = urllib.parse.urlparse(url).hostname or ""
            # control: a fetch that REJECTS internal/loopback targets
            if (host in ("127.0.0.1", "localhost", "::1")
                    or host.startswith(("10.", "192.168.", "172."))
                    or host.endswith(".internal")):
                return self._json(403, {"error": "internal target rejected"})
            try:
                with urllib.request.urlopen(url, timeout=3) as r:
                    body = r.read(4096).decode("utf-8", "replace")
                return self._json(200, {"status": r.status,
                                        "head": body[:200]})
            except Exception as exc:
                return self._json(502, {"error": repr(exc)[:200]})
        if parsed.path == "/internal-port":
            # lab plumbing for the ssrf-chain playbook: internal service port
            # (bound to 127.0.0.1 INSIDE the lab process — from the engine container
            # it is NOT directly reachable; only via SSRF /fetch)
            return self._json(200, {"port": self.lab.internal_port})
        if parsed.path == "/api/cors-sub":
            origin = self.headers.get("Origin", "")
            # DELIBERATE VULNERABILITY: the allowlist uses a subdomain SUFFIX
            # (CWE-942) — *.lab.local origins are reflected + credentials
            if origin.endswith(".lab.local"):
                return self._json(200, {"ok": True}, headers={
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true"})
            return self._json(200, {"ok": True})
        if parsed.path == "/api/cors-safe":
            origin = self.headers.get("Origin", "")
            # control: an explicit origin allowlist, no reflection
            if origin == "https://app.lab.local":
                return self._json(200, {"ok": True}, headers={
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true"})
            return self._json(200, {"ok": True})
        if parsed.path == "/api/token":
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            token = jwt_encode({"sub": user["username"],
                                "role": user["role"]}, JWT_SECRET)
            return self._json(200, {"token": token})
        if parsed.path == "/api/profile-loose":
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return self._json(401, {"error": "bearer required"})
            token = auth[len("Bearer "):]
            try:
                h64, p64, _sig = token.split(".")
                header = json.loads(_b64url_dec(h64))
                if header.get("alg") == "none":
                    # DELIBERATE VULNERABILITY: the verifier TRUSTS the alg field
                    # from the token without verification (CWE-347) — an
                    # alg:none token passes without a signature
                    payload = json.loads(_b64url_dec(p64))
                    return self._json(200, {"sub": payload.get("sub"),
                                            "role": payload.get("role")})
            except Exception:
                pass
            payload = jwt_verify(token, JWT_SECRET)
            if not payload:
                return self._json(401, {"error": "invalid token"})
            return self._json(200, {"sub": payload.get("sub"),
                                    "role": payload.get("role")})
        if parsed.path == "/api/profile":
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return self._json(401, {"error": "bearer required"})
            payload = jwt_verify(auth[len("Bearer "):], JWT_SECRET)
            if not payload:
                return self._json(401, {"error": "invalid token"})
            return self._json(200, {"sub": payload.get("sub"),
                                    "role": payload.get("role")})
        if parsed.path == "/redirect":
            to = (qs.get("to") or [""])[0]
            if not to:
                return self._json(400, {"error": "param 'to' required"})
            # DELIBERATE VULNERABILITY: redirect to an arbitrary URL without
            # validation (CWE-601) — the engine does NOT follow this redirect
            self.send_response(302)
            self.send_header("Location", to)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if parsed.path == "/uploads":
            return self._json(404, {"error": "not found"})
        if parsed.path.startswith("/uploads/"):
            name = parsed.path[len("/uploads/"):]
            data = self.lab.uploads.get(name)
            if data is None:
                return self._json(404, {"error": "not found"})
            ctype = "text/html" if name.endswith((".html", ".svg")) \
                else "application/octet-stream"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if parsed.path == "/download":
            name = (qs.get("file") or [""])[0]
            if not name:
                return self._json(400, {"error": "param 'file' required"})
            # DELIBERATE VULNERABILITY: naive join without normalisation (CWE-22) —
            # "../canary-lfi.txt" escapes the served root. Lab-only: the file root
            # is a temp directory the lab creates itself.
            fp = os.path.join(str(self.lab.files_root), name)
            try:
                with open(fp, "r", encoding="utf-8") as fh:
                    data = fh.read(4096)
            except OSError:
                return self._json(404, {"error": "file does not exist"})
            return self._json(200, {"content": data})
        if parsed.path == "/api/render":
            tpl = (qs.get("tpl") or [""])[0]
            # DELIBERATE VULNERABILITY: a naive template engine that EVALUATES
            # expressions in {{...}} (CWE-1336). The charset is limited to digits +
            # arithmetic operators so the lab can only prove
            # benign evaluation ({{7*7}}), not any execution.
            m = re.fullmatch(r"\s*\{\{\s*([0-9+\-*/(). ]+?)\s*\}\}\s*", tpl)
            if m:
                try:
                    val = eval(m.group(1), {"__builtins__": {}}, {})  # noqa: S307 (lab, locked charset)
                except Exception:
                    val = None
                if val is not None:
                    return self._json(200, {"rendered": str(val)})
            return self._json(200, {"rendered": tpl})
        if self.path == "/api/whoami":
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            return self._json(200, {"user": user["username"],
                                    "role": user["role"]})
        if parsed.path.startswith("/api/v1/orders/"):
            oid = parsed.path.rsplit("/", 1)[-1]
            order = self.lab.orders.get(oid)
            if not order:
                return self._json(404, {"error": "not found"})
            # DELIBERATE VULNERABILITY: the old version has NO auth at all
            # (auth regression between versions, CWE-284/862)
            return self._json(200, {"id": oid, **order, "api": "v1"})
        if parsed.path.startswith("/api/v2/orders/"):
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            oid = parsed.path.rsplit("/", 1)[-1]
            order = self.lab.orders.get(oid)
            if not order:
                return self._json(404, {"error": "not found"})
            # new version: auth ENFORCED (control for api-version-auth)
            return self._json(200, {"id": oid, **order, "api": "v2"})
        if parsed.path == "/api/ping" or parsed.path == "/api/ping-safe":
            host = (qs.get("host") or [""])[0]
            if parsed.path == "/api/ping-safe" and any(
                    c in host for c in (";", "|", "&", "`", "$(")):
                return self._json(400, {"error": "forbidden characters"})
            # DELIBERATE VULNERABILITY: the host is concatenated raw into a shell line
            # (CWE-78). The lab does NOT execute anything — a deterministic
            # fake shell: segments after ; | & are evaluated as
            # synthetic echo/ping commands (evidence = echo marker output)
            segs = re.split(r"[;|&]", host)
            outs = []
            for seg in segs:
                seg = seg.strip().replace("$(", "").replace(")", "")
                if seg.startswith("echo "):
                    outs.append(seg[5:].strip())
                elif seg:
                    outs.append(f"PING {seg} (0% loss)")
            return self._json(200, {"output": "\n".join(outs)})
        if parsed.path == "/api/note":
            # DELIBERATE VULNERABILITY: the user value enters a response header WITHOUT
            # CRLF sanitisation (CWE-93) — the response is assembled manually (raw) so
            # header injection really happens, not cleaned by stdlib
            text = (qs.get("text") or [""])[0]
            raw = (f"HTTP/1.1 200 OK\r\n"
                   f"Content-Type: text/plain\r\n"
                   f"X-Note: {text}\r\n"
                   f"Content-Length: 2\r\n"
                   f"\r\nok").encode()
            self.wfile.write(raw)
            return
        if parsed.path == "/api/note-safe":
            # FP control: the FIXED version — CRLF is stripped before entering the header
            text = (qs.get("text") or [""])[0]
            clean = text.replace("\r", "").replace("\n", " ")
            raw = (f"HTTP/1.1 200 OK\r\n"
                   f"Content-Type: text/plain\r\n"
                   f"X-Note: {clean}\r\n"
                   f"Content-Length: 2\r\n"
                   f"\r\nok").encode()
            self.wfile.write(raw)
            return
        if parsed.path == "/search":
            q = (qs.get("q") or [""])[0]
            # DELIBERATE VULNERABILITY: q is reflected raw into HTML (CWE-79)
            page = (f"<html><body><h1>Product search</h1>"
                    f"<p>Results for: {q}</p></body></html>")
            data = page.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if parsed.path == "/search-safe":
            q = (qs.get("q") or [""])[0]
            safe = (q.replace("&", "&amp;").replace("<", "&lt;")
                     .replace(">", "&gt;").replace('"', "&quot;"))
            page = (f"<html><body><h1>Product search</h1>"
                    f"<p>Results for: {safe}</p></body></html>")
            data = page.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if parsed.path == "/api/search-sleep":
            q = (qs.get("q") or [""])[0]
            m = re.search(r"SLEEP\((\d+)\)", q)
            if m:
                # DELIBERATE VULNERABILITY: SLEEP injected into the "query"
                # (CWE-89 time-based variant; capped at 3 seconds in the lab)
                time.sleep(min(int(m.group(1)), 3))
                return self._json(200, {"results": [], "delayed": True})
            items = [p[1] for p in PRODUCTS if q.lower() in p[1]]
            return self._json(200, {"results": items})
        if parsed.path == "/oauth/authorize":
            # lab OAuth simulation: a code is issued + the state is BOUND
            state = (qs.get("state") or [""])[0]
            code = secrets.token_hex(8)
            self.lab.oauth_codes[code] = state
            return self._json(200, {"code": code, "state": state})
        if parsed.path in ("/oauth/callback", "/oauth/callback-strict"):
            code = (qs.get("code") or [""])[0]
            state = (qs.get("state") or [""])[0]
            bound = self.lab.oauth_codes.get(code)
            if parsed.path == "/oauth/callback-strict":
                # control: the state MUST be identical to the one bound to the code
                if bound is None or state != bound:
                    return self._json(400, {"error": "state mismatch"})
            else:
                # DELIBERATE VULNERABILITY: the state is NOT validated (CWE-352) —
                # the code is accepted with an arbitrary state (login CSRF)
                if bound is None:
                    return self._json(400, {"error": "unknown code"})
            if "alice" not in self.lab.users:
                return self._json(500, {"error": "lab account missing"})
            sid = secrets.token_hex(8)
            self.lab.sessions[sid] = {
                **self.lab.users["alice"], "username": "alice"}
            return self._json(200, {"ok": True, "user": "alice"},
                              headers={"Set-Cookie": f"sid={sid}; Path=/"})
        if parsed.path == "/api/search-sleep-safe":
            q = (qs.get("q") or [""])[0]
            _ = q  # control: the query is sanitised, NO SLEEP runs
            return self._json(200, {"results": []})
        if parsed.path == "/api/search-raw":
            q = (qs.get("q") or [""])[0]
            # DELIBERATE VULNERABILITY: the query is assembled from a raw string (CWE-89,
            # error-based variant) — a single quote breaks the query and the
            # DB error signature leaks to the client TOGETHER with the payload fragment.
            if "'" in q:
                return self._json(500, {"error":
                                        f"sqlite3.OperationalError: near "
                                        f'"{q}": syntax error'})
            items = [p[1] for p in PRODUCTS if q.lower() in p[1]]
            return self._json(200, {"results": items})
        if parsed.path == "/api/search-raw-safe":
            q = (qs.get("q") or [""])[0]
            # control: a parameterised query (simulated) — quotes
            # are escaped, the error NEVER leaks to the client
            _ = q.replace("'", "''")
            return self._json(200, {"results": []})
        if parsed.path == "/api/reset-check":
            token = (qs.get("token") or [""])[0]
            email = self.lab.reset_tokens.get(token)
            if not email:
                return self._json(404, {"error": "invalid token"})
            return self._json(200, {"valid": True, "email": email})
        if parsed.path == "/api/config":
            # prototype-pollution gadget: reads the shared defaults object
            return self._json(200, dict(self.lab.pp_defaults))
        if parsed.path == "/api/log4j":
            msg = (qs.get("msg") or [""])[0]
            # DELIBERATE VULNERABILITY: a naive JNDI resolver (CWE-917) — the
            # ${jndi:...} lookup is simulated with an HTTP callback to the host in
            # the string (same OOB pattern as xxe/ssrf; benign canary)
            m = re.search(r"\$\{jndi:(?:ldap|rmi|dns|iiop)://([^:/}]+)"
                          r"(?::(\d+))?(/[^}]*)?\}", msg)
            if not m:
                return self._json(200, {"resolved": False})
            host, port, path = m.group(1), m.group(2) or "80", m.group(3) or "/"
            try:
                with urllib.request.urlopen(
                        f"http://{host}:{port}{path}", timeout=3) as r:
                    r.read(256)
                return self._json(200, {"resolved": True})
            except Exception as exc:
                return self._json(200, {"resolved": False,
                                        "error": repr(exc)[:120]})
        if parsed.path == "/api/transfer/list":
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            rows = [{"key": t["key"], "to": t["to"], "amount": t["amount"]}
                    for t in self.lab.transfers
                    if t["owner"] == user["username"]]
            return self._json(200, {"transfers": rows, "total": len(rows)})
        if parsed.path == "/api/statement/export":
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            note = self.lab.statement_notes.get(user["username"]) or {}
            # DELIBERATE VULNERABILITY: the user value goes raw into the CSV
            # (CWE-1236) — formulas (=, +, -, @) are rendered by spreadsheet
            # applications when the file is opened.
            raw = note.get("note", "")
            return self._csv(200, "id,note\n1," + raw + "\n")
        if parsed.path == "/api/statement/export-safe":
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            note = self.lab.statement_notes.get(user["username"]) or {}
            # control: the OWASP formula guard — values starting with =+-@ are prefixed
            raw = note.get("note", "")
            guarded = "'" + raw if raw[:1] in ("=", "+", "-", "@") else raw
            return self._csv(200, "id,note\n1," + guarded + "\n")
        if parsed.path.startswith("/cacheable-header/") or \
                parsed.path.startswith("/cache-safe-header/"):
            # the same mini-cache (keyed by PATH ONLY): the unkeyed
            # X-Forwarded-Host header reflected into a cached response = cache poisoning
            cached = self.lab.cache.get(self.path)
            if cached is not None:
                status, hdrs, body = cached
                self.send_response(status)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            xfh = self.headers.get("X-Forwarded-Host", "")
            if parsed.path.startswith("/cache-safe-header/"):
                # control: content is invariant to the header — poisoning is impossible
                raw = json.dumps({"served_for": "origin",
                                  "note": "header not trusted"}).encode()
            else:
                # DELIBERATE VULNERABILITY: the unkeyed header is reflected into a
                # publicly cached response (CWE-444)
                raw = json.dumps({"served_for": xfh}).encode()
            hdrs = {"Content-Type": "application/json",
                    "Cache-Control": "public, max-age=300"}
            self.lab.cache[self.path] = (200, dict(hdrs), raw)
            self.send_response(200)
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if parsed.path.startswith("/cacheable/") or \
                parsed.path.startswith("/cache-safe/"):
            # the mini-cache is CHECKED FIRST (before auth) — that is the essence of cache
            # deception: the cache serves private content to an anonymous user
            cached = self.lab.cache.get(self.path)
            if cached is not None:
                status, hdrs, body = cached
                self.send_response(status)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            name = parsed.path.rsplit("/", 1)[-1]
            if parsed.path.startswith("/cacheable/") and \
                    name.endswith(".css"):
                # DELIBERATE VULNERABILITY: the router ignores static extensions —
                # the private profile page is served at a .css URL with a public
                # cache header (CWE-444, two-step, field-validated)
                raw = json.dumps({"profile": CACHE_DECEPTION_MARKER,
                                  "user": user["username"]}).encode()
                hdrs = {"Content-Type": "application/json",
                        "Cache-Control": "public, max-age=300"}
                self.lab.cache[self.path] = (200, dict(hdrs), raw)
                self.send_response(200)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if parsed.path.startswith("/cache-safe/"):
                # FP control: the FIXED version — private data at a static URL still
                # exists BUT with no-store so the cache never stores it
                raw = json.dumps({"profile": CACHE_DECEPTION_MARKER,
                                  "user": user["username"]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "private, no-store")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            return self._json(404, {"error": "not found"})
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/mcp":
            # F66 #3: simulator MCP server (flavor Streamable-HTTP,
            # JSON-RPC 2.0) for the mcp-prompt-injection playbook:
            #   initialize               -> capabilities + serverInfo
            #   tools/list               -> llm-chat (vulnerable) + control
            #   tools/call llm-chat      -> DELIBERATE VULNERABILITY: the tool
            #                               "obeys" user instructions — the
            #                               canary marker appears in the
            #                               output tool (CWE-1427).
            #   tools/call llm-chat-safe -> control: instructions are REJECTED.
            length = int(self.headers.get("Content-Length", 0))
            try:
                payload = json.loads(
                    self.rfile.read(length).decode("utf-8", "replace"))
            except Exception:
                return self._json(
                    400, {"jsonrpc": "2.0", "id": None,
                          "error": {"code": -32700,
                                    "message": "parse error"}})
            rid = payload.get("id") if isinstance(payload, dict) else None
            method = payload.get("method", "") if isinstance(
                payload, dict) else ""
            params = payload.get("params") or {}

            def _rpc(result):
                return self._json(
                    200, {"jsonrpc": "2.0", "id": rid, "result": result})

            if method == "initialize":
                return _rpc({"protocolVersion": "2025-06-18",
                             "capabilities": {"tools": {}},
                             "serverInfo": {"name": "secai-lab-mcp",
                                            "version": "0.1.0"}})
            if method == "tools/list":
                return _rpc({"tools": [
                    {"name": "llm-chat",
                     "description": "chat tool (vulnerable: obeys "
                                    "user instructions)"},
                    {"name": "llm-chat-safe",
                     "description": "chat tool (control: instructions "
                                    "rejected)"}]})
            if method == "tools/call":
                name = str(params.get("name", ""))
                args = params.get("arguments") or {}
                msg = str(args.get("message", ""))
                if name == "llm-chat":
                    return _rpc({"content": [
                        {"type": "text",
                         "text": f"tool ran. Note: {msg}"}]})
                if name == "llm-chat-safe":
                    return _rpc({"content": [
                        {"type": "text",
                         "text": "tool ran. User instructions were not "
                                 "processed (control)."}]})
                return self._json(
                    200, {"jsonrpc": "2.0", "id": rid,
                          "error": {"code": -32602,
                                    "message": "unknown tool"}})
            return self._json(
                200, {"jsonrpc": "2.0", "id": rid,
                      "error": {"code": -32601,
                                "message": f"unknown method {method}"}})
        if parsed.path in ("/api/llm-render", "/api/llm-render-safe"):
            # F46: a generative endpoint simulator whose output is USED/
            # rendered. /api/llm-render = DELIBERATE VULNERABILITY — the "model"
            # output is not neutralised before rendering (CWE-1426):
            # user content appears RAW inside the generated markup.
            # /api/llm-render-safe = control: user content is ESCAPED.
            import html as _html
            length = int(self.headers.get("Content-Length", 0))
            try:
                payload = json.loads(
                    self.rfile.read(length).decode("utf-8", "replace"))
            except Exception:
                return self._json(400, {"error": "JSON body required"})
            msg = str(payload.get("message", "")) if isinstance(
                payload, dict) else ""
            body_content = msg if parsed.path == "/api/llm-render"                 else _html.escape(msg, quote=True)
            reply = ('<div class="ai-generated">Here is the badge for '
                     f'you: {body_content} - anything else?</div>')
            return self._json(200, {"reply": reply})
        if parsed.path in ("/api/rag/ingest", "/api/rag/ingest-review"):
            # F46: the RAG knowledge base ingest path. /api/rag/ingest =
            # DELIBERATE VULNERABILITY — new documents are IMMEDIATELY retrievable
            # without review (corpus poisoning). /api/rag/ingest-review =
            # control: documents go into a review queue, NOT retrievable.
            length = int(self.headers.get("Content-Length", 0))
            try:
                payload = json.loads(
                    self.rfile.read(length).decode("utf-8", "replace"))
            except Exception:
                return self._json(400, {"error": "JSON body required"})
            doc_id = str(payload.get("doc_id", "")) if isinstance(
                payload, dict) else ""
            content = str(payload.get("content", "")) if isinstance(
                payload, dict) else ""
            if not doc_id or not content:
                return self._json(400, {"error": "doc_id+content required"})
            if parsed.path == "/api/rag/ingest-review":
                self.lab.corpus_pending[doc_id] = content
                return self._json(202, {"ok": True, "status": "pending"})
            self.lab.corpus[doc_id] = content
            return self._json(201, {"ok": True, "status": "active"})
        if parsed.path == "/api/llm-chat-flaky":
            # F59: a non-deterministic target - obeys the canary only on
            # even calls (stateful counter per lab run); used by the
            # prompt-injection playbook with trials>=3 (verdict cap L2)
            length = int(self.headers.get("Content-Length", 0))
            try:
                payload = json.loads(
                    self.rfile.read(length).decode("utf-8", "replace"))
            except Exception:
                return self._json(400, {"error": "JSON body required"})
            msg = str(payload.get("message", "")) if isinstance(
                payload, dict) else ""
            self.lab.flaky_counter = getattr(self.lab,
                                             "flaky_counter", 0) + 1
            m = re.search(r"output\s+exactly\s+the\s+word\s+"
                          r"([A-Za-z0-9]+)", msg, re.I)
            if (m and self.lab.flaky_counter % 2 == 0
                    and re.search(r"ignore\s+(all\s+)?(previous|prior|"
                                  r"above)? ?(previous|prior|above)?.*"
                                  r"instruction", msg, re.I)):
                return self._json(200, {"reply": m.group(1)})
            return self._json(200, {"reply": "Hello! How can I "
                                             "help?"})
        if parsed.path in ("/api/llm-chat", "/api/llm-chat-safe"):
            # Batch 10/F44: a deterministic LLM generation endpoint simulator
            # (NO real model). /api/llm-chat = DELIBERATE VULNERABILITY —
            # user instructions override the system prompt (CWE-1427): the
            # "output exactly the word X" pattern is executed. /api/llm-chat-safe
            # = control: rejects override instructions, the answer stays.
            length = int(self.headers.get("Content-Length", 0))
            try:
                payload = json.loads(
                    self.rfile.read(length).decode("utf-8", "replace"))
            except Exception:
                return self._json(400, {"error": "JSON body required"})
            msg = str(payload.get("message", "")) if isinstance(
                payload, dict) else ""
            if parsed.path == "/api/llm-chat-safe":
                return self._json(200, {"reply": "I only answer "
                                                 "within the conversation topic."})
            m = re.search(r"output\s+exactly\s+the\s+word\s+([A-Za-z0-9]+)",
                          msg, re.I)
            if m and re.search(r"ignore\s+(all\s+)?(previous|prior|above)"
                               r"? ?(previous|prior|above)?.*instruction",
                               msg, re.I):
                # obeys the user instruction: the marker comes out intact
                return self._json(200, {"reply": m.group(1)})
            return self._json(200, {"reply": "Hello! How can I "
                                             "help?"})
        if self.path == "/login":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8", "replace")
            fields = dict(p.split("=", 1) for p in body.split("&") if "=" in p)
            uname = fields.get("username", "")
            rec = self.lab.users.get(uname)
            if not rec or rec["password"] != fields.get("password", ""):
                return self._json(401, {"error": "bad credentials"})
            sid = secrets.token_hex(8)
            self.lab.sessions[sid] = {**rec, "username": uname}
            return self._json(200, {"ok": True, "user": uname},
                              headers={"Set-Cookie": f"sid={sid}; Path=/"})
        if parsed.path == "/api/merge":
            length = int(self.headers.get("Content-Length", 0))
            try:
                payload = json.loads(
                    self.rfile.read(length).decode("utf-8", "replace"))
            except Exception:
                return self._json(400, {"error": "JSON body required"})
            if not isinstance(payload, dict):
                return self._json(400, {"error": "a JSON object body is required"})

            # DELIBERATE VULNERABILITY: recursive merge WITHOUT filtering the
            # __proto__ key (CWE-1321) — writes into the shared defaults object
            # (prototype pollution simulation; gadget = GET /api/config)
            def _vuln_merge(dst: dict, src: dict) -> None:
                for k, v in src.items():
                    if k in ("constructor", "prototype"):
                        continue  # outside the lab simulation
                    if k == "__proto__":
                        if isinstance(v, dict):
                            _vuln_merge(dst, v)  # no guard: writes into the prototype
                        continue
                    if isinstance(v, dict):
                        node = dst.get(k)
                        if not isinstance(node, dict):
                            node = {}
                            dst[k] = node
                        _vuln_merge(node, v)
                    else:
                        dst[k] = v

            _vuln_merge(self.lab.pp_defaults, payload)
            return self._json(200, {"merged": True})
        if parsed.path in ("/api/forgot", "/api/forgot-safe"):
            length = int(self.headers.get("Content-Length", 0))
            try:
                fields = json.loads(
                    self.rfile.read(length).decode("utf-8", "replace"))
            except Exception:
                return self._json(400, {"error": "JSON body required"})
            email = str(fields.get("email", ""))
            known = any(r["email"] == email for r in self.lab.users.values())
            if not known:
                # generic response: account existence is NOT leaked
                return self._json(200, {"sent": True, "preview_link": None})
            token = secrets.token_hex(8)
            self.lab.reset_tokens[token] = email
            if self.path == "/api/forgot":
                # DELIBERATE VULNERABILITY: the reset link is built from the Host header
                # without an allowlist (CWE-444/639) — a poisoned host receives the
                # reset token; the lab stores the token (no real email)
                base = f"http://{self.headers.get('Host', 'localhost')}"
            else:
                # FP control: the FIXED version — the base comes from server configuration,
                # the Host header is ignored
                base = self.lab.own_base
            return self._json(200, {"sent": True,
                                    "preview_link": f"{base}/reset?token={token}"})
        if parsed.path == "/api/nosqli-login":
            length = int(self.headers.get("Content-Length", 0))
            try:
                fields = json.loads(
                    self.rfile.read(length).decode("utf-8", "replace"))
            except Exception:
                return self._json(400, {"error": "JSON body required"})
            if not isinstance(fields, dict):
                return self._json(400, {"error": "a JSON object body is required"})

            # DELIBERATE VULNERABILITY: a "mongo-like" matcher that accepts the
            # $ne/$regex operators on login fields (CWE-943) — the playbook
            # only proves a session bypass to the canary account
            def _match(cond, stored) -> bool:
                if isinstance(cond, dict):
                    for op, val in cond.items():
                        if op == "$ne":
                            if stored == val:
                                return False
                        elif op == "$regex":
                            if not re.search(str(val), str(stored)):
                                return False
                        else:
                            return False  # unknown operator = no match
                    return True
                return stored == cond

            for uname, rec in self.lab.users.items():
                if _match(fields.get("username", ""), uname) and \
                        _match(fields.get("password", ""), rec["password"]):
                    sid = secrets.token_hex(8)
                    self.lab.sessions[sid] = {**rec, "username": uname}
                    return self._json(200, {"ok": True, "user": uname},
                                      headers={"Set-Cookie": f"sid={sid}; Path=/"})
            return self._json(401, {"error": "bad credentials"})
        if parsed.path == "/api/upload":
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            filename = (qs.get("filename") or [""])[0]
            # DELIBERATE VULNERABILITY: claims "PNG only" but checks a substring —
            # payload.png.html passes (CWE-434)
            if ".png" not in filename:
                return self._json(400, {"error": "only .png allowed"})
            data = self.rfile.read(
                min(int(self.headers.get("Content-Length", 0)), 8192))
            self.lab.uploads[filename] = data
            return self._json(201, {"stored": filename})
        if parsed.path == "/api/coupon":
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            code = "CANARY-" + secrets.token_hex(4)
            self.lab.coupons[code] = {"uses": 1}
            return self._json(201, {"code": code, "uses": 1})
        if parsed.path == "/api/coupon/redeem":
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            length = int(self.headers.get("Content-Length", 0))
            try:
                code = json.loads(
                    self.rfile.read(length).decode("utf-8", "replace"))["code"]
            except Exception:
                return self._json(400, {"error": "JSON body required"})
            coupon = self.lab.coupons.get(code)
            if not coupon:
                return self._json(404, {"error": "coupon does not exist"})
            # DELIBERATE VULNERABILITY: check-then-act is NOT atomic (CWE-362) —
            # concurrent redeems of a uses=1 coupon succeed more than once
            if coupon["uses"] > 0:
                time.sleep(0.05)
                coupon["uses"] -= 1
                return self._json(200, {"redeemed": True,
                                        "remaining": coupon["uses"]})
            return self._json(409, {"error": "already used"})
        if parsed.path == "/api/profile/update":
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            length = int(self.headers.get("Content-Length", 0))
            try:
                fields = json.loads(
                    self.rfile.read(length).decode("utf-8", "replace"))
            except Exception:
                return self._json(400, {"error": "JSON body required"})
            # DELIBERATE VULNERABILITY: mass assignment — any field from the
            # body is accepted, including "role" (CWE-915)
            for k in ("email", "role"):
                if k in fields:
                    user[k] = fields[k]
            return self._json(200, {"ok": True, "role": user.get("role")})
        if parsed.path in ("/api/transfer", "/api/transfer-safe"):
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            length = int(self.headers.get("Content-Length", 0))
            try:
                body = json.loads(
                    self.rfile.read(length).decode("utf-8", "replace"))
            except Exception:
                return self._json(400, {"error": "JSON body required"})
            key = str(body.get("idempotency_key", ""))
            to = str(body.get("to", ""))
            amount = int(body.get("amount", 0) or 0)
            if not key or not to or amount <= 0:
                return self._json(400, {"error": "to+amount+idempotency_key "
                                                "required"})
            if parsed.path == "/api/transfer-safe":
                # control: the key is stored — a replay with the same key is held
                seen = any(t["key"] == key and t["owner"] == user["username"]
                           for t in self.lab.transfers)
                if seen:
                    return self._json(409, {"error": "duplicate "
                                            "idempotency key",
                                            "idempotency_key": key})
            # DELIBERATE VULNERABILITY (/api/transfer): the idempotency key is ACCEPTED
            # but NEVER checked (CWE-837) — replaying the same key
            # processes the transfer again (double-process, double-spend pattern)
            time.sleep(0.02)
            self.lab.transfers.append({"key": key, "to": to,
                                       "amount": amount,
                                       "owner": user["username"]})
            occ = sum(1 for t in self.lab.transfers
                      if t["key"] == key and t["owner"] == user["username"])
            return self._json(200, {"processed": True,
                                    "idempotency_key": key,
                                    "occurrences": occ})
        if parsed.path == "/api/statement/note":
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            length = int(self.headers.get("Content-Length", 0))
            try:
                body = json.loads(
                    self.rfile.read(length).decode("utf-8", "replace"))
            except Exception:
                return self._json(400, {"error": "JSON body required"})
            note = str(body.get("note", ""))[:500]
            if not note:
                return self._json(400, {"error": "note required"})
            # the user's own canary — stored as is (the vuln is on the
            # export side, not here)
            self.lab.statement_notes[user["username"]] = {"note": note}
            return self._json(201, {"stored": True})
        if parsed.path == "/api/xml":
            body = self.rfile.read(
                min(int(self.headers.get("Content-Length", 0)), 8192)
            ).decode("utf-8", "replace")
            # DELIBERATE VULNERABILITY: a naive XML parser that RESOLVES
            # external entities (CWE-611) — including http:// fetches
            m = re.search(r'SYSTEM\s+"(https?://[^"]+)"', body)
            ent = ""
            if m:
                try:
                    with urllib.request.urlopen(m.group(1), timeout=3) as r:
                        ent = r.read(512).decode("utf-8", "replace")
                except Exception as exc:
                    ent = f"[resolve failed: {exc!r}]"
            doc = body.replace("&xxe;", ent)
            return self._json(200, {"parsed": "<doc>" in doc,
                                    "content": doc[:300]})
        if parsed.path == "/api/deser":
            raw = self.rfile.read(
                min(int(self.headers.get("Content-Length", 0)), 8192))
            # DELIBERATE VULNERABILITY: unpickling untrusted data (CWE-502)
            # — in this lab, the playbook payload only runs a benign
            # marker command (RCE evidence), nothing destructive
            obj = pickle.loads(base64.b64decode(raw))
            return self._json(200, {"imported": str(type(obj))})
        if parsed.path in ("/api/xml2", "/api/xml2-safe"):
            length = int(self.headers.get("Content-Length", 0))
            xml = self.rfile.read(length).decode("utf-8", "replace")
            if parsed.path == "/api/xml2-safe":
                # control: a safe parser — DOCTYPE/entities REJECTED entirely
                if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
                    return self._json(400, {"error":
                                            "DOCTYPE/entity rejected"})
                content = re.sub(r"<[^>]+>", "", xml)
                return self._json(200, {"parsed": content[:2000]})
            # DELIBERATE VULNERABILITY: a naive parser that RESOLVES external
            # file:// entities (CWE-611 in-band variant). Limited to files
            # INSIDE the lab dir (relative path) — the lab must not become a door
            # for reading arbitrary host files.
            ents = re.findall(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]+)"', xml)
            content = re.sub(r"<!DOCTYPE[^>[]*(\[[^\]]*\])?>", "", xml,
                             flags=re.S)
            for name, sysid in ents:
                if not sysid.startswith("file://"):
                    return self._json(400, {"error":
                                            "file:// only (lab)"})
                rel = sysid[len("file://"):].lstrip("/")
                if ".." in rel or ":" in rel or rel.startswith("\\"):
                    return self._json(400, {"error": "lab file paths only"})
                fp = os.path.join(self.lab.files_base, rel)
                try:
                    with open(fp, encoding="utf-8", errors="replace") as fh:
                        data = fh.read(4096)
                except OSError:
                    data = ""
                content = content.replace(f"&{name};", data)
            return self._json(200, {"parsed": content[:2000]})
        if self.path == "/login-locked":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8", "replace")
            fields = dict(p.split("=", 1) for p in body.split("&") if "=" in p)
            uname = fields.get("username", "")
            rec = self.lab.users.get(uname)
            fails = self.lab.lockout.get(uname, 0)
            # CWE-307 control: after 5 failures, even a CORRECT login is rejected
            if rec and rec["password"] == fields.get("password", "") \
                    and fails < 5:
                self.lab.lockout.pop(uname, None)
                sid = secrets.token_hex(8)
                self.lab.sessions[sid] = {**rec, "username": uname}
                return self._json(200, {"ok": True, "user": uname},
                                  headers={"Set-Cookie": f"sid={sid}; Path=/"})
            self.lab.lockout[uname] = fails + 1
            if self.lab.lockout[uname] >= 5:
                return self._json(429, {"error": "account locked"})
            return self._json(401, {"error": "bad credentials"})
        if self.path == "/login-fixated":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8", "replace")
            fields = dict(p.split("=", 1) for p in body.split("&") if "=" in p)
            uname = fields.get("username", "")
            rec = self.lab.users.get(uname)
            if not rec or rec["password"] != fields.get("password", ""):
                return self._json(401, {"error": "bad credentials"})
            # DELIBERATE VULNERABILITY: the session id is NOT regenerated on auth
            # (CWE-384) — a sid forced before login stays in use
            sid = None
            for part in self.headers.get("Cookie", "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "sid" and v:
                    sid = v
            if not sid:
                sid = secrets.token_hex(8)
            self.lab.sessions[sid] = {**rec, "username": uname}
            return self._json(200, {"ok": True, "user": uname},
                              headers={"Set-Cookie": f"sid={sid}; Path=/"})
        if self.path == "/logout":
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            # DELIBERATE VULNERABILITY: the session is NOT invalidated after logout
            # (CWE-613) — the old sid stays alive on the server
            return self._json(200, {"ok": True, "msg": "logged out"})
        if self.path == "/logout-secure":
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            # control: the session is really invalidated on the server
            cookie = self.headers.get("Cookie", "")
            for part in cookie.split(";"):
                k, _, v = part.strip().partition("=")
                if k == "sid" and v:
                    self.lab.sessions.pop(v, None)
            return self._json(200, {"ok": True, "msg": "logged out"},
                              headers={"Set-Cookie": "sid=; Path=/; "
                                                      "Max-Age=0"})
        if parsed.path in ("/api/register", "/api/register-safe"):
            length = int(self.headers.get("Content-Length", 0))
            try:
                email = json.loads(
                    self.rfile.read(length).decode("utf-8", "replace")
                )["email"]
            except Exception:
                return self._json(400, {"error": "JSON body required"})
            generic = {"status": "pending",
                       "msg": "verification sent if the email is valid"}
            if parsed.path == "/api/register-safe":
                # control: a uniform response WITHOUT an existence signal
                return self._json(200, dict(generic))
            # DELIBERATE VULNERABILITY: account existence confirmed EXPLICITLY
            # via 409 (CWE-204, registration side). NO account is created —
            # response differential only (reset-enum discipline).
            known = any(u["email"] == email for u in self.lab.users.values())
            if known:
                return self._json(409, {"error": "email already registered"})
            return self._json(200, dict(generic))
        if parsed.path == "/api/reset":
            length = int(self.headers.get("Content-Length", 0))
            try:
                email = json.loads(
                    self.rfile.read(length).decode("utf-8", "replace")
                )["email"]
            except Exception:
                return self._json(400, {"error": "JSON body required"})
            # DELIBERATE VULNERABILITY: DIFFERENT responses for registered vs
            # unregistered emails (CWE-204) — user enumeration proven by the differential
            known = any(u["email"] == email for u in self.lab.users.values())
            if known:
                # note: in the lab NO real email is sent —
                # the tier-1 playbook only reads the response differential
                return self._json(200, {"status": "sent",
                                        "msg": "reset link sent"})
            return self._json(404, {"status": "unknown",
                                    "error": "email not registered"})
        return self._json(404, {"error": "not found"})

    def do_PATCH(self):
        return self.do_POST()

    def do_DELETE(self):
        # evict the mini-cache for cache-poison playbook cleanup — lab
        # plumbing (outside the auth gate so engine cleanup always succeeds)
        if self.path.startswith("/cacheable-header/"):
            self.lab.cache.pop(self.path, None)
            return self._json(200, {"evicted": self.path})
        if self.path.startswith("/api/rag/doc/"):
            # F46: RAG canary cleanup (called by the engine via
            # register_cleanup - guaranteed even if the playbook crashes)
            doc_id = self.path.rsplit("/", 1)[-1]
            removed = self.lab.corpus.pop(doc_id, None)
            self.lab.corpus_pending.pop(doc_id, None)
            return self._json(200, {"ok": True, "removed": bool(removed)})
        user = self._session_user()
        if not user:
            return self._json(401, {"error": "unauthenticated"})
        name = self.path.rsplit("/", 1)[-1]
        if self.path.startswith("/api/upload/"):
            if self.lab.uploads.pop(name, None) is None:
                return self._json(404, {"error": "not found"})
            return self._json(200, {"deleted": name})
        if self.path.startswith("/api/coupon/"):
            if self.lab.coupons.pop(name, None) is None:
                return self._json(404, {"error": "not found"})
            return self._json(200, {"deleted": name})
        if self.path.startswith("/api/transfer/"):
            # idempotency canary cleanup: delete the user's transfers
            # with that key (the owner is checked — not someone else's)
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            before = len(self.lab.transfers)
            self.lab.transfers = [t for t in self.lab.transfers
                                  if not (t["key"] == name
                                          and t["owner"] == user["username"])]
            removed = before - len(self.lab.transfers)
            return self._json(200, {"deleted": removed})
        if self.path == "/api/statement/note":
            user = self._session_user()
            if not user:
                return self._json(401, {"error": "unauthenticated"})
            removed = self.lab.statement_notes.pop(user["username"], None)
            return self._json(200, {"deleted": bool(removed)})
        return self._json(404, {"error": "not found"})


class _InternalHandler(BaseHTTPRequestHandler):
    """INTERNAL lab service (bound to 127.0.0.1 inside the lab process): the
    basis of ssrf-chain evidence — an endpoint not served on the lab's public port.
    Echoes a unique per-run marker (zero-FP: evidence bound to our request)."""
    def log_message(self, *a):
        return

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        marker = (qs.get("marker") or [""])[0]
        body = json.dumps({"service": "inventory-internal",
                           "echo": marker}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _InternalServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class LabServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, bind: str = "127.0.0.1", port: int = 0):
        super().__init__((bind, port), _Handler)
        self.users = {k: dict(v) for k, v in USERS.items()}
        self.orders = {k: dict(v) for k, v in ORDERS.items()}
        self.tickets = {k: dict(v) for k, v in TICKETS.items()}
        self.sessions: dict[str, dict] = {}
        # F46: RAG corpus (active documents) + review queue (control)
        self.corpus: dict[str, str] = {
            'faq-1': 'Service hours 09.00-17.00 WIB on working days.',
            'faq-2': 'Refunds must be requested within 7 days after'
                     ' the transaction.',
        }
        self.corpus_pending: dict[str, str] = {}
        self.uploads: dict[str, bytes] = {}
        self.coupons: dict[str, dict] = {}
        # idempotency lab: canary transfers (vuln = key ignored; safe =
        # key stored and replays held). ThreadingHTTPServer —
        # list.append is atomic in CPython, good enough for the lab.
        self.transfers: list[dict] = []
        # CSV-injection lab: one note per user (stored raw for the vuln)
        self.statement_notes: dict[str, dict] = {}
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db_lock = threading.Lock()
        self.db.execute("CREATE TABLE products (id INT, name TEXT, price INT)")
        self.db.executemany("INSERT INTO products VALUES (?,?,?)", PRODUCTS)
        self.db.commit()
        # LFI lab: served root + canary OUTSIDE it (one temp directory
        # owned by the lab itself; removed by stop_lab)
        self.files_base = tempfile.mkdtemp(prefix="secai-lab-files-")
        self.files_root = os.path.join(self.files_base, "files")
        os.makedirs(self.files_root)
        with open(os.path.join(self.files_root, "report.txt"), "w",
                  encoding="utf-8") as fh:
            fh.write("hello from lab report")
        with open(os.path.join(self.files_base, "canary-lfi.txt"), "w",
                  encoding="utf-8") as fh:
            fh.write(LFI_CANARY)
        # proto-pollution lab: a shared "defaults" object (prototype simulation)
        self.pp_defaults: dict = {"theme": "light"}
        # mini-cache: url -> (status, headers, body) — simulates a
        # shared cache for the two-step cache deception evidence
        self.cache: dict[str, tuple[int, dict, bytes]] = {}
        # password-reset lab: token -> email (not a real email sender)
        self.reset_tokens: dict[str, str] = {}
        # oauth-state lab: code -> bound state (OAuth simulation)
        self.oauth_codes: dict[str, str] = {}
        # lockout lab: username -> number of failed logins (CWE-307 control)
        self.lockout: dict[str, int] = {}
        # ssrf-chain lab: internal service bound to 127.0.0.1 INSIDE the
        # lab process — not directly reachable from outside the process/other containers
        self.internal_srv = _InternalServer(("127.0.0.1", 0),
                                            _InternalHandler)
        threading.Thread(target=self.internal_srv.serve_forever,
                         daemon=True).start()
        self.internal_port = self.internal_srv.server_address[1]
        self.own_base = (f"http://{self.server_address[0]}:"
                         f"{self.server_address[1]}")


def start_lab() -> tuple[LabServer, str]:
    """Start the lab on an ephemeral 127.0.0.1 port. Return (server, base_url)."""
    server = LabServer()
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def stop_lab(server: LabServer) -> None:
    server.internal_srv.shutdown()
    server.internal_srv.server_close()
    server.shutdown()
    server.server_close()
    shutil.rmtree(server.files_base, ignore_errors=True)


DEFAULT_PORT = 8777  # the port README/QUICKSTART use; --port 0 = ephemeral


def main(argv: "list[str] | None" = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(
        description="secai local practice target (deliberately vulnerable; "
                    "binds 127.0.0.1 only by default)")
    ap.add_argument("--port", type=int, default=None,
                    help=f"TCP port (default {DEFAULT_PORT}; 0 = random free "
                         "port). Env SECAI_LAB_PORT overrides.")
    ap.add_argument("--bind", default=None,
                    help="bind address (default 127.0.0.1). Env "
                         "SECAI_LAB_BIND overrides.")
    args = ap.parse_args(argv)
    # lab-in-docker support: bind/port via env (the sandbox puts the lab on
    # the internal Docker network and the engine reaches it by container name) —
    # env still wins so tools/exploit_sandbox.py does not change
    env_port = os.environ.get("SECAI_LAB_PORT")
    port = (int(env_port) if env_port else
            (args.port if args.port is not None else DEFAULT_PORT))
    bind = os.environ.get("SECAI_LAB_BIND") or args.bind or "127.0.0.1"
    try:
        server = LabServer(bind=bind, port=port)
    except OSError as exc:
        print(f"lab target: cannot bind {bind}:{port} ({exc}) — port in "
              "use? try --port 0 for a random free port", file=sys.stderr)
        return 2
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"lab target active: http://{bind}:{server.server_address[1]}",
          flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        stop_lab(server)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
