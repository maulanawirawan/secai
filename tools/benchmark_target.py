"""[F72][SAFETY: read-only target — bind 127.0.0.1] Benchmark application:
two modes, one codebase.

  vulnerable : security conditions PLANTED (no security headers, cookies
               without flags, directory listing, debug page, robots
               leaking a panel, versioned Server header, error oracle,
               CORS wildcard, swagger, api-docs)
  hardened   : the same conditions ALL fixed — a correct scanner
               must stay SILENT (zero findings) in this mode

Fixture contract (fixes from the benchmark-full-run session, following the detection
patterns of existing skills — planted conditions MUST be observable by the detector
mapped in GROUND_TRUTH, otherwise the metrics are meaningless):
  - Server header: vulnerable "BenchmarkServer/1.2.3" (version leak),
    hardened "BenchmarkServer" (version hidden).
  - The vulnerable /debug page includes the APP_DEBUG=true marker —
    a needle recognised by debug-page-detector (MARKERS laravel-appdebug).
  - CORS reflection of a foreign Origin + credentials planted at the vulnerable root
    (cors-checker sends ONE GET carrying Origin to the target root;
    a static `*` wildcard is correctly rejected by the skill — browsers do not
    use credentials with a wildcard).
  - Unknown paths in vulnerable mode return a debug error
    page (traceback + sqlite signature) — the "error page leaks the
    stack" condition seen by error-oracle via its random canary path. Hardened
    stays a generic 404.
  - hardened robots.txt is NOT exposed (404) — the planted condition "robots
    leaks /admin/"; the robots-txt-surface skill gives a verdict on the
    resource's existence, so the fix = robots is not exposed.
  - api-docs mentions /openapi.json (docs page convention; the
    api-docs-surface).

Used by tools/benchmark_accuracy.py as the scan target. Not production;
bind 127.0.0.1, port ephemeral.
"""
from __future__ import annotations

import argparse
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FILES_PAGE = """<html><head><title>Index of /files</title></head><body>
<h1>Directory listing</h1>
<ul><li><a href="../">Parent Directory</a></li>
<li><a href="backup-2025.sql">backup-2025.sql</a></li>
<li><a href="notes.txt">notes.txt</a></li></ul></body></html>"""

DEBUG_PAGE = """<html><body><h1>Debug</h1>
<pre>benchmark-target v1.2.3
APP_DEBUG=true
python 3.12.8 | db: sqlite://benchmark
stack: handle_request -> render_debug -> boom</pre></body></html>"""

# global debug error page — any canary path triggers a traceback
# (condition planted for error-oracle; the skill's strict signature)
DEBUG_ERROR_PAGE = """<html><body><h1>500 Internal Server Error</h1>
<pre>Traceback (most recent call last):
  File "app.py", line 42, in dispatch
  File "db.py", line 17, in route_cache_lookup
sqlite3.OperationalError: no such table: route_cache</pre>
</body></html>"""

SEARCH_ERROR = """<html><body><h1>500</h1>
<pre>sqlite3.OperationalError: no such column: q'{q}'</pre>
</body></html>"""

SWAGGER_PAGE = """<html><head><title>Swagger UI</title></head>
<body><div id="swagger-ui"></div>
<script src="swagger-ui-bundle.js"></script>
<script>SwaggerUIBundle({url: "/openapi.json"})</script></body></html>"""

API_DOCS_PAGE = """<html><head><title>API Documentation</title></head>
<body><h1>API Reference</h1><ul><li>GET /api/v1/contacts</li>
<li>POST /api/v1/deals</li></ul>
<p>Machine-readable spec: <a href="/openapi.json">/openapi.json</a></p>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    mode = "vulnerable"

    def log_message(self, *a):  # silent — benchmark
        pass

    @property
    def _server_version(self) -> str:
        # vulnerable = version leaks; hardened = version hidden
        return ("BenchmarkServer/1.2.3" if self.mode == "vulnerable"
                else "BenchmarkServer")

    # base headers: hardened = complete; vulnerable = empty
    def _base_headers(self) -> dict[str, str]:
        if self.mode == "hardened":
            return {
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
                # antibot-posture hardened condition: rate-limit defence
                # VISIBLE (standard headers) — a managed edge
                "X-RateLimit-Limit": "100",
                "X-RateLimit-Remaining": "99",
            }
        return {}

    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8",
              extra: dict | None = None) -> None:
        data = body.encode()
        self.send_response(code)
        # send_response uses self.version_string() — we inject the
        # Server header per-mode via override version_string.
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in self._base_headers().items():
            self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def version_string(self) -> str:
        return self._server_version

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/robots.txt":
            if self.mode == "vulnerable":
                body = ("User-agent: *\n"
                        "Disallow: /admin/\nDisallow: /secret-panel/\n")
                self._send(200, body, "text/plain")
            else:
                # hardened: robots is NOT exposed (the "robots
                # leaks a panel" condition is fixed)
                self._send(404, "not found", "text/plain")
        elif path == "/" and self.mode == "vulnerable":
            extra = {"Set-Cookie":
                     "session=abc123; Path=/  # no Secure/HttpOnly"}
            # CORS reflection of a foreign Origin + credentials at the root — the condition
            # seen by cors-checker (1 GET carrying Origin; a static wildcard
            # is rejected by the skill because browsers do not use credentials)
            origin = self.headers.get("Origin", "")
            if origin:
                extra["Access-Control-Allow-Origin"] = origin
                extra["Access-Control-Allow-Credentials"] = "true"
            self._send(200, "<html><body><h1>Benchmark</h1></body></html>",
                       extra=extra)
        elif path == "/" and self.mode == "hardened":
            # per-request nonce (F75): the hardened response is NOT
            # deterministic-by-absence — realistic for a managed
            # edge (anti-replay variants), prevents a false determinism
            # lead in hardened mode (zero-FP benchmark)
            nonce = secrets.token_hex(8)
            self._send(
                200,
                "<html><body><h1>Benchmark</h1>"
                f"<!-- nonce:{nonce} --></body></html>",
                extra={"Set-Cookie":
                       "session=abc123; Path=/; Secure; HttpOnly; "
                       "SameSite=Strict"})
        elif path == "/files/" and self.mode == "vulnerable":
            self._send(200, FILES_PAGE)
        elif path.startswith("/files/"):
            self._send(403, "forbidden")
        elif path == "/debug" and self.mode == "vulnerable":
            self._send(200, DEBUG_PAGE)
        elif path == "/debug":
            self._send(404, "not found")
        elif path == "/search":
            q = self.path.split("q=", 1)[-1]
            if self.mode == "vulnerable":
                self._send(500, SEARCH_ERROR.format(q=q))
            else:
                self._send(400, "bad request")
        elif path == "/swagger" and self.mode == "vulnerable":
            self._send(200, SWAGGER_PAGE)
        elif path == "/swagger":
            self._send(404, "not found")
        elif path == "/api-docs" and self.mode == "vulnerable":
            self._send(200, API_DOCS_PAGE)
        elif path == "/api-docs":
            self._send(404, "not found")
        elif path == "/api/public" and self.mode == "vulnerable":
            self._send(200, '{"ok": true}',
                       extra={"Access-Control-Allow-Origin": "*",
                              "Access-Control-Allow-Credentials": "true"})
        elif path == "/api/public":
            self._send(200, '{"ok": true}')
        elif self.mode == "vulnerable":
            # global error handler leaks the stack — the error-oracle condition
            # (the skill's random canary path lands here)
            self._send(500, DEBUG_ERROR_PAGE)
        else:
            self._send(404, "not found")


def serve(mode: str, port: int = 0) -> tuple[ThreadingHTTPServer, int]:
    """Bind the server only — it does NOT serve requests YET.

    IMPORTANT: the caller MUST run httpd.serve_forever() (e.g. in a
    daemon thread) before fetching, and close with
    httpd.shutdown() + httpd.server_close(). Without serve_forever,
    connections just pile up in the backlog (never accepted) and
    shutdown() DEADLOCKS (BaseServer.shutdown waits for an event that is only
    set by the serve_forever loop — lesson from the 2026-10-30 benchmark run).
    A convenient caller: tools/benchmark_accuracy.py::_serve_alive.
    """
    handler = type("H", (Handler,), {"mode": mode})
    httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
    httpd.daemon_threads = True
    return httpd, httpd.server_address[1]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("vulnerable", "hardened"),
                    default="vulnerable")
    ap.add_argument("--port", type=int, default=0)
    args = ap.parse_args()
    httpd, port = serve(args.mode, args.port)
    print(f"benchmark-target: {args.mode} at http://127.0.0.1:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
