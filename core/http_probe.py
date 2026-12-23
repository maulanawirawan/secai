"""Bounded HTTP client shared by the active skills.

One request in, one plain dict out. It never follows redirects, never
retries, counts every request against a hard budget, and masks
credentials in the text that ends up in a finding. Proxy variables are
honoured (urllib), so a run through an egress proxy stays on it.

A connection failure is `status: None` with `error` set. Callers must
treat that as "unknown", never as "safe".
"""
from __future__ import annotations

import re
import time
import urllib.error
import urllib.request
from difflib import SequenceMatcher

__all__ = ["BudgetExceeded", "Probe", "parse_raw_request", "same_page", "masked"]

MASKED = re.compile(
    r"^(cookie|authorization|proxy-authorization|x-api-key|api-key|x-auth-token|"
    r"x-csrf-token|x-xsrf-token)$", re.I)
# hop-by-hop or computed by the client: never replayed from a capture
DROP_ON_REPLAY = {"host", "content-length", "connection", "accept-encoding",
                  "transfer-encoding", "proxy-connection", "keep-alive"}


class BudgetExceeded(RuntimeError):
    """The request budget is used up; nothing was sent."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def masked(name: str, value: str) -> str:
    return "[masked]" if MASKED.match(name) else value


class Probe:
    def __init__(self, budget: int, timeout: float = 10.0,
                 user_agent: str = "secai-probe", max_body: int = 262_144):
        self.budget, self.timeout = int(budget), timeout
        self.user_agent, self.max_body = user_agent, max_body
        self.sent = 0
        self._open = urllib.request.build_opener(_NoRedirect).open

    def send(self, url: str, method: str = "GET", headers: "dict | None" = None,
             body: "bytes | None" = None) -> dict:
        if self.sent >= self.budget:
            raise BudgetExceeded(f"request budget of {self.budget} is used up")
        self.sent += 1
        h = {"User-Agent": self.user_agent, **(headers or {})}
        if body is not None and not any(k.lower() == "content-type" for k in h):
            h["Content-Type"] = "application/octet-stream"
        shown = "\n".join([f"{method} {url}"] + [
            f"{k}: {masked(k, str(v))}" for k, v in h.items()])
        if body:
            shown += "\n\n" + body[:600].decode("utf-8", "replace")
        out = {"url": url, "method": method, "status": None, "headers": {},
               "set_cookie": [], "body": "", "elapsed_ms": 0, "error": "",
               "request": shown}
        start = time.perf_counter()
        try:
            req = urllib.request.Request(url, data=body, method=method, headers=h)
            try:
                resp = self._open(req, timeout=self.timeout)
            except urllib.error.HTTPError as exc:
                resp = exc
            with resp:
                out["status"] = getattr(resp, "status", None) or resp.code
                out["headers"] = {k.lower(): v for k, v in resp.headers.items()}
                out["set_cookie"] = resp.headers.get_all("Set-Cookie") or []
                out["body"] = resp.read(self.max_body).decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001 - any failure means "unknown"
            out["status"] = None
            out["error"] = f"{type(exc).__name__}: {exc}"[:200]
        out["elapsed_ms"] = int((time.perf_counter() - start) * 1000)
        return out


def parse_raw_request(text: str, scheme: str = "https") -> dict:
    """A captured raw HTTP/1.x request -> {method, url, headers, body}."""
    head, _, body = re.sub(r"\r+\n", "\n", text).lstrip("\ufeff\n ").partition("\n\n")
    lines = head.split("\n")
    m = re.match(r"^([A-Z]+) (\S+)(?: HTTP/[\d.]+)?$", lines[0].strip())
    if not m:
        raise ValueError("first line is not an HTTP request line")
    headers, host = {}, ""
    for ln in lines[1:]:
        name, sep, value = ln.partition(":")
        if not sep or not name.strip():
            continue
        if name.strip().lower() == "host":
            host = value.strip()
        elif name.strip().lower() not in DROP_ON_REPLAY:
            headers[name.strip()] = value.strip()
    target = m.group(2)
    if not re.match(r"^https?://", target, re.I):
        if not host:
            raise ValueError("request has no Host header")
        target = f"{scheme}://{host}{target}"
    return {"method": m.group(1), "url": target, "headers": headers,
            "body": body.encode("utf-8") if body else b""}


def same_page(a: dict, b: dict, ratio: float = 0.95) -> bool:
    """Same status and near-identical body. Two failures are not a match."""
    if a.get("status") is None or a.get("status") != b.get("status"):
        return False
    where = [(r.get("headers") or {}).get("location", "").partition("?")[0] for r in (a, b)]
    if where[0] != where[1]:
        return False  # a redirect to /login is not a redirect to /account
    x, y = (a.get("body") or "")[:20_000], (b.get("body") or "")[:20_000]
    if x == y:
        return True
    if not x or not y or min(len(x), len(y)) / max(len(x), len(y)) < 0.8:
        return False
    return SequenceMatcher(None, x, y, autojunk=False).ratio() >= ratio \
        if len(x) < 4000 else \
        SequenceMatcher(None, x.split(), y.split(), autojunk=False).ratio() >= ratio
