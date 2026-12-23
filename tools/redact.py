"""Credential redaction before data is written to disk/output (pattern from
the review bridge: redacted fingerprint dump — credential names are shown,
their values only as a hash so they can still be compared deterministically).

Used by skills/tools that store observed headers/URLs. Raw evidence
that is deliberately stored intact (e.g. evidence sweep
--save-raw) does NOT pass through this module — the evidence chain must not
be silently sanitised.
"""
from __future__ import annotations

import hashlib
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# headers whose values are credentials — always redacted
SENSITIVE_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "x-goog-api-key", "x-auth-token",
    "x-csrf-token", "x-xsrf-token",
})

# query param names whose values are credentials
SENSITIVE_QUERY = frozenset({
    "token", "access_token", "refresh_token", "key", "api_key", "apikey",
    "secret", "password", "passwd", "session", "sessionid", "sid", "auth",
})


def _marker(value: str) -> str:
    """Deterministic marker: a short hash allows cross-run diffs
    without leaking the value."""
    h = hashlib.sha256(value.encode()).hexdigest()[:8]
    return f"[REDACTED sha256:{h}]"


def redact_headers(headers: dict | list[tuple]) -> dict:
    """Redacted headers: sensitive header values -> hash marker;
    everything else is kept as-is."""
    out: dict[str, str] = {}
    items = (headers.items() if isinstance(headers, dict)
             else headers)
    for k, v in items:
        k_l = str(k).lower()
        out[str(k)] = _marker(str(v)) if k_l in SENSITIVE_HEADERS else str(v)
    return out


def redact_url(url: str) -> str:
    """Redacted URL: userinfo (user:pass@) and credential query params
    are replaced with markers; host/path are untouched."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "[REDACTED invalid-url]"
    if parts.username or parts.password:
        host = parts.hostname or ""
        if parts.port:
            host = f"{host}:{parts.port}"
        netloc = f"***@{host}"
    else:
        netloc = parts.netloc
    if parts.query:
        q = [(k, _marker(v) if k.lower() in SENSITIVE_QUERY else v)
             for k, v in parse_qsl(parts.query, keep_blank_values=True)]
        query = urlencode(q)
    else:
        query = ""
    return urlunsplit((parts.scheme, netloc, parts.path, query,
                       parts.fragment))
