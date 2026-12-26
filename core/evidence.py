"""Evidence for the skills: read it, or say that there was none.

"No evidence, no claim" has two sides. Without evidence a skill must not
report a weakness, and it must not report "clean" either:

  - missing, unreadable or empty stored evidence ends in exit code 2, before
    any output is written (`read_page`, `read_headers` return None);
  - a request nobody answered becomes a row that cannot be assessed
    (`not_assessed`), never a CLEAR one.

Every skill used to carry its own copy of this code, and most copies got the
second side wrong. That is why it lives here once.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from findings import make_finding

__all__ = ["FETCH_ERROR", "read_page", "read_headers", "set_cookies",
           "not_assessed"]

# What a skill keeps in place of a page when its request failed.
FETCH_ERROR = "__fetch_error__"

# A comma that starts the next cookie, not the one inside "Expires=Wed, 21 Oct".
_NEXT_COOKIE = re.compile(r",(?=\s*[^\s;,=]+=)")


def _refuse(tool: str, why: str) -> None:
    print(f"{tool}: {why} -> no claim (fail-closed)", file=sys.stderr)


def _text(path: str | Path) -> str:
    return Path(path).read_text(encoding="utf-8-sig", errors="replace")


def read_page(tool: str, path: str | Path) -> str | None:
    """A saved page, or None after saying why there is nothing to judge.
    The caller returns 2 on None."""
    try:
        text = _text(path)
    except OSError as exc:
        return _refuse(tool, f"evidence {path} cannot be read "
                             f"({exc.strerror or exc})")
    if not text.strip():
        return _refuse(tool, f"evidence {path} is empty")
    if text.startswith(FETCH_ERROR):
        return _refuse(tool, f"evidence {path} is a failed request, not a page")
    return text


def read_headers(tool: str, from_raw: str | Path | None,
                 headers_file: str | Path | None = None) -> dict | None:
    """The response headers saved next to a page (<page>.headers) or in
    headers_file, names in lower case, or None after saying why there is
    nothing to judge. The caller returns 2 on None.

    An empty JSON object IS evidence: a response without the header in
    question."""
    hint = "run banner_posture --save-raw first or pass --headers-file"
    if not headers_file and not from_raw:
        return _refuse(tool, f"no header evidence given; {hint}")
    path = Path(headers_file) if headers_file else Path(f"{from_raw}.headers")
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        return _refuse(tool, f"header evidence {path} cannot be read "
                             f"({exc.strerror or exc}); {hint}")
    except ValueError:
        return _refuse(tool, f"header evidence {path} is not JSON")
    if not isinstance(data, dict):
        return _refuse(tool, f"header evidence {path} is not a JSON object")
    if not headers_file:
        try:
            failed = _text(from_raw).startswith(FETCH_ERROR)
        except OSError:
            failed = False  # the headers alone are enough
        if failed:
            return _refuse(tool, f"evidence {from_raw} is a failed request, "
                                 "it has no headers")
    return {str(k).lower(): v for k, v in data.items()}


def set_cookies(headers: dict) -> list[str]:
    """Every Set-Cookie line in saved headers. A list holds one cookie per
    entry (banner_posture --save-raw writes that); in a string the cookies
    are separated by commas."""
    value = next((v for k, v in headers.items()
                  if str(k).lower() == "set-cookie"), None) or []
    lines = value if isinstance(value, list) else _NEXT_COOKIE.split(str(value))
    return [str(c).strip() for c in lines if str(c).strip()]


def not_assessed(tool: str, title: str, target: str, why: str,
                 safety_class: str,
                 evidence_kind: str = "request-response") -> dict:
    """The row for a check that got no answer. It is unconfirmed, so reports
    list it as "cannot be assessed": neither a finding nor clean."""
    return make_finding(
        tool=tool, title=title, severity="info", description=why,
        target_url=target, evidence_kind=evidence_kind,
        finding_class="posture", status="unconfirmed", verdict=0,
        extra={"category": "MISC", "safety_class": safety_class,
               "network_error": True})
