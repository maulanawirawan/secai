"""[SAFETY: bounded-requests] cache-poison-clue-check: clue-level
detection of web cache poisoning (a mass-impact class that is often
reported in bug bounty): is the response cacheable, and is a marker sent
via an attacker-controllable header reflected in a response that is
likely cached. Read-only, 3 GETs to path / (baseline, canary,
canary repeat), no active payload: the result = a LEAD, not proof.

Signals (all deterministic from the responses):
  - cp-cacheable-response : the baseline response is cacheable (Cache-Control
    public/max-age without no-store/private, OR X-Cache/CF-Cache-Status
    present): a precondition of this class.
  - cp-header-reflected   : the canary response contains the canary host (from
    X-Forwarded-Host): an attacker header reaches the content.
  - cp-replay-still-marked: a second (identical) canary GET still contains the
    canary AND a cache sign (X-Cache: HIT / Age>0 / CF-Cache-Status
    HIT): the canary entered the copy that is served again; a strong clue.
Fail-closed: every GET fails at the network level -> no CLEAR claim. A
non-cacheable response -> no finding is claimed (zero-FP).
"""
from __future__ import annotations

import argparse
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

MAX_GETS = 3
TIMEOUT_S = 10.0
CANARY_HOST = "secai-cp-probe.example"
CANARY = re.compile(re.escape(CANARY_HOST), re.I)
_RE_CACHEABLE = re.compile(
    r"cache-control:\s*(?!.*no-store)(?!.*private)[^\r\n]*(public|max-age|s-maxage)"
    r"|x-cache:|cf-cache-status:|age:\s*[1-9]", re.I)
_RE_CACHE_HIT = re.compile(
    r"x-cache:\s*hit|cf-cache-status:\s*hit|age:\s*[1-9]", re.I)

HEADERS_BASE = {"User-Agent": "secai-cache-clue"}
HEADERS_FWD = {"User-Agent": "secai-cache-clue",
               "X-Forwarded-Host": CANARY_HOST}


def _fetch(base: str, headers: dict) -> dict:
    req = urllib.request.Request(base + "/", method="GET", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return {"status": r.status,
                    "headers": dict(r.headers.items()),
                    "body": r.read(48_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"status": e.code,
                "headers": dict(e.headers.items()) if e.headers else {},
                "body": (e.read(24_000) or b"").decode("utf-8", "replace")}
    except Exception as exc:
        return {"status": None, "headers": {}, "body": "",
                "error": "%s: %s" % (type(exc).__name__, exc)[:120]}


def _hdr_blob(res: dict) -> str:
    return " ".join("%s: %s" % (k, v)
                    for k, v in (res.get("headers") or {}).items())


def audit(url: str, baseline: dict, marked: dict, replay: dict
          ) -> tuple[list[dict], dict]:
    """Pure: three fetch results -> (rows, meta) contract."""
    base = url.rstrip("/")
    signals: list[str] = []
    rows: list[dict] = []
    net_fail = all(r.get("status") is None for r in
                   (baseline, marked, replay))

    blob_base = _hdr_blob(baseline)
    cacheable = bool(_RE_CACHEABLE.search(blob_base))
    marked_canary = bool(CANARY.search(marked.get("body") or ""))
    blob_replay = _hdr_blob(replay)
    replay_canary = bool(CANARY.search(replay.get("body") or ""))
    replay_hit = bool(_RE_CACHE_HIT.search(blob_replay))

    if cacheable:
        signals.append("cp-cacheable-response")
        if marked_canary and not CANARY.search(baseline.get("body") or ""):
            signals.append("cp-header-reflected")
        if marked_canary and replay_canary and replay_hit:
            signals.append("cp-replay-still-marked")

    if signals and "cp-header-reflected" in signals:
        sev = "high" if "cp-replay-still-marked" in signals else "medium"
        rows.append(make_finding(
            tool="cache-poison-clue-check",
            title="Cache poisoning candidate (clue) on %s" % base,
            severity=sev,
            description="The X-Forwarded-Host canary is reflected in a cacheable "
                        "response%s. This is a static CLUE: poisoning evidence "
                        "needs verification from another client (a cache key "
                        "that differs per user-agent/cookie) before a claim."
                        % (" and the replay still carries the canary with a cache HIT"
                           if "cp-replay-still-marked" in signals else ""),
            recommendation="Audit the cache key (every header that "
                           "affects the origin request); normalise/"
                           "allowlist Host; consider no-store for "
                           "personalised responses.",
            target_url=base,
            request="GET / (X-Forwarded-Host: %s) x2" % CANARY_HOST,
            response=(marked.get("body") or "")[:240].replace("\n", " "),
            evidence_kind="request-response", finding_class="posture",
            confidence=0.6 if sev == "medium" else 0.8,
            status="confirmed", verdict=1,
            extra={"category": "LEAD", "safety_class": "bounded-requests",
                   "signals": signals, "canary": CANARY_HOST}))
    elif net_fail:
        rows.append(make_finding(
            tool="cache-poison-clue-check",
            title="Network failure on %s: no CLEAR claim" % base,
            severity="info",
            description="Every GET failed at the network level; a connection failure "
                        "is NOT evidence of being not vulnerable (fail-closed).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=0,
            extra={"category": "MISC", "safety_class": "bounded-requests",
                   "network_error": True,
                   "error": marked.get("error") or ""}))
    else:
        rows.append(make_finding(
            tool="cache-poison-clue-check",
            title="No cache poisoning clue on %s" % base,
            severity="info",
            description="No combination of cacheable + canary reflection "
                        "(CLEAR/inventory: no clue observed on GET "
                        "/ with a one-way header; other classes not tested).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "bounded-requests",
                   "signals": signals}))

    meta = {"url": base, "requests": MAX_GETS, "cacheable": cacheable,
            "signals": signals, "canary": CANARY_HOST}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="cache_poison_clue_check.json")
    args = ap.parse_args()
    base = args.url.rstrip("/")
    if base and not base.startswith(("http://", "https://")):
        base = "https://" + base
    baseline = _fetch(base, HEADERS_BASE)
    marked = _fetch(base, HEADERS_FWD)
    replay = _fetch(base, HEADERS_FWD)
    rows, meta = audit(args.url, baseline, marked, replay)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "bounded-requests"})
    print("cache-poison-clue-check: signals=%s -> %s"
          % (meta["signals"], args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
