"""[SAFETY: read-only] typosquat-watch: certificate watcher for seed domains
via Certificate Transparency (crt.sh), ONE request per run.

2026-10 escalation (operator decision: design default DESIGN-RDAP-RDRS-
CTI.md: seeds from the watchlist, polling follows nightrun, no vendor).

v1 scope (honest about the 1-request budget):
  - DRIFT: new certificates covering odd names on a seed domain
    (subdomains never seen in an earlier run) -> L1 lead.
    Certificate issuance is a public CT fact; a new fact = a finding.
  - PERMUTATION GENERATOR: a list of look-alike domain candidates (homoglyph,
    omission, transposition, digit-swap) generated deterministically and
    included in meta for follow-up monitoring (a full sibling check
    needs its own query budget: not done here).
Zero-FP: only reports NAMES never seen in the state; no state = a baseline
(not a finding). No phishing claims.

Usage (via the orchestrator: needs=domain):
  python skills/typosquat_watch.py --domain example.id --out f.json
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "skills"))
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

UA = user_agent()
CRTSH = "https://crt.sh/?q={domain}&output=json"
STATE_DIR = ROOT / "findings" / "night-run" / "state" / "typosquat"
MAX_RESPONSE_BYTES = 1_048_576  # 1 MB cap (crt.sh JSON can be large)
MAX_NAMES = 500
MAX_PERMUTATIONS = 500

DIGIT_SWAPS = {"o": "0", "i": "1", "l": "1", "e": "3", "s": "5", "a": "4"}
VOWELS = "aeiou"


def permutations(domain: str) -> list[str]:
    """Deterministic look-alike candidates (sorted, no duplicates, no original)."""
    seed = domain.lower().strip()
    if "." in seed:  # permute the label left of the TLD
        parts = seed.split(".")
        base, tld = parts[0], "." + ".".join(parts[1:])
    else:
        base, tld = seed, ""
    out: set[str] = set()

    # 1) omission: drop one character
    for i in range(len(base)):
        out.add(base[:i] + base[i + 1:] + tld)
    # 2) transposition: swap two adjacent characters
    for i in range(len(base) - 1):
        out.add(base[:i] + base[i + 1] + base[i] + base[i + 2:] + tld)
    # 3) digit-swap of look-alike characters
    for i, ch in enumerate(base):
        if ch in DIGIT_SWAPS:
            out.add(base[:i] + DIGIT_SWAPS[ch] + base[i + 1:] + tld)
    # 4) vowel insertion at every position
    for i in range(len(base) + 1):
        for v in VOWELS:
            out.add(base[:i] + v + base[i:] + tld)
    # 5) simple hyphenation at every boundary
    for i in range(1, len(base)):
        out.add(base[:i] + "-" + base[i:] + tld)

    out.discard(seed)
    return sorted(out)[:MAX_PERMUTATIONS]


def fetch_names(domain: str, timeout: float = 45.0) -> dict:
    import urllib.request
    req = urllib.request.Request(CRTSH.format(domain=domain),
                                 headers={"User-Agent": UA,
                                          "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return {"__error__": "response exceeds the 1MB cap: fail-closed"}
            entries = json.loads(raw.decode())
    except Exception as exc:  # noqa: BLE001
        return {"__error__": f"{type(exc).__name__}: {exc}"}
    names: set[str] = set()
    for e in entries:
        for n in str(e.get("name_value", "")).splitlines():
            n = n.strip().lower().lstrip("*.")
            if n:
                names.add(n)
    return {"names": sorted(names)[:MAX_NAMES]}


def load_state(domain: str) -> dict | None:
    p = STATE_DIR / f"{domain}.json"
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def save_state(domain: str, names: list[str]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    (STATE_DIR / f"{domain}.json").write_text(
        json.dumps({"names": names, "taken_at": time.time()},
                   ensure_ascii=False), encoding="utf-8")


def audit(domain: str) -> tuple[list[dict], dict]:
    res = fetch_names(domain)
    if "__error__" in res:
        return [], {"ok": False, "error": res["__error__"],
                    "domain": domain, "requests": 1,
                    "safety_class": "read-only"}
    names = res["names"]
    old = load_state(domain)
    rows: list[dict] = []
    new_names: list[str] = []
    if old:
        seen = set(old.get("names") or [])
        new_names = [n for n in names if n not in seen]
    for n in new_names[:50]:
        rows.append(make_finding(
            tool="typosquat-watch",
            title=f"New CT certificate covers {n} (never seen before)",
            severity="info",
            description=(
                "Certificate Transparency records the issuance of a new certificate "
                "for a name on the seed domain that never appeared in an earlier "
                "run. A fact, not a phishing claim: verify manually "
                "(owner, CA, deployment purpose) before acting on it."),
            recommendation=(
                "Match it against known certificate issuance plans; "
                "an unknown name is worth checking (it may be staging, or abuse)."),
            target_url=f"ct:{domain}",
            request=f"crt.sh?domain={domain}",
            response=json.dumps({"new_name": n})[:300],
            evidence_kind="file-manifest",
            finding_class="posture",
            confidence=0.8, status="unconfirmed", verdict=1,
            lab_only=False,
            extra={"category": "BRAND-ABUSE-CANDIDATE", "safety_class": "read-only",
                   "requests": 1, "new_name": n}))
    save_state(domain, names)
    meta = {"ok": True, "domain": domain, "requests": 1,
            "safety_class": "read-only", "names_seen": len(names),
            "new_names": len(new_names), "baseline": old is None,
            "permutation_candidates": permutations(domain)}
    return rows, meta


def error_row(domain: str, meta: dict) -> dict:
    """An unconfirmed row for a fetch failure: ONE failing skill must not
    kill the whole scan (nightrun lesson 2026-11-01: a 502 from crt.sh made
    the program abort completely; fail-closed = an honest "cannot be judged"
    row, not exit 1)."""
    return make_finding(
        tool="typosquat-watch",
        title=f"CT fetch failed for {domain} (typosquat-watch)",
        severity="info",
        description=f"crt.sh fetch failed: {str(meta.get('error', ''))[:220]}"
                    ": cannot be judged (fail-closed, no claim).",
        target_url=f"https://{domain}",
        evidence_kind="request-response", finding_class="posture",
        confidence=1.0, status="unconfirmed", verdict=1,
        extra={"category": "MISC", "safety_class": "read-only"})


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--domain", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    rows, meta = audit(args.domain)
    if not meta.get("ok"):
        # an external source failure = an unconfirmed row + exit 0
        # (honest fail-closed; the orchestrator moves on to the next skill)
        rows = [error_row(args.domain, meta)]
        write_findings(args.out, rows, meta)
        print(f"typosquat-watch: {args.domain}: network failure, "
              f"unconfirmed row ({str(meta.get('error', ''))[:80]})",
              file=sys.stderr)
        return 0
    write_findings(args.out, rows, meta)
    print(f"typosquat-watch: {args.domain}: {meta['names_seen']} names, "
          f"{meta['new_names']} new (baseline={meta['baseline']}) "
          f"-> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
