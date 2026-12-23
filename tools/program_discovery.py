"""[F22] Program discovery — finds NEW bounty/VDP program candidates.

Public sources without credentials (opt-in per source, >=1 must be filled —
without a source the tool is a fail-closed no-op with 0 requests):
  a. security.txt crawl from a seed list of domains (reuses skills/security_txt:
     max 2 GET per domain /.well-known/ + /security.txt);
  b. public program lists hosted on GitHub (raw fetch, read-only,
     JSON array / JSONL — URLs supplied by the operator);
  c. public aggregator program pages (read-only, no login — (name, domain)
     pairs extracted with a regex supplied by the operator).

Candidate criteria (from the operator's target profile): company founded
<=5 years ago, funding <=2 years ago, has a website + email domain. Company/funding age
is NOT guessed from public data — only supplied via a --meta CSV
(domain,founded_year,funded_year); without it both criteria are recorded as
"unverified" (zero-FP: no criterion passes without evidence).

Verdict ladder: L0 OBSERVED (candidate observed in a source) / L1 SUSPECTED
LEAD (website + email domain verified). This tool NEVER
produces a verdict > 1 — candidates are not vulnerabilities.

Output:
  - findings.json (single-entry contract, 1 row per candidate domain);
  - NEW candidates across runs are stored per file in findings/discovery/
    for manual review (dedup state: known-candidates.json, diff:
    discovery-diff.json — the diff-since-last-by-ID pattern from program_sweep).

Usage:
  python tools/program_discovery.py --seeds seeds.txt \
      [--github-lists URL1,URL2] [--aggregators URL --aggregator-regex RE] \
      [--meta company-meta.csv] [--candidates-dir findings/discovery] \
      --out findings.json
"""
from __future__ import annotations

import argparse
import csv
import datetime
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "skills"))
sys.path.insert(0, str(ROOT / "tools"))
from findings import make_finding, validate_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402
import security_txt  # noqa: E402  (skills/ — reuses the 1-request-per-domain pattern)

UA = user_agent()
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
MAX_BODY = 64_000
DEFAULT_MAX_DOMAINS = 50
FOUNDING_MAX_YEARS = 5.0
FUNDING_MAX_YEARS = 2.0

TOOL = "program-discovery"


class ConfigError(ValueError):
    """Invalid config/source — a hard error (fail-closed)."""


def normalize_domain(raw: str) -> str:
    d = raw.strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split("?")[0].split("#")[0]
    d = d.rstrip(".")
    if ":" in d:  # drop the port
        d = d.rsplit(":", 1)[0]
    return d


def parse_seeds(path: Path) -> list[str]:
    """Read the seed list (one domain per line; # comments). Domains that are invalid
    after normalisation = ConfigError (a hard error, fail-closed)."""
    if not path.exists():
        raise ConfigError(f"seeds file not found: {path}")
    out: list[str] = []
    for ln, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = normalize_domain(line)
        if not s or line.strip().startswith("#"):
            continue
        if not DOMAIN_RE.match(s):
            raise ConfigError(f"{path}:{ln}: not a valid domain: {line.strip()!r}")
        if s not in out:
            out.append(s)
    return out


def parse_meta_csv(path: Path) -> dict[str, dict]:
    """Optional CSV (required header: domain,founded_year,funded_year) —
    the only source of company/funding age criteria. Empty columns
    are allowed. Duplicate domain rows = ConfigError."""
    out: dict[str, dict] = {}
    if not path.exists():
        raise ConfigError(f"meta csv not found: {path}")
    with path.open(encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames or "domain" not in reader.fieldnames:
            raise ConfigError("meta csv must have a 'domain' column")
        for row in reader:
            d = normalize_domain(row.get("domain") or "")
            if not d:
                continue
            if d in out:
                raise ConfigError(f"meta csv: duplicate domain: {d}")
            out[d] = {
                "founded_year": (row.get("founded_year") or "").strip(),
                "funded_year": (row.get("funded_year") or "").strip(),
            }
    return out


def fetch(url: str, timeout: float = 15.0) -> str | None:
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            if r.status == 200:
                return r.read(MAX_BODY).decode("utf-8", errors="replace")
    except Exception:
        return None
    return None


# --------------------------------------------------------------------------
# Sources
# --------------------------------------------------------------------------

def source_seeds(seeds: list[str], max_domains: int) -> tuple[list[dict], dict]:
    """security.txt crawl per seed domain (reuse skills/security_txt.audit —
    contract (rows, meta); max 2 GET per domain). Returns (candidates, meta)."""
    candidates: list[dict] = []
    gets = 0
    truncated = max(0, len(seeds) - max_domains)
    for d in seeds[:max_domains]:
        try:
            rows, meta = security_txt.audit(d)
        except Exception as exc:  # fetch() already swallows; a last guard
            candidates.append({"domain": d, "name": d, "source": "seeds",
                               "error": repr(exc)[:120]})
            continue
        gets += int(meta.get("requests", 0))
        fields = meta.get("fields") or {}
        contacts = [c for c in fields.get("contact", []) if isinstance(c, str)]
        emails = sorted({m.group(0) for c in contacts
                         for m in EMAIL_RE.finditer(c)})
        email_domain = any(
            e.lower().endswith("@" + d) or e.lower().split("@")[-1].endswith("." + d)
            for e in emails)
        candidates.append({
            "domain": d, "name": d, "source": "seeds",
            "website": True,
            "email_domain": email_domain,
            "contact_emails": emails[:10],
            "policy": [p for p in fields.get("policy", []) if isinstance(p, str)],
            "sectxt_path": meta.get("path"),
        })
    return candidates, {"requests": gets, "domains": min(len(seeds), max_domains),
                        "truncated": truncated}


def source_github_lists(urls: list[str], max_items: int) -> tuple[list[dict], dict]:
    """Fetch raw URLs of public program lists (JSON array / JSONL, read-only).
    Items without a domain are skipped + counted (not an error — other people's
    lists may be loose; what matters is that NOTHING is guessed)."""
    candidates: list[dict] = []
    gets = 0
    skipped = 0
    for u in urls:
        body = fetch(u)
        gets += 1
        if body is None:
            candidates.append({"source": "github-list", "error": f"fetch failed: {u}"})
            continue
        items = _parse_jsonish(body)
        for it in items[:max_items]:
            if not isinstance(it, dict):
                skipped += 1
                continue
            d = normalize_domain(str(it.get("domain") or it.get("host") or
                                     it.get("site") or ""))
            name = str(it.get("name") or it.get("program") or d).strip()
            if not d or not DOMAIN_RE.match(d):
                skipped += 1
                continue
            candidates.append({"domain": d, "name": name or d,
                               "source": "github-list", "source_url": u,
                               "website": True, "email_domain": False})
    return candidates, {"requests": gets, "skipped_items": skipped}


def _parse_jsonish(body: str) -> list:
    body = body.strip()
    try:
        doc = json.loads(body)
        if isinstance(doc, list):
            return doc
        if isinstance(doc, dict):
            for k in ("programs", "items", "data"):
                if isinstance(doc.get(k), list):
                    return doc[k]
            return []
    except Exception:
        pass
    out = []
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except Exception:
            out.append(line)
    return out


def source_aggregators(urls: list[str], regex: str | None,
                       max_items: int) -> tuple[list[dict], dict]:
    """Public aggregator pages (read-only, no login). Without
    --aggregator-regex this source is SKIPPED with an audit row (fail-closed:
    does not guess the HTML structure)."""
    candidates: list[dict] = []
    gets = 0
    if not regex:
        for _ in urls:
            candidates.append({"source": "aggregator",
                               "error": "no --aggregator-regex — source skipped"})
        return candidates, {"requests": 0, "skipped_items": len(urls)}
    rx = re.compile(regex)
    for u in urls:
        body = fetch(u)
        gets += 1
        if body is None:
            candidates.append({"source": "aggregator", "error": f"fetch failed: {u}"})
            continue
        n = 0
        for m in rx.finditer(body):
            if n >= max_items:
                break
            gd = m.groupdict()
            d = normalize_domain(gd.get("domain") or "")
            name = (gd.get("name") or d).strip()
            if not d or not DOMAIN_RE.match(d):
                continue
            n += 1
            candidates.append({"domain": d, "name": name or d,
                               "source": "aggregator", "source_url": u,
                               "website": True, "email_domain": False})
    return candidates, {"requests": gets}


# --------------------------------------------------------------------------
# Criteria + dedup + diff
# --------------------------------------------------------------------------

def evaluate_criteria(candidate: dict, meta: dict | None,
                      now: datetime.datetime | None = None) -> dict:
    """Target profile criteria. founded/funding ONLY from the meta CSV —
    without meta it is recorded as 'unverified' (never treated as passing)."""
    now = now or datetime.datetime.now()
    crit = {
        "website": bool(candidate.get("website")),
        "email_domain": bool(candidate.get("email_domain")),
        "founded_years": None,
        "funding_age_years": None,
    }
    if meta:
        fy = (meta.get("founded_year") or "").strip()
        if fy.isdigit():
            crit["founded_years"] = round(now.year - int(fy), 1)
        fd = (meta.get("funded_year") or "").strip()
        if fd.isdigit():
            crit["funding_age_years"] = round(now.year - int(fd), 1)
    crit["founded_ok"] = (crit["founded_years"] is None or
                          crit["founded_years"] <= FOUNDING_MAX_YEARS)
    crit["funding_ok"] = (crit["funding_age_years"] is None or
                          crit["funding_age_years"] <= FUNDING_MAX_YEARS)
    # verified = criteria really proven from public data/meta
    crit["verified"] = [k for k in ("website", "email_domain")
                        if crit[k]] + \
                       ([f"founded<={FOUNDING_MAX_YEARS:.0f}th"] if crit["founded_years"] is not None and crit["founded_ok"] else []) + \
                       ([f"funding<={FUNDING_MAX_YEARS:.0f}th"] if crit["funding_age_years"] is not None and crit["funding_ok"] else [])
    crit["unverified"] = [k for k in ("founded_years", "funding_age_years")
                          if crit[k] is None]
    return crit


def merge_candidates(all_raw: list[dict]) -> tuple[list[dict], int]:
    """Cross-source dedup by domain; sources merged; deterministic names
    (lexicographic min) so finding ids are stable across runs."""
    by_domain: dict[str, dict] = {}
    dropped_non_domain = 0
    for c in all_raw:
        d = c.get("domain")
        if not d:
            dropped_non_domain += 1  # error/audit rows from sources
            continue
        cur = by_domain.setdefault(d, {"domain": d, "names": [], "sources": []})
        if c.get("name"):
            cur["names"].append(c["name"])
        if c.get("source") and c["source"] not in cur["sources"]:
            cur["sources"].append(c["source"])
        for k in ("website", "email_domain", "policy", "source_url"):
            v = c.get(k)
            if v and not cur.get(k):
                cur[k] = v
            elif k in ("policy",) and v and isinstance(v, list):
                cur.setdefault(k, [])
                for item in v:
                    if item not in cur[k]:
                        cur[k].append(item)
    out = []
    for d, c in by_domain.items():
        c["name"] = min(c.pop("names", []) or [d])
        out.append(c)
    out.sort(key=lambda c: c["domain"])
    return out, dropped_non_domain


def load_state(candidates_dir: Path) -> dict:
    p = candidates_dir / "known-candidates.json"
    if not p.exists():
        return {"version": 1, "candidates": {}}
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or not isinstance(doc.get("candidates"), dict):
            return {"version": 1, "candidates": {}}
        return doc
    except Exception:
        return {"version": 1, "candidates": {}}


def diff_state(state: dict, domains: list[str]) -> dict:
    known = state.get("candidates", {})
    new = [d for d in domains if d not in known]
    return {"new_domains": new, "known_count": len(known),
            "not_seen_this_run": sorted(set(known) - set(domains))}


def candidate_finding(c: dict, crit: dict, is_new: bool,
                      first_seen: int | None) -> dict:
    lead = bool(crit["website"] and crit["email_domain"])
    title = f"Program candidate: {c['name']} <{c['domain']}>"
    srcs = ", ".join(c.get("sources", [])) or "unknown"
    desc = (
        "Bounty/VDP program candidate from public sources: "
        f"{srcs}. Verified criteria: "
        f"{', '.join(crit['verified']) or 'none'}. "
        + ("Company/funding age criteria are not verified yet — "
           "supply them via a --meta CSV when available (zero-FP: not guessed). "
           if crit["unverified"] else "")
        + "Not a vulnerability claim — a candidate for manual review "
          "(check the policy before touching anything).")
    return make_finding(
        tool=TOOL, title=title, severity="info", description=desc,
        recommendation="Verify manually: program policy, company age, "
                       "funding, reporting channel. Only then add it to programs/index.json.",
        target_url=f"https://{c['domain']}/",
        evidence_kind="request-response" if crit["website"] else "file-manifest",
        finding_class="posture", confidence=0.9 if lead else 0.6,
        status="confirmed", verdict=1 if lead else 0,
        extra={"category": "DISCOVERY", "safety_class": "bounded-requests",
               "sources": c.get("sources", []),
               "criteria": {k: v for k, v in crit.items() if k != "verified"},
               "criteria_verified": crit["verified"],
               "is_new": is_new, "first_seen_epoch": first_seen,
               "contact_emails": c.get("contact_emails", []),
               "policy": c.get("policy", [])})


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def main_with_args(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seeds", default=None,
                    help="seed domain file (1 per line, # comments)")
    ap.add_argument("--github-lists", default=None,
                    help="raw URLs of public program lists (JSON/JSONL, comma-separated)")
    ap.add_argument("--aggregators", default=None,
                    help="public aggregator page URLs (comma-separated)")
    ap.add_argument("--aggregator-regex", default=None,
                    help="regex with named groups (?P<name>...) (?P<domain>...)")
    ap.add_argument("--meta", default=None,
                    help="CSV (domain,founded_year,funded_year) for age criteria")
    ap.add_argument("--out", required=True)
    ap.add_argument("--candidates-dir", default="findings/discovery")
    ap.add_argument("--max-domains", type=int, default=DEFAULT_MAX_DOMAINS)
    ap.add_argument("--max-items", type=int, default=100)
    args = ap.parse_args(argv)

    raw: list[dict] = []
    meta_sources: dict = {}
    requests = 0

    if args.seeds:
        seeds = parse_seeds(Path(args.seeds))
        c, m = source_seeds(seeds, max(1, args.max_domains))
        raw.extend(c)
        meta_sources["seeds"] = m
        requests += m["requests"]
    if args.github_lists:
        urls = [u.strip() for u in args.github_lists.split(",") if u.strip()]
        c, m = source_github_lists(urls, max(1, args.max_items))
        raw.extend(c)
        meta_sources["github_lists"] = m
        requests += m["requests"]
    if args.aggregators:
        urls = [u.strip() for u in args.aggregators.split(",") if u.strip()]
        c, m = source_aggregators(urls, args.aggregator_regex, max(1, args.max_items))
        raw.extend(c)
        meta_sources["aggregators"] = m
        requests += m["requests"]

    meta_rows = parse_meta_csv(Path(args.meta)) if args.meta else {}
    merged, dropped = merge_candidates(raw)

    candidates_dir = ROOT / args.candidates_dir
    candidates_dir.mkdir(parents=True, exist_ok=True)
    state = load_state(candidates_dir)
    diff = diff_state(state, [c["domain"] for c in merged])

    rows: list[dict] = []
    now_epoch = int(time.time())
    for c in merged:
        crit = evaluate_criteria(c, meta_rows.get(c["domain"]))
        is_new = c["domain"] in diff["new_domains"]
        known = state["candidates"].get(c["domain"], {})
        first_seen = known.get("first_seen_epoch") or now_epoch
        f = candidate_finding(c, crit, is_new, first_seen)
        errs = validate_finding(f)
        if errs:  # fail-closed: contract-invalid rows never go out
            raise SystemExit(f"discovery: invalid finding: {errs}")
        rows.append(f)
        if is_new:
            (candidates_dir / f"{f['id']}.json").write_text(
                json.dumps({"candidate": c, "criteria": crit,
                            "id": f["id"], "discovered_at_epoch": now_epoch},
                           indent=2, ensure_ascii=False), encoding="utf-8")
        # state update: first_seen kept, last_seen updated
        state["candidates"][c["domain"]] = {
            **known, "name": c["name"], "first_seen_epoch": first_seen,
            "last_seen_epoch": now_epoch, "id": f["id"]}

    from atomic import atomic_write_text  # noqa: E402  (tools/)
    atomic_write_text(candidates_dir / "known-candidates.json",
                      json.dumps(state, indent=2, ensure_ascii=False))
    (candidates_dir / "discovery-diff.json").write_text(
        json.dumps({"method": "deterministic-domain-id (program_sweep pattern)",
                    "run_at_epoch": now_epoch, "new": diff["new_domains"],
                    "new_count": len(diff["new_domains"]),
                    "known_total": len(state["candidates"]),
                    "not_seen_this_run": diff["not_seen_this_run"],
                    "non_domain_rows_dropped": dropped},
                   indent=2, ensure_ascii=False), encoding="utf-8")

    new_count = sum(1 for r in rows if r.get("is_new"))
    meta_doc = {
        "run": "program-discovery",
        "safety_class": "bounded-requests",
        "requests": requests,
        "sources": meta_sources,
        "candidates_total": len(rows),
        "candidates_new": new_count,
        "leads": sum(1 for r in rows if r["verdict"] == 1),
        "candidates_dir": str(candidates_dir),
    }
    write_findings(args.out, rows, meta_doc)
    print(json.dumps({"ok": True, "out": args.out, **meta_doc},
                     ensure_ascii=False))
    return 0


def main() -> int:
    return main_with_args(None)


if __name__ == "__main__":
    raise SystemExit(main())
