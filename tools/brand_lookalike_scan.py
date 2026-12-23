r"""[AUDIT: read-only] brand_lookalike_scan — OFFLINE classification of brand
lookalike/impersonation domains from a list of OBSERVED domains vs a brand
watchlist (T1583.001 / T1593 — the name classification side, not a phishing claim).

Explicit domain (contrast with other tools):
  - skills/typosquat_watch : 1-seed CT monitoring + candidate GENERATOR
    (permutations for one domain) — its output makes good input for this tool.
  - tools/eml_phish_triage : lookalikes ONLY on the email From domain.
  - tools/pkg_typosquat_check : npm/PyPI PACKAGE names, not domains.
  - skills/rdap_enrichment + rdap-whois : live REGISTRATION ownership/age
    verification — the next step after this tool classifies.
Gap filled: classify ANY list of observed domains (CT log exports,
registrar feeds, dnstwist output, scan results) against a LIST of brands.

Input -> mechanism -> output:
  - Input : --observed FILE (observed domains: text, 1 domain/line OR
            a JSON string array OR an array of objects with a "domain" key +
            optional metadata "created" (ISO date) and "mx" (bool)
            — metadata is only used when PRESENT, never assumed),
            --brands FILE (JSON {"brands":[{name, domains, keywords}]})
            OR --brand domain (repeatable, quick path).
  - Mechanism: normalisation (lowercase, NFKC, drop trailing dot/wildcard,
            decode xn-- punycode labels, confusable skeleton) -> classification
            per candidate vs each brand, most specific wins:
            subdomain-embed (brand.com.evil.io), homoglyph/punycode
            (same skeleton, different raw), typo-distance-1 with an operation class
            (omission/insertion/transposition/substitution/repetition),
            exact-other-tld (same core, different TLD), brand-plus-token
            (brand core + suspicious token: login/secure/verify/pay/...),
            typo-distance-2. Risk factors from input metadata: a new
            registration (created <= 90 days) and mx=true raise severity one
            level (cap high) — WITHOUT metadata there is no uplift and
            that is recorded (fail-closed, not treated as safe).
  - Output: secai findings.json contract (status confirmed, verdict L2
            REPRODUCED — arithmetic classification fact; an
            "impersonation/phishing" claim is NOT made here) + meta
            (counts per technique, excluded legit, idn-unparseable,
            dedup, limitations).

Limitations (honest, written in meta):
  - The Public Suffix List is NOT bundled: only common multi-label suffixes
    (co.uk/com.au/co.id/...) — odd TLDs outside the list may be cut wrongly.
  - No network: domain ownership is NOT checked (brand defensive
    registrations such as a legitimate acme.net still become candidates — verify
    via rdap-whois/rdap_enrichment before any takedown action).
  - Classification is not intent: a finding = a lookalike candidate, not proof
    of phishing (same class as pkg_typosquat_check: limited corpus).

Fail-closed: --observed missing / zero domains parsed -> exit 2;
no brand watchlist (--brands and --brand empty) -> exit 2; IDN
labels that fail to decode are recorded in meta (idn-unparseable) and the candidate
is still reported as punycode-unparsed (not silently dropped);
duplicates are dedup'd and counted; junk lines are printed in meta (max 20).

Usage:
  python tools/brand_lookalike_scan.py --observed ct_names.txt \
      --brands watchlist.json --out f.json
  python tools/brand_lookalike_scan.py --observed d.json \
      --brand acme.com --brand acme.co.id --fail-on medium
Exit: 0 clean; 1 findings >= --fail-on; 2 input error.
"""
from __future__ import annotations

import argparse
import codecs
import json
import re
import sys
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from findings import make_finding, write_findings  # noqa: E402

SCHEMA = "secai.brand-lookalike-scan/1"
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_OBSERVED = 5000
MAX_BRANDS = 50
MAX_JUNK_SAMPLES = 20
RECENT_REGISTRATION_DAYS = 90

# Common multi-label suffixes (PSL subset that often shows up in corporate/
# Indonesian contexts) — used to cut the registrable domain. NOT the full
# PSL (limitation written in meta).
MULTI_PART_SUFFIX = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "co.id", "or.id", "web.id", "ac.id", "go.id", "sch.id", "my.id",
    "co.jp", "or.jp", "ne.jp", "ac.jp",
    "com.br", "net.br", "org.br",
    "co.nz", "net.nz", "org.nz",
    "co.in", "net.in", "org.in",
    "com.tr", "com.mx", "com.sg", "com.my", "com.ph", "com.vn",
    "co.za", "com.ar", "com.hk", "co.kr",
})

# Confusable dictionary -> canonical ASCII letter (written in-house; the same
# class is used by typosquat/eml triage: Latin-Greek-Cyrillic + digits +
# fullwidth via NFKC). Skeleton = the form after this normalisation.
_CONFUSABLE = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "і": "i", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h",
    "ј": "j", "қ": "k", "ӏ": "l", "м": "m", "но": "no",
    "α": "a", "ε": "e", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x", "κ": "k", "ν": "v", "ι": "i", "ѕ": "s",
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "6": "b",
    "8": "b", "9": "g", "|": "l", "!": "i", "$": "s",
}

SUSPICIOUS_TOKENS = (
    "login", "secure", "security", "account", "accounts", "verify",
    "verification", "support", "help", "service", "auth", "sso",
    "portal", "signin", "sign-in", "password", "reset", "update",
    "billing", "payment", "payments", "pay", "invoice", "wallet",
    "confirm", "alert", "notice", "warning", "recover", "unlock",
    "id", "my", "mail", "email", "webmail", "docs", "app", "online",
    "site", "team", "official", "customer", "client", "user",
)

RE_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _uplift(severity: str, steps: int) -> str:
    """Raise severity by `steps` levels towards critical, cap high."""
    order = ["low", "medium", "high"]
    if severity not in order:
        return severity
    idx = min(len(order) - 1, order.index(severity) + max(0, steps))
    return order[idx]


def skeleton(text: str) -> str:
    """Confusable skeleton: NFKC + confusable map + rn->m bigram."""
    out = unicodedata.normalize("NFKC", text.lower())
    # bigrams first: "rn" and "vv" are often used to imitate "m"/"w"
    out = out.replace("rn", "m").replace("vv", "w")
    return "".join(_CONFUSABLE.get(ch, ch) for ch in out)


def damerau_osa(a: str, b: str) -> int:
    """Damerau-Levenshtein distance (OSA — adjacent transposition, no
    forbidden loop). In-house implementation, pure stdlib."""
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    prev2: list[int] | None = None
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if (i > 1 and j > 1 and a[i - 1] == b[j - 2]
                    and a[i - 2] == b[j - 1]):
                best = min(best, prev2[j - 2] + 1)  # type: ignore[index]
            cur[j] = best
        prev2, prev = prev, cur
    return prev[lb]


def distance_ops(a: str, b: str) -> str | None:
    """Operation class for distance 1 (omission/insertion/transposition/
    substitution/repetition); None when the distance != 1."""
    if damerau_osa(a, b) != 1:
        return None
    if len(a) == len(b):
        diffs = [(x, y) for x, y in zip(a, b) if x != y]
        if len(diffs) == 1:
            return "substitution"
        return "transposition"  # swapped pair = 2 differing positions
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    # insertion into short / omission from long_; doubled letters (repetition)
    # are detected at ALL positions before the fallback (position order must not
    # mask the 'repetition' class — "acmee" vs "acme" = repetition).
    for i in range(len(long_)):
        if (i > 0 and long_[i] == long_[i - 1]
                and long_[:i] + long_[i + 1:] == short):
            return "repetition"
    for i in range(len(long_)):
        if long_[:i] + long_[i + 1:] == short:
            if len(a) > len(b):
                return "omission"  # a is longer: a letter is missing in a
            return "insertion"
    return "omission"


def decode_domain(raw: str) -> tuple[str, bool, bool]:
    """Lowercase + NFKC + drop trailing dot/wildcard/scheme; decode
    label punycode. Return (domain, idn_ok, had_punycode)."""
    dom = unicodedata.normalize("NFKC", raw.strip().lower())
    dom = dom.split("//")[-1]  # drop the scheme when present
    dom = dom.split("/")[0].split("@")[-1]
    dom = dom.split(":")[0]  # port
    dom = dom.strip(".")
    if dom.startswith("*."):
        dom = dom[2:]
    labels: list[str] = []
    ok = True
    had_puny = False
    for lab in dom.split("."):
        if not lab:
            ok = False
            continue
        if lab.startswith("xn--"):
            had_puny = True
            try:
                labels.append(codecs.decode(lab[4:], "punycode"))
            except (UnicodeDecodeError, ValueError):
                ok = False
                labels.append(lab)
        else:
            labels.append(lab)
    return ".".join(labels), ok, had_puny


def registrable(domain: str) -> str:
    """Heuristic registrable domain: last 2 labels, 3 when a known
    multi-label suffix applies. No full PSL (see limitations)."""
    parts = domain.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_SUFFIX:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def label_core(domain: str) -> str:
    """Left label of the registrable domain (brand 'core')."""
    reg = registrable(domain)
    return reg.rsplit(".", 2)[0] if reg.count(".") >= 2 else reg.split(".")[0]


def classify(candidate: str, brand: dict, had_puny: bool = False) -> \
        dict | None:
    """Classify one candidate vs one brand. Returns a technique dict or
    None (not a candidate / legitimate). The candidate is already decoded."""
    c_core = label_core(candidate)
    c_reg = registrable(candidate)
    b_core = brand["core"]
    b_regs = set(brand["registrables"])
    if candidate in b_regs or c_reg in b_regs:
        return None  # the brand's own domain / its subdomain — legitimate
    # homoglyph: candidate skeleton == brand core skeleton, raw differs
    sk_c, sk_b = skeleton(c_core), skeleton(b_core)
    raw_nonascii = any(ord(ch) > 127 for ch in c_core) or had_puny
    if sk_c == sk_b and c_core != b_core:
        tech = "homoglyph" if raw_nonascii else "homoglyph-ascii"
        return {"technique": tech, "severity": "high",
                "detail": f"skeleton '{sk_c}' identical to brand core "
                          f"'{b_core}' after confusable "
                          f"normalisation (raw '{c_core}')"}
    if c_core == b_core:
        return {"technique": "exact-other-tld", "severity": "medium",
                "detail": f"core '{b_core}' exactly equal on another TLD "
                          f"({c_reg}) — may be a brand defensive "
                          f"registration; verify ownership"}
    # subdomain-embed: the whole brand domain becomes a PREFIX of another host
    # (acme.com.evil.io) — a multi-label remainder, NOT a single TLD
    # (acme.com.br = exact-other-tld, already handled above)
    for r in sorted(b_regs):
        if candidate.startswith(r + ".") and "." in \
                candidate[len(r) + 1:]:
            return {"technique": "subdomain-embed", "severity": "medium",
                    "detail": f"brand domain {r} hosted under "
                              f"another suffix ({candidate})"}
    # brand-plus-token: core/keyword embedded in a label with a suspicious token;
    # remainder >= 3 chars (a short remainder = distance typo class, not a combo)
    for kw in {b_core, *brand["keywords"]}:
        if kw and kw in c_core and c_core != kw:
            remainder = c_core.replace(kw, "", 1)
            if len(remainder) < 3:
                continue  # "acmee"/"acmes" = typo class, check distance
            hit = [t for t in SUSPICIOUS_TOKENS
                   if t in remainder.replace("-", "") and t not in kw]
            if hit:
                return {"technique": "brand-plus-token", "severity": "high",
                        "detail": f"'{kw}' + suspicious tokens {hit[:3]} "
                                  f"in '{c_core}'"}
            return {"technique": "brand-plus-token", "severity": "medium",
                    "detail": f"'{kw}' embedded in '{c_core}' without a "
                              f"clear suspicious token"}
    dist = damerau_osa(sk_c, sk_b)
    if dist == 1:
        return {"technique": "typo-distance-1", "severity": "high",
                "op": distance_ops(sk_c, sk_b),
                "detail": f"skeleton '{sk_c}' distance-1 from '{sk_b}' "
                          f"({distance_ops(sk_c, sk_b)})"}
    if dist == 2:
        return {"technique": "typo-distance-2", "severity": "low",
                "detail": f"skeleton '{sk_c}' distance-2 from '{sk_b}'"}
    return None


def parse_observed(path: Path) -> tuple[list[dict], dict, list[str]]:
    """Parse the observed domain file: text per line / JSON string array /
    JSON object array with a 'domain' key. Metadata (created/mx) only
    used when present. Returns (entries, meta, junk_samples)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    entries: list[dict] = []
    junk: list[str] = []
    src = "text"
    stripped = text.strip()
    if stripped.startswith("[") or stripped.startswith("{"):
        src = "json"
        data = json.loads(stripped)
        items = data if isinstance(data, list) else [data]
        for it in items:
            if isinstance(it, str):
                entries.append({"raw": it})
            elif isinstance(it, dict) and it.get("domain"):
                entries.append({
                    "raw": str(it["domain"]),
                    "created": it.get("created") or it.get("creation_date"),
                    "mx": it.get("mx"),
                })
            elif len(junk) < MAX_JUNK_SAMPLES:
                junk.append(json.dumps(it)[:100])
    else:
        for idx, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if _looks_like_domain_line(s):
                entries.append({"raw": s})
            elif len(junk) < MAX_JUNK_SAMPLES:
                junk.append(f"L{idx}:{s[:100]}")
    meta = {"observed_source": src, "observed_lines": len(entries),
            "junk": junk}
    return entries, meta, junk


def _looks_like_domain_line(s: str) -> bool:
    dom, _, _ = decode_domain(s)
    if not dom or "." not in dom or " " in dom:
        return False
    return all(
        RE_LABEL.match(lab)
        or lab.startswith("xn--")
        or any(ord(ch) > 127 for ch in lab)  # label homoglyph Unicode
        for lab in dom.split(".")
    )


def load_brands(brands_path: Path | None,
                brand_args: list[str]) -> tuple[list[dict], dict]:
    """Load the brand watchlist: JSON file OR --brand (repeatable).
    Returns (brands, meta). Each brand: core (left label of the first
    registrable), registrables (set), keywords (list)."""
    brands: list[dict] = []
    if brands_path:
        data = json.loads(brands_path.read_text(encoding="utf-8",
                                                errors="replace"))
        for b in data.get("brands", []):
            doms = [d.lower().strip(".") for d in b.get("domains", []) if d]
            if not doms:
                continue
            brands.append({
                "name": str(b.get("name") or doms[0]),
                "registrables": {registrable(d) for d in doms},
                "core": label_core(doms[0]),
                "keywords": [k.lower() for k in b.get("keywords", [])],
            })
    for d in brand_args:
        dom = d.lower().strip(".")
        brands.append({
            "name": dom,
            "registrables": {registrable(dom)},
            "core": label_core(dom),
            "keywords": [],
        })
    # dedup by registrables union
    uniq: list[dict] = []
    seen: set[frozenset] = set()
    for b in brands:
        key = frozenset(b["registrables"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(b)
    meta = {"brands_loaded": len(brands), "brands_unique": len(uniq)}
    return uniq, meta


def days_since(date_str: str) -> float | None:
    """Registration age (days) from an ISO date string; None when
    unparsable — NEVER assumed."""
    s = str(date_str).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="OFFLINE classification of brand lookalike domains from "
                    "a list of observed domains — zero network (#0783)")
    ap.add_argument("--observed", required=True,
                    help="observed domain file (text/JSON/dnstwist-ish)")
    ap.add_argument("--brands", help="JSON brand watchlist "
                                     "{'brands':[{name,domains,keywords}]}")
    ap.add_argument("--brand", action="append", default=[],
                    help="single brand domain (repeatable, quick path)")
    ap.add_argument("--legit", action="append", default=[],
                    help="additional legitimate domains (repeatable) — excluded")
    ap.add_argument("--fail-on", choices=["high", "medium", "low"],
                    default="medium",
                    help="exit-1 threshold: findings >= this severity "
                         "(same semantics as pkg_typosquat_check)")
    ap.add_argument("--out", default="findings.json")
    args = ap.parse_args(argv)

    obs_path = Path(args.observed)
    if not obs_path.exists():
        print(f"ERROR: {args.observed}: file does not exist", file=sys.stderr)
        return 2
    if obs_path.stat().st_size > MAX_FILE_BYTES:
        print(f"ERROR: {args.observed} > {MAX_FILE_BYTES} byte",
              file=sys.stderr)
        return 2
    brands_path: Path | None = None
    if args.brands:
        brands_path = Path(args.brands)
        if not brands_path.exists():
            print(f"ERROR: {args.brands}: file does not exist", file=sys.stderr)
            return 2
        if brands_path.stat().st_size > MAX_FILE_BYTES:
            print(f"ERROR: {args.brands} > {MAX_FILE_BYTES} byte",
                  file=sys.stderr)
            return 2
    if not brands_path and not args.brand:
        print("[brand_lookalike_scan] without a brand watchlist (--brands/"
              "--brand) there is nothing to compare against -> no conclusion "
              "(fail-closed)", file=sys.stderr)
        return 2

    try:
        entries, obs_meta, junk = parse_observed(obs_path)
    except (json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {args.observed}: {exc}", file=sys.stderr)
        return 2
    if not entries:
        print("[brand_lookalike_scan] zero domains parsed from "
              "--observed (fail-closed)", file=sys.stderr)
        return 2

    try:
        brands, brand_meta = load_brands(brands_path, args.brand)
    except (json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: --brands: {exc}", file=sys.stderr)
        return 2
    if not brands:
        print("[brand_lookalike_scan] brand watchlist empty "
              "(fail-closed)", file=sys.stderr)
        return 2
    if len(brands) > MAX_BRANDS:
        print(f"ERROR: watchlist > {MAX_BRANDS} brands (trim at the source)",
              file=sys.stderr)
        return 2

    legit: set[str] = set()
    for b in brands:
        legit |= b["registrables"]
    for d in args.legit:
        legit.add(registrable(d.lower().strip(".")))

    seen: set[str] = set()
    dup = 0
    idn_fail = 0
    truncated = max(0, len(entries) - MAX_OBSERVED)
    tech_counts: dict[str, int] = {}
    findings: list[dict] = []
    for ent in entries[:MAX_OBSERVED]:
        raw = ent["raw"]
        dom, idn_ok, had_puny = decode_domain(raw)
        if not idn_ok:
            idn_fail += 1
        if not dom or "." not in dom:
            if len(junk) < MAX_JUNK_SAMPLES:
                junk.append(f"bad:{raw[:80]}")
            continue
        if dom in seen:
            dup += 1
            continue
        seen.add(dom)
        if registrable(dom) in legit:
            continue  # suffix belongs to a known legitimate domain (anti-FP)
        for brand in brands:
            res = classify(dom, brand, had_puny=had_puny)
            if res is None:
                continue
            sev = res["severity"]
            uplift_note = ""
            created = ent.get("created")
            age = days_since(created) if created else None
            steps = 0
            if age is not None and age <= RECENT_REGISTRATION_DAYS:
                steps += 1
                uplift_note += " new-registration"
            if ent.get("mx") is True:
                steps += 1
                uplift_note += " mx-active"
            if steps and sev != "high":
                sev = _uplift(sev, steps)
                uplift_note = f"(uplift:{uplift_note.strip()} -> {sev})"
            elif steps:
                uplift_note = f"(risk factors:{uplift_note.strip()})"
            tech_counts[res["technique"]] = \
                tech_counts.get(res["technique"], 0) + 1
            findings.append(make_finding(
                tool="brand_lookalike_scan",
                title=f"Lookalike {res['technique']}: {dom} ~ {brand['name']}",
                severity=sev,
                description=f"{dom} classified as '{res['technique']}' "
                            f"against brand {brand['name']} — "
                            f"{res['detail']}{uplift_note}",
                recommendation="Verify ownership via rdap-whois/"
                               "rdap_enrichment before acting; "
                               "name classification is NOT a phishing claim.",
                cwe="CWE-290",
                target_url=dom,
                param=res["technique"],
                poc=f"skeleton('{label_core(dom)}') vs "
                    f"skeleton('{brand['core']}') = "
                    f"{skeleton(label_core(dom))} vs "
                    f"{skeleton(brand['core'])}",
                evidence_kind="arithmetic",
                status="confirmed",
                verdict=2,
                extra={"technique": res["technique"],
                       "brand": brand["name"],
                       "registrable": registrable(dom),
                       "age_days": round(age, 1) if age is not None else None,
                       "mx": ent.get("mx")},
            ))
            break  # the first most specific technique wins

    meta = {
        "schema": SCHEMA,
        "observed_total": len(entries),
        "observed_unique": len(seen),
        "duplicates": dup,
        "truncated": truncated,
        "idn_unparseable": idn_fail,
        "brands": brand_meta,
        "legit_suffixes": sorted(legit),
        "technique_counts": tech_counts,
        "junk_samples": junk[:MAX_JUNK_SAMPLES],
        "recent_registration_days": RECENT_REGISTRATION_DAYS,
        "limitations": [
            "PSL subset (MULTI_PART_SUFFIX) — odd TLDs may be cut wrongly",
            "no network: real ownership/registration dates are not "
            "checked (verify via rdap; metadata only when present in the input)",
            "name classification = candidate, not a phishing claim",
        ],
    }
    write_findings(args.out, findings, meta)

    threshold = SEV_RANK[args.fail_on]
    hits = [f for f in findings if SEV_RANK[f["severity"]] <= threshold]
    print(f"[brand_lookalike_scan] observed={len(entries)} "
          f"unique={len(seen)} brands={len(brands)} "
          f"findings={len(findings)} (>= {args.fail_on}: {len(hits)})")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
