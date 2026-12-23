"""[SAFETY: read-only] verdict-audit — audit of the product's verdict distribution.

ZERO requests, ZERO execution of target code. Three local data sources:
  1. STATIC: skills/*.py — verdict=<int> literals per file (the maximum level
     any path inside that skill ever reaches).
  2. REGISTRY: skills/registry.json — safety_class + requires_evidence.
  3. OBSERVATION: every run-result JSON in findings/ (reports/scan, night-run
     state, per-asset scans) shaped like skill output
     ({tool, verdict, status} rows) — including real target scans.

Output: a ranking table "skills with the most L1 leads that could
be upgraded", each skill tagged with ONE evidence strategy category (operator menu)
or "-" (cannot be upgraded — pure posture/inventory). The global
proven/lead/inventory ratio is printed too (compact wording for reports).

DISCIPLINE: this tool does NOT raise any verdict — it only measures and
shows where a deterministic evidence upgrade is worth the work.
Strategy classification = explicit curation; skills outside the curation are tagged
"-" with the reason "not curated yet" (not guessed).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILLS_DIR = ROOT / "skills"
REGISTRY = SKILLS_DIR / "registry.json"

# findings folders that are NOT finding observation data (intel cache, scheduler
# state, etc). Skipped so counts come only from real skill output.
SKIP_DIRS = {"intel", "learning", "programs", "benchmark",
             "manual-verification", "mcp", "discovery", "vdp"}
SKIP_FILES = {"freshness.json", "cwe-check.json", "kev-gap.json",
              "dependency-cve.json", "verdict-audit.json"}
MAX_FILES = 4000
MAX_ROWS = 200_000

# ---------------------------------------------------------------------------
# Evidence strategy curation (operator menu — ONE category per skill):
#   A = safe-control differential (raw vs safe endpoint)
#   B = deterministic N-trial (measured threshold)
#   C = OOB interactsh (external callback)
#   D = strict response signature + reproducible repeat GET
#   E = version fact chain -> KB/KEV/NVD -> verification probe
#   F = lab proof playbook (mutation class — stays tier-2 lab)
#   "-" = cannot be upgraded (pure posture/inventory — a fact, not a vulnerability)
# Format: skill-name -> (strategy, short reason)
# ---------------------------------------------------------------------------
STRATEGY = {
    # --- A: differential -----------------------------------------------
    "rate-limit-matrix": ("A", "already differential: variant accepted twice while the unchanged request stays refused"),
    "cors-origin-matrix": ("A", "already compared origin by origin and repeated; proof of impact needs an own account and a browser"),
    "check-engine": ("D", "strict signature, repeated GET and random-path control: already L3"),
    "graphql-active-check": ("A", "already compared with a plain query; a cost limit needs an authorised load test to go higher"),
    "upload-validation-matrix": ("A", "already differential: baseline upload, computed canary result proves execution"),
    "cache-key-prober": ("A", "already differential: changed answer returned to a clean request on two separate keys"),
    "mfa-step-prover": ("A", "already differential: full, half and no session, half accepted twice"),
    "csrf-prover": ("A", "already differential: baseline, no-session control, variant accepted twice"),
    "ssrf-filter-matrix": ("A", "already differential: one-time token at the own listener, repeated; closed-port control"),
    "cors-checker": ("A", "Origin+credentials reflection is already differential; raw-vs-safe just needs widening"),
    "error-oracle": ("A", "already differential (canary vs signature); keep it, no change needed"),
    "param-probe-checker": ("A", "already differential (the control is tested too)"),
    "header-reflection-matrix": ("A", "header reflection can be verified differentially"),
    "form-csrf-checker": ("A", "token present/absent per form — can be confirmed with a canary vs control submit"),
    "http-method-allow-checker": ("A", "OPTIONS Allow can be compared across safe/risky methods"),
    "open-redirect-surface": ("A", "redirects can be confirmed differentially (benign vs arbitrary host, without visiting foreign hosts)"),
    "internal-info-leak-checker": ("A", "already anti-FP (RFC1918 IPs in non-HTML)"),
    "xss-reflect-check": ("A", "already differential (raw reflection marker) — lab_only"),
    "egress-fingerprint-check": ("A", "already differential echo (UA sent vs seen by the server)"),
    "graphql-surface-detector": ("A", "introspection on/off = query vs control differential"),
    "graphql-schema-map": ("A", "introspection on/off = query vs control differential"),
    "smuggling-clue-checker": ("A", "clue signals can be strengthened with a header differential"),
    # --- B: N-trial ------------------------------------------------------
    "antibot-posture": ("B", "N-trial: no-throttling can be proven with N requests + measured response codes (F59 pattern)"),
    # --- C: OOB ----------------------------------------------------------
    # (no registry skill currently needs external OOB to be upgraded;
    #  the SSRF/OOB family is already covered by lab playbooks — see F)
    # --- D: strict signature + reproducible -------------------------------
    "directory-listing-detector": ("D", "listing = strict signature (Index of + parent link); identical repeat GET -> L3"),
    "api-docs-surface": ("D", "openapi/swagger = strict signature (openapi:/swagger: JSON); identical repeat GET -> L3"),
    "swagger-ui-surface": ("D", "swagger UI = strict signature; identical repeat GET -> L3"),
    "console-exposure-checker": ("D", "already L2 with the console path; identical repeat GET -> L3"),
    "file-exposure-checker": ("D", "exposed file = strict content signature; identical repeat GET -> L3"),
    "cached-sensitive-files": ("D", "signup-welcome marker = strict signature of the activation success page; identical repeat GET -> L3 (CVE-2026-111464 pattern)"),
    "debug-page-detector": ("D", "already L3 (strict marker from evidence)"),
    "cloud-bucket-exposure": ("D", "ListBucketResult = unique XML signature; identical repeat GET -> L2/L3 (attribution stays a caveat)"),
    "github-leak-check": ("D", "opt-in: raw content can be confirmed (secret format signature) — stays L1/L2, no extraction"),
    "sourcemap-exposure-checker": ("D", ".map + sourcesContent = strict signature; identical repeat GET -> L2/L3"),
    "agent-instruction-exposure": ("D", "already L2 (anti-HTML-fallback); identical repeat GET -> L3"),
    "takeover-fingerprint-checker": ("D", "CNA fingerprint = strict signature; re-query -> confirmation"),
    "takeover-cname-hygiene": ("D", "a dangling CNAME can be confirmed by the NXDOMAIN/no-CNA signature + re-query"),
    "wordpress-rest-surface": ("D", "wp-json index = exclusive JSON signature; identical repeat GET -> L2/L3"),
    "js-secret-scanner-v2": ("D", "strong-format secrets in JS can be refetched for reproduction (still frugal: 1 refetch/candidate file)"),
    "dns-axfr-check": ("D", "full SOA..SOA = strict signature; TCP/53 re-query -> confirmation (already L2)"),
    "tls-heartbeat-overread": ("D", "byte-accurate measured overread (already L3-capable)"),
    # --- E: version fact chain --------------------------------------------
    "banner-posture": ("-", "missing headers = posture fact; the E version chain ALREADY runs via cve-matcher (F41/F58)"),
    "banner-oracle-ebs": ("E", "EBS version marker -> Oracle EBS KB/watchlist via cve-matcher (F66 seed); no version = posture '-'"),
    "banner-plex": ("E", "X-Plex-Version -> Plex2Shell KB/watchlist via cve-matcher (F66 seed); no version = posture '-'"),
    "server-version-disclosure": ("E", "version -> KB/KEV (already in cve-matcher); no extra probe without KB"),
    "js-library-version-checker": ("E", "lib version -> KB; upgraded only via the cve-matcher chain"),
    "api-version-surface": ("E", "API version inventory; upgraded via KB when a range matches"),
    "tech-fingerprint": ("E", "fingerprint -> KB; upgraded via the cve-matcher chain"),
    "wp-plugin-surface": ("E", "readme.txt plugin version -> KB/watchlist; per-CVE verification probe when a range matches"),
    "wp-posture": ("E", "WP version -> KB (user enumeration already L3; xmlrpc/login stay posture '-')"),
    "php-posture": ("E", "PHP version -> php2shell KB (already running); phpinfo easter egg = small D"),
    "magento-surface": ("E", "/magento_version -> KB (already running)"),
    "gitlab-posture": ("E", "version -> GitLab KB (already running)"),
    "beyondtrust-posture": ("E", "marker -> KEV alias + watchlist seed (already running)"),
    # --- wave-8 (form secai) ---
    "host-header-abuse-check": ("A", "canary reflection vs baseline = in-band differential; the reset flow is tested manually"),
    "cache-poison-clue-check": ("D", "cacheable+reflection+replay HIT = reproducible clue; verify with another client for L2"),
    "spring-actuator-surface": ("D", "strict _links/propertySources/octet-stream markers + reproducible; env with secrets = upgrade"),
    "laravel-surface": ("D", ".env = live file (APP_KEY); upgrade when credentials are verified manually"),
    "nextjs-surface": ("-", "framework inventory; dev-server = configuration lead without an evidence ladder"),
    "aspx-trace-surface": ("D", "strict trace/ELMAH signature; live session cookies in the log = manual upgrade"),
    "java-console-surface": ("D", "strict per-product signature + reproducible; default credentials only in the LAB (F)"),
    "saml-metadata-audit": ("D", "deterministic XML parse; unsigned assertion = reproducible configuration lead"),
    "vcenter-posture": ("E", "marker + version -> vCenter KB/KEV via cve-matcher when an entry exists; no version = posture '-'"),
    "okta-posture": ("-", "identity inventory; the /admin lead needs manual content verification"),
    "entra-posture": ("D", "issuer/tenant + strict ADFS marker, reproducible; legacy federation = configuration lead"),
    "ntlm-exposure-check": ("D", "WWW-Authenticate header = reproducible fact; NTLM over http = intercept lead"),
    "sharepoint-posture": ("E", "marker + build 15/16.0.x -> SharePoint KB/KEV via cve-matcher when an entry exists; no version = posture"),
    "xxe-probe-check": ("D", "reproducible benign-vs-entity differential; data extraction = exploit-tier path"),
    "ldap-probe-check": ("A", "already differential (benign vs wildcard); attribute extraction = staged authorised testing"),
    "upload-surface-check": ("-", "read-only inventory; upload verification = exploit-tier/lab path"),
    # --- wave-12 exploit-lab tier (env LAB=1 gate, L3 poc-exploit) -----
    "jwt-lab": ("F", "lab proof: forged token accepted 2x while no-token baseline + random-key control rejected; FP-control strict/public/any-token routes"),
    "ssrf-metadata-lab": ("F", "lab proof: IMDS listing 2x absent from closed-port control (honeypot guard); stops at role name, never fetches credentials"),
    "litellm-posture": ("E", "version -> KB/KEV (already running)"),
    "ollama-posture": ("E", "version -> Probllama KB (already running)"),
    "vllm-posture": ("E", "vllm:* metric marker = strong signature; version -> KB when an entry exists"),
    "openwebui-posture": ("E", "token marker; upgraded via KB when an entry exists"),
    "brotli-stack-surface": ("E", "Node stack marker -> watchlist (already running)"),
    "port-banner-consistency-checker": ("E", "banner inconsistency = fact; upgraded via KB when the product is recognised"),
    "mcp-exposure": ("D", "SSE/JSON-RPC transport shape = strict signature; identical repeat GET -> L2"),
    "cve-matcher": ("-", "the knowledge layer itself (ZERO-request post-processor)"),
    "crawler-attribution": ("-", "crawler attribution from your own logs = fact"),
    "manual-verification": ("-", "manual verification checklist, not a detector"),
    # --- F: playbook lab ---------------------------------------------------
    "exploit-engine": ("F", "lab-only tier-2/3 — mutation evidence from the lab as an example"),
    # --- "-" pure posture/inventory (a fact, not a vulnerability) ------------
    "http-security-headers": ("-", "missing headers = posture fact"),
    "csp-analyzer": ("-", "policy analysis = posture fact"),
    "hsts-preload-checker": ("-", "preload status = fact"),
    "cache-control-posture": ("-", "cache headers = posture fact"),
    "cookie-flags-aggregate": ("-", "missing flags = posture fact"),
    "cookie-scope": ("-", "cookie scope = posture fact"),
    "clickjacking-protection-checker": ("-", "missing XFO/frame-ancestors = posture fact"),
    "xss-protection-header-checker": ("-", "missing header = posture fact"),
    "password-autocomplete-checker": ("-", "autocomplete attribute = posture fact"),
    "sri-checker": ("-", "missing integrity = posture fact"),
    "mixed-content-detector": ("-", "mixed content = content fact"),
    "http2-support-checker": ("-", "protocol support = fact"),
    "ssl-tls-analyzer": ("-", "TLS posture = configuration fact"),
    "tls-cipher-suites-checker": ("-", "cipher list = configuration fact"),
    "email-sender-surface": ("-", "missing SPF/DMARC/MTA-STS/CAA = DNS posture fact"),
    "spf-dmarc-posture": ("-", "SPF/DMARC = DNS posture fact"),
    "security-txt": ("-", "missing security.txt = posture fact"),
    "xmlrpc-surface": ("-", "live endpoint = posture fact (differential does not apply)"),
    "robots-txt-surface": ("A", "F75 already installed: canary differential (wildcard-200 proven / FP-eliminated / specific)"),
    "sitemap-disclosure-checker": ("A", "F75 already installed: canary differential (wildcard-200 proven / FP-eliminated / specific)"),
    "well-known-exposure-checker": ("A", "F75 already installed: canary differential (wildcard-200 proven / FP-eliminated / specific)"),
    "subdomain-enum-surface": ("-", "subdomain inventory"),
    "ct-inventory": ("-", "certificate inventory"),
    "wayback-history": ("-", "archive inventory"),
    "archive-url-checker": ("-", "archive inventory"),
    "typosquat-watch": ("-", "CT drift = fact (the lead is already a valid L1)"),
    "rdap-whois": ("-", "registrar posture = fact (transfer-lock already L2)"),
    "rdap-enrichment": ("-", "registration drift = fact"),
    "redirect-chain": ("-", "redirect chain fact"),
    "cdn-detector": ("-", "CDN inventory"),
    "waf-fingerprint": ("-", "WAF inventory"),
    "analytics-tracker-surface": ("-", "tracker inventory"),
    "open-graph-leak-checker": ("-", "meta inventory"),
    "third-party-script-risk": ("-", "third-party script inventory"),
    "favicon-fingerprint": ("-", "favicon hash = inventory"),
    "llm-endpoint-surface": ("-", "inventory from evidence (read-only)"),
    "nuclei-templates-scan": ("-", "external nuclei wrapper"),
    "program-discovery": ("-", "program candidates = inventory"),
    "repo-secret-scan": ("D", "secret candidates in local sources: strong format + stable location = reproducible evidence (still a lead, verify manually)"),
    "infra-config-audit": ("-", "local configuration audit = fact"),
    "js-endpoints": ("-", "endpoint inventory"),
    "banner-posture-evidence": ("E", "evidence variant of banner-posture"),
    "rate-limit-validator": ("B", "already bounded N-trial — lab_only tier-2"),
}

BUCKETS = ("L-x", "L0", "L1", "L2", "L3+")


def bucket_of(verdict: int) -> str:
    if verdict == -1:
        return "L-x"
    if verdict == 0:
        return "L0"
    if verdict == 1:
        return "L1"
    if verdict == 2:
        return "L2"
    return "L3+"


def load_registry(root: Path | None = None) -> dict[str, dict]:
    base = root or ROOT
    reg = json.loads((base / "skills" / "registry.json")
                     .read_text(encoding="utf-8"))
    return {s["name"]: s for s in reg.get("skills", [])}


def static_max_verdicts(root: Path | None = None) -> dict[str, int]:
    """verdict=<int> literals per skill file (maximum level in the code)."""
    base = root or ROOT
    out: dict[str, int] = {}
    for f in sorted((base / "skills").glob("*.py")):
        try:
            text = f.read_text(encoding="utf-8")
        except OSError:
            continue
        vals = [int(m) for m in re.findall(r"verdict\s*=\s*(-?\d+)", text)]
        if vals:
            name = f.stem.replace("_", "-")
            out[name] = max(vals)
    return out


def iter_observed_rows(extra_globs: list[str],
                       root: Path | None = None):
    """Yield (source, row) from every JSON shaped like skill output."""
    base = root or ROOT
    findings_dir = base / "findings"
    seen = 0
    candidates: list[Path] = []
    if findings_dir.is_dir():
        for p in sorted(findings_dir.rglob("*.json")):
            if len(candidates) >= MAX_FILES:
                break
            rel = p.relative_to(findings_dir)
            if rel.parts and rel.parts[0] in SKIP_DIRS:
                continue
            if p.name in SKIP_FILES or p.name in ("drift.json",
                                                  "run-manifest.json",
                                                  "egress-state.json",
                                                  "nightrun-summary.json",
                                                  "prev-findings.json",
                                                  "weekly-summary.json",
                                                  "findings-knowledge.json",
                                                  "cve-kb.json"):
                continue
            candidates.append(p)
    for g in extra_globs:
        base = Path.cwd()
        for p in sorted(base.glob(g)):
            if p.is_file() and p not in candidates:
                candidates.append(p)
    for p in candidates:
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        rows = None
        if isinstance(doc, dict) and isinstance(doc.get("findings"), list):
            rows = doc["findings"]
        elif isinstance(doc, list):
            rows = doc
        if not rows:
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            if not isinstance(row.get("tool"), str) or \
                    "verdict" not in row:
                continue
            seen += 1
            if seen > MAX_ROWS:
                return
            src = (str(p.relative_to(base))
                   if p.is_relative_to(base) else str(p))
            yield src, row


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--extra", action="append", default=[],
                    help="additional JSON glob (relative to CWD); repeatable")
    ap.add_argument("--out", default="findings/verdict-audit.json",
                    help="JSON result output (LOCAL-ONLY)")
    ap.add_argument("--top", type=int, default=0,
                    help="limit the main table to the top N rows")
    args = ap.parse_args()

    registry = load_registry()
    static_max = static_max_verdicts()

    # --- per-tool observations -------------------------------------------
    per_tool: dict[str, Counter] = {}
    per_tool_unconf: dict[str, Counter] = {}
    n_rows = 0
    for _src, row in iter_observed_rows(args.extra):
        n_rows += 1
        tool = row["tool"]
        v = row["verdict"]
        if not isinstance(v, int):
            continue
        b = bucket_of(v)
        if row.get("status") == "confirmed":
            per_tool.setdefault(tool, Counter())[b] += 1
        else:
            per_tool_unconf.setdefault(tool, Counter())[b] += 1

    # --- build the table ----------------------------------------------------
    names = sorted(set(static_max) | set(per_tool) | set(per_tool_unconf))
    entries = []
    for name in names:
        conf = per_tool.get(name, Counter())
        unconf = per_tool_unconf.get(name, Counter())
        strat, reason = STRATEGY.get(name, ("-", "not curated yet"))
        reg = registry.get(name, {})
        entries.append({
            "skill": name,
            "obs_l1_confirmed": conf.get("L1", 0),
            "obs_l1_unconfirmed": unconf.get("L1", 0),
            "obs_L0": conf.get("L0", 0) + unconf.get("L0", 0),
            "obs_L2plus": conf.get("L2", 0) + conf.get("L3+", 0),
            "obs_Lx": conf.get("L-x", 0) + unconf.get("L-x", 0),
            "static_max_verdict": static_max.get(name),
            "safety_class": reg.get("safety_class", "?"),
            "strategy": strat,
            "reason": reason,
        })

    # order: upgradable (strategy != "-") first, then most L1 confirmed,
    # then L1 unconfirmed, then name
    entries.sort(key=lambda e: (0 if e["strategy"] != "-" else 1,
                                -e["obs_l1_confirmed"],
                                -e["obs_l1_unconfirmed"], e["skill"]))

    upgradable = [e for e in entries if e["strategy"] != "-"]
    total_conf = Counter()
    total_unconf = Counter()
    for c in per_tool.values():
        total_conf.update(c)
    for c in per_tool_unconf.values():
        total_unconf.update(c)
    proven = total_conf["L2"] + total_conf["L3+"]
    lead = total_conf["L1"]
    inv = total_conf["L0"]
    unassessed = sum(total_unconf.values())
    filtered = total_conf["L-x"] + total_unconf["L-x"]

    print(f"verdict-audit - ZERO requests, sources: skills/*.py + registry + "
          f"findings/ ({n_rows} observation rows)")
    print(f"Global ratio: {proven} PROVEN (L2+) | {lead} L1 leads "
          f"(NEEDS CHECKING) | {inv} L0 inventory | {unassessed} not "
          f"assessable (unconfirmed) | {filtered} filtered (L-x)")
    print()
    hdr = (f"{'skill':34s} {'L1c':>4s} {'L1u':>4s} {'L0':>4s} {'L2+':>4s} "
           f"{'smax':>4s}  {'strategy':2s}  note")
    print(hdr)
    print("-" * len(hdr))
    main_rows = entries[: args.top] if args.top else entries
    for e in main_rows:
        smax = e["static_max_verdict"]
        smax_s = "?" if smax is None else str(smax)
        print(f"{e['skill'][:34]:34s} {e['obs_l1_confirmed']:4d} "
              f"{e['obs_l1_unconfirmed']:4d} {e['obs_L0']:4d} "
              f"{e['obs_L2plus']:4d} {smax_s:>4s}  {e['strategy']:2s}  "
              f"{e['reason'][:60]}")
    print()
    print(f"Curated skills that can be upgraded: {len(upgradable)}/{len(entries)} "
          f"(strategy A/B/C/D/E/F); the rest '-' = pure posture/inventory "
          f"(STEP N: raise report quality, not labels).")

    doc = {
        "ok": True,
        "tool": "verdict-audit",
        "requests": 0,
        "rows_observed": n_rows,
        "ratio": {"proven_L2plus": proven, "lead_L1": lead,
                  "inventory_L0": inv, "unassessed": unassessed,
                  "filtered": filtered},
        "skills": entries,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    print(f"Result JSON: {out} (LOCAL-ONLY)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
