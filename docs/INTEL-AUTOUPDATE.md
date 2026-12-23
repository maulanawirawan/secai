# Intel Auto-Update — SecAI's "always knows" engine (F67)

> Goal: whenever a new CVE/patch appears, the product **knows about it
> without the operator touching anything**, and when a client runs a scan
> the output is a **validated lead** (not an empty claim, not a false
> positive). The old principles stand: fail-closed, zero-FP, ladder
> L-x..L5, local-first, and a **maximum of L1 for leads** — reportable
> still needs L3+ evidence.

## 1. Why full "realtime" is not the answer

Security feeds do not stream: KEV is updated a few times a day, NVD has an
enrichment lag, OSV is updated event-driven. Pulling data every second =
rate limits + half-finished data. The right design:

- **TTL-based freshness** — fast feeds 6 hours, nuclei 12 hours, CWE 168
  hours; the maximum data age is known and reported;
- **live lookup at the audit point** for data that is per-query by nature
  (OSV.dev while auditing dependencies);
- an honest **freshness report**: when the data is stale, the product says
  it is stale.

Practical result: data is at most 24 hours old, and a dependency audit can
use data that is truly live at scan time.

## 2. Three-layer architecture

```
        ┌─────────────────────────────────────────────────────┐
        │ LAYER 1 — SYNC (intel_sync.py)                      │
        │ nuclei-templates · CISA KEV · CWE · watchlist ·     │
        │ nvd-ranges (CPE cpeMatch)                           │
        │ TTL · atomic write (tmp+replace) · manifest+delta   │
        └─────────────────────────┬───────────────────────────┘
                                  │ local data (assets/intel/)
        ┌─────────────────────────▼───────────────────────────┐
        │ LAYER 2 — MATCHING                                  │
        │ cve_matcher.py   : web facts -> KEV/KB/watchlist    │
        │ dependency_cve.py: local packages -> NVD ranges/OSV │
        │ version claims ONLY from explicit ranges            │
        └─────────────────────────┬───────────────────────────┘
                                  │ findings.json (single entry)
        ┌─────────────────────────▼───────────────────────────┐
        │ LAYER 3 — ORCHESTRATION (auto_update.py)            │
        │ sync all (TTL-gated) -> freshness -> status.json    │
        │ + daily Windows Task Scheduler                      │
        └─────────────────────────────────────────────────────┘
```

## 3. Data sources & authority

| Source | Content | Update | Used for |
|---|---|---|---|
| CISA KEV | CVEs confirmed as exploited | daily | product-level leads in cve-matcher |
| NVD API 2.0 | CVE + CVSS + **CPE cpeMatch range** | daily (3-day delta) | `nvd-ranges.json` → dependency audit |
| OSV.dev | ranges per **ecosystem** (PyPI/npm/…) | live per query + 24-hour cache | `dependency_cve --osv` |
| nuclei-templates | 14k+ community templates | daily (commit sha) | lab-only active probes |
| Operator KB | version ranges from vendor advisories | curated | version claims in cve-matcher |
| Watchlist seeds | critical CVEs outside KEV | curated + NVD window | breaking-CVE leads |

**Anti-fabrication rule**: KEV does not carry version ranges → always
product-level. Version ranges come only from NVD CPE (machine,
authoritative), OSV (machine, per ecosystem), or the operator KB (human,
`source_url` required).

## 4. The `nvd-ranges` component

- Pulls **CRITICAL + HIGH** CVEs via `lastModStartDate`: 120-day bootstrap;
  once the index exists, a 3-day delta (merge).
- Only `cpeMatch` with `vulnerable: true` **and** explicit constraints
  (`versionStart/EndIncluding/Excluding` or an exact version); pure
  wildcards are skipped.
- **4-year** retention (default; override with `SECAI_NVD_RETAIN_DAYS`);
  dedup by (cve, vendor, product, range); atomic write; the manifest
  records `entry_count`, `delta_from_prev`, `window_days`.
- **Historical backfill**:
  `python tools/intel_sync.py --backfill-days 730` — chunks <=120 days,
  resumable via `assets/intel/nvd-backfill-state.json`; an interruption =
  continue from the last point; `--force` = redo the range. Same rate limit
  (2 requests/severity per chunk + a polite pause).
- Rate limit: 2 requests/sync (without an API key: a polite 6.5 s pause);
  `NVD_API_KEY` is optional for a higher limit.
- Verification: `python tools/intel_sync.py --verify --components
  nvd-ranges` (disk vs manifest mismatch = exit 2).

## 5. Dependency audit (`tools/dependency_cve.py`)

Input: `requirements.txt`, `package-lock.json`, **CycloneDX JSON**, and
**SPDX JSON** (the ecosystem is taken from the purl, including scoped npm
`%40scope/name`). `--format auto` detects from the file name + JSON
sniffing; the format can be forced explicitly.

```
python tools/dependency_cve.py --file requirements.txt
python tools/dependency_cve.py --file package-lock.json --osv
python tools/dependency_cve.py --file bom.cdx.json
python tools/dependency_cve.py --file app.spdx.json
```

- **Offline**: the normalised package name must be **EXACTLY EQUAL** to
  the CPE product (not a substring), then the version must be inside the
  range. `fixed` is taken from `versionEndExcluding`.
- **Online opt-in (`--osv`)**: OSV.dev returns explicit ranges per
  ecosystem; the `introduced`/`fixed`/`last_affected` intervals are tested
  strictly; 24-hour cache per (ecosystem, package, version).
- An unparsable version (`1.2.3-rc1`) = skipped and counted in the meta;
  no claim is made.
- A name without a CPE counterpart = `unmapped`, not "safe".
- Every result is an **L1 lead** — manual verification is still required.

Live example (2026-10-28, NVD index of 6,787 entries):

| Package | Version | Findings | Fix |
|---|---|---|---|
| pillow (PyPI) | 12.9.0 | 4 CVEs (CVE-2026-112900 and others), critical | 13.0.0 |
| undici (npm) | 8.12.1 | 2 CVEs (CVE-2026-109829 and others), high | 8.12.2 |

## 5b. OSV configuration & CPE↔package aliases

- `assets/intel/dependency-config.json` — `osv_default` (default
  **false** = local-first: no outgoing requests without `--osv`) and
  `osv_cache_ttl_hours`. The CLI `--osv` / `--offline` override the config.
- `assets/intel/dep-aliases.json` — verified
  `{ecosystem, package, product}` mappings for package names that differ
  from the CPE product. Empty = no guessing; an alias only opens matching
  against existing ranges, it does **not** add claims. Packages without a
  counterpart are still counted as `unmapped`.

The meta fields `cross_confirmed` / `eliminated` record the numbers per run.

### Tiered verification (FP elimination on the dependency path)

OSV is queried **per package** (every vuln of that package; cached per
package), then the version is evaluated against each range. The result is
reconciled with NVD:

| Condition | Result |
|---|---|
| NVD range + OSV agree | **L2 cross-confirmed** (`sources: [nvd-range, osv]`) |
| NVD hit, OSV knows the package but no valid range covers the CVE for this version | **L-x REJECTED** — FP eliminated, recorded (category `FP-ELIMINATED`, status `false-positive`), not reported |
| Single source (OSV off / failed / package unknown to OSV) | **L1 lead** |
| OSV record `withdrawn` | not a finding, and not elimination evidence either |
| Reportable | still needs L3+ (manual/lab verification) |

Live 2026-10-28 (SBOM pillow+undici): 28 NVD hits → **28 L2
cross-confirmed**, +22 OSV-only L1, 0 eliminations (the sources agree
completely); the elimination path is locked in by unit tests
(`ReconcileTest`).

## 6. Orchestration & scheduling

```
python tools/auto_update.py                 # sync all (TTL-gated) + report
python tools/auto_update.py --force         # ignore the TTL
python tools/auto_update.py --check         # freshness report only
python tools/auto_update.py --install-schedule 01:30 --interval-hours 6
python tools/auto_update.py --remove-schedule
```

- Windows task: **`secai-intel-daily`** (interactive-only, no password),
  **every 6 hours starting 01:30** — the fast feeds (KEV/watchlist/
  nvd-ranges) have a 6-hour TTL, so every run really refreshes them;
  nuclei 12 hours; CWE 168 hours. The 02:00 nightrun uses the freshest
  intel.
- Output: `findings/intel/status.json` (findings contract; L0/L1).
- One failing component does not wipe the old state (fail-closed) and is
  recorded as an `INTEL-AUTOUPDATE` lead.

## 7. TTL & what "fresh" means

| Component | TTL |
|---|---|
| nuclei-templates | 12 hours |
| CISA KEV | 6 hours |
| watchlist | 6 hours |
| nvd-ranges | 6 hours |
| CWE | 168 hours |

`detection_freshness.py` reports stale components + drift (actual count vs
manifest). For something more aggressive: run auto_update every 3 hours —
the TTL makes that cheap (a sync only runs once the TTL has passed).

## 8. Limits that must be stated honestly

1. **The CPE product is not always the package name.** Exact matching
   reduces FPs, but generic names can collide; that is why an NVD range is
   always a **lead**, and OSV is the precision source for packages.
2. **NVD lag**: a new CVE may not have a CPE/range yet; the watchlist
   closes the "not yet confirmed" window.
3. **OSV needs the network** with `--osv`; without it the offline audit
   still works with the local index.
4. **No auto-exploit**: every result is a detection/lead; execution stays
   the domain of the lab + the fail-closed gate (docs/EXPLOIT-TIER.md).
5. **Backfill takes time** (NVD rate limit): 240 days ≈ 2 chunks; 730 days
   ≈ 7 chunks. Run it once, then the daily delta keeps it fresh. The index
   keeps up to 4 years (configurable via env).
