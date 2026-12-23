# F66 — Aggressive post-Black-October batch (2026-10-28)

> **Principle of this batch**: "more aggressive" = **coverage + depth of
> evidence**, not request violence. Every module stays read-only/bounded,
> with strict signatures, zero-FP, and the verdict ladder is not loosened.
> There are no brute-force, DoS or mass-exploit modules.

## 1. Trigger

The 2026-10-28 re-research (KEV + news) found deltas outside the F61
coverage:

| Item | CVE | Verification status | Basis |
|---|---|---|---|
| Bricksforge (WP plugin) | CVE-2026-85097 | headline-level (THN) | CVSS 10.0, PHP upload+execution, exploited 07 Oct |
| Adobe Commerce / Magento | CVE-2026-48356 | KEV 2026-10-27 | "PolyShell" headline; body detail 403 |
| Oracle E-Business Suite | CVE-2026-101767 | headline-level | CVSS 9.8 unauth SQLi->RCE, probing 27 Oct |
| Plex Media Server | CVE-2026-96652 (+96654/96655/96656) | KEV 2026-10-20 | SSRF/token theft/file write chain |
| PHP (addition) | CVE-2026-115560 | mitigation-only | no patch yet — outside the KB |
| AGENTS.md/CLAUDE.md hijack | — | BleepingComputer report 2026-10-25 | agent instruction files in Downloads |

**Rule**: headline-level items are still used **only** as product-level
watchlist seeds (max L1, no version claims). Fixed versions/version ranges
are never fabricated — the operator KB is only filled from vendor
advisories.

## 2. New skills (registry 83 -> 88)

| Skill | Safety class | Requests | Evidence / zero-FP |
|---|---|---|---|
| `php-posture` | bounded-requests | 4 GET | PHP markers (X-Powered-By/PHPSESSID/error body), expose_php easter egg (content-type image/gif + GIF89a body), phpinfo (3 signatures at once) |
| `brotli-stack-surface` | 1-request | 1 GET (Accept-Encoding br) | whole `br` token in Content-Encoding; Express/connect.sid/__NEXT_DATA__/Kestrel/ASP.NET markers |
| `wp-plugin-surface` | bounded-requests | 6 GET | public readme.txt of 5 candidate plugins (bricksforge/elementor/woocommerce/contact-form-7/wordpress-seo); readme shape required |
| `magento-surface` | bounded-requests | 3 GET | /magento_version (`Magento/X.Y.Z`), login, downloader; word-boundary tokens |
| `agent-instruction-exposure` | bounded-requests | 5 GET | /AGENTS.md,/CLAUDE.md,/.cursorrules,/.mcp.json,/.windsurfrules; AGENTS/CLAUDE/MCP = L2 CWE-538; HTML fallback rejected |

### Evidence contract

- **L0** — inventory/SURFACE (technology detection, Brotli active).
- **L1** — lead (exposed version, Node stack, candidate rules file).
- **L2** — open phpinfo, exposed agent instruction file (strong
  signature, not an SPA fallback).
- There is no L3+ path in this batch (it needs a PoC/impact, which stays
  the domain of the lab playbooks).

## 3. Integration

- `skills/registry.json`: 5 new entries (**88** in total).
- `tools/cve_matcher.py`: `ALLOWED_SOURCE_TOOLS` += `php-posture`,
  `brotli-stack-surface`, `wp-plugin-surface`, `magento-surface`.
- `assets/intel/watchlist-seeds.json`: 7 -> **11** seeds (+Bricksforge,
  Adobe Commerce, Oracle EBS, Plex2Shell).
- Watchlist sync: `window-20261028` = **94 entries** (11 seeds + 83 NVD
  critical), delta +13 from window-20261025.
- Docs: `docs/CVE-MATCHER.md` §8 updated; research:
  `work/study/black-october-2026-intel.md` UPDATE 4.

## 4. Verification

- New tests: `tests/test_f66_posture_batch.py` — **17 tests**, zero network
  (urlopen mocked), including the `validate_finding` contract, a return
  shape guard, and the watchlist chain bricksforge -> CVE-2026-85097.
- Registry pin 83 -> 88 in 9 test files (batch convention).
- Full suite: **726 tests green** (1 documented skip).

## 5. Next in the queue (status 2026-11-14 — 3 of 4 done)

1. **Bricksforge/Magento KB**: HOLD until an official vendor advisory
   states the fixed version (no fabrication). *(still HOLD)*
2. **Oracle EBS / Plex banner skills**: ✅ DONE 2026-11-14 —
   `skills/banner_oracle_ebs.py` + `skills/banner_plex.py` (max 2 GETs,
   strict tokens, no exposed version = CVE mapping NOT claimed),
   registered (95 skills) + curated in verdict-audit;
   16 tests (anti-FP, fail-closed, fallback path).
3. **Live MCP prompt-injection playbook**: ✅ DONE 2026-11-14 —
   `McpPromptInjectionPlaybook` (`mcp-prompt-injection`, tier-1,
   JSON-RPC 2.0 `initialize`/`tools/call`, the `-safe` control tool must
   refuse) + an MCP server simulator in `tools/lab_target.py` (`/mcp`);
   3 differential tests (L3 / not-proven / immune control).
4. **KEV watch**: ✅ RUNNING — the watchlist automatically yields to KEV
   when a CVE enters it (dedup is tested); operator contribution backlog
   via `tools/kev_gap.py` (F69).
