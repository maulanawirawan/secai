# LEGION-METHOD — a multi-phase way of working for long assessments

This document describes three mechanisms secai adopted from the "legion"
method — a multi-agent way of working proven in offensive-security
competitions — built from scratch on top of the secai contract (evidence
first, claims later; fail-closed).

**Attribution**: the method is inspired by [sapper-v2](https://github.com/N1nEmAn/sapper-v2)
(MIT) — the autonomous AI force that took first place in the online
qualifier of the Tencent Intelligent Attack-Defense Challenge (634 teams,
8 hours unattended, 1B tokens). No code was copied; what was taken is the
working pattern, and the implementation is subject to secai's licence and
rules.

## Mechanism → secai tool map

| Mechanism (sapper) | secai implementation | Status |
|---|---|---|
| **Scout** — cheap recon decides how much effort to spend | `tools/target_scout.py` — max 2 benign GETs per target → tier `SOFT / GUARDED / UNREACHABLE` + evidence | ✅ tool |
| **History** — three-layer fact-intent graph (title/summary/evidence) | `tools/session_ledger.py` — append-only JSONL ledger; the session dies, the graph survives; an intent must rest on facts | ✅ tool |
| **Zero-strategy watchdog** — keep-alive separated from decisions | `schtasks` + `tools/nightrun.py` (honest exit codes for the scheduler) | ✅ already there |
| **Endgame reconciliation** — end of session: has every finding been reported? | `tools/verdict_audit.py` + the "No proof, no report" evidence gate | ✅ already there |
| **Economy** — model tiering (the big brain decides, the cheap brain works) | not needed yet — secai does not orchestrate LLMs today | 💡 design note |
| **Family transfer** — one pattern cracks, the whole family of problems is worked | `docs/AWARENESS-PATTERNS.md` + `tools/exploit_playbooks.py` | ✅ already there |

## Using scout → scan → ledger together

```bash
# 1. scout first — do not waste expensive effort on a dead target
python tools/target_scout.py --targets targets.txt --out scout.json

# 2. tier0 only for targets worth it (nightrun config: budget 0 = SKIP)
python tools/nightrun.py --config nightrun.json

# 3. record the results in the ledger — the next session does not start from zero
python tools/session_ledger.py fact "staging X: tier0 3 findings, 1 confirmed" \
    --summary "soft surface, continue to the proof tier" \
    --evidence "findings/staging-x/tier0.json"
python tools/session_ledger.py intent --from F001 "proof tier for finding F001"

# next session:
python tools/session_ledger.py recall --layer title        # the gist
python tools/session_ledger.py recall --layer summary      # for decisions
python tools/session_ledger.py recall --layer evidence     # for verification
```

## Rules that must not be broken

- The scout is **not a scanner**: 2 benign GETs, no exploitation, no
  vulnerability claims — its tier is a surface heuristic, not a verdict.
- The ledger only stores **confirmed facts**; an intent without a factual
  basis is rejected. Corrupt lines are reported, never silently absorbed.
- Every tool stays subject to the repo rules: authorised targets,
  fail-closed, "No proof, no report".
