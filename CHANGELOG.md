# Changelog

All notable changes to secai are documented here. Dates are UTC.
The format follows [Keep a Changelog](https://keepachangelog.com); the
project has not adopted semver yet — treat the badge numbers (tests)
as the compatibility signal.

## [Unreleased]

### Fixed — "clean" without any evidence

- 25 of the 36 skills that judge a stored page answered `CLEAR` or "absent",
  confirmed and with exit code 0, for a file that does not exist. AI agents
  got the same answer over MCP. All 36 now refuse missing, unreadable and
  empty evidence: exit code 2, no output file, and a message that says why.
  `core/evidence.py` replaces the copies of the reader in the skills; an
  earlier fix had reached only some of them.
- `banner_posture --save-raw` stored a failed request (site down, 403, 404) as
  if it were a page, and the next skills judged it: "clickjacking protection
  absent" for a server that does send the header. It now saves nothing and
  ends with exit code 2.
- It also left every `Set-Cookie` header out, so `cookie-flags-aggregate` and
  `cookie-scope` always found "no cookies". Cookies are now stored, and judged
  one by one: a protected cookie no longer hides an open one, and a comma in
  `Expires` no longer cuts one in two.
- `banner_posture --from-raw` reported four missing headers for a page whose
  headers had not been stored. It now says that they were not checked.
- `tools/lab_target.py` has a front page. Without one the first quickstart
  example judged a 404.
- `third-party-script-risk`, `sri-checker`, `mixed-content-detector`,
  `password-autocomplete-checker` and `open-graph-leak-checker` knew only
  attributes in double quotes. A page with single quotes, no quotes or
  `src="//cdn..."` was "OK". The first two also no longer report scripts from
  the own host, in comments, or with `integrity` before `src`.
- `wayback-history` no longer reads an unusable answer of the archive as "no
  history". Five skills that had no test have one.
- Skills that send their own requests had the same fault. With no network at
  all, 39 of 70 reported something as confirmed ("No SPF record", "No
  redirects", "No backup file is exposed"), and the PDF report listed 37 such
  rows as CLEAN. A request nobody answered is now an unconfirmed row, which
  the report lists under "cannot be assessed". Scripts that select `CLEAR` or
  `confirmed` rows no longer get them.
- `security-txt` calls the file missing only after a 404 or 410.
  `email-sender-surface` no longer turns a failed DNS lookup into "No SPF
  record" and "No DMARC record".
- The lab skills no longer call a target clean when it is down or when the
  baseline request does not work, and `rate-limit-validator` no longer reports
  "no rate limiting" for a server that does not answer.

### Fixed — an evidence scan that still sent requests

- `secai scan --evidence` judges a stored page and sends the target nothing,
  as documented. It left out only the `1-request` class: 42 `bounded-requests`
  skills still ran, and a test site got 61 requests. Now only read-only skills
  run, in tier0 and in lab mode, and the scan says how many it left out. The
  MCP server follows the same rule. The rule is in the native core, so build
  it again: `cd core-rs && cargo build --release`.
- `upload-surface-check` was registered as read-only but fetches the page. It
  is now `1-request`.
- `cached-sensitive-files` was marked as needing evidence, which it does not
  read, so no normal scan ever ran it. It now runs, and it stands early enough
  in the registry to get its turn under a low `--max-requests` too.

### Fixed — requests that were sent but not counted

- `error-oracle`, `favicon-fingerprint`, `dns-axfr-check` and
  `tls-heartbeat-overread` always reported 0 requests. `cors-checker` did so
  when the site answered with an error, and `param-probe-checker`,
  `header-reflection-matrix`, `internal-info-leak-checker`, `xmlrpc-surface`,
  `antibot-posture` and `agent-instruction-exposure` when it did not answer.
  A scan could go over its limit without saying so.

### Changed — the default request limit of a scan

- `secai scan` sends up to 300 requests to a target instead of 64. With 64 it
  skipped 27 of 52 skills on a WordPress-like test site; now all run, with 213
  requests. `--max-requests 64` gives the old limit. The limit is in the
  native core, so build it again.
- `nightrun` and `program_sweep` scan many sites with a time limit for each.
  They keep 64, unless `--max-requests` or a program's `budget` says otherwise.

### Fixed — tools that start the native core outside Windows

- `program_sweep`, `audit_offline` and `benchmark_accuracy` looked for
  `secai.exe` on every system and never found the core on Linux or macOS.
  `tools/_core_exe.py` is now the one lookup for all tools; `SECAI_EXE`
  overrides it everywhere. Without the core, or with an unreadable program
  list, they say so and end with exit code 2 instead of a traceback.
- Two tests in `tests/test_merge_wrapper.py` had the same name built in and
  only ever ran on Windows.

### Fixed — counts in the documentation

- `README.md` said 254 offline tools for two waves; there are 270. The test
  that guards the counts did not see a number at the end of a line. It does
  now. `AGENTS.md` no longer gives an exact number of tests.

### Changed — Chinese and Spanish README (#8)

- `README.zh.md` and `README.es.md` are new translations of the current
  English page: `demo`, `hunt`, `check`, `list` and `run`, the install through
  `uvx`, the comparison with real data, the limits. The old pages still
  described the commands of v0.3.0 and ended in the middle of a sentence.
- A test compares commands, sections, links and the version number of all
  three pages, so the translations cannot fall behind unnoticed again.

### Fixed — tests that used the network

- Fourteen tests asked `dns.google`, `cloudflare-dns.com`, `1.1.1.1` or
  `api.github.com` on every run: in nine a misplaced bracket had switched the
  mock off, in five a part was not replaced. They use no network any more, and
  `tests/conftest.py` fails every test that tries to leave this computer.

## [v0.5.1] — 2026-12-23

- On PyPI as **`secai-cli`**: `uvx secai-cli demo` or `pipx install secai-cli`.
  The command stays `secai`. PyPI does not allow the name `secai`, because it is
  too close to another project.
- README links are absolute, so pictures and documents also work on PyPI.

## [v0.5.0] — 2026-12-23

### Changed — license is now Apache 2.0

- secai moves from PolyForm Noncommercial 1.0.0 to the Apache License 2.0, so
  it can be used at work. Versions up to v0.4.0 stay under the old license.
- The two parts that outside contributors had sent (#9, #10) were written anew
  with the same behaviour. `submission_report` now describes each platform in
  one table, so a new platform is one entry.
- `tests/test_release_consistency.py` keeps version and license the same in
  every file.

### Fixed — Python 3.10 and the Docker image

- Four modules used f-string syntax that only Python 3.12 accepts, although
  3.10 is the documented minimum. CI now also runs on 3.10 and on Windows.
- The Docker image contained only one file of `core/`, so skills that need the
  lab gate could not start in it.

### Added — wave-17: own engines and proofs (7 skills, 15 tools)

- **`sigma_hunt`** runs Sigma rules directly on `.evtx` files with an own log
  reader and rule engine, standard library only. Checked on 474 published
  sample logs: all 474 rules fire on their own sample, and 509 of 509 events
  are identical to what Windows itself renders.
- **Every Windows log tool now accepts `.evtx`**, not only XML exports.
- `check_engine` and 63 checks in `assets/checks/`: an own declarative
  format. A check without samples that must match and lookalikes that must
  not is refused before any request.
- Proof skills (exploit-lab tier): `ssrf_filter_matrix`, `csrf_prover`,
  `mfa_step_prover`, `cache_key_prober`, `upload_validation_matrix`.
  Bounded: `graphql_active_check`.
- Identity and cloud: `idp_signin_triage`, `cloud_audit_triage`,
  `ad_change_triage`, `adcs_template_audit` (ESC1 to ESC17 except ESC12),
  `saml_response_audit`, `account_recovery_audit`.
- Forensics: `win_exec_artifacts` (Prefetch, UserAssist, Run dialog,
  ShimCache, AmCache with own registry and decompression code),
  `timeline_builder`, `file_integrity_baseline`, `driver_hash_audit`.
- Rules and supply chain: `rule_convert` (Sigma to KQL, SPL, EQL, Lucene,
  plus rule tests), `ci_trust_audit`, `sbom_gen`, `model_file_scan`.
- Shared code: `core/http_probe.py`, `tools/_triage.py`, `_evtx.py`,
  `_regf.py`, `_xpress.py`, `_miniyaml.py`.
- Taxonomy coverage: 661 to 796 covered entries. The roadmap lists the next
  20 skills.

### Fixed — Windows tools could not read real Windows exports

- `dcsync_triage`, `account_manip_triage` and `win_persist_triage` looked
  for an XML namespace that Windows does not use. A real DCSync event ended
  in "0 findings" with exit code 0. Their fixtures repeated the mistake, so
  the tests were green. All fixtures now use the namespace of a real export.
- Fifteen more Windows tools failed, or missed content, when the input was
  UTF-16, which is what `reg export` and a PowerShell redirect write. All of
  them now read their input through one decoder in `tools/_triage.py`.
- Plain `wevtutil qe /f:xml` output, which has no root element, is accepted.
- `tests/test_real_windows_export_format.py` runs ten tools against all three
  export shapes.

### Added — wave-19: seven small reviews

- `deser_blob_triage`, `xsleak_header_audit`, `wsdl_surface_audit`,
  `shadow_saas_scan`, `asset_inventory_diff`, `password_hash_audit`,
  `can_log_triage`. Every one has an input that must stay silent.

### Added — wave-18: configuration and access reviews (2 skills, 9 tools)

- `container_image_scan` opens a saved image: secrets in every layer, deleted
  ones included, values in the build history, setuid programs, and an SBOM.
- `conditional_access_audit`, `entitlement_review`, `netdev_config_audit`,
  `vpn_config_audit`, `bgp_route_audit`: the gap in sign-in policies, access
  lists, network devices, VPN configurations and route announcements.
- `macos_persist_triage`, `session_token_audit`, and `canary_kit`, which makes
  own canaries and finds them again in own logs without an outside service.
- `cors_origin_matrix` (bounded) and `rate_limit_matrix` (exploit-lab tier).

### Added — one-line install, a demo, and a new front page

- `pyproject.toml`: `uvx --from git+https://github.com/maulanawirawan/secai
  secai demo` works, and so does `pipx install` (#6). CI installs the wheel
  into a clean environment on Python 3.10 and uses it from an empty folder.
- `secai demo` shows two proven exposures, one candidate that its own control
  drops, and four Sigma rules on a synthetic incident log, in one second.
- `secai hunt`, `secai check`, `secai list WORD` and `secai run NAME`: every
  tool can be found and started by name.
- README rewritten around what you can do. `docs/VERIFICATION.md` says how the
  readers are compared with real data and what that does not show;
  `benchmarks/verify_evtx_sigma.py` repeats it.
- `.github/workflows/release.yml` builds the package for a version tag.
  Publishing to PyPI is prepared with trusted publishing and turned off.
- Fixed: two more modules needed Python 3.12, and a test wrote to `/tmp`.

### Added — taxonomy v3: coverage map and skill roadmap

- Every taxonomy entry now belongs to one of 129 skills and says whether
  secai covers it, covers part of it, or still has to build it: 661
  covered, 318 partial, 1,079 missing. Covered entries name the modules.
- `docs/SKILL-ROADMAP.md` lists the 20 skills to build next, with the
  control each one must stay silent on, and the 19 modules that still
  depend on a third-party tool. Those do not count as coverage.
- 1,754 entries that cannot become a skill are gone: certifications,
  communities, laws and standards, office processes, physical work, and
  offensive work that secai refuses. 36 existing capabilities that the
  list had missed are in.
- `docs/taxonomy.json` is the source; `tools/_render_taxonomy.py` writes
  both documents and `tests/test_taxonomy_map.py` keeps them honest.
- **Schema `secai-taxonomy/v3`.** `part`, `section`, `subsection`,
  `also_in` and `source` are replaced by `skill`, `coverage` and
  `modules`; new top-level keys `skills`, `roadmap`,
  `external_dependencies` and `internal_modules`. IDs are unchanged.

### Changed — taxonomy v2: built from scratch, reviewed for December 2026

- `docs/TAXONOMY.md` and `docs/taxonomy.json` no longer list third-party
  tools, products or libraries. Each entry names the capability, so secai
  can build it with its own code. Platforms are named only as a target,
  log source or format.
- 5,429 entries became 3,776: 1,919 retired (1,029 tools, 602 duplicates,
  226 filler, 38 unverified, 24 mislabelled) and 266 added, including
  AI and agent security, post-quantum cryptography, CI supply chain and
  a new Part F with the engines to build.
- Renamed services, standards, certifications and laws use their current
  names. Shut-down or replaced ones are marked, with a source link.
- **Schema `secai-taxonomy/v2`.** New top-level keys `reviewed` and
  `retired`; items may carry `status`, `note` and `evidence`. IDs are
  unchanged and never reused: every retired ID lists its reason and the
  entries that cover it. Part D is now "Bug hunting capability inventory".

### Changed — English output, code comments and docs

- Every tool, skill, the Rust core, the lab and the docs now print and
  read in English. The translations stay: `README.zh.md`, `README.es.md`
  and the Indonesian sections of `docs/INSTALL.md` and `CONTRIBUTING.md`.
  Indonesian words that detection relies on (lure words in
  `qr_vcard_triage` and `doc_beacon_triage`, "already registered"
  replies in `exploit_playbooks`) also stay, with their test samples.
  Comments, names and fixtures in the test files are English too.
- **Breaking for scripts that read the output.** Labels, check ids and
  JSON keys that were Indonesian have English names:
  - Verdict category `AMAN` is now `CLEAR`. Old reports with `AMAN` are
    still accepted as input.
  - `report_pdf` labels: PROVEN, NEEDS CHECKING, CLEAN, CANNOT BE
    ASSESSED, FILTERED.
  - JSON keys: `verdict_audit` `strategi`/`alasan` ->
    `strategy`/`reason`; `scope_aggregate` `skipped_non_jaringan` ->
    `skipped_non_network`.
  - Files: `vdp_pipeline` writes `report.md` (was `laporan.md`);
    `report_pack` writes `report-{pid}.pdf` (was `laporan-{pid}.pdf`).
  - Check ids: `cert_chain_audit`, `ids_rule_lint`, `yara_rule_lint`,
    `win_audit_coverage`, `kerberos_log_triage`, `ps_obf_scan` and
    `zeroize_scan` (for example `kedaluwarsa` -> `expired`,
    `sid-hilang` -> `sid-missing`, `tgs-tanpa-tgt` ->
    `tgs-without-tgt`).
  - `ioc_lifecycle_score` dispositions: `active-watchlist`, `monitor`,
    `contextual-only`.

### Added — YesWeHack draft format for submission_report

- `tools/submission_report.py --platform yeswehack` drafts a report with
  YesWeHack's usual sections (title, Description, Steps to Reproduce,
  Impact, Remediation), keeping the same safety banner and L1/L2 level
  logic as the other platforms. Tests mirror the per-platform tests in
  `tests/test_submission_report.py`.

## [v0.4.0] — 2026-12-15

### Added — GitHub Action for the workflow audit (no count change)

- `action.yml` (composite): runs `tools/gha_workflow_audit.py` on a
  repository's workflows, posts annotations and a job-summary table,
  and fails on `high` by default (`fail-on: high | medium | none`).
- `gha_workflow_audit`: new `pr-target-checkout-head` check (high) for
  `pull_request_target` jobs that check out pull-request code (the
  pattern behind GHSA-p8r7-xv6q-xg48); `--annotate` and `--summary`
  outputs; English messages; `uses:` lines with a trailing comment are
  now checked (they were skipped before).
- CI: actions pinned to commit SHAs; new `workflow-audit` job runs the
  action on this repository and expects zero findings.
- Tests: `tests/test_gha_workflow_audit.py` (checkout-head, two
  FP-controls, annotation escaping, summary, trailing comments).


## [v0.3.0] — 2026-12-01

### Added — wave-16 agent credential guard (1 tool, 238 -> 239 tools) + promo film

- `tools/agent_cred_guard.py` — answers "does this AI coding tool read
  the logins or session history of my OTHER agents?" for Claude Code,
  Codex, Gemini CLI, Cursor, Copilot, aider, opencode and gh. `--code`
  vets a tool's source before install (credential path referenced AND a
  network send in the same file = high); `--events` checks Procmon CSV,
  JSON/JSONL or strace/fs_usage/auditd text after install against each
  location's legitimate owner (`--owner AGENT=PROCESS` to extend).
- `assets/media/`: 20 s promo film (16:9, 9:16, 1:1) and README GIF,
  built in code from real secai output; mascot **Probe** model sheet.
- Tests: `tests/test_agent_cred_guard.py`.

### Added — wave-15 device defense (4 tools, 234 -> 238 tools)

- `tools/blocklist_export.py` — turn any indicator set into hosts,
  dnsmasq, unbound, RPZ (incl. rpz-ip), Adblock/AdGuard, plain domain/IP
  lists, STIX 2.1 and MISP. Never blocks `vuln-driver`/`reclaimable`
  tiers, `historical` only on request, honours `--exclude` (a parent
  protects its children) and a shared-infrastructure protect list;
  drops child domains already covered by a blocked parent in
  wildcard-capable formats.
- `tools/remote_access_triage.py` — "open doors" from host snapshots:
  ~30 remote/RMM tools and RAT families running, installed or present as
  a service, plus RDP/VNC/ARD/WinRM/SSH/SMB/Telnet listening outside
  loopback (netstat, ss, lsof, Get-NetTCPConnection). `--allow` for
  sanctioned tools; missing inputs reported as UNKNOWN.
- `tools/ble_tracker_triage.py` — finds location trackers travelling with
  you from BLE scan logs (CSV/JSON/JSONL): Apple Find My separated vs
  nearby, Samsung SmartTag, Tile, Chipolo, Google FMDN; "following" =
  same tracker over `--min-span` minutes or across locations.
- `tools/share_safe_report.py` — helpline-safe summary of any secai
  report: allowlisted counts, verdicts and coverage status only; refuses
  to write if a path, IP, e-mail, MAC, hash or domain survives.
- Tests: `tests/test_wave15_device_tools.py`.

### Added — wave-14 device-compromise triage (3 tools, 231 -> 234 tools)

Answer "does this phone or laptop carry known mercenary-spyware
indicators, and what could not be checked?" fully offline. A clean run
never claims the device is clean: every unread source is reported as
UNKNOWN (exit 3), and every hit is a lead with its location and tier.

- `tools/spyware_ioc_triage.py` (read-only) — one matching engine for
  TSV, STIX 2.x, MISP and plain/defanged indicator files. Scans
  Chromium/Firefox/Safari history SQLite (via temporary copies, so live
  locked databases still read), any text/JSON/log export, and file
  hashes (SHA-256/SHA-1/MD5). Domain matching is label-bounded
  (`a.evil.tld` matches `evil.tld`, `notevil.tld` does not); IPv4/CIDR,
  e-mail, package and process names supported. Severity follows the
  indicator tier.
- `tools/androidqf_triage.py` (read-only) — AndroidQF acquisition
  folders: indicator hits on packages, APK hashes, processes and
  dumpsys/logcat text, plus abuse checks — accessibility service or
  notification listener held by a sideloaded app, sideloaded device
  admin, Play Protect/ADB verification off, unknown sources, ADB on,
  SELinux permissive, root binaries, insecure build, stale security
  patch.
- `tools/ios_backup_triage.py` (read-only) — unencrypted iPhone backups
  mapped through `Manifest.db`: indicator hits in Safari history,
  message links and DataUsage process names; installed configuration
  profiles; outdated iOS. Encrypted backups are reported as UNKNOWN,
  never as clean.
- `assets/intel/mercenary-iocs.tsv` — default indicator set
  (public-domain facts from The Citizen Lab's AdFection report), see
  THIRD-PARTY-NOTICES.md.
- Tests: `tests/test_spyware_ioc_triage.py`,
  `tests/test_androidqf_triage.py`, `tests/test_ios_backup_triage.py`.

### Fixed — owner follow-ups (2026-11-21)

- Release badge in all three READMEs bumped to v0.2.0 (tag was pushed
  2026-11-20; the GitHub Release page is published with this commit).
- KI-2 closed: `test_empty_selection_exit` drives `report_pack.main()`
  through the real path (explicit argv, asserts return 2) instead of
  relying on argparse rejecting pytest's argv.
- Removed orphan `skills/attack_common.py`: scaffolding for a 25-skill
  attack pack that was never built; it imported nonexistent
  `lib.findings` / `attack.blackbox_recon`, whose equivalents already
  live in `core/findings.py`, `skills/ua.py`, and `core/lab_gate.py`
  (rebuilding them would duplicate tested modules). Its only reference
  — the test_ua.py exclusion — was removed with it.

### Added — wave-13 zero-day defense toolkit (4 tools + playbook, 227 -> 231 tools)

Find unknown bugs before attackers do, triage what testing produces, and
catch exploitation behaviour when it happens anyway. No exploit is built
by any of them; outputs are leads with locations and fixes.

- `tools/taint_engine.py` (read-only) — source-to-sink taint analysis.
  Python: AST dataflow across functions and files (per-parameter
  summaries to a fixed point), flow-sensitive kills, per-class sanitizers;
  JS/TS and PHP: intra-file heuristics. Sinks: SQL, OS command,
  eval/exec, file path, SSRF, SSTI, deserialization, unescaped markup,
  redirect. Every row is an L1 lead with the full flow trace. Never
  imports or executes the target (tested).
- `tools/api_fuzz_lab.py` (LAB=1, loopback-only — LAB_REMOTE_ACK cannot
  open it) — OpenAPI 3 / Swagger 2 driven differential fuzzer: new 5xx,
  new error/stack-trace signature (SQL -> CWE-89 lead), template marker
  evaluated, slow response, dropped connection; stable-baseline
  requirement, re-send to reproduce (L2), GET-only by default, bounded,
  stops when the service dies; JSONL crash corpus output.
- `tools/crash_triage.py` (read-only) — buckets ASan/UBSan/MSan/LSan/TSan,
  segfault, Python/Go/Java/Node reports (and the fuzz corpus) by bug
  class + top project frames; memory corruption ranked first.
- `tools/exploit_behavior_hunt.py` (read-only) — server/database process
  spawning a shell, execution from writable paths by service accounts,
  first-seen lineage/egress vs a baseline, server -> shell -> outbound
  chain; Sysmon XML (DTD refused) or JSONL.
- `core/lab_gate.py`: opt-in loopback-only mode (`allow_remote=False`);
  existing callers unchanged.
- `docs/ZERODAY-DEFENSE.md` workflow; QUICKSTART example 5 (executed by
  the docs test); fixtures under `tests/fixtures/zeroday/` (vulnerable +
  FP-control twin for every tool); `tests/test_zeroday_defense.py`.
- Doc-truth test widened ("N offline tools", QUICKSTART) — it caught
  three stale counts written in wave-12.

## [v0.2.0] — 2026-11-20

### Fixed — wave-12 follow-up: order-dependent test failure (no count change)

- A reversed-file-order run failed `test_f37_ops::test_empty_selection_exit`:
  `test_fp_regression` leaked `sys.argv`. `tests/conftest.py` now restores
  `sys.argv` around every test; `tools/report_pack.py` takes `argv`, exits 2
  on an unreadable programs file and no longer creates
  `findings/reports/<date>` before its input is valid. Locked by
  `tests/test_suite_isolation.py`; details and the remaining open items in
  `docs/KNOWN-ISSUES.md`. pytest 3806 passed (normal and reversed order).

### Changed — wave-12 distribution: docs that run (no count change)

- `docs/GROWTH-RESEARCH.md` — what 19 widely adopted security
  repositories (scanners, exploitation, knowledge bases, secrets, SAST,
  AI security, CMS) have in common, measured from their public metadata,
  READMEs and release feeds (sources and limits stated), with a ranked
  top-10 and what secai applied or skipped.
- README (en/es/zh): "what makes it different" table, a working
  quickstart with its real output, audiences incl. blue team and lab red
  team, a Playbooks section; stale sentences left by the reference
  removal repaired; roadmap gains packaged installs / docs site / demo.
- `docs/QUICKSTART.md` — four runnable examples (evidence ladder, no
  evidence → no claim, offline triage, lab-gated proof) + Docker path.
- `tests/test_quickstart_docs.py` executes every `<!-- example -->` block
  in the three READMEs and QUICKSTART exactly as written (ports
  rewritten to ephemeral fixtures, outputs in a temp dir).
- `CONTRIBUTING.md` rewritten for outside contributors: the four skill
  contracts, the tool contract, count bookkeeping, shield re-pin by
  maintainers.
- `docs/RELEASE-NOTES-v0.2.0.md` — release draft since v0.1.0 (not
  tagged: tagging is left to the maintainer).
- `secai.py validate` fallback prints one summary line per findings file;
  the JWT fixture can run standalone for the docs demo.

### Added — wave-12 exploit-lab tier (2 skills + 1 tool + 4 playbooks, 111 -> 113 skills / 226 -> 227 tools)

- `core/lab_gate.py` — the exploit-lab gate, checked before the first
  request: env `LAB=1` exactly; loopback targets only (literal
  127.0.0.0/8, ::1, localhost — no DNS resolution); a non-loopback
  target needs `LAB_REMOTE_ACK=<written reason>`, recorded in the output.
  No flag can open it. Refusal = exit 2. An addition to the existing
  gates and NEVER-LIST, which are unchanged.
- `skills/jwt_lab.py` (exploit-lab) — live JWT forgery differential:
  alg:none, RS256->HS256 key confusion (`--pubkey`), `kid` path
  traversal. L3 only when a forgery is accepted twice while a no-token
  baseline and a random-key control are rejected; <= 20 GET.
- `skills/ssrf_metadata_lab.py` (exploit-lab) — SSRF -> instance
  metadata (IMDSv1) proof; closed-port control + honeypot guard; stops at
  the IAM role name and never requests the credentials document; IMDSv2
  recognised as hardening; <= 4 GET.
- `tools/container_escape_check.py` (read-only) — runtime escape
  preconditions from `/proc` evidence (privileged cap set, dangerous
  caps, seccomp off, runtime socket / host root / sensitive host paths
  mounted, writable /proc/sys, cgroup v1 + CAP_SYS_ADMIN, host PID ns).
- Playbooks: `docs/ESCALATION-LINUX.md`, `docs/ESCALATION-WINDOWS.md`,
  `docs/ESCALATION-CLOUD.md`, `docs/AUTH-ATTACK-CHAINS.md` — patterns,
  detection commands mapped to existing secai tools, lab gate per step,
  no weaponised code (a test enforces referenced scripts/fixtures/
  playbook names exist).
- Fixtures under `tests/fixtures/exploit_lab/` (loopback JWT verifier,
  SSRF app + fake IMDS v1/v2, container /proc snapshots incl. a hardened
  FP-control). `tests/test_exploit_lab_tier.py`: gate refusal with zero
  requests sent, proofs, FP-controls, minimal-proof guarantees.
- Registry +2 (`tier: exploit-lab`, `lab_only`, never tier0 — verified
  with `secai scan --dry-run`), STRATEGI +2 (F). Not built, with reasons:
  deserialization / path traversal (already engine playbooks), SQLi UNION
  extraction (extraction stays on HOLD), IDOR chain (existing playbooks +
  chain_planner).
- pytest 3759 -> 3794 passed (114 -> 178 subtests); Rust 68.

### Fixed — wave-12 reliability pass (no count change: 226 tools / 111 skills)

Found by automated sweeps over all 340 tool/skill CLIs (cp1252 console,
malformed inputs, every evidence-only skill run with its evidence
missing); each fix is locked by `tests/test_reliability_hardening.py`.

- **Zero-FP:** six header-family skills (`http-security-headers`,
  `cache-control-posture`, `clickjacking-protection-checker`,
  `csp-analyzer`, `hsts-preload-checker`, `xss-protection-header-checker`)
  reported "header absent" L1 leads when the evidence file did not exist.
  They now fail closed (exit 2, no claim). New invariant test: no
  evidence-only skill may claim anything from missing evidence.
- **Pipeline:** `cookie-scope` parsed the HTML evidence body as JSON and
  crashed on every real scan; it now reads the sibling `.headers` file.
- **Fail-closed inputs:** 14 CLIs raised a Python traceback on a missing,
  empty, binary or CRLF input file; they now exit 2 with a message.
- **Narrow console:** `chain_planner --help`, `ingest_gate`,
  `injection_guard`, `target_scout`, `agent_shield scan` no longer crash
  on a Windows cp1252 console. `target_scout` strips a UTF-8 BOM.
- **Quickstart truth:** `tools/lab_target.py` gained a CLI (`--port`,
  default 8777 as documented; `--bind`); `secai.py validate` without the
  Rust build now accepts the canonical `{ok, findings: [...]}` file.
- **Doc truth:** README (en/es/zh), SKILL.md counts had drifted (95/93
  skills, 200 tools, 301/336 scripts). Fixed, and
  `tests/test_doc_counts_truth.py` now derives the counts from the repo
  and fails on any stale count claim.
- pytest 3744 -> 3759 passed (31 -> 114 subtests); Rust 68.

### Added — wave-11 active-classes batch (3 skills + agent playbook, 108 -> 111 skills)

The active-probing classes enter the repo in two forms — deterministic
gated probes where possible, agent playbook where LLM judgment is the
tool:

- `xxe_probe_check` (active-probe, lab-only) — in-band XXE probe: two
  stateless POSTs (benign XML vs DOCTYPE+entity referencing a
  nonexistent canary path); response differential or canary echo =
  entity-processing lead. No target file is read, no OOB callback.
- `ldap_probe_check` (active-probe, lab-only) — LDAP filter injection
  differential (benign value vs wildcard `*`): status/body-ratio/
  error-signature change = lead. No data extraction.
- `upload_surface_check` (read-only) — multipart upload surface
  inventory (forms, file inputs, accept filters, action endpoints);
  zero uploads performed — active upload testing stays on the
  exploit-tier/lab path.
- `docs/HUNT-ACTIVE-CLASSES.md` — agent playbook for the classes that
  need LLM reasoning (file-upload progression, race-condition
  parallel-submit pattern, MFA/ATO flows with test accounts,
  business-logic invariants, captcha/rate measurement), with concrete
  request examples, the evidence contract, and the --lab / tier gates.
  Reference from AGENTS.md so mounted agents discover it.

- 16 new tests (zero-FP + fail-closed + lab-gate refusal): 3744 passed
  (+31 subtests), Rust 68 tests. Registry (2 lab_only entries) +
  verdict-audit curation added.

### Added — wave-10 deep-mine batch (1 tool + 1 skill, 225 -> 226 tools / 107 -> 108 skills)

Final mineable items from the deep pass over the reference hunt
libraries:

- `patch_guard_triage` — recover N-day bug classes from vendor patch
  diffs (unified diff): added security guards reveal the fixed bug
  class (bounds -> OOB, checked arithmetic -> integer overflow, locks
  -> race, zeroing -> info leak, refcount checks -> UAF, access
  checks -> missing authz), dangerous-call removals, and CVE/GHSA
  references as identity facts. Class is inferred, never claimed.
- `sharepoint_posture` — Microsoft SharePoint on-premises farm
  detection (/_layouts, /_api/web, X-SharePointHealthScore; strict
  product tokens) with build-version facts for cve-matcher and an
  open-API lead when /_api/web answers without auth.

- 10 new tests: 3728 passed (+31 subtests), Rust 68 tests. Registry +
  verdict-audit curation added.

### Added — wave-9 ops batch (4 new tools + 2 detection skills, 221 -> 225 tools / 105 -> 107 skills)

Four offline triage tools and two bounded-requests skills closing the
operations/DFIR layer (retest cycles, scope compliance, attacker-tool
output parsing, enterprise identity), built from scratch, stdlib-only:

- `retest_ledger` — diff two findings.json across runs: persisted /
  persisted-changed / fixed / new-lead / new-info with fixed-ratio
  (the retest-cycle states). Identity = tool+target+title (drift is
  documented, never guessed).
- `coverage_ledger` — scope compliance accounting: match touched
  targets (findings or URL lists) against the authorized scope
  (exact / suffix / wildcard / URL entries); out-of-scope hits are a
  compliance signal, thin coverage a status lead.
- `snaffler_log_triage` — triage Snaffler color-tagged output
  ({BLACK}/{RED} high-value leads, credential markers, sensitive file
  classes, low-tier inventory); format-tolerant, no credential value
  is ever echoed.
- `seatbelt_output_triage` — parse host-enumeration output sections:
  autologon plaintext credentials (value never echoed), AlwaysInstall
  Elevated both/single hive, weak UAC (EnableLUA=0, LATFP=1), LSA
  protection off, admin-group context. Hardened config stays clean.
- `entra_posture` — Microsoft Entra ID/M365 identity inventory via
  discovery (issuer login.microsoftonline.com, tenant-id facts) +
  legacy ADFS surface lead; generic "cloud identity" phrases never
  match.
- `ntlm_exposure_check` — WWW-Authenticate NTLM/Negotiate advertised
  over plain HTTP (interception/relay lead, high) vs HTTPS (inventory);
  Negotiate-only = good posture.

- 30 new tests (zero-FP controls + fail-closed per tool/skill):
  3718 passed (+31 subtests), Rust 68 tests. Registry + verdict-audit
  curation added for both skills.

### Added — wave-8 hunt batch (1 new tool + 10 detection skills, 220 -> 221 tools / 95 -> 105 skills)

One offline triage tool and ten bounded-requests detection skills
closing uncovered web/enterprise surfaces from the reference hunt
libraries, built from scratch, stdlib-only, zero-FP-gated:

- `tools/dom_sink_scan` — static DOM-XSS triage of JS/HTML artifacts:
  postMessage handlers that feed `event.data` into sinks without
  origin validation (strict `===` = mitigated, `indexOf`/`endsWith`
  = weak lead), and URL-derived data (hash/search) flowing into DOM
  sinks — the client-side half that server-side/WAF testing misses.
- `host_header_abuse_check` — canary X-Forwarded-Host vs baseline
  (differential): reflection into absolute URLs = reset/cache
  poisoning pre-check lead.
- `cache_poison_clue_check` — clue-level cache poisoning: cacheable
  response + canary reflection + replay still-served-with-marker;
  no-store or no reflection stays clean (zero-FP).
- `spring_actuator_surface` — exposed Spring Boot Actuator endpoints
  (strict `_links`/`propertySources`/octet-stream markers; 401 =
  protected).
- `laravel_surface` — exposed Laravel artifacts: /.env (critical),
  Ignition health-check (high), Telescope/Horizon (medium); SPA pages
  without markers stay clean.
- `nextjs_surface` — Next.js inventory (buildId) + dev-server-in-
  production indicator lead.
- `aspx_trace_surface` — exposed trace.axd / ELMAH error log (high)
  + X-AspNet-Version header inventory.
- `java_console_surface` — exposed Tomcat Manager / JBoss jmx+web
  console / WebLogic console (strict per-product signatures; 401 =
  protected).
- `saml_metadata_audit` — parse exposed SAML metadata (xml.etree):
  expired validUntil (medium), WantAssertionsSigned=false (high),
  http:// entityID (medium).
- `vcenter_posture` / `okta_posture` — enterprise appliance/identity
  posture: strict product tokens only ("vmware"/"vcenter"/"vsphere",
  issuer okta.com); generic phrases never match; version facts feed
  cve-matcher without CVE fabrication.

- 56 new tests (zero-FP controls + fail-closed per tool/skill):
  3688 passed (+31 subtests), Rust 68 tests. Registry entries +
  verdict-audit curation added for all 10 skills.

### Added — wave-7 triage batch (8 new tools, 212 -> 220)

Eight offline triage tools closing more gaps from the reference
libraries, built from scratch, stdlib-only, zero-network, fail-closed:

- `whoami_priv_triage` — parse `whoami /priv` (+ `/groups`) table and
  CSV output: dangerous token privileges (SeImpersonate/SeDebug/
  SeBackup/... ) with Enabled vs Disabled state, and local-admin
  group context. Standard-user output stays clean (zero-FP).
- `systeminfo_triage` — parse `systeminfo` output: Domain Controller
  host class, VM platform markers, missing/thin hotfix counts, and
  boot-time uptime vs explicit thresholds (--now/--min-hotfix/
  --max-uptime-days keep runs deterministic).
- `usb_device_triage` — inventory USB storage history from USBSTOR/
  Enum\USB registry dumps and setupapi.dev.log install blocks:
  device serials/friendly names, recent-install window, serial churn.
- `translate_proxy_triage` — detect translation-proxy phishing URLs
  (target-host.encode.translate.goog with _x_tr_* params, and the
  legacy translate.google.com/translate?...&u= redirect wrapper);
  plain translate.google.com URLs stay clean (zero-FP).
- `cme_log_triage` — triage CrackMapExec/netexec/nxc console output:
  successful auths, Pwn3d! admin markers, credential-dump indicators,
  SMB-signing-disabled findings, and lateral host spread. Failure-only
  runs stay clean (zero-FP).
- `pingcastle_report_triage` — schema-light parse of AD health reports
  (XML/HTML/JSON): health-score thresholds, risk-rule inventory, and
  risk-point totals. Healthy reports stay clean (zero-FP).
- `sigma_rule_triage` — lint Sigma YAML rules (multi-document, line-
  structure lint, no YAML dependency): missing detection/condition/
  level/logsource, broad "1 of them" conditions, bare-wildcard field
  values, deprecated status, placeholder titles.
- `nessus_report_triage` — aggregate Nessus v2 (.nessus XML) scans via
  xml.etree: per-severity totals, critical presence, high-per-host
  density, uncredentialed-scan caveat, host-count context.

### Improved — lnk_triage

- Parse the TrackerDataBlock (signature 0xA0000003): MachineID NetBIOS
  name + droid GUIDs of the creating machine are surfaced as IR
  evidence fields (`tracker_machine`, `tracker_droid`). Enrichment
  only — normal shortcuts keep a zero score (not an abuse signal).

- 49 new tests (zero-FP controls + fail-closed per tool): 3632 passed
  (+31 subtests), Rust 68 tests.

### Added — wave-6 triage batch (3 new tools, 209 -> 212)

Three offline triage tools closing more gaps from the reference
library (A-poc RedTeam/BlueTeam), built from scratch, stdlib-only,
zero-network, fail-closed:

- `script_assoc_audit` — audit Windows script file-association
  artifacts (.reg exports, reg query dumps, assoc/ftype commands) for
  handler hijacking on script extensions (.js/.jse/.vbs/.vbe/.wsf/
  .wsh/.hta/.bat/.cmd/.scr/.chm/.ps1): handler override vs the stock
  allowlist, unexpected binaries, handlers outside \Windows\, LOLBIN
  proxies (rundll32/regsvr32/...), and association-mutating commands.
  Escape-aware .reg value parsing (\\" and \\\\), section-aware.
- `link_spoof_triage` — detect link spoofing in HTML/JS artifacts: an
  anchor click handler calling preventDefault() then navigating to an
  absolute URL different from the displayed href (the PreventDefault
  technique), plus inline onclick navigation and window.status bar
  spoofing. Conjunction-gated so SPA routers and modal handlers with
  relative navigation stay clean (zero-FP).
- `scom_artifact_triage` — detect System Center Operations Manager
  credential-exposure artifacts (the SCOMDecrypt target surface):
  SecureData/SecureString blobs, plaintext <Password> fields (contents
  never echoed), RunAs registry keys, decryption-tool usage, and
  RunAs MP elements. Detection only — blob decryption needs host
  machine keys and is out of scope (honest note).

- 23 new tests (zero-FP controls + fail-closed per tool): 3583 passed
  (+31 subtests), Rust 68 tests.

### Added — wave-5 triage batch (3 new tools, 206 -> 209)

Three offline triage tools closing more gaps from the reference
library (A-poc RedTeam/BlueTeam), built from scratch, stdlib-only,
zero-network, fail-closed:

- `lnk_triage` — parse Windows Shell Link (.lnk) binaries (MS-SHLLINK
  from scratch) and score shortcut abuse: lolbin targets/arguments,
  encoded PowerShell cradles, UNC icon locations (rendered icons leak
  NetNTLM), UNC targets, and borrowed-icon disguise (the "6-pixel
  mspaint" shortcut trick).
- `hidden_account_triage` — detect local accounts hidden from the
  Windows Welcome screen via `Winlogon\SpecialAccounts\UserList`
  DWORD-0 entries (section-aware parsing for .reg exports, reg query
  dumps and PowerShell/reg add hide commands).
- `llmnr_pcap_scan` — detect name-resolution poisoning (Responder)
  in offline Ethernet pcaps: LLMNR (RFC 4795) and NBT-NS (RFC 1002)
  query/response pairing by transaction ID, flagging names answered
  by multiple hosts and single responders claiming many names.

- 25 new tests (zero-FP controls + fail-closed per tool): 3560 passed
  (+31 subtests), Rust 68 tests.

### Added — wave-4 triage batch (3 new tools, 203 -> 206)

Three offline triage tools closing more gaps from the reference
library (A-poc RedTeam/BlueTeam), built from scratch, stdlib-only,
zero-network, fail-closed:

- `defender_tamper_triage` — score Defender event/MPLog/command dumps
  for AV tampering (RTP disabled via EventID 5001, Set-MpPreference
  config flips, exclusions, AV process suspension, signature-store
  deletion, tamper protection off).
- `gpp_cpassword_triage` — detect embedded `cpassword` credentials in
  Group Policy Preferences XML (optional AES decryption with the
  published static key when a crypto package is available).
- `rdp_enable_triage` — score registry/event/command dumps for RDP
  enablement and hardening removal (fDenyTSConnections, NLA off,
  firewall 3389, session 1149 / logon type 10, non-standard listener
  port).

- 17 new tests (zero-FP controls + fail-closed per tool): 3535 passed
  (+31 subtests), Rust 68 tests.

### Added — wave-3 triage batch (3 new tools, 200 -> 203)

Three offline triage tools closing gaps mined from the reference
library (A-poc RedTeam/BlueTeam entries), built from scratch,
stdlib-only, zero-network, fail-closed:

- `html_smuggling_triage` — score an HTML page/document for
  smuggling patterns (msSaveOrOpenBlob, createObjectURL +
  data:/blob: anchor, JS-built download anchors, interaction-armed
  delivery, hidden iframe bootstrap, embedded base64 payloads).
- `unquoted_service_path_triage` — detect unquoted service paths
  with spaces (T1574.009) from JSON/NDJSON/sc-qc dumps; computes
  the deterministic candidate-exe chain; args-only spaces
  (svchost.exe -k ...) are NOT findings (zero-FP rule).
- `vm_artifact_triage` — score a text dump for VM/sandbox/analysis
  artifacts (guest processes, guest drivers, registry keys,
  hypervisor CPUID brands, VM MAC prefixes, analysis tools,
  sandbox paths) — pafish-style signature taxonomy.
- 20 new tests (zero-FP controls + fail-closed per tool): 3518
  total.

### Added — net-guard wired into the orchestrator scan path (tier0)

- `run_scan` tier0 now runs EVERY skill under the net-guard
  (`run_skill_guarded`) — network-layer enforcement of the request
  budget, closing the gap where a lying skill could overshoot
  `--max-requests` and only get caught by post-hoc accounting.
  Per-skill limit = remaining run budget (floor 1 so est=0 local
  skills still run at an exactly-exhausted budget); lab mode unchanged.
- `run_skill_guarded(..., caller_env)`: skill env (low-profile UA,
  proxy rotation) passes through; guard env is written LAST so a
  caller can never override/disable it.
- `secai scan --net-scope FILE` — scope enforcement (Phase 2-C) for the
  whole run; path validated early (fail-closed).
- Merged findings record `budget.net_guard=true` (audit trail).
- 1 new Rust e2e test (guarded tier0 + budget-exhausted edge): 68
  total.

### Added — net-guard scope check + anti-rebinding IP pinning (Phase 2-C)

- `core/net_guard_scope.py` — scope file (domains/ips/cidrs) +
  `resolve_pin`/`udp_pin`: resolve ONCE, verify the scope, connect to the
  chosen sockaddr (anti-DNS-rebinding); hosts outside the scope are rejected
  BEFORE resolution (DNS is never sent).
- `core/net_guard.py` — env `SECAI_NET_SCOPE_FILE`, default-deny while a
  scope is active, `scope-deny` audit lines with a reason, fail-closed
  deny-all when the scope file is missing/corrupt; `uninstall` is now
  identity-guarded (it only restores its own patch).
- Rust runner: `run_skill_guarded(..., scope_path)` + CLI
  `secai run --net-scope FILE`; 1 scope-deny e2e test (67 total).
- agent-shield: `core/net_guard_scope.py` added to the seal (19 files).
- 15 new python tests (scope match/deny/pin/dns-leak/fail-closed).

### Added — wave-2 triage batch (4 new tools, 196 -> 200)

Four offline triage tools closing the remaining wave-2 gaps mapped
from scratch, stdlib-only, zero-network, fail-closed):

- `qr_vcard_triage` — wave-2 quishing: score decoded QR **vCard/MECARD**
  payloads (brand-impersonation lures, shortener/IP/punycode URLs,
  MATMSG/SMSTO traps, oversized PHOTO blobs, instruction NOTES). Companion
- `doc_beacon_triage` — grade document **callback URLs**: OOXML external
  rel targets + RTF `\objdata` protocol tokens (ms-msdt/search-ms,
  Follina-class) scored for IP/punycode/shortener/lure signals.
  Complements `maldoc_triage` (which reports mere existence + remote
  template injection, T1221) by rating the callbacks themselves;
  RTF was previously uncovered.
  chains, cross-domain POSTs, credentials-in-URL, third-party script
  density, tracking pixels — all from the existing capture, zero fetches.
- `evtx_hunt` — carve-level **Windows Event Log hunt** on binary
  `.evtx`: UTF-16LE string extraction per 64 KiB chunk + indicator
  categories (tooling/recon/persistence/lateral/defense evasion).
  Honestly bounded: not a full EVTX parser; indicator leads only.

### Added — F66 queue completion: 2 banner skills + MCP prompt-injection playbook + net-guard runner (2 new skills, 93 -> 95)

The explicit F66 queue is cleared (3 of 4; the rest is a policy HOLD):

- `banner_oracle_ebs` + `banner_plex` — two banner/version detection skills (max 2 GETs, strict anti-FP tokens, no exposed version = CVE mapping NOT claimed); complete the Oracle EBS & Plex2Shell watchlist seeds; curated in verdict-audit (chain E via cve-matcher). 16 tests.
- `McpPromptInjectionPlaybook` (`mcp-prompt-injection`, tier-1 proof) — prompt-injection playbook for real MCP servers via JSON-RPC 2.0 (`initialize` must be alive, `tools/call` with a benign instruction canary, the `-safe` control tool must refuse); plus an MCP server simulator in `tools/lab_target.py` (`/mcp`). 3 differential tests (L3 proven / not-proven fail-closed / immune control).
- Rust net-guard runner (Phase 2-B continued, docs/CONTROLLED-NETWORK.md §3) — `core-rs/src/runner.rs::run_skill_guarded`: guard env injected + runner-owned budget file + fail-closed audit log verification (must exist, must have the `guard-install` line from `core/net_guard.auto_install_from_env`, every line valid JSON, `used <= limit`); CLI `secai run --net-budget N`. 7 Rust tests.
- agent-shield: the verifier itself is now locked too (`tools/agent_shield.py` is in WATCHED_FILES — modifying the verifier breaks the seal); the TOCTOU/unsigned-hash limits are documented honestly in docs/AGENT-SAFETY.md.

### Added — intel & DFIR reference batch (7 new tools, 189 -> 196)

A batch of 7 new offline triage tools under `tools/`, each closing a gap
scratch, stdlib-only, zero-network, fail-closed, emitting the triage
`findings.json` shape, each with a false-positive control test).

- `cryptojack_log_triage` — proxy/DNS log triage for cryptojacking: known pool keys, stratum ports/scheme, JSON-RPC mining tokens, long-uniform beacons.
- `vbs_decode_triage` — VBE/JScript.Encode decoder (format constants embedded; verified against the documented sample -> `MsgBox "Hello"`) + static triage of the decoded text (exec/download/obfuscation/persistence indicators). No execution.
- `misp_event_ingest` — MISP event JSON ingest: IOC catalog, in-scope matching (ips/domains/emails scope file), notable-tag escalation. Mirror of `stix_bundle_audit`.
- `canary_alert_triage` — Canarytoken alert (.eml/JSON webhook) triage: trigger + source context + memo, unparseable files reported for audit.

### Added — offensive capability expansion (13 new tools, 176 -> 189)

A batch of 13 new offline tools under `tools/` (11 red-team + 2 detection-
bridge). All stdlib-only, zero-network, deterministic, fail-closed, emitting
the single-door `findings.json` contract, each with a false-positive control
test. NO NEVER-LIST techniques (no DoS/persistence/worms/ransomware/mass-
exfil), no Docker, no new skills. 101 new tests; secrets/PoCs are redacted and
benign-marker-only.

- `jwt_crypto_attack` — offline JWT HS256 crack (L3 arithmetic) + RS->HS confusion + alg:none lead; recovered secret redacted.
- `bola_bfla_prover` — prove BOLA/BFLA from two-role captures (2xx + owner marker => L2; 403 => L0).
- `nosql_injection_analyzer` — NoSQL operator injection; differential bypass => L2, operator present => L1.
- `proto_pollution_scan` — static JS prototype-pollution sinks with real line numbers (L2/L1).
- `cors_poc_gen` — CORS exploit PoC-HTML from a confirmed finding (reflection+creds => L1; wildcard+creds => L0).
- `smuggling_desync_analyzer` — HTTP request-smuggling classifier (CL/TE ambiguity => L1; front/back divergence => L2).
- `ssrf_metadata_map` — SSRF -> cloud IMDS mapper, capability-gated (reachable => L1, else L0).
- `lfi_rce_playbook` — LFI->RCE ladder generator, benign markers only (lab-only L1).
- `ssti_exploit_plan` — engine-specific SSTI ladder generator, benign markers (lab-only L1).
- `iam_assume_chain` — AWS IAM multi-hop assume-role escalation to admin (>=2 hops => L2).
- `ai_redteam_score` — LLM jailbreak/indirect-injection corpus + transcript scorer (canary echo => L2; refused => L0; redacted).
- `detection_rule_gen` — generate Sigma + YARA rules from a finding (blue bridge).
- `attack_navigator_export` — export a MITRE ATT&CK Navigator layer (blue bridge).

### Repo hygiene

- Added community health files: `.github/SECURITY.md` (vulnerability
  reporting policy for secai itself), `.github/CODE_OF_CONDUCT.md`
  (Contributor Covenant 2.1), `.github/PULL_REQUEST_TEMPLATE.md`
  (house rules as a checklist), `.github/ISSUE_TEMPLATE/` (bug report,
  feature request, and a first-class **false positive report** form —
  FP reports tighten every detector's anti-FP floor).
- Added this `CHANGELOG.md`.
- **G6 delta-port wave opened** (source repos grew; 113 unported
  concepts found via a 3-tier evidence diff). Block 1 (#1001-#1030):
  `broken_link_scan` (#1010 — 23 tests, live-verified with real DoH +
  RDAP double evidence) + 6 METHODS sections (257-262). Suite
  3254 → 3277; badges follow the tool count.
- **Project renamed: `cyphron` → `secai`** (SECurity + Agentic/AI —
  short and searchable). Mechanical rename across 298 files: the CLI,
  binary, MCP tool names, findings-contract schema strings, docs, and
  community files. Old repo URLs redirect after the GitHub-side
  rename. Presentation is now English-first (`README.id.md` removed).
- Added `## Roadmap` and `install.sh` (one-command build + link).

- `README.md` (+ es/id/zh): capability map (what the port program
  built, grouped by domain), commands cheat-sheet, community section.
- **ABH mini-program** (concept source: awarexone/Agentic-Bug-Hunter,
  MIT): 8 new offline tools — `scope_gate`, `scope_aggregate`,
  `solidity_static_audit`, `token_rug_scan`, `hunt_pattern_db`,
  `submission_report` (worker wave) + `chain_planner`,
  `submission_gate` (coordinator). Web3 is a brand-new domain for the
  repo. Suite 3090 → 3254 (+31 subtests).
- `README.md`: added a capability map (what the port program built,
  grouped by domain) and a community section.

## [v0.1.0] — 2026-11-08

The detection-tooling milestone: a one-day, five-wave port program
processed **995 skill concepts** from four public GitHub security-skill
collections, triaged one by one (build from scratch / distill
methodology / out-of-domain). Result: **112 ported tools** (stdlib-only,
zero-network, fail-closed, concept attribution per tool), **250
suite that grew **2015 → 3093**.

### Capability map added by the port program (by domain)

| Domain | Tools (examples) |
|:---|:---|
| Log & event triage (Windows) | `sysmon_triage`, `win_logon_triage`, `win_auth_triage`, `win_persist_triage`, `account_manip_triage`, `dcsync_triage`, `kerberos_log_triage`, `ps_scriptlog_triage`, `applocker_policy_audit` |
| Log & event triage (Linux/K8s/Cloud) | `linux_auth_triage`, `linux_persist_scan`, `linux_cis_audit`, `linux_privesc_audit`, `aide_change_triage`, `k8s_audit_triage`, `k8s_podsec_audit`, `netpol_audit`, `psa_ns_audit`, `aws_config_audit`, `gcp_fw_audit`, `gcp_orgpolicy_audit`, `lambda_config_audit`, `etcd_config_audit`, `kubebench_ingest` |
| Network & PCAP | `zeek_beacon_scan`, `zeek_lateral_scan`, `zeek_front_scan`, `dns_log_triage`, `pcap_triage`, `netflow_parse`, `arp_pcap_scan`, `deauth_pcap_scan`, `pcap_triage` |
| Web, API & OAuth | `web_log_intrusion`, `waf_sqli_triage`, `webshell_triage`, `openapi_spec_audit`, `shadow_api_diff`, `graphql_depth_audit`, `oauth_redirect_audit`, `oauth_grant_audit`, `jwt_token_audit`, `brand_lookalike_scan`, `type_juggling_scan` |
| Malware & binary | `pe_import_scan`, `pe_mitigation_scan`, `elf_checksec`, `rust_binary_triage`, `crypto_constant_scan`, `rat_config_scan`, `maldoc_triage`, `pdf_triage`, `packer_scan`, `stego_triage`, `carve_scan`, `sqlite_forensics`, `killswitch_triage`, `ransom_artifact_triage` |
| Secrets & data | `secret_history_scan`, `secret_report_ingest`, `paste_triage`, `data_class_scan`, `browser_history_triage`, `zeroize_scan` |
| Supply chain & CI/CD | `supplychain_check`, `dep_confusion_check`, `pkg_typosquat_check`, `gha_workflow_audit`, `sarif_ingest`, `cspm_finding_ingest`, `stix_bundle_audit`, `slsa_provenance_audit`, `crypto_inventory_scan` |
| Vulnerability management | `vuln_sla_aging`, `vuln_exception_check`, `kev_gap`, `cvss_score`, `owasp_risk_rating`, `ssvc_triage`, `attack_coverage`, `asset_criticality_score`, `ioc_lifecycle_score` |
| Validation & reporting | `brocards_triage`, `triage_advisor`, `verify_gate`, `ingest_gate`, `log_chain_verify`, `report_pack`, `report_pdf` |

*(full list: `tools/` — every tool is a standalone CLI with a JSON
methodology distilled from the 800+ concepts that were not tool-shaped)*

- Anti-collision entry numbering across 33 parallel workers.
- Coordinator-only badge/README writes; full suite green before every
  push; CI verified by the coordinator (a wave-4 red CI — SQLite 3.46
  free-page behavior + POSIX-only tests — was reproduced via WSL and
  fixed with version-deterministic fixtures).
- GitHub Push Protection lesson codified: test fixtures containing
  secret-shaped strings are built at runtime, never as literals.

[Unreleased]: https://github.com/maulanawirawan/secai/compare/v0.1.0...HEAD
[v0.1.0]: https://github.com/maulanawirawan/secai/releases/tag/v0.1.0