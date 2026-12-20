# secai

**An open-source, evidence-first security engine that only reports findings it can prove.**

[![CI](https://github.com/maulanawirawan/secai/actions/workflows/ci.yml/badge.svg)](https://github.com/maulanawirawan/secai/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/maulanawirawan/secai)](https://github.com/maulanawirawan/secai/releases)
[![license](https://img.shields.io/badge/license-PolyForm%20NC%201.0.0-blue)](LICENSE.md)

**English** · [中文](README.zh.md) · [Español](README.es.md) <sub>(translations may lag behind this page)</sub>

---

## Why it exists

Most scanners print a long list of "possible" issues and leave the triage
to you. Many of those lines are noise, and a report built on them gets sent
back with *"impact not demonstrated"*.

secai takes the opposite approach:

- **Reportable vs. leads.** Every result is placed on an explicit evidence
  ladder. Only results backed by a working proof are marked
  `reportable: true`. Everything else is kept as a lead (`L1`) or a
  "checked, nothing found" line (`L0`), so nothing is silently skipped and
  nothing is dressed up.
- **One output contract.** Every skill and tool writes the same
  `findings.json` shape through one function (`core/findings.py`). The
  contract is implemented in Python and in the Rust core, and both are
  tested against the same fixtures (`core-rs/tests/contract_fixtures.json`).
  `secai validate` rejects malformed output.
- **No evidence, no claim.** Missing, empty or unreadable input exits with
  code `2` and produces no finding. Missing data is reported as unknown,
  never as clean.

### The evidence ladder

| Level | Meaning | Reportable |
|---|---|---|
| `L-x` | REJECTED: proven false positive | no |
| `L0` | OBSERVED: checked, nothing found | no |
| `L1` | SUSPECTED: a lead (inventory or posture) | no |
| `L2` | REPRODUCED: the lead reproduces | no |
| `L3` | DETERMINISTICALLY VERIFIED: working proof of concept | **yes** |
| `L4` | IMPACT VERIFIED: reached an object that isn't yours | **yes** |
| `L5` | BLIND VALIDATED: confirmed by a third party | **yes** |

## Features

All counts below are checked against the repository by
`tests/test_doc_counts_truth.py`, so they cannot drift.

- **113 detection skills** in `skills/`: recon, posture and exposure
  checks against a live target (headers, CORS, GraphQL, API docs, exposed
  files, cookie scope, and more). Each skill is a standalone CLI with a
  declared safety class (`read-only`, `1-request`, `bounded-requests`,
  `active-probe`, `state-changing`) and a request budget.
  `skills/registry.json` is an allowlist: a skill that isn't registered
  doesn't run.
- **239 offline triage tools** in `tools/`: evidence in, deterministic
  `findings.json` out, no network. They cover Windows event logs and
  Sysmon, Linux hardening, cloud and Kubernetes configs, OpenAPI/OAuth/JWT
  specs, binaries and documents, secrets, CI/CD supply chain, vulnerability
  prioritisation, and device-compromise checks (spyware indicators, BLE
  trackers, remote-access tools).
- **Rust core** in `core-rs/`: `secai validate` (contract check),
  `secai scan` (budgeted tier0 scan) and `secai merge` (cross-tool
  dedup). CI builds it and smoke-tests it in the Docker image.
- **MCP server** (`tools/mcp_server.py`) so Claude Code, Cursor or any MCP
  client can list and run skills. Lab-only skills and the `active-probe`,
  `credential-bearing` and `state-changing` classes are never exposed, and
  every result is validated against the contract before it is returned.
  [SKILL.md](SKILL.md) and [AGENTS.md](AGENTS.md) are the manuals for
  agents.
- **Local practice target** (`tools/lab_target.py`), bound to
  `127.0.0.1` only, so you can try every example without touching
  anyone else's system.

## Quickstart

Requirements: Python 3.10+ (standard library only) and git. The Rust core
and the MCP server are optional.

```bash
git clone https://github.com/maulanawirawan/secai && cd secai
python tools/lab_target.py          # terminal 1: practice target on 127.0.0.1:8777
```

In a second terminal:

<!-- example:readme-quickstart -->
```bash
python skills/banner_posture.py --url http://127.0.0.1:8777/ --save-raw evidence.html --out banner.json
python skills/http_security_headers.py --url http://127.0.0.1:8777/ --from-raw evidence.html --out headers.json   # expect: 8 temuan (2 AMAN) (0 request)
python secai.py validate headers.json   # expect: 8 findings valid
```
<!-- /example -->

Output:

```console
banner-posture: 1 temuan (0 AMAN) (1 request) -> banner.json
http-security-headers: 8 temuan (2 AMAN) (0 request) -> headers.json
[OK      ] headers.json: 8 findings valid against the contract
```

The first skill sends one request and saves the raw response. The second
skill judges that saved evidence and sends no requests. The validator then
checks the result against the contract. The rows in `headers.json`:

```
L1  low   Security header absent: Content-Security-Policy    reportable: false
L1  low   Security header absent: X-Frame-Options            reportable: false
L1  low   Security header absent: X-Content-Type-Options     reportable: false
L1  info  Security header absent: Referrer-Policy            reportable: false
L1  info  Security header absent: Permissions-Policy         reportable: false
L0  info  No version leak via Server                         reportable: false
L0  info  No version leak via X-Powered-By                   reportable: false
L1  low   Security headers posture: 0/5 present             reportable: false
```

Missing headers are leads, not vulnerabilities, so nothing here is
reportable. That is the intended behaviour.

These three commands are executed by `tests/test_quickstart_docs.py` in
CI on every pull request and every push to `main`. [docs/QUICKSTART.md](docs/QUICKSTART.md) has four more tested
examples: *no evidence, no claim*, offline triage, the lab-gated proof
tier, and taint analysis.

> **Language note:** some status lines are still in Indonesian:
> `temuan` = findings, `AMAN` = clear, `bukti` = evidence. An English
> output mode is on the [roadmap](#roadmap).

### Optional components

```bash
cargo build --release --manifest-path core-rs/Cargo.toml   # Rust core
pip install "mcp[cli]"                                     # MCP server
claude mcp add secai -- python tools/mcp_server.py         # register with Claude Code
python secai.py                                            # list all modes
```

Full prerequisites: [docs/INSTALL.md](docs/INSTALL.md).

## secai in practice

secai is young and has few users so far. I (the maintainer) use it for my
own security research and upstream detection work. Its rules are the same
ones I apply before reporting anything: a lead is not a finding until it is
proven, every detection ships with a control that must not fire, and every
candidate is checked for duplicates first (`tools/antidup_check.py`).

**Example: GitHub Security Advisory
[GHSA-p8r7-xv6q-xg48](https://github.com/L3MON4D3/LuaSnip/security/advisories/GHSA-p8r7-xv6q-xg48)**
(LuaSnip, High, CVSS 8.8, published 2026-12-09, credited reporter
`maulanawirawan`). LuaSnip's docs workflow ran pull-request code in a
privileged `pull_request_target` context.

- `tools/gha_workflow_audit.py` flags that workflow with two high
  `pr-target-checkout-head` leads (the `repository:` and `ref:` lines that
  check out pull-request code), a `pr-target-trigger` lead, and five
  unpinned actions.
- It reports nothing on the fixed workflow.
- The lead was then proven by hand in my own repository before it was
  reported, which is the lead-to-proof flow secai is built around.

You can reproduce the tool's part:

```bash
curl -sO https://raw.githubusercontent.com/L3MON4D3/LuaSnip/4714785287f47c4eb21243c455a765dff68a47e7/.github/workflows/push.yaml
python tools/gha_workflow_audit.py --file push.yaml --out before.json   # exit 1: 2 pr-target-checkout-head (high), 1 pr-target-trigger, 5 unpinned-action
curl -s -o fixed.yaml https://raw.githubusercontent.com/L3MON4D3/LuaSnip/fc5c6d637762d492c2313f09000b3ccd8c8f840f/.github/workflows/push.yaml
python tools/gha_workflow_audit.py --file fixed.yaml --out after.json   # exit 0: no findings
```

**Upstream detection work.** The same rules guide my contributions to
other projects: more than 100 merged pull requests in
[nuclei-templates](https://github.com/projectdiscovery/nuclei-templates),
ProjectDiscovery tools, [Sigma](https://github.com/SigmaHQ/sigma),
[Splunk security_content](https://github.com/splunk/security_content) and
[Azure Sentinel](https://github.com/Azure/Azure-Sentinel)
([list](https://github.com/search?q=author%3Amaulanawirawan+is%3Apr+is%3Amerged+-user%3Amaulanawirawan+-user%3Aastherontechnologies&type=pullrequests)).
I am a contributor to those projects, not a maintainer.

Using secai on your own project? Open an issue and tell me what worked and
what didn't. Real-world feedback is what the roadmap needs most.

## GitHub Action

The workflow audit is also a GitHub Action. Add it to any repository to
check its workflows on every pull request:

```yaml
name: workflow audit
on: [pull_request]
permissions:
  contents: read
jobs:
  secai:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262  # v4.4.0
      - uses: maulanawirawan/secai@v0.4.0
        with:
          fail-on: high   # high | medium | none
```

Findings appear as annotations on the changed workflow lines and as a
table in the job summary. `high` covers pull-request code checked out in
a `pull_request_target` job, script injection and `write-all` tokens;
`medium` adds unpinned actions, secrets in shell commands and the general
`pull_request_target` pattern. Every finding is a lead to verify, not a
proven vulnerability. The action needs nothing but the runner's Python.
secai's own CI runs it on this repository.

The action is covered by the same license as the rest of secai
(PolyForm Noncommercial): free for open-source and other noncommercial
use. For use in a commercial setting, please ask first.

## Safety

secai is for **authorized targets only**: your own systems, a local lab,
or a program that gives you explicit permission.

- **tier0 is passive by design.** It runs only `read-only`, `1-request`
  and `bounded-requests` skills, within a request budget that fails closed.
- **The exploit-proof tier is off by default.** The exploit-lab skills
  (`jwt_lab`, `ssrf_metadata_lab`) refuse to run unless the environment
  variable `LAB=1` is set. No command-line flag can replace it. Targets
  must be loopback; any other host also needs `LAB_REMOTE_ACK=<written
  reason>`. A refusal exits with code `2` before the first request
  (`core/lab_gate.py`).
- **The broader proof engine** (`tools/exploit_*`) refuses any target that
  is not explicitly marked `exploit_allowed`.
- **Some techniques are never available**, whatever flags are passed:
  denial of service, persistence and backdoors, worms, ransomware
  simulation, and mass exfiltration. See
  [docs/EXPLOIT-TIER.md](docs/EXPLOIT-TIER.md).
- **Honest egress.** secai identifies itself by default and has no
  evasion features.

Security issues in secai itself: see [SECURITY.md](.github/SECURITY.md)
(private disclosure).

## Roadmap

- [ ] **English output mode**: status lines and the mode board are still
      partly Indonesian; a `--lang en` option is planned.
- [ ] **Packaged install**: no `pyproject.toml` yet, so `pipx install` is
      not possible; today it is `git clone`, `install.sh`, or `docker build`.
- [x] **More report formats**: `tools/submission_report.py` drafts
      HackerOne, Bugcrowd, Intigriti and YesWeHack reports.
- [ ] **Deeper Web3 audits**: AST-level Solidity analysis beyond the
      current static-lead layer (`solidity_static_audit`).
- [ ] **Remediation hints** attached to each finding class.
- [ ] **Web dashboard** for findings, evidence and drift across programs.
- [ ] **Docs site** for the playbooks and quickstart.
- [x] **One-command install**: `install.sh` builds and links the `secai`
      binary.

Open work is tracked in [issues](https://github.com/maulanawirawan/secai/issues).
Known test-suite behaviour is documented in
[docs/KNOWN-ISSUES.md](docs/KNOWN-ISSUES.md).

## Contributing

Bug fixes, new detection skills, offline tools, false-positive reports and
docs are all welcome. [CONTRIBUTING.md](CONTRIBUTING.md) lists the
contracts a contribution must meet; every one of them is enforced by the
test suite:

```bash
python -m pytest tests/ -q
cargo test --release --manifest-path core-rs/Cargo.toml
```

- Bug: [bug report](.github/ISSUE_TEMPLATE/bug_report.md)
- A detector flagged something benign: [false positive report](.github/ISSUE_TEMPLATE/false_positive.md)
- Missing detection: [new detection request](.github/ISSUE_TEMPLATE/feature_request.md)

See also the [Code of Conduct](.github/CODE_OF_CONDUCT.md) and the
[changelog](CHANGELOG.md).

## Credits

- [Agentic-Bug-Hunter](https://github.com/awarexone/Agentic-Bug-Hunter)
  (MIT): concept source for the scope, chain-planning, Web3, memory and
  report tools (`scope_gate`, `chain_planner`, `solidity_static_audit`,
  `hunt_pattern_db`).
- Many offline tools were rebuilt from scratch from concepts in public
  security-skill collections (trailofbits/skills, SnailSploit/Claude-Red,
  and others). No code was copied.

Third-party components and data sources:
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## License

[PolyForm Noncommercial 1.0.0](LICENSE.md): free to use, study, modify and
share for noncommercial purposes. For commercial use, please
[open an issue](https://github.com/maulanawirawan/secai/issues) to ask
first.
