# secai

**Security checks that show their proof, or stay quiet.**

[![CI](https://github.com/maulanawirawan/secai/actions/workflows/ci.yml/badge.svg)](https://github.com/maulanawirawan/secai/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/maulanawirawan/secai)](https://github.com/maulanawirawan/secai/releases)
[![coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/maulanawirawan/secai/gh-pages/coverage-badge.json)](https://github.com/maulanawirawan/secai/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.10%2B%20%C2%B7%20no%20dependencies-3776AB)](https://github.com/maulanawirawan/secai/blob/main/pyproject.toml)
[![license](https://img.shields.io/badge/license-Apache%202.0-blue)](https://github.com/maulanawirawan/secai/blob/main/LICENSE)

**English** · [中文](https://github.com/maulanawirawan/secai/blob/main/README.zh.md) · [Español](https://github.com/maulanawirawan/secai/blob/main/README.es.md) <sub>(translations lag behind this page)</sub>

![Output of "secai demo": two proven exposures, one candidate dropped because a random path gave the same answer, and four Sigma rules hitting a Windows event log](https://raw.githubusercontent.com/maulanawirawan/secai/main/assets/media/demo.svg)

Run Sigma rules on Windows event logs, check a web host, or look through a
cloud, identity or supply chain export. One command, plain Python, nothing
else to install. Use it from a terminal, in CI, or from an AI agent over MCP.
Open source under Apache 2.0, for work and for fun.

## Try it

```bash
uvx secai-cli demo
```

The package is called `secai-cli`, the command `secai`. `pipx install secai-cli`
keeps it. The demo takes a second, runs on your computer only, and is the
picture above.

From a clone, the command is `python secai.py`:

<!-- example:readme-quickstart -->
```bash
python secai.py demo   # expect: PROVEN | expect: DROPPED
python secai.py hunt --log assets/demo/fake-captcha.evtx --rules assets/demo/rules   # -> exit 1 | expect: 4 findings
python secai.py check --self-test   # expect: every sample behaves as declared
python secai.py list saml   # expect: saml_response_audit
```
<!-- /example -->

## What it does

| Task | Command |
|---|---|
| **Hunt in Windows logs.** Your Sigma rules, directly on `.evtx` files, on any system | `secai hunt --log Security.evtx --rules sigma/rules/windows` |
| **Check a web host.** 63 own checks; each one also asks for a random path and drops itself if that matches too | `secai check --url https://your-host` |
| **Find account takeover.** Impossible travel, MFA fatigue, device codes, password spray in Entra or Okta sign-ins | `secai run idp_signin_triage --log signins.json` |
| **Rebuild what ran.** Prefetch, UserAssist, Run dialog, ShimCache, AmCache, then one timeline | `secai run win_exec_artifacts --hive NTUSER.DAT` |
| **Audit your pipeline.** Shared caches, foreign artifacts, OIDC trust; SBOM from nine lockfile formats | `secai run ci_trust_audit --dir .github/workflows` |
| **Look before you load.** Code in AI model files; secrets and old layers in container images | `secai run container_image_scan --image app.tar` |
| **Turn a lead into proof**, in a lab or with written permission: SSRF filters, CSRF, uploads, cache keys, JWT | `LAB=1 secai run ssrf_filter_matrix --url ...` |

`secai list WORD` finds the rest: 122 detection skills in `skills/` and 254
offline tools in `tools/`, most of which never touch the network. Each has its
own `--help` that says what it checks, what it does not, and which exit code
means what.

## Why you can trust a finding

Every result sits on an evidence ladder. Only a working proof is reportable.

| Level | Meaning | Reportable |
|---|---|---|
| `L-x` | rejected: proven false positive | no |
| `L0` | checked, nothing found | no |
| `L1`, `L2` | a lead; `L2` reproduces | no |
| `L3` | proven, with request and response or a working example | **yes** |
| `L4`, `L5` | impact shown, or confirmed by someone else | **yes** |

- **No evidence, no claim.** Unreadable, empty or missing input ends with exit
  code 2. It never ends in "clean".
- **Every check has a control that must stay silent**, and a test for it. The
  engine refuses to run a check file whose own samples fail.
- **What was not looked at is said.** Skipped rules, unreadable records and
  missing logs are listed in the report.

The readers are compared with the real thing, not only with own test files:

| Part | Compared with | Result |
|---|---|---|
| `.evtx` reader | the XML that Windows renders, published sample logs | 509 of 509 events identical |
| Sigma engine | rules of the public Sigma collection on their own sample logs | 474 of 474 rules hit |
| Sigma to KQL | 3,164 public rules | all converted; the queries were not run in a live workspace |
| Driver image hash | the digest inside the signature of 290 Windows drivers | 290 of 290 identical |
| YAML reader | a reference parser on 10,560 real files | 10,558 identical |

How to repeat this, and what it does not show: [docs/VERIFICATION.md](https://github.com/maulanawirawan/secai/blob/main/docs/VERIFICATION.md).

## For AI agents

`secai mcp` serves the passive skills to Claude Code, Cursor or any other MCP
client. Skills that actively probe, use credentials or change state are never
offered, and every result is validated before the agent sees it.

```bash
pipx install "secai-cli[mcp]"
claude mcp add secai -- secai mcp
```

[SKILL.md](https://github.com/maulanawirawan/secai/blob/main/SKILL.md) and [AGENTS.md](https://github.com/maulanawirawan/secai/blob/main/AGENTS.md) are the manuals for agents.

## GitHub Action

Checks your workflows on every pull request and marks the lines:

```yaml
- uses: maulanawirawan/secai@v0.5.1
  with:
    fail-on: high   # high | medium | none
```

The same check flagged the workflow behind
[GHSA-p8r7-xv6q-xg48](https://github.com/L3MON4D3/LuaSnip/security/advisories/GHSA-p8r7-xv6q-xg48)
(High, CVSS 8.8), which was then proven by hand and reported. You can repeat
the tool's part:

```bash
curl -sO https://raw.githubusercontent.com/L3MON4D3/LuaSnip/4714785287f47c4eb21243c455a765dff68a47e7/.github/workflows/push.yaml
secai run gha_workflow_audit --file push.yaml   # 2 pr-target-checkout-head (high)
```

## Limits

- It ships no rule collection and no exploit code. Bring your own Sigma rules.
- 63 web checks are a start, not a replacement for a large template scanner.
- Python is slower than a compiled hunter: about 8,000 events per second when
  reading, less with thousands of rules. Good for one host or one incident,
  not for a data lake.
- It is young and has few users. A report of what did not work helps most.

## Safety

For systems you own, a local lab, or a target that gave you permission.

- The default scan is passive and has a request budget.
- Proof skills refuse to run without the environment variable `LAB=1`; a host
  other than your own computer also needs `LAB_REMOTE_ACK=<written reason>`.
  No option replaces either.
- Denial of service, persistence, worms, ransomware simulation and mass data
  theft are not available, whatever is passed.
- `python tools/lab_target.py` starts a deliberately vulnerable site on
  `127.0.0.1:8777` to practise on.

Security problems in secai itself: [SECURITY.md](https://github.com/maulanawirawan/secai/blob/main/.github/SECURITY.md).

## Contributing

The easiest start is a new web check: one JSON file, no Python.

```json
{
  "id": "my-service-open", "name": "My service without a login", "severity": "high",
  "description": "What it means.", "recommendation": "What to do.",
  "request": {"path": "/api/status"},
  "match": {"all": [{"status": [200]}, {"json": {"path": "service", "equals": "my"}}]},
  "tests": {"match": [{"status": 200, "body": "{\"service\": \"my\"}"}],
            "no_match": [{"status": 200, "body": "{}"}]}
}
```

Put it in `assets/checks/my-service-open.json` and run
`python secai.py check --self-test`. For everything else see
[CONTRIBUTING.md](https://github.com/maulanawirawan/secai/blob/main/CONTRIBUTING.md), the [skill roadmap](https://github.com/maulanawirawan/secai/blob/main/docs/SKILL-ROADMAP.md)
and the [open issues](https://github.com/maulanawirawan/secai/issues).
[More tested examples](https://github.com/maulanawirawan/secai/blob/main/docs/QUICKSTART.md) · [Install options](https://github.com/maulanawirawan/secai/blob/main/docs/INSTALL.md) · [Changelog](https://github.com/maulanawirawan/secai/blob/main/CHANGELOG.md)

## Credits and licence

Concepts for the scope, planning and report tools come from
[Agentic-Bug-Hunter](https://github.com/awarexone/Agentic-Bug-Hunter) (MIT);
others were rebuilt from ideas in public security collections, without copying
code. Data sources: [THIRD-PARTY-NOTICES.md](https://github.com/maulanawirawan/secai/blob/main/THIRD-PARTY-NOTICES.md).

[Apache License 2.0](https://github.com/maulanawirawan/secai/blob/main/LICENSE): use, change and share it, at work too. Versions up
to v0.4.0 were published under PolyForm Noncommercial and stay under it.
