# CONTROLLED NETWORK ENGINE (Phase 2-B) — Pre-Connect Budget Enforcement

Status: DESIGN + TESTED SKELETON (runner integration follows, see §5)
Inspired by reviewer B's critique: the request budget is currently enforced
post hoc (hard-fail after the run) + a pre-run projection. What was asked
for: enforcement BEFORE a connection is sent, for external processes
(skills).

## 1. The problem

- The Rust runner executes skills as Python subprocesses. The per-skill
  request budget is declared in the registry (safety class) and projected
  BEFORE the run, but the actual counting happens AFTERWARDS: findings rows
  are read + `requests` in the meta is compared with the projection. A
  leaking skill (bug, loop, untracked request) is only discovered once the
  requests have already reached the target.
- Real non-HTTP skill classes: `dns_light` (UDP 53 + raw AXFR over TCP) and
  `tls-heartbeat-overread` (TLS 1.2 custom socket). An HTTP-proxy-based
  control does NOT see either of them.

## 2. Options considered

| Option | Coverage | Decision |
|---|---|---|
| A. Local limiting proxy (single egress) | All HTTP via env proxy; metering + rejection before forwarding | REJECTED as the core: DNS/UDP/AXFR/custom TLS do not go through a proxy — two skill classes escape metering |
| B. Socket wrapper in the skill SDK (sitecustomize) | EVERY TCP+UDP socket; rejects BEFORE connect() | **CHOSEN** — the most fail-closed with full coverage; no extra network, no root, cross-platform |
| C. cgroup / Job Object | OS-level isolation | REJECTED: a Windows Job Object has no per-connection network filter; WFP needs a driver; Linux cgroup+iptables needs root; platform-locked |

Operator criterion: "the most fail-closed and simple". B covers every
socket class with ONE mechanism; A and C each leave a gap or need OS
infrastructure.

## 3. Architecture (Option B)

```
Rust runner (run_skill_with_env)
  env for the skill:
    SECAI_NET_GUARD=1
    SECAI_NET_BUDGET_FILE=<atomic JSON path, owned by the runner>
    SECAI_NET_AUDIT=<append-only JSONL path>
    PYTHONPATH=<root>;tools/net_guard   (Windows: ';', POSIX ':')
  after the skill finishes:
    verify that the audit log EXISTS and the skill stayed within budget
    -> audit log missing = hard-fail the skill (a skill that ran without
       the guard = cannot be assessed, like fetch failed)
        │
        ▼
Python skill process
  sitecustomize (auto-imported by Python at startup, from PYTHONPATH)
    when SECAI_NET_GUARD=1:
      patch socket.socket.connect / connect_ex / sendto
      patch socket.create_connection
  every connection attempt:
    1. read the budget file {limit, used} (atomic via os.replace)
    2. used >= limit  -> reject BEFORE connect (raise OSError)    [fail-closed]
       budget file missing/corrupt -> reject                       [fail-closed]
    3. allowed -> increment used (atomic replace) -> real connect
    4. write a JSONL audit line {ts, kind, host, port, allowed, used}
```

### Fail-closed policy (the ladder is not loosened)

1. `SECAI_NET_GUARD=1` + budget file absent/unreadable → EVERY outbound
   connection is rejected. An active guard without a budget contract =
   block.
2. Budget exhausted → the next connection is rejected. A skill that sees
   the rejection (exception) flows into its existing error path
   (unconfirmed/fail-closed) — NO excess connection gets through.
3. A skill run by the runner WITHOUT the wrapper's audit log → the runner
   marks a hard-fail (runner implementation: next phase).
4. DNS vs HTTP budget: the skeleton keeps ONE counter per skill process
   (matching the per-skill safety class in the registry). Splitting by kind
   (dns vs http) can be a later development, not a requirement.

### 6. Scope check + anti-rebinding IP pinning (Phase 2-C, 2026-11-14)

- `core/net_guard_scope.py` — a scope JSON file
  `{domains: [...], ips: [...], cidrs: [...]}` owned by the runner; env
  `SECAI_NET_SCOPE_FILE`. Without the env = the old behaviour (budget
  only).
- Default-DENY: hosts outside the scope are rejected **before
  resolution** — DNS for that host is never sent (opsec).
- **Anti-rebinding**: a hostname that passes is resolved ONCE via
  getaddrinfo, the resulting IP is re-verified against the scope (IP/CIDR
  mode), and the connect is made TO THE CHOSEN SOCKADDR — the HTTP library
  never re-resolves at the connect point. (The external critique "DNS
  rebinding pierces the pre-connect scope" never applied to net_guard — it
  is a budget guard, not a scope filter; this scope feature was born from
  that discussion and was designed pin-first from the start.)
- Fail-closed: scope env set but the file missing/corrupt = deny-all.
- Runner: `secai run --net-scope FILE --net-budget N ...` (env
  pass-through). The net_guard uninstall is now identity-guarded: it only
  restores attributes that are still our patch (state leaking between
  external patches is handled).

## Honest limits (documented, not hidden)

- This is a GUARD FOR THE PROCESS'S OWN MISTAKES (skill bug/loop/
  untracked), NOT an adversarial security sandbox: Python code that wants
  to can reload the pristine socket (importlib reset, ctypes, a new
  subprocess). Threat model = preventing MISTAKES, not fighting malicious
  code.
- Non-Python processes spawned by a skill (e.g. an external binary) are not
  patched; the runner never whitelists skills that spawn external network
  processes (the safety class rules still apply).
- The wrapper does not change the behaviour of a compliant skill: the
  budget is always >= the projected estimate (the runner sets the limit
  from the projection).

## 4. Module contract

- `core/net_guard.py`:
  - `install(budget_file, audit_file) -> callable` — installs the patch,
    returns an `uninstall()` function (for tests; a real process never
    uninstalls).
  - `try_take(budget_file, n=1) -> int|None` — takes n tokens atomically;
    None = rejected (budget exhausted / file missing / corrupt).
  - Patches: `socket.socket.connect`, `socket.socket.connect_ex`,
    `socket.socket.sendto`, `socket.create_connection`.
  - Idempotent: calling `install` twice does not stack patches.
- `tools/net_guard/sitecustomize.py`: a thin entry Python imports
  automatically; it only acts when `SECAI_NET_GUARD=1`.
- Runner (next phase): set the env + PYTHONPATH, verify the audit log per
  skill, hard-fail without a log.

## 5. Implementation status

- [x] Design (this document)
- [x] `core/net_guard.py` — patch + atomic budget + JSONL audit
- [x] `tools/net_guard/sitecustomize.py` — thin entry
- [x] `tests/test_net_guard.py` — budget ok/exhausted/missing, TCP+UDP,
      rejection BEFORE connect (the server only sees legitimate
      connections), idempotent, clean uninstall
- [x] Rust runner integration (env + audit log verification) — DONE
      2026-11-14: `core-rs/src/runner.rs::run_skill_guarded` — env
      `SECAI_NET_GUARD/SECAI_NET_BUDGET_FILE/SECAI_NET_AUDIT` + a
      PYTHONPATH merge (root + `tools/net_guard`); the audit MUST exist and
      MUST contain the `guard-install` line (proof the patch is installed —
      a marker from `core/net_guard.auto_install_from_env`), every line
      valid JSON, `used <= limit` — any violation = hard-fail.
      CLI: `secai run --net-budget N <skill...>`. 7 Rust tests (verify
      ok/missing/corrupt/no-marker + budget e2e + a skill deleting the
      audit e2e + budget 0 rejected).
- [x] Budget projection -> limit file in the runner — DONE 2026-11-14: the
      caller's projection becomes an atomic `{limit, used:0}` file owned by
      the runner; the final `used` is sanity-checked to be <= limit.
- [x] Wire net-guard into the orchestrator scan path — DONE 2026-11-14:
      `run_scan` in tier0 mode runs EVERY skill under net-guard
      (`run_skill_guarded`) — network limit = the run's remaining
      accounting budget (`max_requests - requests`; floor 1 so that local
      est=0 skills still run when the budget is exactly exhausted).
      Optional scope via `secai scan --net-scope FILE` (early fail-closed:
      the file must exist). The skill env (low-profile UA, proxy rotation)
      is carried as `caller_env` — the guard env is written LAST so a
      caller cannot override/disable it. Lab mode stays without the guard
      (lab classes have an unlimited estimate). Evidence:
      `budget.net_guard=true` in merged findings + a guarded Rust e2e test
      + an exhausted-budget test. Before this, a scan only counted requests
      after the fact (accounting) — network-layer enforcement was called a
      "roadmap" item in the code comments; it is now installed.
