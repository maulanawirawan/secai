# HUNT — Active Classes Playbook (agent guidance)

Guidance for an AGENT (LLM) testing vulnerability classes that **cannot**
become a deterministic tool: they need state, credentials, timing, or a
judgement of context. The working pattern: the agent reads this playbook +
the examples below, reasons about an AUTHORISED target, and produces
evidence — findings still have to go through the `findings.json` contract +
`verify_gate` ("no proof, no report" still applies).

## Mandatory rules (not negotiable)

1. Authorised targets only (your own / written permission / lab).
2. **LAB by default** — every state-changing probe requires `--lab / LAB=1`
   (the `rate_limit_validator` fail-closed pattern); the tier0 orchestrator
   never runs these classes.
3. The NEVER-LIST stands: DoS, persistence/backdoor, worm, ransomware-sim,
   mass exfiltration — rejected under any flag.
4. Bounded: a minimal number of requests, one benign payload, stop when the
   endpoint dies.
5. Prove first, report later: a finding without a reproducible PoC = still
   a LEAD, not a claim.

## 1. File Upload (RCE/XSS via upload) — lab-only

What to look for: weak server-side validation (extension/MIME/magic
bytes), a storage path that gets executed, file names that are not
randomised.

Example progression (ordered benign → aggressive):
```http
POST /upload HTTP/1.1
Content-Type: multipart/form-data; boundary=sec

--sec
Content-Disposition: form-data; name="f"; filename="notes.txt"
Content-Type: text/plain

benign-content-0192837
--sec--
```
Then change it: `notes.php` / `notes.svg` (payload `<svg onload=...>`) /
`notes.phtml`; try a double extension `notes.jpg.php`; try content-type
spoofing (an image with PHP content). **Evidence**: the uploaded file can be
accessed and is EXECUTED/rendered (capture the URL + response). For the
static inventory use `skills/upload_surface_check.py` (read-only).

## 2. Race Condition (double-spend / limit bypass) — lab-only

What to look for: an operation that should be atomic but is
checked-then-acted on (balance, code redemption, vote, transfer limit).

Pattern: send N IDENTICAL requests almost simultaneously (thread pool
10-20, one payload, the same endpoint). Compare the aggregate result:
`balance -N` while `the balance was only used once` = evidence.
```python
# pattern: send simultaneously (not sequentially) — small N, lab only
from concurrent.futures import ThreadPoolExecutor
with ThreadPoolExecutor(20) as ex:
    results = list(ex.map(lambda _: http_post_identical(), range(20)))
```
**Evidence**: responses reporting success more than once for an object that
should allow it once. The endpoint must belong to a TEST account, not
another user.

## 3. MFA / 2FA bypass — lab-only, your own test account

7 common patterns: MFA not enforced on sensitive endpoints; OTP bruteforce
(no rate limit); response tampering (`"success": false` re-sent in the
request body as true); skip-flow (POST straight to the step-3 URL); static/
predictable OTP; a password reset that immediately drops MFA; a
remember-device token reusable across accounts. **Evidence**: the complete
login → bypass → data access flow, recorded request by request.

## 4. Account Takeover / Forgot-password — lab-only

Patterns: the reset link uses the Host header (see `host_header_abuse_check`
→ continue by hand with a canary host in a test email); the token never
expires / is not bound to the user (test: user A's token used for user B);
enumeration (the response "email sent" vs "email not found"); a weak OTP.
`docs/disclosed` style: always test with 2 test accounts (attacker/victim).

## 5. Business Logic — LLM-guided (cannot be automated)

Method: (1) understand the normal flow first (buy → pay → receive);
(2) list the invariants that SHOULD hold (amount = price × qty; total
>= 0; consistent currency; role decided on the server); (3) test each
invariant with a benign violation (qty -1, price 0, swapped step order, a
step replayed with another account's parameters). **Evidence**: a
transaction that violates the invariant, recorded in full.

## 6. Captcha / Rate limit — measure, do not attack

`skills/rate_limit_validator.py` (active-probe, --lab): measure whether a
limit exists (429/lockout/delay). A client-side captcha bypass = manual
analysis (is the captcha checked by the server? is the token reusable? is
the parameter passed on?).

## 7. XXE / LDAP injection — automatic differential probes

`skills/xxe_probe_check.py` and `skills/ldap_probe_check.py`
(active-probe, --lab): benign vs single-payload differential → LEAD.
Full extraction (file read, attribute dump) = the exploit-tier path.

## Closing

Every finding from this playbook goes into `findings.json` like any other
skill: severity from proven impact, honest confidence, `lab_only: true` for
anything reproduced only in the lab. Deterministic tools remain the first
layer — this playbook is a reasoning layer on top of them, not a
replacement.
