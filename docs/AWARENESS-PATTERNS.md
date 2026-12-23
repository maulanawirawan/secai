# Awareness Patterns — lessons from real, verified findings

> **Educational purpose.** This document summarises vulnerability patterns
> we actually traced to the end (official diff of two versions, a mock
> server, a vuln/patched/non-target/honeypot matrix) and submitted as
> templates to projectdiscovery/nuclei-templates. All of them are
> **request-detectable, read-only** weaknesses — not exploits, with no
> destructive payloads.
>
> **Ground rules:** only for your own assets, a local lab, or targets with
> written permission (per AGENTS.md). These patterns were published by
> official vendor advisories — the point of this page is to help developers
> **recognise the pattern in their own code before someone else does**.

Format of each pattern: `Weakness → Why it happens → Detection signal → Fix → References`.

---

## Pattern 1 — JWT signing key hardcoded in the repo

- **Weakness:** the application signs JWTs with a key committed in
  `appsettings.json`. Anyone who reads the repo (public or leaked) can sign
  their own token offline and enter as admin — without ever logging in.
- **Why it happens:** the default config meant to make the app "easy to
  run" is never forced to change at startup. Signature validation still
  passes because the key really is correct — what is wrong is the **token's
  provenance**, not the maths.
- **Detection signal (in-band):** a request with a token signed with the
  default key → `200` + admin data, while a random token → `401`. The
  difference between the two statuses is the evidence.
- **Fix:** fail the startup when `SecurityKey` is still the placeholder;
  bind tokens to a server-side session so a token that was "never issued"
  is rejected even with a valid signature.
- **References:** CVE-2026-120442 (ape-volo-admin), fix `938f7ec`,
  template `nuclei-templates` PR maulanawirawan#17676 (CI clean).
  Equivalent patterns: a committed Laravel `SecretKey`/Flask `SECRET_KEY`.

## Pattern 2 — Middleware registered under a key that never matches

- **Weakness:** the framework registers auth middleware in the config under
  the key `'platformapi'` (a *URL prefix* name), while the framework infers
  the key from the *controller namespace* (`app\platform`). The key never
  matches → the auth middleware is **never executed** → the whole admin API
  is open.
- **Why it happens:** a gap between "the name written in the config" and
  "the name the framework uses for routing". There is no error — a config
  that does not match is silently ignored.
- **Detection signal (in-band):** an endpoint that should be protected
  answers `200 + data` to an anonymous request; after the patch, `401`
  before the controller.
- **Fix:** test "admin endpoints must return 401 to anonymous users" as a
  **unit/integration test** — a framework config change should break that
  test.
- **References:** CVE-2026-120446 (madong-admin-saas), fix `2a199a15`,
  PR#17675 (CI clean).

## Pattern 3 — A public route uses a serializer that leaks private fields

- **Weakness:** public endpoints (latest products, best sellers) use the
  same serialisation function as internal endpoints, so vendor-only fields
  come out too: download file links, purchase notes, the **commission value
  per product**, dashboard edit URLs complete with a nonce.
- **Why it happens:** one serializer for many contexts. The permission check
  lives on the *route*, not on the *field* — adding a public route does not
  automatically filter fields.
- **Detection signal (in-band):** a field whose value should be empty for a
  guest (`"edit_url":""` in the patched version) contains an absolute URL
  in the vulnerable version.
- **Fix:** separate the public serializer (a field allow-list) from the
  internal one; test anonymous responses as part of CI.
- **References:** CVE-2026-119485/119487 (Dokan Lite, patch 5.3.3 adds
  `can_view_private_product_data()`), PR#17673; a similar pattern in
  CVE-2026-121555 (Foxel — stream/thumbnail routes with no guard at all,
  PR#17674).

## Pattern 4 — A cache writes internal responses to public static files

- **Weakness:** a cache plugin stores the rendered output of **every**
  page, including internal pages whose response contains credentials
  (multisite `wp-activate.php` shows the username + plaintext password after
  activation). The cache file can then be read by anyone without logging
  in.
- **Why it happens:** the "pages the cache ignores" list does not include
  that page; the cache assumes every response = public content.
- **Detection signal (in-band):** the static cache file contains a marker
  that only appears on the result page (not the form) — for example
  `signup-welcome`. 404 = no problem; 200 + marker = proven.
- **Fix:** exclude auth/activation pages, a `pagenow` guard, and delete old
  caches on upgrade. Rotate the exposed credentials.
- **References:** CVE-2026-111464 (WP Fastest Cache, patch 1.5.4),
  PR#17671; now detected automatically by the skill
  `skills/cached_sensitive_files.py` (fail-closed, 2 GETs).

## Pattern 5 — Input printed raw on an error page

- **Weakness:** a user-supplied URL parameter is rendered without encoding
  on an error page → reflected XSS. Error pages are often "forgotten"
  because they are not considered part of the application.
- **Why it happens:** developer-made strings are printed directly; the
  framework does not escape `echo`/a non-autoescaping template engine on
  the error path.
- **Detection signal (in-band):** the reflection of a payload that was
  encoded in the URL appears **decoded** in the body, PLUS a **context
  anchor** of the target page (hardcoded class/tag) so it is not confused
  with an echo elsewhere.
- **Fix:** `esc_html()`/contextual encoding on every error path; test
  reflection on error pages, not only on the main pages.
- **References:** CVE-2026-120597 (Welcart e-Commerce, patch 2.12.7
  `esc_html`), PR#17672. An important technical lesson: the CI test
  honeypot echoes the decoded query — a reflection matcher without a
  context anchor will false-positive; test against `honey.scanme.sh` before
  claiming.

## Pattern 6 — An internal parameter opened to the public

- **Weakness:** a search query accepts an internal parameter (`post_type`)
  straight from the request without an allow-list. A guest forces the
  search onto an internal post type (`revision`) and reads
  drafts/autosaves that were never published.
- **Why it happens:** "sanitize" ≠ "authorize" — the value is cleaned
  (`sanitize_title`) but not **restricted** to the types that may be seen.
- **Detection signal (in-band):** the search response shows results for the
  internal type; the patched version empties the results (the type is
  stripped).
- **Fix:** an allow-list of *publicly_queryable* post types; do not accept
  the type from the request.
- **References:** CVE-2026-119495 (Better Search, patch 4.5.3 adds
  `get_allowed_post_types()`), PR#17669.

## Pattern 7 — A "user-friendly" flow that bypasses the nonce/validation

- **Weakness:** an AJAX action registered for guests
  (`wp_ajax_nopriv_...`) with a "skip the nonce because it came from a
  static URL" path and no ID validation — a guest can select/assign a
  membership plan that should not be available.
- **Why it happens:** a convenience door for one flow (checkout via URL)
  opens a logic branch that does not check *selectable or not*.
- **Detection signal (in-band):** the response redirects to the
  registration step (`vmstep=registration` in Location) for an ID that
  should be rejected; the patched version calls `wp_send_json_error`.
- **Fix:** one `is_selectable()` gate for ALL branches, including the URL
  path; never exempt the nonce on an action that changes session state.
- **References:** CVE-2026-39743 (WCFM Membership, patch 2.12.1 adds
  `wcfm_is_selectable_membership()`), PR#17670.

## Pattern 8 — The patched-vs-vulnerable differential is the only witness

- **Weakness (meta):** some fixes do not change the response at all (e.g.
  they only remove an `update_option` — CVE-2026-119509 ClickCease). Without
  an in-band witness, a scanner **must not** claim detection — which is why
  many big CVE stories cannot (and must not) become automatic templates:
  NetScaler 88771 (asynchronous execution via a maintenance script), Cisco
  FMC 20131 (a gadget chain that is not public).
- **Lesson:** before claiming "detected", first prove that the vulnerable
  server's response ≠ the patched response. If they are identical → stop,
  fail-closed. This document and the templates it references contain only
  patterns that passed the matrix: **vuln MATCH / patched NO / non-target
  NO / honeypot NO**.

## Pattern 9 — "Safe-for-convenience" default config is a weakness class of its own

- **The weakness repeated across Patterns 1-7:** default keys, config keys
  that are never verified, allow-lists that were never made, short cache
  exclude-lists. Almost none of the findings are complicated logic bugs —
  they are **defaults nobody ever questioned**.
- **Process fix:** add a "golden test" per auth/privacy path: anonymous
  users must be rejected (401/403/empty) on internal endpoints, public
  responses contain no internal fields, cache files contain no internal
  markers. These three tests prevent most of the patterns above from the
  first commit.

---

## Pattern → CWE class summary

| Pattern | CWE | SecAI finding class |
|---|---|---|
| 1 Hardcoded JWT key | CWE-798 | auth-bypass |
| 2 Middleware key mismatch | CWE-306 | missing-auth |
| 3 Leaky serializer | CWE-862 | exposure |
| 4 Sensitive cache file | CWE-538 | exposure |
| 5 Reflected XSS error page | CWE-79 | injection (reflected) |
| 6 Unrestricted post_type | CWE-862 | exposure |
| 7 Nonce-by-url bypass | CWE-352/CWE-862 | access-control |

The automatic skill born from this page: `skills/cached_sensitive_files.py`
(Pattern 4). The other patterns were submitted as detection templates to
`projectdiscovery/nuclei-templates` (PR links above) because they need
product-specific payloads; this page is their awareness version.
