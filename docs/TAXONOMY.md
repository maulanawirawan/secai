# secai taxonomy

What secai can check today and what it still has to build. Every
entry belongs to one skill and has a coverage status. **Names only,
no procedures or payloads.** Last reviewed: December 2026.

Data: [`taxonomy.json`](taxonomy.json) (same IDs). Build order:
[SKILL-ROADMAP.md](SKILL-ROADMAP.md).

## How to read it

- `[x]` covered: a secai module checks this today.
- `[ ]` with *(partial)*: a module checks part of it, or only gives
  a lead. `[ ]` alone: not built yet.
- *Modules* are the files in `skills/` and `tools/` behind the
  coverage. The status follows the checks each module implements;
  it is not a promise that a module finds every case. Lab playbooks
  (`exploit_playbooks`) count, but only run on targets you own.
- **(U)** marks an underrated entry: rarely discussed, often decisive.
- IDs are stable and never reused. `taxonomy.json` lists every
  removed ID under `retired` with the reason.

## What belongs here

- Only capabilities that secai can implement with its own code. No
  third-party tool is listed. A product is named only when it is the
  thing being examined: a target, a log source or a file format.
- Not listed: certifications, communities, laws, office processes,
  physical work, and offensive work that secai refuses (implants,
  evasion, denial of service, weaponised exploits).

## Coverage

| Area | Skills | Covered | Partial | Missing |
|---|---:|---:|---:|---:|
| [Web](#web) | 33 | 287 | 104 | 221 |
| [API](#api) | 5 | 37 | 9 | 27 |
| [Recon](#recon) | 8 | 31 | 16 | 48 |
| [Code](#code) | 5 | 18 | 9 | 26 |
| [Supply chain](#supply-chain) | 4 | 31 | 13 | 10 |
| [Cloud](#cloud) | 5 | 52 | 49 | 101 |
| [Containers](#containers) | 3 | 39 | 8 | 12 |
| [AI](#ai) | 3 | 18 | 4 | 13 |
| [Mobile](#mobile) | 2 | 2 | 13 | 21 |
| [Active Directory](#active-directory) | 3 | 36 | 33 | 40 |
| [Windows](#windows) | 5 | 40 | 15 | 15 |
| [Linux](#linux) | 2 | 19 | 11 | 15 |
| [macOS](#macos) | 1 | 1 | 3 | 13 |
| [Network](#network) | 7 | 25 | 19 | 59 |
| [Detection](#detection) | 9 | 58 | 27 | 21 |
| [Threat intelligence](#threat-intelligence) | 2 | 13 | 1 | 4 |
| [Forensics](#forensics) | 6 | 31 | 14 | 46 |
| [Malware](#malware) | 5 | 34 | 10 | 32 |
| [Reverse engineering](#reverse-engineering) | 1 | 0 | 0 | 6 |
| [Firmware](#firmware) | 2 | 1 | 3 | 22 |
| [Crypto](#crypto) | 4 | 7 | 2 | 28 |
| [Web3](#web3) | 1 | 3 | 1 | 0 |
| [Wireless](#wireless) | 3 | 0 | 6 | 15 |
| [ICS](#ics) | 1 | 0 | 0 | 12 |
| [Automotive](#automotive) | 1 | 1 | 3 | 2 |
| [Healthcare](#healthcare) | 1 | 0 | 0 | 3 |
| [Data](#data) | 1 | 1 | 0 | 0 |
| [Governance](#governance) | 4 | 10 | 4 | 14 |
| [Vulnerability management](#vulnerability-management) | 1 | 33 | 2 | 3 |
| [Workflow](#workflow) | 1 | 20 | 0 | 2 |
| **Total** | **129** | **848** | **379** | **831** |

A missing entry is often one test case of a skill, not a skill of
its own. Count skills, not entries, when you plan work.

## Removed entries

| Reason | Entries |
|---|---:|
| Not something a skill can check (process, law, certification, community, concept) | 1,050 |
| Named a third-party tool, product or library | 1,029 |
| Same meaning as another entry | 732 |
| Offensive work that secai refuses to build | 300 |
| Needs lab hardware or physical presence | 255 |
| Generated filler without a real technique behind it | 226 |
| No evidence that it exists | 38 |
| Wrong label | 24 |
| A mode of another skill, not a skill of its own | 19 |

## Web

### Authorization and object access tests

16 covered, 12 partial, 11 missing. Input: two or more roles.
Modules: `api_property_scan`, `bola_bfla_prover`, `exploit_playbooks`.

- [x] `TX-0451` API authorization testing
- [x] `TX-0452` BOLA detection
- [x] `TX-0453` BFLA detection
- [x] `TX-0454` Mass assignment detection
- [x] `TX-0473` IDOR testing
- [x] `TX-0866` Authentication bypass
- [x] `TX-0867` Authorization bypass
- [x] `TX-1295` BOLA testing
- [x] `TX-1296` BFLA testing
- [x] `TX-1297` Mass assignment testing
- [x] `TX-2387` IDOR (Insecure Direct Object Reference)
- [x] `TX-2391` Privilege escalation (horizontal, vertical)
- [ ] `TX-2392` Forced browsing *(partial)*
- [ ] `TX-2394` IDOR via UUID *(partial)*
- [x] `TX-2395` IDOR via sequential ID
- [ ] `TX-2396` IDOR via hash *(partial)*
- [ ] `TX-2397` IDOR via filename *(partial)*
- [ ] `TX-2398` IDOR via email *(partial)*
- [ ] `TX-2399` IDOR via username *(partial)*
- [ ] `TX-2400` IDOR via phone number *(partial)*
- [ ] `TX-2401` IDOR via token *(partial)*
- [ ] `TX-2402` IDOR via UUID v1 (timestamp-based) **(U)**
- [ ] `TX-2403` IDOR via base64-encoded ID **(U)**
- [ ] `TX-2404` IDOR via hash length extension **(U)**
- [ ] `TX-2406` IDOR via nested resource *(partial)* **(U)**
- [x] `TX-2407` IDOR via HTTP method override **(U)**
- [ ] `TX-2408` IDOR via JSON patch **(U)**
- [ ] `TX-2409` IDOR via bulk endpoint *(partial)* **(U)**
- [ ] `TX-2410` IDOR via export endpoint *(partial)* **(U)**
- [ ] `TX-2411` IDOR via PDF generation endpoint **(U)**
- [ ] `TX-2412` IDOR via email template **(U)**
- [ ] `TX-2413` IDOR via webhook **(U)**
- [x] `TX-2414` Mass assignment via JSON **(U)**
- [ ] `TX-2415` Mass assignment via XML **(U)**
- [ ] `TX-2416` Mass assignment via form **(U)**
- [ ] `TX-2418` Mass assignment via YAML **(U)**
- [ ] `TX-2419` Mass assignment via prototype pollution **(U)**
- [ ] `TX-2627` GraphQL IDOR *(partial)*
- [x] `TX-5454` Authorization matrix replay testing

### Business logic test planner

0 covered, 3 partial, 13 missing. Input: endpoint list, own test account.
Modules: `exploit_playbooks`.

- [ ] `TX-0475` Business logic abuse testing *(partial)*
- [ ] `TX-0864` Business logic exploitation *(partial)*
- [ ] `TX-2425` Payment logic bypass
- [ ] `TX-2426` Price manipulation
- [ ] `TX-2427` Quantity manipulation
- [ ] `TX-2428` Currency manipulation
- [ ] `TX-2429` Coupon abuse *(partial)*
- [ ] `TX-2430` Referral abuse
- [ ] `TX-2431` Discount stacking
- [ ] `TX-2432` Cart manipulation
- [ ] `TX-2433` Order manipulation
- [ ] `TX-2434` Refund abuse
- [ ] `TX-2435` Chargeback abuse
- [ ] `TX-2436` Subscription abuse
- [ ] `TX-2437` Trial abuse
- [ ] `TX-2438` Feature flag bypass

### CSRF prover (token, SameSite, content type)

14 covered, 5 partial, 4 missing. Input: captured request, two sessions.
Modules: `cookie_flags_aggregate`, `cookie_scope`, `cors_checker`, `csrf_prover`, `exploit_playbooks`, `form_csrf_checker`, `graphql_active_check`.

- [x] `TX-0463` CSRF testing
- [ ] `TX-0855` CSRF exploitation *(partial)*
- [x] `TX-2179` Classic CSRF
- [x] `TX-2180` CSRF via GET
- [x] `TX-2181` CSRF via POST
- [x] `TX-2182` CSRF token bypass (missing, predictable, weak)
- [ ] `TX-2183` CSRF token fixation
- [x] `TX-2184` CSRF via JSON (content-type confusion)
- [x] `TX-2185` CSRF via form enctype
- [x] `TX-2186` CSRF via multipart
- [x] `TX-2187` CSRF via CORS misconfig
- [ ] `TX-2188` CSRF via SameSite bypass *(partial)*
- [ ] `TX-2189` CSRF via subdomain
- [ ] `TX-2190` CSRF via cookie tossing *(partial)*
- [x] `TX-2191` Login CSRF
- [ ] `TX-2192` Logout CSRF *(partial)*
- [x] `TX-2193` SameSite=None + no Secure **(U)**
- [x] `TX-2194` SameSite=Lax bypass via top-level GET **(U)**
- [x] `TX-2195` Cookie tossing via subdomain **(U)**
- [ ] `TX-2198` CSRF via 307 redirect preserving POST **(U)**
- [ ] `TX-2199` CSRF via form action override **(U)**
- [x] `TX-2200` CSRF via method override (_method=POST) **(U)**
- [ ] `TX-2630` GraphQL CSRF *(partial)*

### Cache poisoning and deception prober

24 covered, 3 partial, 7 missing. Input: authorised host, own cache key.
Modules: `cache_key_prober`, `cache_poison_clue_check`, `exploit_playbooks`, `header_reflection_matrix`, `host_header_abuse_check`.

- [x] `TX-1305` Cache poisoning testing
- [x] `TX-2538` Web cache poisoning
- [x] `TX-2539` Web cache deception
- [x] `TX-2540` Cache key confusion
- [ ] `TX-2541` Cache key injection
- [x] `TX-2542` Cache poisoning via unkeyed header **(U)**
- [x] `TX-2543` Cache poisoning via unkeyed query **(U)**
- [x] `TX-2544` Cache poisoning via unkeyed cookie **(U)**
- [ ] `TX-2545` Cache poisoning via unkeyed method **(U)**
- [ ] `TX-2546` Cache poisoning via unkeyed body *(partial)* **(U)**
- [x] `TX-2547` Cache poisoning via host header
- [x] `TX-2548` Cache poisoning via X-Forwarded-Host **(U)**
- [x] `TX-2549` Cache poisoning via X-Forwarded-Scheme **(U)**
- [x] `TX-2550` Cache poisoning via X-Original-URL **(U)**
- [x] `TX-2551` Cache poisoning via X-Rewrite-URL **(U)**
- [ ] `TX-2552` Cache poisoning via X-Forwarded-For *(partial)* **(U)**
- [x] `TX-2553` Cache poisoning via Referer
- [x] `TX-2554` Cache poisoning via User-Agent
- [ ] `TX-2555` Cache poisoning via Accept-Encoding
- [x] `TX-2556` Cache poisoning via Accept-Language
- [x] `TX-2558` Cache poisoning via fat GET **(U)**
- [x] `TX-2559` Cache poisoning via parameter cloaking **(U)**
- [ ] `TX-2560` Cache poisoning via HTTP/2
- [ ] `TX-2561` Cache poisoning via CDN-specific headers **(U)**
- [ ] `TX-2565` Cache poisoning via reverse-proxy cache quirks
- [x] `TX-2569` Web cache deception via path confusion **(U)**
- [x] `TX-2570` Web cache deception via extension **(U)**
- [x] `TX-2571` Web cache deception via delimiter **(U)**
- [x] `TX-2577` Web cache deception via semicolon **(U)**
- [ ] `TX-2578` Web cache deception via dot *(partial)* **(U)**
- [x] `TX-2579` Web cache deception via slash **(U)**
- [x] `TX-2580` Web cache deception via backslash **(U)**
- [x] `TX-2581` Web cache deception via encoded slash **(U)**
- [ ] `TX-2582` Web cache deception via encoded dot **(U)**

### Content, parameter and virtual host discovery

9 covered, 3 partial, 3 missing. Input: authorised host, own wordlist.
Modules: `archive_url_checker`, `console_exposure_checker`, `file_exposure_checker`, `js_endpoints`, `laravel_surface`, `param_probe_checker`, `robots_txt_surface`, `security_txt`, `sitemap_disclosure_checker`, `sourcemap_exposure_checker`, `wayback_history`, `well_known_exposure_checker`.

- [x] `TX-0738` Parameter discovery
- [ ] `TX-0739` Hidden directory discovery *(partial)*
- [ ] `TX-0740` Content discovery *(partial)*
- [ ] `TX-0741` Virtual host discovery **(U)**
- [x] `TX-1876` Web archive mining
- [x] `TX-1921` Sitemap.xml / robots.txt analysis
- [x] `TX-1922` Security.txt / humans.txt analysis
- [x] `TX-1923` Well-known URI enumeration (/.well-known/*)
- [x] `TX-1930` Web archive replay to find removed endpoints that still respond **(U)**
- [ ] `TX-1971` Recursive content discovery *(partial)* **(U)**
- [x] `TX-1978` JavaScript file enumeration
- [x] `TX-1979` Source map discovery (.map files) **(U)**
- [ ] `TX-1983` Parameter mining from JavaScript bundles **(U)**
- [x] `TX-5240` Source code and build artifact leakage (source maps, .git, .env, OpenAPI)
- [ ] `TX-5432` Web crawler and link extractor

### Declarative check engine with our own template format

1 covered, 0 partial, 0 missing. Input: authorised host, check files.
Modules: `check_engine`.

- [x] `TX-5434` Template-driven vulnerability check engine

### File upload validation tests

11 covered, 2 partial, 12 missing. Input: authorised upload endpoint.
Modules: `exploit_playbooks`, `upload_surface_check`, `upload_validation_matrix`.

- [x] `TX-0471` File upload testing
- [ ] `TX-0842` Archive exploitation
- [x] `TX-0857` File upload exploitation
- [x] `TX-2133` Stored XSS via SVG
- [ ] `TX-2136` Stored XSS via filename
- [x] `TX-2263` Unrestricted file upload
- [x] `TX-2264` Extension bypass (.php, .phtml, .php3, .php4, .php5, .php7, .phar, .pht, .phps)
- [x] `TX-2265` Double extension (.jpg.php, .php.jpg)
- [x] `TX-2266` Null byte injection (.php%00.jpg) **(U)**
- [x] `TX-2267` Content-type bypass
- [x] `TX-2268` Magic bytes bypass (GIF89a, JPEG header)
- [ ] `TX-2269` Polyglot file (image + PHP) *(partial)* **(U)**
- [ ] `TX-2270` .htaccess upload **(U)**
- [ ] `TX-2271` .user.ini upload **(U)**
- [ ] `TX-2272` web.config upload
- [ ] `TX-2273` Filename injection
- [x] `TX-2274` Path traversal via filename
- [ ] `TX-2275` Race condition upload **(U)**
- [ ] `TX-2276` Zip slip via upload **(U)**
- [x] `TX-2277` SVG upload → XSS **(U)**
- [ ] `TX-2278` PDF upload → XSS **(U)**
- [ ] `TX-2280` Exif injection
- [ ] `TX-2282` Polyglot GIF+JS *(partial)* **(U)**
- [ ] `TX-2290` ImageTragick (CVE-2016-3714) **(U)**
- [ ] `TX-2291` Ghostscript RCE via upload **(U)**

### HTTP desync prober

9 covered, 3 partial, 19 missing. Input: authorised host, raw sockets.
Modules: `smuggling_clue_checker`, `smuggling_desync_analyzer`.

- [ ] `TX-1303` HTTP request smuggling testing *(partial)*
- [x] `TX-2508` CL.TE
- [x] `TX-2509` TE.CL
- [x] `TX-2510` TE.TE
- [x] `TX-2511` CL.CL
- [ ] `TX-2512` H2.CL **(U)**
- [ ] `TX-2513` H2.TE **(U)**
- [ ] `TX-2516` HTTP/2 downgrade smuggling **(U)**
- [x] `TX-2517` Request smuggling via chunked encoding
- [x] `TX-2518` Request smuggling via content-length
- [x] `TX-2519` Request smuggling via transfer-encoding
- [x] `TX-2520` Request smuggling via obfuscation
- [x] `TX-2521` Request smuggling via whitespace
- [ ] `TX-2522` Request smuggling via header injection
- [ ] `TX-2523` Request smuggling via CRLF **(U)**
- [ ] `TX-2524` Client-side desync (CSD) **(U)**
- [ ] `TX-2525` Pause-based desync **(U)**
- [ ] `TX-2526` HTTP/2 header injection **(U)**
- [ ] `TX-2527` HTTP/2 pseudo-header smuggling **(U)**
- [ ] `TX-2528` Request smuggling via chunk extension **(U)**
- [ ] `TX-2529` Request smuggling via trailer **(U)**
- [ ] `TX-2530` Request smuggling via obs-fold **(U)**
- [ ] `TX-2532` Request smuggling via space before colon *(partial)* **(U)**
- [ ] `TX-2533` Request smuggling via tab before colon *(partial)* **(U)**
- [ ] `TX-2534` Request smuggling via double colon **(U)**
- [ ] `TX-2535` Request smuggling via unicode **(U)**
- [ ] `TX-2536` Request smuggling via null byte **(U)**
- [ ] `TX-5577` 0.CL desync **(U)**
- [ ] `TX-5578` CL.0 desync **(U)**
- [ ] `TX-5579` TE.0 desync **(U)**
- [ ] `TX-5580` Expect header desync **(U)**

### MFA and passkey flow audit

1 covered, 4 partial, 2 missing. Input: own test account, WebAuthn options JSON.
Modules: `account_recovery_audit`, `mfa_step_prover`.

- [ ] `TX-0102` FIDO2/WebAuthn enforcement *(partial)*
- [x] `TX-1290` MFA bypass testing
- [ ] `TX-2359` MFA rate limit bypass *(partial)*
- [ ] `TX-2384` MFA bypass via response manipulation *(partial)* **(U)**
- [ ] `TX-2385` MFA bypass via race condition **(U)**
- [ ] `TX-2386` MFA bypass via backup code brute **(U)**
- [ ] `TX-5575` Passkey and phishing-resistant MFA downgrade *(partial)* **(U)**

### OAuth and OpenID Connect live checks

7 covered, 2 partial, 4 missing. Input: authorised client, capture.
Modules: `exploit_playbooks`, `oauth_redirect_audit`.

- [ ] `TX-0156` Refresh token rotation
- [x] `TX-0460` OAuth flow review
- [x] `TX-1287` OAuth testing
- [x] `TX-2344` OAuth misconfig (redirect_uri, state, scope, PKCE)
- [ ] `TX-2345` OAuth token leakage *(partial)*
- [x] `TX-2346` OAuth implicit flow issues<br>*Legacy.* RFC 9700 (January 2025) advises clients against the implicit grant; authorization code with PKCE replaces it. ([source](https://www.rfc-editor.org/rfc/rfc9700.html))
- [x] `TX-2375` OAuth redirect_uri bypass via open redirect **(U)**
- [x] `TX-2376` OAuth state parameter bypass **(U)**
- [ ] `TX-2377` OAuth PKCE downgrade *(partial)* **(U)**
- [ ] `TX-2378` OAuth token leakage via Referer **(U)**
- [x] `TX-5218` Open redirect hunting (including OAuth token theft chains)
- [ ] `TX-5548` OAuth and OpenID Connect client implementation
- [ ] `TX-5568` ConsentFix lure (pasted OAuth authorization code) **(U)**

### Out-of-band interaction server for blind bugs

0 covered, 1 partial, 1 missing. Input: own callback host.
Modules: `exploit_playbooks`.

- [ ] `TX-2129` Blind XSS
- [ ] `TX-5438` Out-of-band interaction server (DNS, HTTP, SMTP) *(partial)*

### Password reset and recovery flow audit

5 covered, 3 partial, 6 missing. Input: own test account.
Modules: `account_recovery_audit`, `exploit_playbooks`, `host_header_abuse_check`, `mfa_step_prover`.

- [x] `TX-1283` Username enumeration
- [x] `TX-2360` Password reset poisoning (Host header) **(U)**
- [x] `TX-2361` Password reset token prediction
- [x] `TX-2362` Password reset token leakage (Referer) **(U)**
- [ ] `TX-2363` Password reset race condition **(U)**
- [ ] `TX-4860` Password policy bypass
- [ ] `TX-4861` Password complexity bypass
- [ ] `TX-4862` Password length bypass
- [ ] `TX-4863` Password expiration bypass
- [ ] `TX-4864` Password lockout bypass
- [ ] `TX-4865` Password reset abuse *(partial)*
- [x] `TX-4868` Password reset enumeration
- [ ] `TX-5228` Password reset and account recovery flaw hunting *(partial)*
- [ ] `TX-5229` Account takeover path mapping and chaining *(partial)*

### Race condition sender

4 covered, 1 partial, 5 missing. Input: own test account, lab.
Modules: `exploit_playbooks`.

- [x] `TX-0474` Race condition testing
- [x] `TX-0823` Race condition exploitation
- [x] `TX-2420` Race condition (TOCTOU)
- [x] `TX-2421` Race condition via parallel requests
- [ ] `TX-2422` Race condition via HTTP/2 single-packet attack **(U)**
- [ ] `TX-2423` Race condition via last-byte sync **(U)**
- [ ] `TX-2424` Race condition via connection warming **(U)**
- [ ] `TX-2449` Race condition via HTTP/3 **(U)**
- [ ] `TX-2450` Race condition via WebSocket **(U)**
- [ ] `TX-5455` Synchronised request sender for race testing *(partial)*

### SAML response signature and parser checks

1 covered, 13 partial, 1 missing. Input: captured SAML response.
Modules: `entra_posture`, `okta_posture`, `saml_metadata_audit`, `saml_response_audit`.

- [ ] `TX-0159` SAML assertion validation *(partial)*
- [ ] `TX-0160` SAML signing certificate rotation *(partial)*
- [x] `TX-0161` IdP metadata validation
- [ ] `TX-0162` SSO misconfiguration detection *(partial)*
- [ ] `TX-1288` SAML testing *(partial)*
- [ ] `TX-1289` SSO testing *(partial)*
- [ ] `TX-2348` SAML signature bypass *(partial)*
- [ ] `TX-2349` SAML replay *(partial)*
- [ ] `TX-2350` SAML XML signature wrapping *(partial)* **(U)**
- [ ] `TX-2351` SAML comment injection *(partial)* **(U)**
- [ ] `TX-2352` SAML XXE *(partial)* **(U)**
- [ ] `TX-2353` SAML relay *(partial)*
- [ ] `TX-2354` SAML to XSS
- [ ] `TX-2355` SSO bypass *(partial)*
- [ ] `TX-5587` SAML parser differential *(partial)* **(U)**

### SQL, NoSQL, command and header injection checks

25 covered, 0 partial, 22 missing. Input: authorised endpoint or captured requests.
Modules: `api_fuzz_lab`, `exploit_playbooks`, `hpp_differential`, `ldap_probe_check`, `nosql_injection_analyzer`, `taint_engine`, `xss_reflect_check`, `xxe_probe_check`.

- [x] `TX-0465` SQL injection testing
- [x] `TX-0466` NoSQL injection testing
- [x] `TX-0467` Command injection testing
- [x] `TX-0470` XXE testing
- [x] `TX-0852` SQL injection exploitation
- [x] `TX-0856` XXE exploitation
- [x] `TX-0859` Command injection exploitation
- [x] `TX-0861` LDAP injection exploitation
- [x] `TX-0862` NoSQL injection exploitation
- [x] `TX-1292` Input validation testing
- [x] `TX-1298` LDAP injection testing
- [ ] `TX-1299` XPath injection testing
- [x] `TX-2086` SQL injection (union, blind boolean, blind time, error-based, stacked, out-of-band)
- [x] `TX-2087` NoSQL injection (MongoDB, CouchDB, Redis)
- [x] `TX-2090` Command injection (OS command)
- [ ] `TX-2091` Argument injection
- [x] `TX-2092` Code injection
- [ ] `TX-2095` Template injection in email
- [ ] `TX-2096` Log injection
- [x] `TX-2097` CRLF injection
- [x] `TX-2098` Header injection
- [ ] `TX-2099` Email header injection
- [ ] `TX-2100` SMTP injection
- [ ] `TX-2101` IMAP injection
- [ ] `TX-2102` XQuery injection
- [ ] `TX-2103` ORM injection
- [ ] `TX-2104` HQL injection
- [ ] `TX-2105` JPQL injection
- [ ] `TX-2107` Second-order SQLi (payload stored, triggered elsewhere) **(U)**
- [ ] `TX-2108` SQLi via ORDER BY column name **(U)**
- [ ] `TX-2109` SQLi via LIMIT/OFFSET **(U)**
- [ ] `TX-2110` SQLi via JSON path **(U)**
- [ ] `TX-2111` SQLi via XML **(U)**
- [ ] `TX-2112` SQLi via HTTP header (User-Agent, Referer, X-Forwarded-For) **(U)**
- [ ] `TX-2113` SQLi via cookie **(U)**
- [ ] `TX-2114` SQLi via filename (upload) **(U)**
- [x] `TX-2115` NoSQL injection via $where, $regex, $ne **(U)**
- [x] `TX-2116` NoSQL injection via JSON body **(U)**
- [x] `TX-2117` LDAP injection via wildcard **(U)**
- [ ] `TX-2118` XPath injection via boolean **(U)**
- [ ] `TX-2123` Log injection for XSS via a log viewer **(U)**
- [x] `TX-2124` CRLF injection for response splitting **(U)**
- [ ] `TX-2125` CRLF injection for cache poisoning **(U)**
- [x] `TX-5206` HTML injection hunting
- [x] `TX-5211` Remote code execution (RCE) hunting
- [x] `TX-5696` HTTP parameter pollution
- [x] `TX-5697` CSV and formula injection

### SSRF filter bypass and protocol matrix

35 covered, 4 partial, 20 missing. Input: authorised fetch endpoint, own callback.
Modules: `exploit_playbooks`, `payload_lab`, `ssrf_filter_matrix`, `ssrf_metadata_lab`, `ssrf_metadata_map`, `taint_engine`.

- [x] `TX-0462` SSRF testing
- [x] `TX-0527` SSRF-to-metadata detection
- [x] `TX-0854` SSRF exploitation
- [x] `TX-1353` Cloud metadata service abuse
- [ ] `TX-2017` DNS rebinding *(partial)*
- [x] `TX-2201` Basic SSRF
- [x] `TX-2202` Blind SSRF (out-of-band)
- [x] `TX-2203` SSRF via URL parser confusion
- [ ] `TX-2204` SSRF via DNS rebinding *(partial)* **(U)**
- [x] `TX-2205` SSRF via redirect
- [x] `TX-2206` SSRF via gopher
- [x] `TX-2207` SSRF via dict
- [ ] `TX-2208` SSRF via file **(U)**
- [x] `TX-2209` SSRF via ftp
- [ ] `TX-2210` SSRF via LDAP
- [ ] `TX-2211` SSRF via SMTP
- [x] `TX-2212` SSRF to cloud metadata (169.254.169.254, metadata.google.internal)
- [x] `TX-2213` SSRF to internal services
- [ ] `TX-2214` SSRF to Redis
- [ ] `TX-2215` SSRF to Memcached
- [ ] `TX-2216` SSRF to Elasticsearch
- [ ] `TX-2217` SSRF to Docker API
- [ ] `TX-2218` SSRF to Kubernetes API
- [ ] `TX-2219` SSRF to AWS ECS metadata
- [x] `TX-2220` SSRF to Azure IMDS
- [x] `TX-2221` SSRF to GCP metadata
- [x] `TX-2222` SSRF to Alibaba metadata
- [x] `TX-2223` SSRF to DigitalOcean metadata
- [x] `TX-2224` SSRF via IPv6 (::1, ::ffff:127.0.0.1)
- [x] `TX-2225` SSRF via decimal IP (2130706433) **(U)**
- [x] `TX-2226` SSRF via octal IP (0177.0.0.1) **(U)**
- [x] `TX-2227` SSRF via hex IP (0x7f.0.0.1) **(U)**
- [x] `TX-2228` SSRF via IPv4-mapped IPv6
- [ ] `TX-2229` SSRF via wildcard DNS names that resolve to loopback *(partial)* **(U)**
- [x] `TX-2230` SSRF via @ in URL
- [x] `TX-2231` SSRF via fragment
- [x] `TX-2232` SSRF via semicolon
- [x] `TX-2233` SSRF via backslash
- [x] `TX-2234` SSRF via URL encoding
- [x] `TX-2235` SSRF via double encoding
- [x] `TX-2236` SSRF via unicode
- [ ] `TX-2237` SSRF via CRLF in URL
- [ ] `TX-2238` SSRF via host header
- [ ] `TX-2239` SSRF via X-Forwarded-Host
- [ ] `TX-2240` SSRF via Referer
- [x] `TX-2241` SSRF via webhook
- [ ] `TX-2242` SSRF via PDF generator
- [ ] `TX-2243` SSRF via image fetcher
- [ ] `TX-2244` SSRF via XML parser
- [ ] `TX-2245` SSRF via SVG
- [ ] `TX-2247` SSRF via gopher + Redis → RCE **(U)**
- [ ] `TX-2248` SSRF via gopher + FastCGI → RCE **(U)**
- [ ] `TX-2249` SSRF via dict + Memcached **(U)**
- [ ] `TX-2251` SSRF via redirect chain to bypass an allowlist *(partial)* **(U)**
- [x] `TX-2252` SSRF via IPv6 zone ID **(U)**
- [x] `TX-2253` SSRF via 0.0.0.0 **(U)**
- [x] `TX-2254` SSRF via [::] **(U)**
- [x] `TX-2255` SSRF via shortened loopback address (127.1, 127.0.1) **(U)**
- [x] `TX-3164` GCP metadata abuse

### Serialized object parser and gadget surface

7 covered, 11 partial, 19 missing. Input: captured blob, source tree.
Modules: `deser_blob_triage`, `exploit_playbooks`, `taint_engine`.

- [x] `TX-0469` Deserialization testing
- [x] `TX-0824` Deserialization exploitation
- [ ] `TX-2465` Java deserialization gadget chains *(partial)*
- [ ] `TX-2466` PHP deserialization gadget chains *(partial)*
- [x] `TX-2467` Python pickle deserialization **(U)**
- [x] `TX-2468` Python yaml deserialization **(U)**
- [ ] `TX-2469` Ruby Marshal deserialization *(partial)* **(U)**
- [ ] `TX-2470` .NET deserialization *(partial)*
- [ ] `TX-2471` Node.js deserialization *(partial)* **(U)**
- [ ] `TX-2472` JSON deserialization *(partial)*
- [ ] `TX-2473` XML deserialization
- [ ] `TX-2474` Hessian deserialization
- [ ] `TX-2475` Kryo deserialization
- [ ] `TX-2476` AMF deserialization
- [ ] `TX-2477` Java deserialization via JRMP **(U)**
- [ ] `TX-2478` Java deserialization via RMI **(U)**
- [x] `TX-2479` Java deserialization via JNDI **(U)**
- [x] `TX-2482` Java deserialization via JNDI + LDAP **(U)**
- [ ] `TX-2483` Java deserialization via JNDI + RMI **(U)**
- [ ] `TX-2484` Java deserialization via JNDI + CORBA **(U)**
- [ ] `TX-2485` Java deserialization via JNDI + DNS **(U)**
- [ ] `TX-2486` Java deserialization via JNDI + IIOP **(U)**
- [ ] `TX-2487` Java deserialization via JNDI + LDAPS **(U)**
- [ ] `TX-2490` PHP deserialization via phar **(U)**
- [ ] `TX-2491` PHP deserialization via session **(U)**
- [ ] `TX-2492` PHP deserialization via cookie *(partial)* **(U)**
- [ ] `TX-2493` PHP deserialization via __wakeup **(U)**
- [ ] `TX-2494` PHP deserialization via __destruct **(U)**
- [ ] `TX-2495` PHP deserialization via __toString **(U)**
- [ ] `TX-2499` Ruby YAML.load *(partial)* **(U)**
- [ ] `TX-2500` .NET BinaryFormatter *(partial)* **(U)**<br>*Legacy.* Removed from the runtime in .NET 9, where it always throws; .NET Framework still includes it. ([source](https://learn.microsoft.com/en-us/dotnet/standard/serialization/binaryformatter-migration-guide/))
- [ ] `TX-2501` .NET LosFormatter *(partial)* **(U)**
- [ ] `TX-2502` .NET ObjectStateFormatter *(partial)* **(U)**
- [ ] `TX-2503` .NET NetDataContractSerializer **(U)**
- [ ] `TX-2504` .NET SoapFormatter **(U)**
- [x] `TX-5460` Serialized object parser and inspector
- [ ] `TX-5581` React Server Components deserialization (CVE-2025-55182)

### XSS and client-side sink analysis

10 covered, 3 partial, 30 missing. Input: HTML/JS evidence, authorised endpoint.
Modules: `dom_sink_scan`, `exploit_playbooks`, `payload_lab`, `proto_pollution_scan`, `xss_reflect_check`.

- [x] `TX-0464` XSS testing
- [x] `TX-0853` XSS exploitation
- [x] `TX-1293` Output encoding testing
- [x] `TX-2126` Reflected XSS
- [ ] `TX-2127` Stored XSS
- [x] `TX-2128` DOM-based XSS
- [ ] `TX-2130` Mutation XSS (mXSS)
- [ ] `TX-2134` Stored XSS via Markdown
- [x] `TX-2139` XSS via postMessage
- [ ] `TX-2142` XSS via CSS injection
- [ ] `TX-2143` XSS via iframe srcdoc
- [ ] `TX-2144` XSS via data URI *(partial)*
- [ ] `TX-2145` XSS via javascript URI *(partial)*
- [ ] `TX-2146` XSS via base tag injection **(U)**
- [ ] `TX-2147` XSS via meta refresh **(U)**
- [ ] `TX-2148` XSS via form action hijack
- [x] `TX-2150` XSS via prototype pollution **(U)**
- [ ] `TX-2151` XSS via AngularJS sandbox escape
- [ ] `TX-2152` XSS via React dangerouslySetInnerHTML
- [ ] `TX-2153` XSS via Vue v-html
- [ ] `TX-2154` XSS filter bypass (encoding, case, tag variation, event handler) *(partial)*
- [ ] `TX-2156` DOM clobbering **(U)**
- [ ] `TX-2158` Mutation XSS via HTML sanitizer bypass **(U)**
- [x] `TX-2159` XSS via postMessage origin check bypass **(U)**
- [ ] `TX-2161` XSS via CSS exfiltration (keylogger via CSS) **(U)**
- [ ] `TX-2162` XSS via SVG use element **(U)**
- [ ] `TX-2163` XSS via MathML **(U)**
- [ ] `TX-2164` XSS via XML namespace confusion **(U)**
- [ ] `TX-2165` XSS via iframe srcdoc + sandbox escape **(U)**
- [ ] `TX-2166` XSS via formaction attribute **(U)**
- [ ] `TX-2167` XSS via details/summary ontoggle **(U)**
- [ ] `TX-2168` XSS via marquee onstart **(U)**
- [ ] `TX-2169` XSS via video/audio onerror **(U)**
- [ ] `TX-2170` XSS via object data **(U)**
- [ ] `TX-2171` XSS via embed src **(U)**
- [ ] `TX-2172` XSS via link rel=stylesheet **(U)**
- [ ] `TX-2175` XSS via script src with data URI **(U)**
- [ ] `TX-2176` XSS via import() in module **(U)**
- [ ] `TX-2177` XSS via WebAssembly **(U)**
- [ ] `TX-2178` XSS via Trusted Types bypass **(U)**
- [x] `TX-5205` DOM-based vulnerability hunting
- [x] `TX-5456` DOM source and sink tracing
- [ ] `TX-5586` DoubleClickjacking **(U)**

### CORS policy checks

12 covered, 1 partial, 3 missing. Input: authorised endpoint.
Modules: `cors_checker`, `cors_origin_matrix`, `cors_poc_gen`, `exploit_playbooks`.

- [x] `TX-0479` CORS policy review
- [x] `TX-1301` CORS misconfiguration testing
- [x] `TX-2583` CORS misconfig (wildcard)
- [x] `TX-2584` CORS misconfig (origin reflection) **(U)**
- [x] `TX-2585` CORS misconfig (null origin) **(U)**
- [x] `TX-2586` CORS misconfig (subdomain trust) **(U)**
- [x] `TX-2587` CORS misconfig (regex bypass) **(U)**
- [x] `TX-2588` CORS misconfig (prefix/suffix match) **(U)**
- [x] `TX-2589` CORS misconfig (protocol downgrade) **(U)**
- [x] `TX-2590` CORS misconfig (port bypass) **(U)**
- [ ] `TX-2591` CORS misconfig (unicode bypass) *(partial)* **(U)**
- [ ] `TX-2592` CORS misconfig (backslash bypass) **(U)**
- [x] `TX-2593` CORS misconfig (trailing dot) **(U)**
- [ ] `TX-2594` CORS misconfig (trailing slash) **(U)**
- [x] `TX-2595` CORS misconfig (case sensitivity) **(U)**
- [ ] `TX-2596` CORS misconfig (null byte) **(U)**

### CSP bypass analysis

1 covered, 2 partial, 2 missing. Input: response headers, script inventory.
Modules: `csp_analyzer`.

- [x] `TX-0478` CSP enforcement
- [ ] `TX-1302` CSP bypass testing *(partial)*
- [ ] `TX-2137` XSS via JSONP
- [ ] `TX-2155` CSP bypass (JSONP, Angular, base-uri, unsafe-eval) *(partial)*
- [ ] `TX-2196` CSRF via JSONP endpoint **(U)**

### Framework, CMS and console posture

31 covered, 6 partial, 0 missing. Input: authorised host.
Modules: `antibot_posture`, `aspx_trace_surface`, `banner_oracle_ebs`, `banner_plex`, `banner_posture`, `brotli_stack_surface`, `cached_sensitive_files`, `console_exposure_checker`, `crawler_attribution`, `debug_page_detector`, `directory_listing_detector`, `exploit_playbooks`, `favicon_fingerprint`, `gitlab_posture`, `http_method_allow_checker`, `infra_config_audit`, `insecure_defaults`, `internal_info_leak_checker`, `java_console_surface`, `js_library_version_checker`, `laravel_surface`, `magento_surface`, `nextjs_surface`, `ntlm_exposure_check`, `php_posture`, `proto_pollution_scan`, `server_version_disclosure`, `sharepoint_posture`, `spring_actuator_surface`, `taint_engine`, `tech_fingerprint`, `vcenter_posture`, `waf_fingerprint`, `wordpress_rest_surface`, `wp_plugin_surface`, `wp_posture`, `xmlrpc_surface`.

- [x] `TX-0487` Bot management
- [x] `TX-0713` Technology fingerprinting
- [x] `TX-0714` CMS fingerprinting
- [x] `TX-0715` Web server fingerprinting
- [x] `TX-0716` WAF fingerprinting
- [ ] `TX-0745` Favicon hash pivoting *(partial)* **(U)**
- [x] `TX-0748` HTTP fingerprinting
- [ ] `TX-0763` VMware discovery *(partial)*
- [x] `TX-1034` Configuration vulnerability triage
- [x] `TX-1035` Misconfiguration triage
- [x] `TX-1255` Web application scanning
- [x] `TX-1269` Middleware scanning
- [x] `TX-1270` Web server scanning
- [x] `TX-1271` CMS scanning
- [x] `TX-1272` Framework scanning
- [x] `TX-1273` JavaScript library scanning
- [x] `TX-1277` Misconfiguration scanning
- [ ] `TX-1278` Default credential testing *(partial)*
- [x] `TX-1884` Favicon hash fingerprinting (MurmurHash3)
- [x] `TX-5242` NTLM/Negotiate information disclosure on IIS, SharePoint and Exchange
- [ ] `TX-5251` ASP.NET (ViewState, machineKey, trace/elmah exposure) *(partial)*
- [x] `TX-5252` Laravel (debug mode, Telescope/Horizon, Ignition)
- [x] `TX-5253` Next.js
- [x] `TX-5254` Node.js (prototype pollution, child_process, template engines)
- [x] `TX-5255` Spring Boot (actuator and framework issues)
- [ ] `TX-5256` Microsoft SharePoint Server on-prem farms *(partial)*
- [ ] `TX-5261` VMware vSphere / vCenter external attack matrix *(partial)*
- [x] `TX-5583` Server-side prototype pollution
- [x] `TX-5698` Directory listing exposure
- [x] `TX-5699` XML-RPC interface exposure
- [x] `TX-5700` WordPress REST API exposure
- [x] `TX-5701` HTTP method exposure
- [x] `TX-5702` Internal address leak in API responses
- [x] `TX-5703` Sensitive page cached to public files
- [x] `TX-5704` PHP runtime posture
- [x] `TX-5705` Exposed server product posture (Git hosting, ERP, e-commerce, media)
- [x] `TX-5706` Crawler and bot attribution

### JWT and JOSE checks

5 covered, 6 partial, 0 missing. Input: token, public key.
Modules: `jwt_crypto_attack`, `jwt_lab`, `jwt_token_audit`.

- [x] `TX-1286` JWT testing
- [ ] `TX-2341` JWT attacks (alg none, weak secret, key confusion, kid injection, jku, jwk, x5u, x5c) *(partial)*
- [ ] `TX-2342` JWT replay *(partial)*
- [x] `TX-2343` JWT confusion (RS256 → HS256) **(U)**
- [x] `TX-2368` JWT kid injection (path traversal, SQLi) **(U)**
- [ ] `TX-2369` JWT jku injection *(partial)* **(U)**
- [ ] `TX-2370` JWT jwk injection *(partial)* **(U)**
- [ ] `TX-2371` JWT x5u injection *(partial)* **(U)**
- [x] `TX-2373` JWT secret brute force **(U)**
- [x] `TX-5458` Token signing and tampering workbench
- [ ] `TX-5547` JOSE and JWT implementation *(partial)*

### Path traversal and file inclusion

10 covered, 8 partial, 13 missing. Input: authorised endpoint.
Modules: `exploit_playbooks`, `lfi_rce_playbook`, `payload_lab`.

- [x] `TX-0472` Path traversal testing
- [x] `TX-0858` Path traversal exploitation
- [x] `TX-2292` LFI
- [ ] `TX-2293` RFI *(partial)*
- [x] `TX-2294` LFI via path traversal
- [x] `TX-2295` LFI via PHP wrappers (php://filter, php://input, data://, expect://) **(U)**
- [x] `TX-2296` LFI via /proc/self/environ **(U)**
- [ ] `TX-2297` LFI via /proc/self/fd **(U)**
- [x] `TX-2298` LFI via log poisoning
- [x] `TX-2299` LFI via session file **(U)**
- [ ] `TX-2300` LFI via SSH auth log *(partial)* **(U)**
- [ ] `TX-2301` LFI via Apache access log *(partial)* **(U)**
- [ ] `TX-2302` LFI via mail log *(partial)* **(U)**
- [ ] `TX-2303` LFI via FTP log *(partial)*
- [x] `TX-2304` LFI via /etc/passwd
- [ ] `TX-2306` LFI via /proc/self/cmdline
- [ ] `TX-2307` LFI via /proc/self/maps
- [ ] `TX-2308` LFI via /proc/self/cwd
- [ ] `TX-2310` LFI via upload + include
- [ ] `TX-2311` LFI via phpinfo **(U)**
- [ ] `TX-2312` LFI via pearcmd **(U)**
- [ ] `TX-2313` LFI via /proc/sys/kernel/core_pattern **(U)**
- [ ] `TX-2316` LFI via /var/log/nginx/access.log *(partial)*
- [ ] `TX-2318` LFI via /var/log/mysql/error.log *(partial)*
- [ ] `TX-2319` LFI via Windows event log
- [ ] `TX-2320` LFI to RCE via php://filter conversion chain *(partial)* **(U)**
- [ ] `TX-2322` LFI via php://filter + dechunk
- [ ] `TX-2335` LFI via zip:// wrapper **(U)**
- [ ] `TX-2336` LFI via phar:// wrapper **(U)**
- [x] `TX-5210` Local/remote file inclusion and path traversal hunting
- [ ] `TX-5582` Client-side path traversal **(U)**

### Rate limit bypass matrix

14 covered, 0 partial, 9 missing. Input: authorised endpoint.
Modules: `exploit_playbooks`, `rate_limit_matrix`, `rate_limit_validator`.

- [x] `TX-0230` Rate limiting
- [x] `TX-0455` Rate limit testing
- [x] `TX-1282` Brute-force testing
- [x] `TX-1284` Account lockout testing
- [x] `TX-2439` Rate limit bypass (IP rotation, X-Forwarded-For, header injection)
- [x] `TX-2440` Rate limit bypass via case sensitivity **(U)**
- [x] `TX-2441` Rate limit bypass via path normalization
- [ ] `TX-2442` Rate limit bypass via parameter pollution **(U)**
- [ ] `TX-2443` Rate limit bypass via method override
- [ ] `TX-2444` Rate limit bypass via HTTP/2 **(U)**
- [ ] `TX-2445` Rate limit bypass via IPv6 rotation **(U)**
- [x] `TX-2451` Rate limit bypass via X-Forwarded-For spoofing **(U)**
- [x] `TX-2452` Rate limit bypass via X-Real-IP **(U)**
- [x] `TX-2453` Rate limit bypass via X-Originating-IP **(U)**
- [x] `TX-2454` Rate limit bypass via X-Remote-IP **(U)**
- [x] `TX-2455` Rate limit bypass via X-Client-IP **(U)**
- [ ] `TX-2456` Rate limit bypass via X-Host **(U)**
- [ ] `TX-2457` Rate limit bypass via X-Forwarded-Host **(U)**
- [x] `TX-2459` Rate limit bypass via trailing slash **(U)**
- [x] `TX-2460` Rate limit bypass via URL encoding **(U)**
- [ ] `TX-2461` Rate limit bypass via double encoding **(U)**
- [ ] `TX-2462` Rate limit bypass via unicode normalization **(U)**
- [ ] `TX-2756` API key brute

### Scoped crawler and HTTP request workbench

4 covered, 2 partial, 5 missing. Input: authorised host.
Modules: `benchmark_target`, `deep_decode`, `lab_target`, `payload_lab`, `target_scout`, `vdp_pipeline`.

- [ ] `TX-0409` DAST authentication handling
- [x] `TX-5265` Web application recon
- [x] `TX-5294` Recon run
- [ ] `TX-5430` Bulk HTTP probing engine *(partial)*
- [ ] `TX-5431` Web page screenshot capture
- [ ] `TX-5436` URL list parsing and deduplication
- [ ] `TX-5437` Query string value replacement for fuzzing
- [ ] `TX-5452` HTTP request replay and editing *(partial)*
- [ ] `TX-5453` Session handling and login macro automation
- [x] `TX-5457` Encoding and transformation workbench
- [x] `TX-5461` Deliberately vulnerable training application

### Session and cookie security

8 covered, 3 partial, 4 missing. Input: headers, own test account.
Modules: `cookie_flags_aggregate`, `cookie_scope`, `exploit_playbooks`, `session_token_audit`.

- [x] `TX-0155` Session revocation
- [x] `TX-0476` Session management testing
- [x] `TX-0477` Cookie security review
- [x] `TX-0868` Session fixation **(U)**
- [x] `TX-0869` Session hijacking
- [ ] `TX-0870` Token replay *(partial)*
- [ ] `TX-0871` Credential replay *(partial)*
- [x] `TX-1285` Session token testing
- [x] `TX-2339` Session prediction **(U)**
- [ ] `TX-2340` Session cookie tampering *(partial)*
- [x] `TX-2364` Remember-me token forgery
- [ ] `TX-2366` Cookie jar overflow **(U)**
- [ ] `TX-2367` Cookie parsing quirks
- [ ] `TX-3305` Pass-the-Cookie
- [ ] `TX-5585` Cookie sandwich attack **(U)**

### Template and expression language injection

5 covered, 1 partial, 3 missing. Input: authorised endpoint, probe evidence.
Modules: `exploit_playbooks`, `ssti_engine_id`, `ssti_exploit_plan`.

- [x] `TX-0468` Template injection testing
- [x] `TX-0860` Template injection exploitation
- [ ] `TX-2093` Expression language injection (SpEL, OGNL, MVEL, JEXL)
- [x] `TX-2094` SSTI (Jinja2, Twig, Freemarker, Velocity, Smarty, Pebble, Thymeleaf, ERB, Handlebars, Mustache, Pug)
- [x] `TX-2119` SSTI via sandbox escape (Jinja2 __class__.__mro__) **(U)**
- [ ] `TX-2120` SSTI via filter bypass *(partial)* **(U)**
- [ ] `TX-2121` Expression language injection via Spring **(U)**
- [ ] `TX-2122` OGNL injection via Struts2 **(U)**
- [x] `TX-5459` Template engine fingerprinting and SSTI probing

### WebSocket live message tests

6 covered, 2 partial, 2 missing. Input: authorised WebSocket endpoint.
Modules: `ws_handshake_audit`.

- [x] `TX-0459` WebSocket security review
- [x] `TX-1307` WebSocket testing
- [ ] `TX-2140` XSS via WebSocket **(U)**
- [ ] `TX-2613` WebSocket injection **(U)**
- [ ] `TX-2614` WebSocket authentication bypass *(partial)*
- [x] `TX-2615` WebSocket origin check bypass **(U)**
- [x] `TX-2618` WebSocket CSRF (cross-site WebSocket hijacking) **(U)**
- [ ] `TX-2619` WebSocket authentication bypass via subprotocol *(partial)* **(U)**
- [x] `TX-2620` WebSocket authentication bypass via cookie **(U)**
- [x] `TX-2621` WebSocket authentication bypass via token **(U)**

### Cross-site leak and frame isolation checks

1 covered, 0 partial, 0 missing. Input: response headers.
Modules: `xsleak_header_audit`.

- [x] `TX-5584` Cross-site leaks (XS-Leaks) **(U)**

### HTTP/2 and HTTP/3 behaviour audit

1 covered, 0 partial, 1 missing. Input: authorised host.
Modules: `http2_support_checker`.

- [ ] `TX-1986` HTTP/2 rapid reset fingerprinting **(U)**
- [x] `TX-5731` HTTP/2 and HTTP/3 support check

### Host header trust checks

1 covered, 0 partial, 0 missing. Input: authorised host.
Modules: `header_reflection_matrix`, `host_header_abuse_check`.

- [x] `TX-1306` Host header injection testing

### Open redirect checks

1 covered, 0 partial, 0 missing. Input: authorised endpoint, stored HTML.
Modules: `exploit_playbooks`, `open_redirect_surface`, `redirect_chain`.

- [x] `TX-0461` Open redirect testing

### Security header and clickjacking posture

8 covered, 0 partial, 0 missing. Input: stored headers.
Modules: `analytics_tracker_surface`, `cache_control_posture`, `clickjacking_protection_checker`, `hsts_preload_checker`, `http_security_headers`, `mixed_content_detector`, `open_graph_leak_checker`, `password_autocomplete_checker`, `sri_checker`, `third_party_script_risk`, `xss_protection_header_checker`.

- [x] `TX-0480` Security header review
- [x] `TX-1300` Clickjacking testing
- [x] `TX-2034` SSL stripping
- [x] `TX-2035` HSTS bypass
- [x] `TX-5707` Mixed content
- [x] `TX-5708` Third-party script inventory and integrity
- [x] `TX-5709` Cache-Control posture
- [x] `TX-5710` Page hygiene leaks (Open Graph, password autocomplete, legacy XSS header)

## API

### GraphQL active checks

12 covered, 4 partial, 8 missing. Input: authorised GraphQL endpoint.
Modules: `graphql_active_check`, `graphql_depth_audit`, `graphql_schema_map`, `graphql_surface_detector`.

- [ ] `TX-0456` GraphQL security review *(partial)*
- [x] `TX-0457` GraphQL introspection control
- [x] `TX-1258` GraphQL scanning
- [x] `TX-1974` GraphQL introspection
- [ ] `TX-2106` GraphQL injection
- [ ] `TX-2405` IDOR via GraphQL node ID **(U)**
- [ ] `TX-2417` Mass assignment via GraphQL **(U)**
- [x] `TX-2622` GraphQL batching
- [x] `TX-2623` GraphQL aliasing
- [ ] `TX-2624` GraphQL depth limit bypass *(partial)* **(U)**
- [ ] `TX-2625` GraphQL rate limit bypass *(partial)*
- [x] `TX-2626` GraphQL field suggestion **(U)**
- [ ] `TX-2629` GraphQL DoS (deep query, alias bomb, circular query) *(partial)* **(U)**
- [ ] `TX-2631` GraphQL XSS
- [x] `TX-2632` GraphQL introspection via GET **(U)**
- [x] `TX-2633` GraphQL introspection via POST **(U)**
- [ ] `TX-2634` GraphQL introspection via WebSocket **(U)**
- [x] `TX-2638` GraphQL rate limit bypass via batching **(U)**
- [x] `TX-2639` GraphQL rate limit bypass via aliasing **(U)**
- [ ] `TX-2640` GraphQL rate limit bypass via fragment **(U)**
- [ ] `TX-2641` GraphQL rate limit bypass via directive **(U)**
- [x] `TX-2747` GraphQL enumeration
- [ ] `TX-5257` Fintech GraphQL APIs
- [x] `TX-5464` GraphQL schema recovery without introspection

### API inventory, versions and specification audit

18 covered, 1 partial, 2 missing. Input: OpenAPI document, access log.
Modules: `api_docs_surface`, `api_fuzz_lab`, `api_version_surface`, `bundle_exposure`, `error_oracle`, `exploit_playbooks`, `js_endpoints`, `openapi_spec_audit`, `shadow_api_diff`, `swagger_ui_surface`.

- [x] `TX-0448` API inventory
- [x] `TX-0449` API schema validation
- [x] `TX-0450` API authentication review
- [x] `TX-0736` API endpoint discovery
- [x] `TX-0737` JavaScript endpoint extraction
- [x] `TX-0810` API fuzzing
- [x] `TX-0811` Web fuzzing
- [x] `TX-1257` API scanning
- [x] `TX-1309` API versioning testing
- [x] `TX-2746` REST API enumeration
- [x] `TX-2751` Swagger/OpenAPI enumeration
- [ ] `TX-2752` Public API collection discovery
- [x] `TX-2753` API versioning bypass
- [x] `TX-2754` API version downgrade
- [x] `TX-5237` API misconfiguration hunting
- [x] `TX-5238` Shadow, zombie and undocumented API discovery (OWASP API9)
- [x] `TX-5239` Single-page-app hidden backend API discovery from JS bundles
- [x] `TX-5241` Exceptional-condition handling (fail-open on malformed input, verbose errors)
- [ ] `TX-5462` API collection runner
- [ ] `TX-5463` Specification-driven stateful API fuzzer *(partial)*
- [x] `TX-5711` Exposed API documentation page

### API key placement audit

5 covered, 3 partial, 13 missing. Input: captured requests, sources.
Modules: `bundle_exposure`, `capture_triage`, `github_leak_check`, `js_secret_scanner_v2`, `repo_secret_scan`.

- [x] `TX-2755` API key leakage
- [x] `TX-2757` API key in URL
- [ ] `TX-2758` API key in header
- [ ] `TX-2759` API key in cookie
- [ ] `TX-2760` API key in body
- [ ] `TX-2762` API key in path
- [ ] `TX-2763` API key in Referer
- [ ] `TX-2764` API key in User-Agent
- [ ] `TX-2765` API key in error message
- [x] `TX-2766` API key in JavaScript
- [ ] `TX-2767` API key in mobile app *(partial)*
- [x] `TX-2768` API key in public repository
- [ ] `TX-2769` API key in shared API collection *(partial)*
- [x] `TX-2770` API key in API specification
- [ ] `TX-2771` API key in documentation *(partial)*
- [ ] `TX-2772` API key in log
- [ ] `TX-2773` API key in cache
- [ ] `TX-2774` API key in CDN
- [ ] `TX-2775` API key in analytics
- [ ] `TX-2776` API key in third-party
- [ ] `TX-2777` API key in webhook

### gRPC reflection client and auth check

0 covered, 0 partial, 4 missing. Input: authorised gRPC endpoint.

- [ ] `TX-0458` gRPC security review
- [ ] `TX-1308` gRPC testing
- [ ] `TX-2748` gRPC enumeration
- [ ] `TX-5465` gRPC reflection client

### SOAP and WSDL surface

2 covered, 1 partial, 0 missing. Input: WSDL document.
Modules: `wsdl_surface_audit`.

- [x] `TX-1976` WADL discovery
- [ ] `TX-2749` SOAP enumeration *(partial)*
- [x] `TX-2750` WSDL enumeration

## Recon

### DNS record, history and brute force discovery

7 covered, 5 partial, 7 missing. Input: own or in-scope domain.
Modules: `cdn_detector`, `ct_inventory`, `dns_axfr_check`, `dns_light`, `email_sender_surface`, `program_sweep`, `rdap_enrichment`, `rdap_whois`, `subdomain_enum_surface`, `wayback_history`.

- [x] `TX-0015` Attack surface management
- [x] `TX-0701` Passive reconnaissance
- [x] `TX-0703` OSINT asset discovery
- [x] `TX-0704` Subdomain enumeration
- [x] `TX-0705` Certificate transparency enumeration
- [ ] `TX-0706` DNS enumeration (A, AAAA, MX, TXT, NS, SOA, CNAME, SRV, CAA, PTR) *(partial)*
- [x] `TX-0707` Zone transfer testing
- [ ] `TX-0708` Reverse DNS mapping
- [ ] `TX-0717` CDN origin discovery (DNS history, email headers, certificates, subdomains) *(partial)*
- [ ] `TX-0742` DNS history analysis
- [ ] `TX-0743` Passive DNS pivoting
- [ ] `TX-0744` WHOIS pivoting *(partial)*
- [ ] `TX-0746` TLS certificate pivoting *(partial)*
- [x] `TX-1874` Passive subdomain enumeration
- [ ] `TX-1928` Certificate transparency + SAN extraction to find non-proxied subdomains *(partial)* **(U)**
- [ ] `TX-1929` Origin IP discovery through DNS history **(U)**
- [ ] `TX-1967` DNS brute force
- [ ] `TX-1968` DNS permutation **(U)**
- [ ] `TX-5433` High-speed DNS resolver with wildcard filtering

### Bounded port, service and TLS fingerprinting

5 covered, 3 partial, 12 missing. Input: authorised host.
Modules: `banner_posture`, `lan_watch`, `port_banner_consistency_checker`, `ssl_tls_analyzer`, `target_scout`, `vdp_pipeline`.

- [x] `TX-0201` Network asset discovery
- [ ] `TX-0235` TLS fingerprinting
- [ ] `TX-0236` JA3/JA4 fingerprinting **(U)**
- [x] `TX-0249` Rogue device detection
- [x] `TX-0702` Active reconnaissance
- [ ] `TX-0711` Service fingerprinting *(partial)*
- [x] `TX-0712` Banner grabbing
- [ ] `TX-0747` JARM fingerprinting
- [ ] `TX-0749` TCP fingerprinting
- [ ] `TX-0750` Network service discovery
- [ ] `TX-0761` Remote desktop discovery
- [ ] `TX-0765` IoT device discovery *(partial)*
- [ ] `TX-1256` Network service scanning
- [ ] `TX-1927` JARM hash clustering to find shared infrastructure **(U)**
- [ ] `TX-1936` Port scanning
- [ ] `TX-1937` Service version detection *(partial)*
- [ ] `TX-1938` OS fingerprinting
- [ ] `TX-1946` Traceroute (TCP, UDP, ICMP, Paris)
- [x] `TX-1955` NetBIOS enumeration
- [ ] `TX-1987` TLS ALPN negotiation fingerprinting **(U)**

### Service exposure audit (SMB, LDAP, SNMP, SSH, database, mail)

0 covered, 0 partial, 21 missing. Input: authorised host.

- [ ] `TX-0751` SNMP enumeration
- [ ] `TX-0752` SMB enumeration
- [ ] `TX-0753` LDAP enumeration
- [ ] `TX-0755` RPC enumeration
- [ ] `TX-0756` NFS enumeration
- [ ] `TX-0757` FTP enumeration
- [ ] `TX-0758` SSH enumeration
- [ ] `TX-0759` SMTP enumeration
- [ ] `TX-1264` SMB scanning
- [ ] `TX-1265` RDP scanning
- [ ] `TX-1266` SSH scanning
- [ ] `TX-1268` Database scanning
- [ ] `TX-1826` NTP infrastructure assessment
- [ ] `TX-1956` mDNS enumeration
- [ ] `TX-1957` SSDP enumeration
- [ ] `TX-1958` UPnP enumeration
- [ ] `TX-1959` WSD enumeration
- [ ] `TX-1960` SMB share enumeration
- [ ] `TX-1963` Telnet enumeration
- [ ] `TX-1965` IMAP/POP3 enumeration
- [ ] `TX-5668` Terrapin attack (SSH prefix truncation) **(U)**

### Subdomain and asset takeover checks

2 covered, 1 partial, 0 missing. Input: in-scope DNS.
Modules: `broken_link_scan`, `ct_inventory`, `dep_confusion_check`, `pkg_typosquat_check`, `takeover_cname_hygiene`, `takeover_fingerprint_checker`.

- [ ] `TX-0995` Subdomain takeover *(partial)*
- [x] `TX-5268` Recon ownership triage (separate real assets from namespace collisions)
- [x] `TX-5269` Software supply-chain attack surface recon (namespace squatting, dependency confusion, CI injection)

### VPN and remote access appliance posture

3 covered, 2 partial, 3 missing. Input: authorised host, config export.
Modules: `beyondtrust_posture`, `vpn_config_audit`.

- [x] `TX-0257` VPN hardening
- [x] `TX-0258` IPsec policy review
- [x] `TX-0259` WireGuard key management
- [ ] `TX-0260` SSL VPN posture check *(partial)*
- [ ] `TX-0760` VPN portal discovery
- [ ] `TX-0762` Citrix discovery
- [ ] `TX-1267` VPN scanning
- [ ] `TX-5262` Enterprise VPN appliance attack surface *(partial)*

### ASN, IP range and route origin checks

3 covered, 3 partial, 3 missing. Input: public registry data.
Modules: `bgp_route_audit`.

- [ ] `TX-0222` BGP route monitoring *(partial)*
- [x] `TX-0223` BGP hijack detection
- [x] `TX-0224` RPKI validation
- [ ] `TX-0225` Route leak detection
- [ ] `TX-0709` ASN mapping
- [ ] `TX-0710` IP range discovery
- [ ] `TX-0997` BGP hijacking *(partial)*
- [ ] `TX-1824` BGP infrastructure assessment *(partial)*
- [x] `TX-1827` RPKI infrastructure assessment

### Brand impersonation and lookalike domains

11 covered, 1 partial, 1 missing. Input: domain list, brand list.
Modules: `brand_lookalike_scan`, `ct_baseline_diff`, `typosquat_watch`.

- [x] `TX-0237` Certificate transparency monitoring
- [x] `TX-0684` Brand impersonation monitoring
- [x] `TX-0685` Domain squatting monitoring
- [ ] `TX-0686` Phishing kit monitoring
- [x] `TX-0729` Domain squatting reconnaissance
- [x] `TX-0730` Typosquatting reconnaissance **(U)**
- [x] `TX-0731` Brand impersonation reconnaissance
- [x] `TX-1913` Domain similarity scoring
- [x] `TX-1914` Homoglyph / IDN homograph detection
- [x] `TX-3873` Domain spoofing
- [x] `TX-3876` Homoglyph / IDN homograph attack **(U)**
- [x] `TX-3879` Combosquatting **(U)**
- [ ] `TX-3880` Bitsquatting *(partial)* **(U)**

### File metadata extraction

0 covered, 1 partial, 1 missing. Input: documents, images.
Modules: `stego_triage`.

- [ ] `TX-1897` EXIF metadata extraction *(partial)*
- [ ] `TX-1898` Document metadata mining

## Code

### Secret scanning

9 covered, 2 partial, 0 missing. Input: source tree, git history, logs.
Modules: `diff_risk_scan`, `github_leak_check`, `leak_triage`, `paste_triage`, `repo_secret_scan`, `scom_artifact_triage`, `secret_history_scan`.

- [x] `TX-0420` CI/CD secret scanning
- [x] `TX-0523` Cloud secret scanning
- [x] `TX-0719` Public repository secret hunting
- [ ] `TX-0720` Code repository reconnaissance *(partial)*
- [x] `TX-0727` Credential leak reconnaissance
- [x] `TX-1275` Secret scanning
- [x] `TX-1877` Public code search dorking
- [ ] `TX-1904` Secret scanning in CI logs *(partial)*
- [x] `TX-1931` Commit history mining for reverted secrets **(U)**
- [x] `TX-3242` Cloud credential hardcoding
- [x] `TX-5723` System Center Operations Manager stored credentials

### Source code taint analysis

4 covered, 3 partial, 16 missing. Input: source tree.
Modules: `core-rs`, `crash_triage`, `insecure_defaults`, `proto_pollution_scan`, `taint_engine`, `type_juggling_scan`.

- [ ] `TX-0406` Static application security testing *(partial)*
- [x] `TX-0408` Dynamic application security testing
- [x] `TX-0816` Crash triage
- [x] `TX-0817` Exploitability assessment
- [ ] `TX-1009` Reachability analysis *(partial)*
- [x] `TX-1144` Taint analysis
- [ ] `TX-1671` Zero-day vulnerability research *(partial)*
- [ ] `TX-4089` Buffer overflow
- [ ] `TX-4090` Stack buffer overflow
- [ ] `TX-4091` Heap buffer overflow
- [ ] `TX-4093` Format string
- [ ] `TX-4095` Double free
- [ ] `TX-4098` Null pointer dereference
- [ ] `TX-4099` Out-of-bounds read
- [ ] `TX-4100` Out-of-bounds write
- [ ] `TX-4101` Off-by-one
- [ ] `TX-4102` Off-by-null
- [ ] `TX-4103` Off-by-many
- [ ] `TX-4104` Uninitialized memory
- [ ] `TX-4105` Dangling pointer
- [ ] `TX-4106` Wild pointer
- [ ] `TX-4108` Memory leak
- [ ] `TX-4109` Memory disclosure

### Threat model generator

2 covered, 1 partial, 2 missing. Input: code map, data flow file.
Modules: `code_map`, `program_sweep`, `threat_model`.

- [ ] `TX-0012` Threat modeling with STRIDE *(partial)*
- [ ] `TX-0014` Threat modeling with LINDDUN
- [ ] `TX-0402` Threat modeling per feature
- [x] `TX-4185` Attack surface analysis
- [x] `TX-5298` Attack surface listing

### Local fuzz harness for parsers and protocols

0 covered, 3 partial, 6 missing. Input: own binary or parser.
Modules: `api_fuzz_lab`.

- [ ] `TX-0804` Fuzzing *(partial)*
- [ ] `TX-0805` Coverage-guided fuzzing
- [ ] `TX-0806` Mutation-based fuzzing *(partial)*
- [ ] `TX-0807` Generation-based fuzzing *(partial)*
- [ ] `TX-0808` Protocol fuzzing
- [ ] `TX-0809` File format fuzzing
- [ ] `TX-1690` Differential fuzzing
- [ ] `TX-1691` Grammar-based fuzzing
- [ ] `TX-1692` Structure-aware fuzzing

### Patch and binary diffing

3 covered, 0 partial, 2 missing. Input: two versions.
Modules: `patch_guard_triage`.

- [x] `TX-1111` Patch diffing
- [ ] `TX-1112` Binary diffing
- [x] `TX-1138` Patch analysis for root cause
- [x] `TX-1139` 0-day patch diffing
- [ ] `TX-1533` Firmware diffing

## Supply chain

### CI/CD pipeline audit

10 covered, 4 partial, 0 missing. Input: workflow files, OIDC trust policy.
Modules: `ci_trust_audit`, `gha_workflow_audit`.

- [x] `TX-0123` Workload identity federation
- [ ] `TX-0419` Build pipeline hardening *(partial)*
- [x] `TX-0421` CI/CD permission review
- [ ] `TX-0422` CI/CD runner isolation *(partial)*
- [ ] `TX-1360` Cloud workload identity abuse *(partial)*
- [ ] `TX-5245` CI/CD pipeline weakness hunting *(partial)*
- [x] `TX-5671` Privileged pull request workflow abuse (pwn request) **(U)**
- [x] `TX-5672` CI workflow expression injection **(U)**
- [x] `TX-5673` CI cache poisoning **(U)**
- [x] `TX-5674` Mutable action tag hijack **(U)**
- [x] `TX-5675` CI OIDC trust policy misconfiguration **(U)**
- [x] `TX-5676` Trusted publishing review
- [x] `TX-5677` Self-hosted CI runner takeover **(U)**
- [x] `TX-5678` CI artifact poisoning **(U)**

### Dependency, lockfile and SBOM analysis

14 covered, 0 partial, 1 missing. Input: manifests, lockfiles, SBOM.
Modules: `dep_confusion_check`, `dependency_cve`, `gha_workflow_audit`, `pkg_typosquat_check`, `sbom_gen`, `supplychain_check`.

- [x] `TX-0411` Software composition analysis
- [x] `TX-0412` Dependency confusion detection
- [x] `TX-0413` Typosquatting dependency detection
- [x] `TX-0426` SBOM generation
- [x] `TX-0427` SBOM ingestion
- [x] `TX-0428` SBOM vulnerability correlation
- [ ] `TX-0429` VEX document management
- [x] `TX-0433` Open-source license review
- [x] `TX-0435` Dependency pinning
- [x] `TX-0436` Lockfile integrity verification
- [x] `TX-1025` Dependency vulnerability correlation
- [x] `TX-1026` SBOM vulnerability mapping
- [x] `TX-1274` Dependency scanning
- [x] `TX-1643` Dependency confusion attack
- [x] `TX-1644` Typosquatting attack

### Malicious package and extension analysis

3 covered, 6 partial, 6 missing. Input: package archive.
Modules: `dep_confusion_check`, `ingest_gate`, `injection_guard`, `npm_script_audit`, `pkg_typosquat_check`, `skill_vet`, `supplychain_check`.

- [ ] `TX-0395` Browser extension monitoring
- [ ] `TX-0414` Malicious package detection *(partial)*
- [ ] `TX-0434` Open-source maintainer risk review
- [ ] `TX-1413` Browser extension persistence
- [ ] `TX-1645` Malicious package publishing *(partial)*
- [ ] `TX-1911` Package registry reconnaissance *(partial)*
- [ ] `TX-1932` Package registry typosquat monitoring *(partial)* **(U)**
- [x] `TX-5635` Agent skill and plugin supply chain review
- [x] `TX-5636` Slopsquatting (hallucinated package names) **(U)**
- [ ] `TX-5679` Self-propagating package worm analysis *(partial)*
- [x] `TX-5680` Package install script analysis
- [ ] `TX-5681` IDE extension supply chain review
- [ ] `TX-5682` Browser extension takeover analysis
- [ ] `TX-5683` Repository name reuse hijack **(U)**
- [ ] `TX-5684` Invisible Unicode code injection detection *(partial)* **(U)**

### Signature, provenance and rebuild verification

4 covered, 3 partial, 3 missing. Input: artifact, signature bundle.
Modules: `slsa_provenance_audit`.

- [x] `TX-0415` Package provenance verification
- [ ] `TX-0416` Keyless artifact signature verification
- [x] `TX-0417` SLSA level assessment
- [ ] `TX-0418` Reproducible build verification
- [ ] `TX-0425` Artifact verification *(partial)*
- [ ] `TX-0440` Container image signing
- [ ] `TX-0566` Container image provenance *(partial)*
- [ ] `TX-1651` Artifact tampering simulation *(partial)*
- [x] `TX-1657` Provenance forgery simulation
- [x] `TX-1658` SLSA bypass simulation

## Cloud

### Cloud audit log triage beyond CloudTrail

12 covered, 19 partial, 36 missing. Input: Azure, Entra, GCP and AWS service logs.
Modules: `aws_config_audit`, `cloud_audit_triage`, `cloudtrail_scan`, `idp_signin_triage`, `waf_sqli_triage`.

- [ ] `TX-0515` VPC flow log analysis
- [ ] `TX-0528` Cloud audit log monitoring *(partial)*
- [x] `TX-0529` CloudTrail anomaly detection
- [ ] `TX-0695` Cloud forensics *(partial)*
- [ ] `TX-1214` Cloud audit log analysis *(partial)*
- [ ] `TX-1354` Cloud storage abuse *(partial)*
- [x] `TX-1356` Cloud secret extraction
- [ ] `TX-1357` Cloud token theft *(partial)*
- [x] `TX-1361` Cloud audit log evasion
- [x] `TX-1362` Cloud logging bypass
- [x] `TX-1364` Cloud persistence
- [ ] `TX-1366` Cloud data exfiltration *(partial)*
- [ ] `TX-3018` AWS credential exfiltration *(partial)*
- [ ] `TX-3043` AWS S3 bucket data exfiltration *(partial)*
- [ ] `TX-3044` AWS S3 bucket data destruction
- [ ] `TX-3045` AWS S3 bucket ransomware
- [ ] `TX-3169` GCP bucket data exfiltration *(partial)*
- [ ] `TX-3233` Cloud credential theft *(partial)*
- [x] `TX-4666` AWS CloudTrail analysis **(U)**
- [ ] `TX-4667` AWS CloudWatch Logs analysis
- [ ] `TX-4668` AWS VPC Flow Logs analysis
- [ ] `TX-4669` AWS GuardDuty findings **(U)**
- [ ] `TX-4670` AWS Security Hub findings **(U)**<br>AWS now names the posture part Security Hub CSPM and uses Security Hub for the newer unified service. ([source](https://docs.aws.amazon.com/securityhub/latest/userguide/doc-history.html))
- [x] `TX-4671` AWS Config analysis **(U)**
- [ ] `TX-4672` AWS S3 access logs
- [ ] `TX-4673` AWS CloudFront logs
- [ ] `TX-4674` AWS Route53 logs
- [ ] `TX-4675` AWS ELB logs
- [ ] `TX-4676` AWS ALB logs
- [ ] `TX-4677` AWS NLB logs
- [ ] `TX-4678` AWS WAF logs *(partial)*
- [ ] `TX-4680` AWS Lambda logs
- [ ] `TX-4682` AWS EKS logs
- [ ] `TX-4691` AWS API Gateway logs
- [ ] `TX-4693` AWS Cognito logs
- [ ] `TX-4694` AWS IAM logs *(partial)*
- [ ] `TX-4695` AWS STS logs *(partial)*
- [ ] `TX-4696` AWS KMS logs *(partial)*
- [ ] `TX-4697` AWS Secrets Manager logs *(partial)*
- [ ] `TX-4699` AWS Inspector findings
- [x] `TX-4703` Azure Activity Log
- [x] `TX-4704` Entra ID sign-in logs
- [x] `TX-4705` Entra ID audit logs
- [ ] `TX-4706` Entra ID provisioning logs
- [ ] `TX-4707` Entra ID risk detections *(partial)*
- [ ] `TX-4710` Microsoft Defender for Cloud alerts **(U)**<br>Merges the former Azure Security Center and Azure Defender.
- [ ] `TX-4715` Azure Key Vault logs
- [ ] `TX-4716` Azure Storage logs
- [ ] `TX-4719` Azure Functions logs
- [ ] `TX-4720` Azure App Service logs
- [ ] `TX-4721` Azure Kubernetes Service logs
- [ ] `TX-4723` Azure Firewall logs
- [ ] `TX-4724` Azure Application Gateway logs
- [ ] `TX-4726` Azure WAF logs
- [ ] `TX-4731` Azure virtual network flow logs<br>NSG flow logs retire on 2027-09-30 and cannot be created since 2025-06-30; virtual network flow logs replace them. ([source](https://learn.microsoft.com/en-us/azure/network-watcher/nsg-flow-logs-migrate))
- [x] `TX-4732` GCP Cloud Audit Logs **(U)**
- [x] `TX-4733` GCP Admin Activity audit logs
- [ ] `TX-4734` GCP Data Access audit logs *(partial)*
- [ ] `TX-4736` GCP Policy Denied audit logs *(partial)*
- [ ] `TX-4743` GCP Security Command Center findings **(U)**
- [ ] `TX-4745` GCP Cloud Identity logs
- [ ] `TX-4746` GCP IAM logs *(partial)*
- [ ] `TX-4748` GCP Cloud Storage logs
- [ ] `TX-4754` GCP Cloud Run functions logs
- [ ] `TX-4755` GCP Cloud Run logs
- [ ] `TX-4756` GCP GKE logs
- [ ] `TX-4757` GCP Cloud Build logs

### Cloud configuration audit (AWS, Azure, GCP)

17 covered, 12 partial, 32 missing. Input: configuration export.
Modules: `aws_config_audit`, `cloud_bucket_exposure`, `gcp_fw_audit`, `gcp_orgpolicy_audit`, `infra_config_audit`, `lambda_config_audit`, `merge_findings`, `sarif_ingest`, `takeover_fingerprint_checker`, `terraform_audit`.

- [ ] `TX-0050` Infrastructure-as-code policy review *(partial)*
- [ ] `TX-0501` Cloud asset inventory
- [ ] `TX-0502` Cloud configuration scanning *(partial)*
- [x] `TX-0509` Cloud policy guardrails
- [x] `TX-0511` Organization policy enforcement
- [x] `TX-0516` Security group review
- [ ] `TX-0517` NACL review
- [x] `TX-0519` Public storage exposure detection
- [x] `TX-0520` Storage bucket policy review
- [x] `TX-0521` Cloud encryption review
- [ ] `TX-0522` KMS key policy review
- [ ] `TX-0525` Cloud metadata service hardening
- [ ] `TX-0526` IMDSv2 enforcement
- [ ] `TX-0531` Cloud security finding aggregation *(partial)*
- [ ] `TX-0541` Cloud backup immutability
- [ ] `TX-0545` Cloud log retention
- [x] `TX-0571` Serverless function security review
- [x] `TX-0572` Serverless IAM review
- [x] `TX-0574` Serverless secret management
- [x] `TX-0581` Cloud firewall policy
- [ ] `TX-0584` Cloud DNS logging
- [ ] `TX-0588` Cloud queue security
- [ ] `TX-0589` Cloud messaging security
- [x] `TX-0590` Cloud database security
- [ ] `TX-0591` Cloud database audit logging
- [ ] `TX-0594` Cloud key rotation
- [ ] `TX-0718` Cloud bucket enumeration *(partial)*
- [ ] `TX-1029` Cloud vulnerability triage *(partial)*
- [ ] `TX-1262` Serverless scanning *(partial)*
- [x] `TX-1355` Cloud function abuse
- [x] `TX-1375` Serverless function abuse
- [ ] `TX-1906` Azure blob enumeration *(partial)*
- [ ] `TX-1909` Cloud storage misconfig discovery *(partial)*
- [x] `TX-3035` AWS S3 bucket enumeration
- [x] `TX-3037` AWS S3 bucket ACL abuse
- [x] `TX-3038` AWS S3 bucket policy abuse
- [x] `TX-3039` AWS S3 bucket takeover
- [ ] `TX-3046` AWS S3 bucket versioning bypass
- [ ] `TX-3047` AWS S3 bucket MFA delete bypass
- [ ] `TX-3048` AWS S3 bucket object lock bypass
- [ ] `TX-3049` AWS S3 bucket replication abuse
- [ ] `TX-3050` AWS S3 bucket notification abuse
- [ ] `TX-3051` AWS S3 bucket lambda abuse
- [ ] `TX-3052` AWS S3 bucket event abuse
- [ ] `TX-3053` AWS S3 bucket access point abuse
- [ ] `TX-3054` AWS S3 bucket multi-region access point abuse
- [ ] `TX-3166` GCP bucket enumeration *(partial)*
- [ ] `TX-3167` GCP bucket misconfig *(partial)*
- [ ] `TX-3168` GCP bucket takeover
- [ ] `TX-3171` GCP Cloud Run functions abuse<br>Cloud Functions was renamed Cloud Run functions in August 2024. ([source](https://cloud.google.com/blog/products/serverless/google-cloud-functions-is-now-cloud-run-functions))
- [ ] `TX-3172` GCP Cloud Run abuse
- [ ] `TX-3173` GCP App Engine abuse
- [ ] `TX-3174` GCP GKE abuse
- [ ] `TX-3177` GCP Cloud Storage abuse
- [ ] `TX-3178` GCP Secret Manager abuse
- [ ] `TX-3179` GCP KMS abuse
- [ ] `TX-3180` GCP Cloud Build abuse
- [ ] `TX-3184` GCP Cloud Pub/Sub abuse
- [ ] `TX-3206` GCP Artifact Registry abuse
- [ ] `TX-3241` Cloud credential misconfig *(partial)*
- [ ] `TX-5246` Cloud misconfiguration hunting *(partial)*

### Entra and SaaS identity policy audit

8 covered, 7 partial, 18 missing. Input: tenant export (conditional access, consent, federation).
Modules: `conditional_access_audit`, `entra_posture`, `oauth_grant_audit`, `okta_posture`.

- [x] `TX-0106` Conditional access policy design
- [x] `TX-0157` OAuth consent governance
- [x] `TX-0163` Federation trust review
- [x] `TX-0164` Cross-tenant access review
- [x] `TX-0172` Token scope minimization
- [ ] `TX-0535` SaaS security posture management *(partial)*
- [x] `TX-0538` OAuth app governance
- [ ] `TX-1358` Cloud service principal abuse
- [ ] `TX-1359` Cloud managed identity abuse
- [ ] `TX-3091` Entra ID enumeration *(partial)*
- [ ] `TX-3092` Entra ID privilege escalation
- [ ] `TX-3093` Entra ID role abuse
- [ ] `TX-3094` Entra ID application abuse *(partial)*
- [ ] `TX-3095` Entra ID service principal abuse *(partial)*
- [ ] `TX-3096` Entra ID managed identity abuse
- [x] `TX-3097` Entra ID consent grant abuse
- [ ] `TX-3098` Entra ID device join abuse
- [ ] `TX-3099` Entra ID hybrid identity abuse
- [ ] `TX-3101` Entra ID token theft
- [ ] `TX-3102` Entra ID token abuse
- [ ] `TX-3103` Entra ID PRT abuse
- [ ] `TX-3105` Entra ID OAuth abuse
- [ ] `TX-3106` Entra ID SAML abuse
- [ ] `TX-3108` Entra ID B2B collaboration abuse *(partial)*
- [ ] `TX-3109` Entra Connect abuse
- [ ] `TX-3116` Entra Connect misconfiguration
- [ ] `TX-3117` Entra Connect sync rule abuse
- [ ] `TX-5259` Microsoft 365 / Entra ID attack chain *(partial)*
- [ ] `TX-5260` Okta-as-IdP attack chain *(partial)*
- [ ] `TX-5557` nOAuth mutable claim account takeover **(U)**
- [ ] `TX-5558` Family of client IDs refresh token abuse **(U)**
- [x] `TX-5559` Cross-tenant synchronization abuse **(U)**
- [ ] `TX-5560` Entra External ID abuse

### IAM privilege path and policy simulation

12 covered, 11 partial, 15 missing. Input: IAM export (AWS, Azure, GCP).
Modules: `iam_assume_chain`, `iam_escalation_scan`.

- [ ] `TX-0125` Service account least privilege *(partial)*
- [ ] `TX-0195` Privilege escalation path analysis *(partial)*
- [ ] `TX-0196` Access policy simulation
- [ ] `TX-0197` Access policy testing
- [ ] `TX-0506` Cloud attack path analysis *(partial)*
- [ ] `TX-0507` Cloud IAM least privilege *(partial)*
- [x] `TX-0508` Cloud role review
- [ ] `TX-0510` Service control policy design
- [x] `TX-0540` Cross-account trust review
- [x] `TX-0887` Cloud privilege escalation
- [x] `TX-1350` Cloud IAM privilege escalation
- [x] `TX-1351` Cloud role chaining
- [x] `TX-1352` Cross-account trust abuse
- [ ] `TX-3019` AWS IAM enumeration *(partial)*
- [x] `TX-3020` AWS IAM privilege escalation
- [x] `TX-3021` AWS IAM role chaining
- [x] `TX-3022` AWS IAM role assumption
- [x] `TX-3023` AWS IAM trust policy abuse
- [ ] `TX-3024` AWS IAM user enumeration *(partial)*
- [ ] `TX-3025` AWS IAM group enumeration *(partial)*
- [ ] `TX-3026` AWS IAM policy enumeration *(partial)*
- [ ] `TX-3027` AWS IAM permission boundary bypass
- [ ] `TX-3028` AWS IAM SCP bypass
- [ ] `TX-3029` AWS STS token abuse
- [x] `TX-3030` AWS STS AssumeRole abuse
- [ ] `TX-3033` AWS STS AssumeRoleWithWebIdentity abuse
- [ ] `TX-3034` AWS STS AssumeRoleWithSAML abuse
- [ ] `TX-3036` AWS S3 bucket misconfig *(partial)*
- [ ] `TX-3159` GCP IAM enumeration
- [ ] `TX-3160` GCP IAM privilege escalation
- [ ] `TX-3161` GCP service account abuse
- [ ] `TX-3162` GCP service account key abuse
- [ ] `TX-3163` GCP service account impersonation
- [ ] `TX-5258` Cloud IAM attack chains across AWS, Azure and GCP *(partial)*
- [ ] `TX-5478` Cloud asset relationship graph
- [ ] `TX-5479` Cloud credential permission enumerator
- [x] `TX-5480` IAM privilege path graph
- [ ] `TX-5481` IAM policy linter and least-privilege advisor *(partial)*

### Cloud credential discovery

3 covered, 0 partial, 0 missing. Input: source tree, host snapshot.
Modules: `github_leak_check`, `js_secret_scanner_v2`, `repo_secret_scan`.

- [x] `TX-3017` AWS credential discovery
- [x] `TX-3229` Cloud credential discovery
- [x] `TX-3239` Cloud credential leakage

## Containers

### Container image scanning and SBOM

3 covered, 0 partial, 3 missing. Input: image archive.
Modules: `container_image_scan`, `dependency_cve`, `docker_audit`.

- [x] `TX-0439` Container image scanning
- [x] `TX-0567` Container SBOM
- [ ] `TX-0568` Container vulnerability prioritization
- [ ] `TX-0569` Container drift detection
- [ ] `TX-1028` Container vulnerability triage
- [x] `TX-1260` Container scanning

### Container runtime and escape posture

20 covered, 2 partial, 3 missing. Input: host or container snapshot.
Modules: `container_escape_check`, `docker_audit`, `k8s_podsec_audit`.

- [x] `TX-0547` Container runtime security
- [x] `TX-0548` Container escape detection
- [x] `TX-0549` Privileged container detection
- [x] `TX-0550` Host namespace isolation
- [x] `TX-0551` Seccomp profile enforcement
- [x] `TX-0552` AppArmor profile enforcement
- [x] `TX-0553` SELinux enforcement
- [ ] `TX-0697` Container forensics *(partial)*
- [x] `TX-0888` Container privilege escalation
- [ ] `TX-1215` Container runtime log analysis *(partial)*
- [x] `TX-1367` Container escape
- [x] `TX-3565` Docker API abuse
- [x] `TX-3566` Docker socket abuse
- [x] `TX-3568` Docker privileged container escape
- [x] `TX-3572` Docker volume escape
- [x] `TX-3574` Docker cgroup escape
- [x] `TX-3575` Docker namespace escape
- [x] `TX-3576` Docker capability escape
- [x] `TX-3577` Docker seccomp escape
- [x] `TX-3578` Docker apparmor escape
- [x] `TX-3579` Docker selinux escape
- [x] `TX-3580` Docker user namespace escape
- [ ] `TX-3582` Docker buildkit escape
- [ ] `TX-3583` Docker containerd escape
- [ ] `TX-3584` Docker runc escape

### Kubernetes configuration and audit log checks

16 covered, 6 partial, 6 missing. Input: manifests, audit log, configuration.
Modules: `etcd_config_audit`, `k8s_audit_triage`, `k8s_podsec_audit`, `k8s_rbac_audit`, `netpol_audit`, `psa_ns_audit`.

- [ ] `TX-0441` Admission controller policy *(partial)*
- [x] `TX-0442` Kubernetes pod security standards
- [x] `TX-0443` Kubernetes RBAC review
- [x] `TX-0444` Kubernetes network policy review
- [x] `TX-0445` Kubernetes secrets encryption
- [ ] `TX-0446` Kubernetes audit logging
- [ ] `TX-0447` Service mesh mTLS
- [x] `TX-0554` Pod security admission
- [ ] `TX-0555` Kubernetes admission policies *(partial)*
- [x] `TX-0556` Kubernetes RBAC least privilege
- [x] `TX-0557` Kubernetes service account review
- [ ] `TX-0559` Kubernetes secrets management *(partial)*
- [ ] `TX-0560` Kubernetes audit policy
- [ ] `TX-0561` Kubernetes runtime detection *(partial)*
- [x] `TX-0563` Kubernetes egress policy
- [ ] `TX-0564` Service mesh authorization
- [ ] `TX-0565` Service mesh policy review
- [x] `TX-0889` Kubernetes privilege escalation
- [x] `TX-1216` Kubernetes audit log analysis
- [x] `TX-1261` Kubernetes scanning
- [x] `TX-1368` Kubernetes RBAC abuse
- [x] `TX-1369` Kubernetes service account abuse
- [x] `TX-1370` Kubernetes token theft
- [x] `TX-1371` Kubernetes secrets extraction
- [ ] `TX-1372` Kubernetes persistence
- [ ] `TX-1374` Kubernetes admission controller bypass *(partial)*
- [x] `TX-5247` Kubernetes misconfiguration hunting
- [ ] `TX-5486` Kubernetes configuration benchmark checker *(partial)*

## AI

### Agent and MCP security

8 covered, 2 partial, 9 missing. Input: agent configuration, tool dump, action log.
Modules: `agent_cred_guard`, `agent_instruction_exposure`, `agent_shield`, `litellm_posture`, `llm_endpoint_surface`, `mcp_exposure`, `mcp_tool_vet`, `ollama_posture`, `openwebui_posture`, `skill_vet`, `vllm_posture`.

- [ ] `TX-5619` Agent goal hijack
- [ ] `TX-5620` Agent tool misuse
- [ ] `TX-5621` Agent identity and privilege abuse *(partial)*
- [ ] `TX-5622` Unexpected code execution by agents
- [ ] `TX-5623` Agent memory and context poisoning **(U)**
- [ ] `TX-5624` Insecure inter-agent communication **(U)**
- [ ] `TX-5627` Rogue agent detection
- [x] `TX-5628` MCP tool description poisoning **(U)**
- [x] `TX-5629` MCP tool redefinition after approval (rug pull) **(U)**
- [x] `TX-5630` MCP server shadowing **(U)**
- [ ] `TX-5631` MCP token passthrough and confused deputy **(U)**
- [x] `TX-5632` MCP local server command execution review
- [ ] `TX-5633` MCP server inventory and allowlisting *(partial)*
- [x] `TX-5634` Coding agent configuration and rules file backdoor **(U)**
- [ ] `TX-5651` Agent sandboxing and egress control
- [ ] `TX-5652` Agent action audit logging
- [x] `TX-5712` Exposed MCP server
- [x] `TX-5713` Exposed AI inference and chat servers
- [x] `TX-5714` AI endpoint discovery in page code

### LLM application tests

8 covered, 2 partial, 4 missing. Input: own LLM endpoint, transcripts.
Modules: `ai_redteam_score`, `exploit_playbooks`, `prompt_leak_probe`.

- [x] `TX-5248` LLM / AI application vulnerability hunting (prompt injection, tool abuse)
- [x] `TX-5249` RAG pipeline and vector store attack hunting
- [x] `TX-5612` Direct prompt injection
- [x] `TX-5613` Indirect prompt injection
- [ ] `TX-5614` Multimodal prompt injection **(U)**
- [x] `TX-5615` Safety policy jailbreak testing
- [x] `TX-5616` System prompt leakage
- [x] `TX-5617` Insecure model output handling
- [ ] `TX-5618` Data exfiltration through rendered markdown and links *(partial)* **(U)**
- [x] `TX-5637` Retrieval corpus poisoning
- [ ] `TX-5638` Embedding inversion **(U)**
- [ ] `TX-5639` Vector store tenant isolation review
- [ ] `TX-5647` Unbounded consumption (denial of wallet)
- [ ] `TX-5650` Guardrail bypass and robustness evaluation *(partial)*

### Model file and AI inventory audit

2 covered, 0 partial, 0 missing. Input: model files, dataset.
Modules: `model_file_scan`.

- [x] `TX-5640` Malicious model file deserialization
- [x] `TX-5648` AI bill of materials

## Mobile

### Mobile app static analysis

0 covered, 12 partial, 18 missing. Input: APK, IPA.
Modules: `apk_firebase_scan`, `bundle_exposure`, `mobile_manifest_audit`.

- [ ] `TX-0493` Mobile app hardening *(partial)*
- [ ] `TX-0494` Mobile app certificate pinning
- [ ] `TX-0495` Mobile app root detection
- [ ] `TX-0496` Mobile app jailbreak detection
- [ ] `TX-0497` Mobile app tamper detection
- [ ] `TX-0498` Mobile app secure storage review *(partial)*
- [ ] `TX-0735` Mobile app reconnaissance
- [ ] `TX-1032` Mobile vulnerability triage *(partial)*
- [ ] `TX-1153` Android APK RE *(partial)*
- [ ] `TX-1154` iOS IPA RE
- [ ] `TX-1259` Mobile app scanning *(partial)*
- [ ] `TX-1311` Mobile storage testing *(partial)*
- [ ] `TX-1312` Mobile transport testing *(partial)*
- [ ] `TX-1313` Mobile crypto testing
- [ ] `TX-1314` Mobile platform interaction testing *(partial)*
- [ ] `TX-1315` Mobile code quality testing
- [ ] `TX-1316` Mobile resilience testing
- [ ] `TX-1908` Firebase database enumeration *(partial)*
- [ ] `TX-2807` APK decompilation
- [ ] `TX-5263` Android APK end-to-end red-team pipeline *(partial)*
- [ ] `TX-5264` iOS IPA end-to-end red-team pipeline
- [ ] `TX-5466` Android binary manifest and resource decoder *(partial)*
- [ ] `TX-5467` APK packer and protector fingerprinting
- [ ] `TX-5468` App package secret scanner *(partial)*
- [ ] `TX-5469` Android IPC attack surface enumerator
- [ ] `TX-5470` Objective-C and Swift class metadata extractor
- [ ] `TX-5505` macOS installer package inspector
- [ ] `TX-5592` Flutter app reverse engineering
- [ ] `TX-5593` React Native Hermes bytecode analysis
- [ ] `TX-5595` App and device attestation verification

### Mobile device triage

2 covered, 1 partial, 3 missing. Input: backup, acquisition folder.
Modules: `ios_backup_triage`.

- [x] `TX-0696` Mobile forensics
- [x] `TX-5473` iOS backup parser
- [ ] `TX-5476` Mobile device acquisition workflow *(partial: depends on an external tool)*
- [ ] `TX-5477` iOS jailbreak state assessment
- [ ] `TX-5596` NFC relay malware analysis **(U)**
- [ ] `TX-5601` Apple Biome and knowledgeC activity analysis **(U)**

## Active Directory

### Active Directory posture audit

3 covered, 21 partial, 22 missing. Input: directory export, GPO backup.
Modules: `account_manip_triage`, `dcsync_triage`, `gpp_cpassword_triage`, `kerberos_log_triage`, `ntlm_exposure_check`, `win_auth_triage`.

- [ ] `TX-0131` Kerberos ticket hardening *(partial)*
- [ ] `TX-0132` Kerberos delegation review *(partial: depends on an external tool)*
- [ ] `TX-0133` NTLM restriction *(partial)*
- [ ] `TX-0134` LDAP signing enforcement
- [ ] `TX-0135` LDAP channel binding
- [ ] `TX-0148` Windows LAPS deployment
- [ ] `TX-0149` Credential hygiene monitoring *(partial: depends on an external tool)*
- [ ] `TX-0192` Identity attack path analysis *(partial: depends on an external tool)*
- [ ] `TX-0193` Identity graph analysis
- [ ] `TX-0875` AS-REP roasting *(partial: depends on an external tool)* **(U)**
- [x] `TX-0876` DCSync
- [x] `TX-0884` SID history abuse
- [ ] `TX-0886` Domain privilege escalation *(partial: depends on an external tool)*
- [ ] `TX-1263` Active Directory scanning *(partial: depends on an external tool)*
- [x] `TX-1320` AdminSDHolder abuse
- [ ] `TX-1321` Unconstrained delegation abuse *(partial: depends on an external tool)*
- [ ] `TX-1322` Constrained delegation abuse
- [ ] `TX-1323` Resource-based constrained delegation abuse
- [ ] `TX-1333` LAPS abuse
- [ ] `TX-1334` GMSA abuse
- [ ] `TX-1335` Domain enumeration
- [ ] `TX-1336` Forest enumeration
- [ ] `TX-1337` Trust enumeration
- [ ] `TX-1338` Session enumeration
- [ ] `TX-1339` Active Directory attack path graph analysis *(partial: depends on an external tool)*
- [ ] `TX-3258` AD ACL analysis *(partial: depends on an external tool)*
- [ ] `TX-3262` AD user enumeration
- [ ] `TX-3263` AD group enumeration
- [ ] `TX-3264` AD computer enumeration
- [ ] `TX-3265` AD OU enumeration
- [ ] `TX-3266` AD GPO enumeration
- [ ] `TX-3276` AD ACL enumeration *(partial: depends on an external tool)*
- [ ] `TX-3280` AD SPN enumeration *(partial: depends on an external tool)*
- [ ] `TX-3281` AD delegation enumeration *(partial: depends on an external tool)*
- [ ] `TX-3282` AD unconstrained delegation enumeration *(partial: depends on an external tool)*
- [ ] `TX-3283` AD constrained delegation enumeration
- [ ] `TX-3284` AD resource-based constrained delegation enumeration
- [ ] `TX-3287` AD Kerberoastable user enumeration *(partial: depends on an external tool)*
- [ ] `TX-3288` AD ASREPRoastable user enumeration *(partial: depends on an external tool)*
- [ ] `TX-3289` AD password policy enumeration
- [ ] `TX-3291` AD password never expire enumeration *(partial: depends on an external tool)*
- [ ] `TX-3292` AD password not required enumeration *(partial: depends on an external tool)*
- [ ] `TX-3293` AD password reversible encryption enumeration
- [ ] `TX-5487` Directory object graph collector
- [ ] `TX-5488` Active Directory posture scoring *(partial: depends on an external tool)*
- [ ] `TX-5489` Group Policy misconfiguration auditor *(partial)*

### Certificate services template audit

15 covered, 2 partial, 3 missing. Input: template and CA export.
Modules: `adcs_template_audit`.

- [ ] `TX-1329` AD CS abuse (ESC1-ESC17) *(partial)*
- [ ] `TX-3306` Pass-the-Cert
- [x] `TX-3341` AD CS ESC1 (template misconfig)
- [x] `TX-3342` AD CS ESC2 (any purpose)
- [x] `TX-3343` AD CS ESC3 (enrollment agent)
- [x] `TX-3344` AD CS ESC4 (template ACL)
- [x] `TX-3345` AD CS ESC5 (PKI object ACL)
- [x] `TX-3346` AD CS ESC6 (EDITF_ATTRIBUTESUBJECTALTNAME2)
- [x] `TX-3347` AD CS ESC7 (CA access control)
- [x] `TX-3348` AD CS ESC8 (NTLM relay to HTTP enrollment) **(U)**
- [x] `TX-3349` AD CS ESC9 (no security extension)
- [x] `TX-3350` AD CS ESC10 (weak certificate mapping)
- [x] `TX-3351` AD CS ESC11 (NTLM relay to ICPR) **(U)**
- [ ] `TX-3352` AD CS ESC12 (shell access to CA)
- [x] `TX-3353` AD CS ESC13 (issuance policy)
- [ ] `TX-3354` AD CS ESC14 (explicit mapping) *(partial)*
- [x] `TX-3355` AD CS ESC15 (v1 template)
- [x] `TX-3356` AD CS ESC16 (security extension disabled)
- [x] `TX-3357` AD CS ESC17 (server authentication template, WSUS spoofing)<br>Published in 2026; the earlier label "CA officer" was wrong. ([source](https://troopers.de/troopers26/talks/wdatrc))
- [ ] `TX-5556` Golden certificate forgery **(U)**

### Directory change and ticket attack detection

18 covered, 10 partial, 15 missing. Input: Windows Security log.
Modules: `account_manip_triage`, `ad_change_triage`, `dcsync_triage`, `kerberos_log_triage`.

- [ ] `TX-0179` Pass-the-ticket detection *(partial)*
- [x] `TX-0180` Golden ticket detection
- [ ] `TX-0181` Silver ticket detection
- [x] `TX-0182` Kerberoasting detection
- [x] `TX-0183` AS-REP roasting detection
- [x] `TX-0184` DCSync detection
- [x] `TX-0185` DCShadow detection
- [x] `TX-0186` AdminSDHolder monitoring
- [x] `TX-0187` ACL abuse monitoring
- [x] `TX-0188` GPO abuse monitoring
- [x] `TX-0189` Trust relationship monitoring
- [x] `TX-0190` SID history monitoring
- [ ] `TX-0873` Pass-the-ticket *(partial)*
- [ ] `TX-0874` Kerberoasting *(partial)* **(U)**
- [ ] `TX-0877` DCShadow *(partial)*
- [x] `TX-0878` Golden ticket
- [ ] `TX-0879` Silver ticket
- [ ] `TX-0880` Skeleton key
- [ ] `TX-0881` ACL abuse *(partial)*
- [ ] `TX-0882` GPO abuse *(partial)*
- [ ] `TX-0883` Trust abuse *(partial)*
- [ ] `TX-1194` Behavioral hunting *(partial)*
- [ ] `TX-1319` Overpass-the-hash
- [ ] `TX-1324` PrinterBug abuse (MS-RPRN coercion) *(partial)* **(U)**
- [x] `TX-1325` PetitPotam abuse (MS-EFSRPC coercion) **(U)**
- [x] `TX-1326` Zerologon exploitation
- [x] `TX-1327` NoPac exploitation
- [ ] `TX-1328` PrintNightmare exploitation
- [x] `TX-1331` Shadow credentials
- [ ] `TX-2048` NTLM relay to LDAP to create a machine account *(partial)* **(U)**
- [ ] `TX-3302` Diamond Ticket
- [ ] `TX-3303` Sapphire Ticket
- [ ] `TX-3304` Pass-the-Key
- [x] `TX-3312` ShadowCoerce (MS-FSRVP coercion) **(U)**
- [x] `TX-3313` DFSCoerce (MS-DFSNM coercion) **(U)**
- [ ] `TX-3318` MS-PAR coercion **(U)**
- [ ] `TX-3319` MS-EVEN coercion **(U)**
- [ ] `TX-5550` Configuration Manager (SCCM) abuse
- [ ] `TX-5551` WSUS abuse
- [x] `TX-5552` BadSuccessor dMSA abuse (CVE-2025-53779) **(U)**
- [ ] `TX-5553` Golden dMSA attack **(U)**
- [ ] `TX-5554` Timeroasting **(U)**
- [ ] `TX-5555` Kerberos authentication reflection (CVE-2025-33073) **(U)**

## Windows

### Vulnerable driver check

2 covered, 2 partial, 1 missing. Input: driver list with hashes.
Modules: `driver_hash_audit`.

- [ ] `TX-0328` Driver blocklist *(partial)*
- [x] `TX-0329` Vulnerable driver detection
- [x] `TX-0330` BYOVD detection
- [ ] `TX-5495` Vulnerable driver knowledge base *(partial)*
- [ ] `TX-5602` EDR killer analysis

### Windows hardening audit

7 covered, 5 partial, 5 missing. Input: registry, policy and service export.
Modules: `applocker_policy_audit`, `ps_scriptlog_triage`, `systeminfo_triage`, `unquoted_service_path_triage`, `whoami_priv_triage`, `win_audit_coverage`.

- [ ] `TX-0307` Host firewall hardening
- [x] `TX-0309` Application allowlisting
- [x] `TX-0310` Application control policy
- [x] `TX-0311` Script block logging
- [x] `TX-0312` PowerShell logging
- [ ] `TX-0338` STIG host benchmark
- [ ] `TX-0339` Patch compliance scanning *(partial)*
- [ ] `TX-0341` Authenticated vulnerability scanning *(partial)*
- [ ] `TX-0367` Windows event forwarding *(partial)*
- [x] `TX-0368` Audit policy hardening
- [x] `TX-0369` Advanced audit policy
- [ ] `TX-0397` LSASS protection
- [ ] `TX-0398` Credential Guard enforcement
- [ ] `TX-0399` Hypervisor-protected code integrity enforcement (HVCI)
- [ ] `TX-0602` Log source inventory *(partial)*
- [x] `TX-1342` Token impersonation
- [ ] `TX-5492` Windows host privilege escalation auditor *(partial)*

### Windows logon, relay and lateral movement detection

20 covered, 4 partial, 7 missing. Input: Windows Security, System and activity logs.
Modules: `dcom_lateral_scan`, `linux_auth_triage`, `lolbin_scan`, `rdp_enable_triage`, `web_log_intrusion`, `win_auth_triage`, `win_logon_triage`.

- [x] `TX-0150` Password spraying detection
- [ ] `TX-0151` Credential stuffing detection *(partial)*
- [x] `TX-0152` Brute-force detection
- [x] `TX-0178` Pass-the-hash detection
- [ ] `TX-0204` East-west traffic monitoring *(partial: depends on an external tool)*
- [x] `TX-0285` Lateral movement detection
- [ ] `TX-0286` SMB traffic monitoring *(partial: depends on an external tool)*
- [ ] `TX-0287` RDP traffic monitoring *(partial)*
- [ ] `TX-0289` WinRM traffic monitoring
- [x] `TX-0290` WMI traffic monitoring
- [x] `TX-0291` Remote service execution traffic detection
- [x] `TX-0292` SMB relay detection
- [x] `TX-0872` Pass-the-hash
- [x] `TX-0891` Lateral movement
- [x] `TX-0892` SMB lateral movement
- [x] `TX-0893` RDP lateral movement
- [ ] `TX-0895` WinRM lateral movement
- [x] `TX-0896` WMI lateral movement
- [x] `TX-0898` Scheduled task lateral movement
- [x] `TX-0899` Remote service execution lateral movement
- [ ] `TX-1343` Named pipe impersonation
- [x] `TX-1346` WMI abuse
- [ ] `TX-1347` WinRM abuse
- [x] `TX-1348` Remote service execution abuse
- [ ] `TX-1349` Remote registry abuse
- [x] `TX-2022` SMB relay
- [x] `TX-2023` NTLM relay
- [ ] `TX-2024` Kerberos relay
- [ ] `TX-2025` LDAP relay
- [x] `TX-4632` NTLM relay detection
- [x] `TX-5721` Remote desktop enablement

### DLL hijack and side-loading checks

0 covered, 3 partial, 1 missing. Input: process and module log.
Modules: `sysmon_triage`.

- [ ] `TX-0386` DLL sideloading detection *(partial)*
- [ ] `TX-0387` DLL search order hijacking detection *(partial)*
- [ ] `TX-4516` DLL hijacking detection *(partial)*
- [ ] `TX-4517` DLL proxying detection

### Windows persistence detection

11 covered, 1 partial, 1 missing. Input: activity log, registry export.
Modules: `account_manip_triage`, `hidden_account_triage`, `script_assoc_audit`, `sysmon_triage`, `unquoted_service_path_triage`, `win_persist_triage`.

- [ ] `TX-0322` Registry integrity monitoring *(partial)*
- [x] `TX-0388` COM hijacking detection
- [x] `TX-0389` WMI persistence detection
- [x] `TX-0390` Scheduled task persistence detection
- [x] `TX-0391` Service persistence detection
- [x] `TX-0392` Registry run key monitoring
- [x] `TX-0393` Startup folder monitoring
- [ ] `TX-0394` Logon script monitoring
- [x] `TX-1341` UAC bypass
- [x] `TX-1344` Service abuse
- [x] `TX-1345` Scheduled task abuse
- [x] `TX-1414` Account persistence
- [x] `TX-5720` Script file association hijack

## Linux

### Linux hardening and kernel audit

1 covered, 6 partial, 3 missing. Input: configuration copy.
Modules: `docker_audit`, `file_integrity_baseline`, `linux_cis_audit`, `linux_persist_scan`, `nightrun`, `rsa_key_audit`.

- [ ] `TX-0003` Configuration baseline enforcement *(partial)*
- [ ] `TX-0004` CIS benchmark hardening *(partial)*
- [ ] `TX-0051` Secure configuration drift detection *(partial)*
- [ ] `TX-0129` SSH key rotation *(partial)*
- [x] `TX-0321` File integrity monitoring
- [ ] `TX-0336` Host hardening baseline *(partial)*
- [ ] `TX-0337` CIS host benchmark *(partial)*
- [ ] `TX-0370` Linux auditd tuning **(U)**
- [ ] `TX-5589` io_uring system call monitoring blind spot **(U)**
- [ ] `TX-5590` eBPF rootkit **(U)**

### Linux privilege escalation audit

18 covered, 5 partial, 12 missing. Input: root file system copy.
Modules: `linux_persist_scan`, `linux_privesc_audit`, `unquoted_service_path_triage`, `whoami_priv_triage`.

- [ ] `TX-0885` Local privilege escalation *(partial)*
- [x] `TX-3425` Linux privilege escalation enumeration
- [x] `TX-3426` SUID abuse
- [x] `TX-3427` SGID abuse
- [x] `TX-3428` Capabilities abuse
- [x] `TX-3429` Sudo abuse
- [x] `TX-3430` Sudo misconfig
- [ ] `TX-3431` Sudo CVE *(partial)* **(U)**
- [ ] `TX-3432` Sudo Baron Samedit (CVE-2021-3156) **(U)**
- [x] `TX-3433` Cron abuse
- [x] `TX-3434` Cron hijack
- [x] `TX-3435` Cron PATH abuse
- [x] `TX-3436` Cron wildcard abuse
- [x] `TX-3437` Cron file overwrite
- [x] `TX-3438` Cron directory overwrite
- [x] `TX-3439` Cron symlink abuse
- [x] `TX-3441` Systemd abuse
- [x] `TX-3442` Systemd unit hijack
- [x] `TX-3443` Systemd timer abuse
- [ ] `TX-3444` Systemd path abuse *(partial)*
- [x] `TX-3445` Systemd service abuse
- [ ] `TX-3446` Systemd socket abuse *(partial)*
- [ ] `TX-3447` Systemd mount abuse
- [ ] `TX-3448` Systemd automount abuse
- [ ] `TX-3453` Systemd generator abuse
- [ ] `TX-3454` Systemd tmpfiles abuse *(partial)*
- [ ] `TX-3510` DirtyPipe (CVE-2022-0847) **(U)**
- [ ] `TX-3511` PwnKit (CVE-2021-4034) **(U)**
- [ ] `TX-3513` OverlayFS (CVE-2021-3493) **(U)**
- [ ] `TX-3514` DirtyCow (CVE-2016-5195) **(U)**
- [ ] `TX-3516` snapd dirty_sock (CVE-2019-7304) **(U)**
- [ ] `TX-3517` Sudo user ID -1 bypass (CVE-2019-14287)
- [ ] `TX-5493` Kernel vulnerability applicability checker
- [x] `TX-5494` Unix binary abuse knowledge base
- [ ] `TX-5588` Sudo --chroot escalation (CVE-2025-32463)

## macOS

### macOS triage and persistence audit

1 covered, 3 partial, 13 missing. Input: host snapshot, unified log.
Modules: `macos_persist_triage`, `remote_access_triage`.

- [ ] `TX-1048` Mach-O header analysis
- [ ] `TX-1211` macOS unified log analysis
- [ ] `TX-3519` macOS enumeration *(partial)*
- [ ] `TX-3520` macOS privilege escalation
- [ ] `TX-3521` macOS TCC bypass *(partial)*
- [ ] `TX-3523` macOS Gatekeeper bypass
- [ ] `TX-3524` macOS notarization bypass
- [ ] `TX-3525` macOS sandbox escape
- [ ] `TX-4418` macOS logs (/var/log/system.log, /var/log/install.log, /var/log/unified, /Library/Logs/, ~/Library/Logs/, Unified Log)
- [x] `TX-5498` macOS persistence enumerator
- [ ] `TX-5499` macOS persistence change monitor
- [ ] `TX-5500` macOS outbound connection monitor
- [ ] `TX-5501` macOS keyboard event tap detector
- [ ] `TX-5502` macOS camera and microphone use monitor
- [ ] `TX-5504` macOS ransomware behaviour monitor
- [ ] `TX-5506` macOS code signature inspector
- [ ] `TX-5507` macOS process tree reconstruction *(partial)*

## Network

### Packet capture protocol analysis

13 covered, 8 partial, 21 missing. Input: capture file.
Modules: `dns_log_triage`, `insider_baseline_scan`, `netflow_parse`, `pcap_triage`.

- [x] `TX-0203` Network flow analysis
- [x] `TX-0218` DNS tunneling detection
- [x] `TX-0219` DGA detection
- [ ] `TX-0232` Protocol anomaly detection
- [ ] `TX-0270` Data exfiltration monitoring *(partial)*
- [x] `TX-0273` DNS exfiltration detection
- [ ] `TX-0274` HTTP exfiltration detection *(partial)*
- [ ] `TX-0275` HTTPS exfiltration detection *(partial)*
- [ ] `TX-0276` SMTP exfiltration detection *(partial)*
- [ ] `TX-0277` FTP exfiltration detection *(partial)*
- [x] `TX-0694` Network forensics
- [ ] `TX-0976` Domain fronting *(partial: depends on an external tool)*<br>*Legacy.* Most large CDNs now reject a mismatched SNI and Host header, so it only works on providers that do not check.
- [x] `TX-0978` DGA C2
- [x] `TX-0979` DNS tunneling C2
- [x] `TX-0981` HTTPS C2
- [x] `TX-1066` Beacon analysis
- [x] `TX-4604` PCAP analysis
- [ ] `TX-4606` PCAP carving
- [ ] `TX-4607` PCAP reconstruction
- [ ] `TX-4608` TCP stream reconstruction
- [ ] `TX-4609` UDP stream reconstruction
- [ ] `TX-4610` HTTP stream reconstruction
- [ ] `TX-4612` TLS decryption (with key)
- [ ] `TX-4613` SSL keylog
- [x] `TX-4615` NetFlow analysis
- [ ] `TX-4616` IPFIX analysis
- [ ] `TX-4617` sFlow analysis
- [ ] `TX-4621` SMB analysis
- [ ] `TX-4623` Kerberos analysis
- [ ] `TX-4624` LDAP analysis
- [ ] `TX-4625` SMTP analysis
- [ ] `TX-4626` IMAP analysis
- [ ] `TX-4627` POP3 analysis
- [ ] `TX-4628` FTP analysis *(partial)*
- [ ] `TX-4629` SSH analysis
- [ ] `TX-4630` RDP analysis
- [ ] `TX-4631` VNC analysis
- [ ] `TX-4633` DNS spoofing detection *(partial)*
- [x] `TX-4636` Beacon detection
- [x] `TX-4637` C2 detection
- [ ] `TX-5440` Protocol dissector
- [ ] `TX-5441` PCAP rewrite and replay

### Router, switch and firewall configuration audit

2 covered, 5 partial, 9 missing. Input: device configuration.
Modules: `gcp_fw_audit`, `netdev_config_audit`, `netpol_audit`, `terraform_audit`.

- [ ] `TX-0206` Microsegmentation enforcement *(partial)*
- [ ] `TX-0207` VLAN segmentation
- [ ] `TX-0209` Network ACL hardening *(partial)*
- [x] `TX-0210` Firewall rule review
- [ ] `TX-0211` Firewall rule optimization *(partial)*
- [ ] `TX-0212` Deny-by-default egress *(partial)*
- [ ] `TX-0213` Egress filtering *(partial)*
- [ ] `TX-0243` Port security
- [ ] `TX-0244` DHCP snooping
- [ ] `TX-0245` Dynamic ARP inspection
- [ ] `TX-0246` IP source guard
- [x] `TX-1239` Network device hardening
- [ ] `TX-2012` VLAN hopping (double tagging, switch spoofing) **(U)**
- [ ] `TX-2072` BPDU guard
- [ ] `TX-2073` Root guard
- [ ] `TX-2074` Private VLAN

### Covert channel and tunnel detection

1 covered, 3 partial, 4 missing. Input: capture, flow log.
Modules: `dns_log_triage`, `stego_triage`.

- [ ] `TX-0271` Covert channel detection *(partial)*
- [ ] `TX-0272` ICMP tunneling detection
- [ ] `TX-0299` Tunneling protocol detection
- [ ] `TX-0980` ICMP tunneling C2
- [ ] `TX-0993` Protocol tunneling
- [x] `TX-1404` Steganographic exfiltration
- [ ] `TX-4634` HTTP tunneling detection *(partial)*
- [ ] `TX-4635` HTTPS tunneling detection *(partial)*

### DNS abuse detection

0 covered, 2 partial, 6 missing. Input: DNS log, capture.
Modules: `ct_baseline_diff`, `dns_log_triage`.

- [ ] `TX-0216` DNS over HTTPS monitoring **(U)**
- [ ] `TX-0217` DNS over TLS monitoring
- [ ] `TX-0220` NXDOMAIN monitoring *(partial)*
- [ ] `TX-0221` Passive DNS analysis
- [ ] `TX-0977` Fast flux
- [ ] `TX-0994` Domain shadowing *(partial)*
- [ ] `TX-0996` DNS hijacking
- [ ] `TX-2016` DNS spoofing / cache poisoning

### Local network poisoning and rogue service detection

7 covered, 1 partial, 18 missing. Input: capture.
Modules: `arp_pcap_scan`, `lan_watch`, `llmnr_pcap_scan`.

- [x] `TX-0247` ARP spoofing detection
- [ ] `TX-0248` MAC spoofing detection *(partial)*
- [x] `TX-0293` LLMNR/NBT-NS poisoning detection
- [ ] `TX-0294` mDNS poisoning detection
- [ ] `TX-0295` WPAD abuse detection
- [ ] `TX-0296` IPv6 security monitoring
- [ ] `TX-0297` IPv6 RA guard
- [ ] `TX-0298` DHCPv6 monitoring
- [x] `TX-2009` ARP spoofing
- [ ] `TX-2011` MAC flooding
- [ ] `TX-2013` STP manipulation
- [ ] `TX-2014` DHCP starvation
- [ ] `TX-2015` DHCP spoofing / rogue DHCP
- [x] `TX-2018` LLMNR poisoning
- [x] `TX-2019` NBT-NS poisoning
- [ ] `TX-2020` mDNS poisoning
- [ ] `TX-2021` WPAD hijacking **(U)**
- [ ] `TX-2026` IPv6 router advertisement spoofing **(U)**
- [ ] `TX-2027` IPv6 neighbor discovery spoofing
- [ ] `TX-2028` SLAAC attack
- [ ] `TX-2029` ICMP redirect
- [x] `TX-2031` MITM via ARP
- [ ] `TX-2039` DHCPv6 spoofing with NTLM relay against Active Directory **(U)**
- [x] `TX-2040` LLMNR poisoning with SMB-to-LDAP relay **(U)**
- [ ] `TX-2045` STP root bridge takeover **(U)**
- [ ] `TX-2046` DHCP option 121 injection (classless static route) **(U)**

### Blocklists and sinkholes

2 covered, 0 partial, 0 missing. Input: indicator set.
Modules: `blocklist_export`, `killswitch_triage`.

- [x] `TX-0214` DNS filtering
- [x] `TX-0215` DNS sinkholing

### VoIP signalling audit

0 covered, 0 partial, 1 missing. Input: SIP capture.

- [ ] `TX-1816` Telecom signaling analysis (SIP)

## Detection

### Detection rule tooling and conversion

11 covered, 9 partial, 5 missing. Input: rule files.
Modules: `attack_coverage`, `attack_navigator_export`, `detection_freshness`, `detection_rule_gen`, `ids_rule_lint`, `rule_convert`, `sigma_hunt`, `sigma_rule_triage`.

- [ ] `TX-0603` Log pipeline normalization
- [ ] `TX-0605` Detection-as-code *(partial)*
- [ ] `TX-0606` Detection rule lifecycle *(partial)*
- [x] `TX-0607` Sigma rule conversion
- [x] `TX-0614` Detection coverage mapping
- [x] `TX-0615` MITRE ATT&CK mapping **(U)**
- [x] `TX-0616` ATT&CK coverage layer generation
- [x] `TX-0617` Detection gap analysis
- [ ] `TX-0618` Purple team validation *(partial)*
- [ ] `TX-0619` Atomic technique test validation *(partial)*
- [x] `TX-1170` Sigma rule authoring **(U)**
- [ ] `TX-1171` YARA-L rule authoring **(U)**
- [ ] `TX-1172` KQL detection authoring *(partial)* **(U)**
- [ ] `TX-1173` SPL detection authoring *(partial)* **(U)**
- [ ] `TX-1174` EQL detection authoring *(partial)* **(U)**
- [x] `TX-1179` Detection validation testing
- [x] `TX-1181` Detection rule regression testing
- [x] `TX-1182` Detection rule performance tuning
- [ ] `TX-1187` Behavioral detection authoring *(partial)*
- [ ] `TX-1199` Log parsing rule authoring
- [x] `TX-4265` Network IDS rule authoring **(U)**
- [ ] `TX-4270` Lucene detection query authoring *(partial)* **(U)**
- [ ] `TX-4272` SQL detection query authoring **(U)**
- [x] `TX-4791` ATT&CK detection strategies and analytics<br>Replaced the free-text detection notes in ATT&CK v18 (October 2025). ([source](https://attack.mitre.org/resources/updates/updates-october-2025/))
- [ ] `TX-5541` Purple team result tracker

### Identity sign-in log triage

8 covered, 5 partial, 0 missing. Input: IdP sign-in and audit log.
Modules: `idp_signin_triage`, `oauth_grant_audit`.

- [x] `TX-0108` Impossible travel detection
- [x] `TX-0140` Break-glass account monitoring
- [ ] `TX-0158` OAuth token theft detection *(partial)*
- [ ] `TX-0173` Consent phishing detection *(partial)*
- [x] `TX-0174` Device code phishing detection
- [x] `TX-0175` MFA fatigue detection
- [ ] `TX-0176` Adversary-in-the-middle detection *(partial)*
- [x] `TX-0177` Session cookie theft detection
- [ ] `TX-0489` Account takeover detection *(partial)*
- [x] `TX-2357` MFA fatigue
- [x] `TX-3100` Entra ID password spray
- [x] `TX-3104` Entra ID device code phishing
- [ ] `TX-5565` Adversary-in-the-middle phishing proxy *(partial)*

### Baseline and anomaly detection

5 covered, 3 partial, 0 missing. Input: activity log.
Modules: `evtx_hunt`, `exploit_behavior_hunt`, `hunt_pattern_db`, `insider_baseline_scan`, `netflow_parse`.

- [ ] `TX-0625` Hunt query library *(partial)*
- [ ] `TX-0626` Behavioral analytics *(partial)*
- [x] `TX-0629` Peer group analysis
- [ ] `TX-0630` Time-series anomaly detection *(partial)*
- [x] `TX-0631` Statistical outlier detection
- [x] `TX-1193` TTP-based hunting
- [x] `TX-1195` Anomaly hunting
- [x] `TX-1196` Baseline deviation hunting

### Canary token kit

3 covered, 0 partial, 2 missing. Input: own infrastructure.
Modules: `canary_kit`.

- [x] `TX-0198` Identity honeytoken deployment
- [x] `TX-0199` Credential canary deployment
- [ ] `TX-0280` Network honeypot deployment
- [ ] `TX-0282` Tarpit deployment
- [x] `TX-0283` Canary token deployment

### Linux and service log triage

4 covered, 6 partial, 7 missing. Input: auth, journal, web, mail and firewall logs.
Modules: `cryptojack_log_triage`, `dns_log_triage`, `exploit_behavior_hunt`, `kerberos_log_triage`, `linux_auth_triage`, `web_log_intrusion`, `webshell_triage`.

- [ ] `TX-0288` SSH traffic monitoring *(partial)*
- [ ] `TX-0894` SSH lateral movement *(partial)*
- [ ] `TX-1209` Journald analysis *(partial)*
- [ ] `TX-4417` Linux logs (/var/log/syslog, /var/log/auth.log, /var/log/secure, /var/log/messages, /var/log/kern.log, /var/log/dmesg, /var/log/cron, /var/log/audit/audit.log, /var/log/nginx/, /var/log/apache2/, /var/log/mysql/) *(partial)*
- [ ] `TX-4419` Application logs
- [x] `TX-4420` Web server access and error logs
- [ ] `TX-4421` Database logs
- [ ] `TX-4422` Firewall logs
- [ ] `TX-4423` IDS/IPS logs
- [ ] `TX-4424` Proxy logs *(partial)*
- [ ] `TX-4425` VPN logs
- [ ] `TX-4426` Mail server logs
- [x] `TX-4427` DNS server logs
- [ ] `TX-4428` DHCP logs
- [ ] `TX-4429` Authentication logs (SSO, LDAP, Kerberos, RADIUS, TACACS+) *(partial)*
- [x] `TX-4618` DNS analysis
- [x] `TX-4619` HTTP analysis

### Pattern rule engine

1 covered, 0 partial, 2 missing. Input: rules, files.
Modules: `detection_rule_gen`, `yara_rule_lint`.

- [ ] `TX-0608` YARA rule deployment
- [x] `TX-1052` YARA rule authoring **(U)**
- [ ] `TX-1053` YARA rule testing

### Phishing lure and mail analysis

8 covered, 0 partial, 1 missing. Input: mail, page, QR payload.
Modules: `dmarc_report_triage`, `doc_beacon_triage`, `email_sender_surface`, `eml_phish_triage`, `html_smuggling_triage`, `link_spoof_triage`, `qr_payload_triage`, `qr_vcard_triage`, `spf_dmarc_posture`, `translate_proxy_triage`.

- [x] `TX-0792` QR code phishing simulation **(U)**
- [x] `TX-1213` Email artifact analysis
- [x] `TX-3874` Email spoofing
- [x] `TX-3875` Display name spoofing **(U)**
- [ ] `TX-5570` Browser-in-the-browser window **(U)**
- [x] `TX-5715` HTML smuggling
- [x] `TX-5716` Link spoofing in page scripts
- [x] `TX-5717` Translation-proxy phishing links
- [x] `TX-5718` Document beacon callbacks

### Process, script and exploit behaviour detection

16 covered, 4 partial, 4 missing. Input: activity log, script log.
Modules: `defender_tamper_triage`, `evtx_hunt`, `lolbin_scan`, `ps_scriptlog_triage`, `sigma_hunt`, `sysmon_triage`.

- [x] `TX-0314` AMSI bypass detection
- [x] `TX-0315` LOLBin monitoring
- [x] `TX-0316` Living-off-the-land script detection
- [ ] `TX-0317` Living-off-the-land behavior analytics *(partial)*
- [x] `TX-0318` Process lineage analysis
- [x] `TX-0319` Parent-child process anomaly detection
- [x] `TX-0320` Command-line telemetry
- [x] `TX-0364` Event log analysis
- [x] `TX-0376` Fileless malware detection
- [x] `TX-0396` Credential dumping detection
- [x] `TX-1206` System activity event log analysis
- [x] `TX-1379` Credential dumping
- [x] `TX-1380` LSASS dumping
- [x] `TX-1381` SAM dumping
- [ ] `TX-1382` NTDS dumping *(partial)*
- [ ] `TX-1384` Browser credential extraction
- [x] `TX-4416` Windows Event Log (Security, System, Application, PowerShell, WMI, Task Scheduler, Terminal Services, DNS Server, DHCP Server, File Replication, Directory Service, DFS Replication)
- [x] `TX-5536` Windows event log parser and rule matcher
- [ ] `TX-5566` ClickFix lure (paste-and-run) *(partial)*
- [ ] `TX-5567` FileFix lure (file dialog address bar) *(partial)* **(U)**
- [ ] `TX-5606` In-memory object file execution
- [ ] `TX-5607` App-bound browser encryption bypass **(U)**
- [ ] `TX-5608` Security process suspension **(U)**
- [x] `TX-5719` Endpoint protection tampering

### Shadow SaaS and AI discovery

2 covered, 0 partial, 0 missing. Input: proxy or DNS log, service list.
Modules: `shadow_saas_scan`.

- [x] `TX-0537` Shadow SaaS discovery
- [x] `TX-5653` Shadow AI discovery

## Threat intelligence

### Indicator handling

9 covered, 1 partial, 3 missing. Input: reports, feeds.
Modules: `campaign_correlate`, `ioc_defang`, `ioc_lifecycle_score`, `misp_event_ingest`, `spyware_ioc_triage`, `stix_bundle_audit`.

- [ ] `TX-0604` Log enrichment
- [x] `TX-0635` Alert correlation
- [ ] `TX-0642` Automated enrichment
- [x] `TX-0662` Campaign tracking
- [x] `TX-0663` IOC lifecycle management
- [ ] `TX-0664` IOC enrichment
- [x] `TX-0665` IOC aging
- [ ] `TX-0672` STIX/TAXII integration *(partial)*
- [x] `TX-0673` Indicator confidence scoring
- [x] `TX-1054` IOC extraction
- [x] `TX-1055` Network IOC extraction
- [x] `TX-1056` Host IOC extraction
- [x] `TX-1192` IOC-based hunting

### Leak and exposure triage

4 covered, 0 partial, 1 missing. Input: stored dumps.
Modules: `leak_triage`, `paste_triage`.

- [x] `TX-0659` Paste site monitoring
- [x] `TX-0682` Credential leak monitoring
- [x] `TX-0683` Data leak monitoring
- [x] `TX-0721` Paste site reconnaissance
- [ ] `TX-5599` Infostealer log and exposure triage

## Forensics

### Host evidence collector

1 covered, 5 partial, 4 missing. Input: live host, read-only.
Modules: `log_chain_verify`, `remote_access_triage`, `systeminfo_triage`.

- [ ] `TX-0064` Chain-of-custody procedure *(partial)*
- [ ] `TX-0301` Endpoint inventory *(partial)*
- [ ] `TX-0354` Live response toolkit
- [ ] `TX-0355` Volatile data collection
- [ ] `TX-1202` Live response triage *(partial)*
- [ ] `TX-1217` Evidence integrity verification *(partial)*
- [ ] `TX-1219` Forensic acquisition validation
- [x] `TX-1222` Log tampering detection
- [ ] `TX-5497` Endpoint state query engine *(partial)*
- [ ] `TX-5533` Forensic artifact collector

### Unified timeline builder

4 covered, 2 partial, 0 missing. Input: output of the other triage tools.
Modules: `timeline_builder`.

- [x] `TX-0356` Timeline generation
- [ ] `TX-0698` Timeline reconstruction *(partial)*
- [x] `TX-4471` Super timeline
- [x] `TX-4472` Bodyfile
- [x] `TX-4473` MACB (Modified, Accessed, Changed, Birth)
- [ ] `TX-5537` Timeline viewer *(partial)*

### Windows execution and activity artifacts

12 covered, 0 partial, 2 missing. Input: Prefetch, AmCache, registry hives, SRUM.
Modules: `browser_history_triage`, `dpapi_blob_scan`, `lnk_triage`, `mft_scan`, `usb_device_triage`, `win_exec_artifacts`.

- [x] `TX-0358` Prefetch analysis
- [x] `TX-0359` ShimCache analysis
- [x] `TX-0360` AmCache analysis
- [x] `TX-0361` UserAssist analysis
- [x] `TX-0362` MFT analysis
- [ ] `TX-1203` Jump list analysis
- [x] `TX-1204` LNK file analysis
- [x] `TX-1205` Registry hive analysis
- [x] `TX-1212` Browser artifact analysis
- [x] `TX-1332` DPAPI abuse
- [x] `TX-1383` DPAPI secret extraction
- [x] `TX-5597` Run dialog history (RunMRU) analysis **(U)**
- [ ] `TX-5598` System Resource Usage Monitor (SRUM) analysis **(U)**
- [x] `TX-5722` USB device history

### Disk, partition and file recovery

6 covered, 4 partial, 8 missing. Input: disk image.
Modules: `carve_scan`, `evtx_hunt`, `mft_scan`, `sqlite_forensics`, `sysmon_triage`.

- [ ] `TX-0693` Disk forensics *(partial)*
- [x] `TX-1070` Payload extraction
- [x] `TX-1531` Firmware extraction
- [ ] `TX-4546` File system analysis (NTFS, FAT, exFAT, ext2/3/4, XFS, Btrfs, ZFS, APFS, HFS+, ReFS) *(partial)*
- [ ] `TX-4547` Partition analysis (MBR, GPT, APM)
- [ ] `TX-4548` Boot sector analysis
- [ ] `TX-4549` MBR analysis
- [ ] `TX-4550` GPT analysis
- [ ] `TX-4551` Volume shadow copy analysis
- [x] `TX-4553` VSSAdmin abuse detection
- [x] `TX-4554` Volume shadow copy deletion detection
- [x] `TX-4555` File carving
- [ ] `TX-4556` File recovery *(partial)*
- [ ] `TX-4558` Slack space analysis
- [x] `TX-4559` Unallocated space analysis
- [ ] `TX-4560` Metadata analysis *(partial)*
- [ ] `TX-4564` Extended attribute analysis (xattr)
- [ ] `TX-5534` Evidence image reader (E01, AFF4, raw)

### Memory image analysis

5 covered, 3 partial, 26 missing. Input: memory image.
Modules: `sysmon_triage`.

- [ ] `TX-0331` Kernel module monitoring
- [ ] `TX-0332` Rootkit detection
- [ ] `TX-0377` In-memory execution detection *(partial)*
- [ ] `TX-0378` Reflective DLL injection detection *(partial)*
- [x] `TX-0379` Process hollowing detection
- [ ] `TX-0380` Process doppelganging detection *(partial)*
- [x] `TX-0381` Process herpaderping detection
- [x] `TX-0382` Thread injection detection
- [ ] `TX-0383` APC injection detection
- [ ] `TX-0384` Atom bombing detection
- [ ] `TX-0385` Hook injection detection
- [ ] `TX-0692` Memory forensics
- [ ] `TX-1082` In-memory malware analysis
- [ ] `TX-4511` Process enumeration
- [x] `TX-4512` Process injection detection
- [ ] `TX-4513` Process ghosting detection
- [ ] `TX-4514` Process masquerading detection
- [x] `TX-4515` DLL injection detection
- [ ] `TX-4518` API hooking detection
- [ ] `TX-4519` Inline hooking detection
- [ ] `TX-4520` IAT hooking detection
- [ ] `TX-4521` SSDT hooking detection
- [ ] `TX-4522` IDT hooking detection
- [ ] `TX-4523` IRP hooking detection
- [ ] `TX-4524` Kernel callback detection
- [ ] `TX-4525` DKOM (Direct Kernel Object Manipulation) detection
- [ ] `TX-4529` GDT hook detection
- [ ] `TX-4530` LDT hook detection
- [ ] `TX-4531` MSR hook detection
- [ ] `TX-5527` In-memory code anomaly scanner
- [ ] `TX-5535` Memory image parser
- [ ] `TX-5603` Call stack spoofing **(U)**
- [ ] `TX-5604` Indirect system calls
- [ ] `TX-5605` Threadless process injection **(U)**

### NTFS metadata parsers

3 covered, 0 partial, 6 missing. Input: USN journal, $LogFile, MFT.
Modules: `mft_scan`, `timestomp_triage`.

- [ ] `TX-0363` USN journal analysis
- [x] `TX-1220` Anti-forensic detection
- [x] `TX-1221` Timestomping detection
- [ ] `TX-4476` $LogFile
- [ ] `TX-4479` $UsnJrnl
- [ ] `TX-4488` $Reparse
- [x] `TX-4561` Timestamp analysis (MACB)
- [ ] `TX-4562` Journal analysis (USN, $LogFile)
- [ ] `TX-4563` Alternate data stream analysis (ADS)

## Malware

### Code signature and certificate checks

1 covered, 0 partial, 1 missing. Input: PE, Mach-O file.
Modules: `cert_chain_audit`.

- [ ] `TX-1051` Digital signature verification
- [x] `TX-3982` Certificate analysis

### Malware static triage

32 covered, 8 partial, 11 missing. Input: sample file.
Modules: `binary_strings_surface`, `crypto_constant_scan`, `cryptojack_log_triage`, `elf_checksec`, `maldoc_triage`, `packer_scan`, `pdf_triage`, `pe_import_scan`, `pe_mitigation_scan`, `ps_obf_scan`, `ps_scriptlog_triage`, `ransom_artifact_triage`, `rat_config_scan`, `rust_binary_triage`, `vbs_decode_triage`, `vm_artifact_triage`.

- [x] `TX-0357` Artifact triage
- [x] `TX-0690` Static malware analysis
- [x] `TX-1038` Sandbox evasion detection
- [x] `TX-1039` Anti-VM detection analysis
- [ ] `TX-1040` Anti-debug detection analysis *(partial)*
- [x] `TX-1041` Packer identification
- [ ] `TX-1042` Unpacking analysis
- [ ] `TX-1043` Obfuscation analysis *(partial)*
- [x] `TX-1044` String extraction
- [x] `TX-1045` Import/export table analysis
- [x] `TX-1046` PE header analysis
- [x] `TX-1047` ELF header analysis
- [x] `TX-1049` Section entropy analysis
- [x] `TX-1050` Resource section analysis
- [x] `TX-1067` Encryption routine analysis
- [x] `TX-1068` Decryption routine analysis
- [x] `TX-1069` Config extraction
- [x] `TX-1071` Dropper analysis
- [ ] `TX-1074` Persistence mechanism analysis *(partial)*
- [x] `TX-1078` Anti-analysis technique identification
- [x] `TX-1081` Fileless malware analysis
- [x] `TX-1083` Document malware analysis
- [ ] `TX-1084` Macro malware analysis *(partial)*
- [x] `TX-1085` Script malware analysis
- [x] `TX-1086` PowerShell malware analysis
- [ ] `TX-1087` JavaScript malware analysis
- [x] `TX-1088` VBScript malware analysis
- [ ] `TX-1089` Shellcode analysis
- [x] `TX-1090` Ransomware analysis
- [x] `TX-1092` Info-stealer analysis
- [x] `TX-1093` RAT analysis
- [x] `TX-1095` Cryptominer analysis
- [x] `TX-1097` Ransomware negotiation artifact analysis
- [x] `TX-1135` Crypto routine reverse engineering
- [x] `TX-1159` Rust binary RE
- [ ] `TX-1385` Keylogging *(partial)*
- [x] `TX-3983` Version analysis
- [x] `TX-3984` Timestamp analysis
- [x] `TX-3985` Compiler analysis
- [ ] `TX-3992` Anti-emulator detection
- [ ] `TX-3993` Anti-dump detection
- [ ] `TX-3994` Anti-hook detection
- [ ] `TX-3995` Anti-instrumentation detection
- [ ] `TX-3997` Anti-decompilation detection
- [ ] `TX-3998` Anti-reversing detection
- [ ] `TX-3999` Anti-tampering detection
- [ ] `TX-4000` Anti-patching detection
- [ ] `TX-5524` File type, compiler and packer signature engine *(partial)*
- [ ] `TX-5525` Binary capability detection *(partial)*
- [ ] `TX-5526` Obfuscated string recovery *(partial)*
- [x] `TX-5531` Binary mitigation checker

### Similarity hashing and clustering

1 covered, 0 partial, 5 missing. Input: sample set.
Modules: `spyware_ioc_triage`.

- [x] `TX-1057` File hash correlation
- [ ] `TX-1058` Fuzzy hashing
- [ ] `TX-1059` Imphash analysis
- [ ] `TX-1060` Malware family classification
- [ ] `TX-1061` Malware clustering
- [ ] `TX-1062` Malware similarity analysis

### Behaviour trace triage

0 covered, 2 partial, 5 missing. Input: sandbox or monitor log.
Modules: `agent_cred_guard`, `exploit_behavior_hunt`.

- [ ] `TX-0689` Dynamic malware analysis *(partial)*
- [ ] `TX-1036` Behavioral malware analysis *(partial)*
- [ ] `TX-4006` Malware network traffic monitoring
- [ ] `TX-4007` File system activity monitoring
- [ ] `TX-4008` Registry activity monitoring
- [ ] `TX-5496` Unprivileged Linux process monitor
- [ ] `TX-5523` API and system call monitor

### Bytecode parsers (.NET, JVM, Python, Go)

0 covered, 0 partial, 10 missing. Input: compiled file.

- [ ] `TX-1155` .NET assembly RE
- [ ] `TX-1156` Java bytecode RE
- [ ] `TX-1157` Python bytecode RE
- [ ] `TX-1158` Go binary RE
- [ ] `TX-3970` Bytecode analysis
- [ ] `TX-3980` Manifest analysis
- [ ] `TX-5518` .NET IL decompiler
- [ ] `TX-5519` JVM bytecode decompiler
- [ ] `TX-5520` Python bytecode decompiler
- [ ] `TX-5521` Go symbol and type recovery

## Reverse engineering

### Disassembly and control flow

0 covered, 0 partial, 6 missing. Input: binary.

- [ ] `TX-1099` Disassembly analysis
- [ ] `TX-1101` Control flow graph analysis
- [ ] `TX-1102` Call graph analysis
- [ ] `TX-1103` Cross-reference analysis
- [ ] `TX-1104` Function identification
- [ ] `TX-5516` Multi-architecture disassembler

## Firmware

### Firmware image audit

1 covered, 3 partial, 11 missing. Input: firmware image.
Modules: `binary_strings_surface`, `carve_scan`.

- [ ] `TX-0334` Firmware integrity monitoring
- [ ] `TX-0919` BMC exploitation
- [ ] `TX-0920` IPMI exploitation
- [ ] `TX-0921` Redfish exploitation
- [ ] `TX-1030` Firmware vulnerability triage
- [ ] `TX-1126` Firmware reverse engineering *(partial)*
- [ ] `TX-1201` Firmware forensics
- [ ] `TX-1512` ICS hardcoded credential discovery *(partial)*
- [x] `TX-1532` Firmware unpacking
- [ ] `TX-1544` BMC analysis
- [ ] `TX-1545` IPMI analysis
- [ ] `TX-1546` Redfish analysis
- [ ] `TX-1763` ECU firmware analysis
- [ ] `TX-1796` Medical device firmware analysis
- [ ] `TX-3586` IoT firmware analysis *(partial)*

### Secure Boot and UEFI checks

0 covered, 0 partial, 11 missing. Input: EFI partition, firmware image.

- [ ] `TX-0323` Boot integrity monitoring
- [ ] `TX-0324` Secure Boot enforcement
- [ ] `TX-0327` UEFI secure boot audit
- [ ] `TX-0333` Bootkit detection
- [ ] `TX-0915` Secure Boot bypass
- [ ] `TX-0924` UEFI variable abuse
- [ ] `TX-1129` UEFI module reverse engineering
- [ ] `TX-1130` BIOS reverse engineering
- [ ] `TX-1535` UEFI analysis
- [ ] `TX-1536` UEFI module analysis
- [ ] `TX-1537` UEFI DXE driver analysis

## Crypto

### Post-quantum readiness

3 covered, 0 partial, 3 missing. Input: source tree, TLS endpoint.
Modules: `crypto_inventory_scan`.

- [ ] `TX-5660` Hybrid key exchange in TLS (X25519MLKEM768)
- [x] `TX-5661` Harvest-now-decrypt-later exposure assessment
- [ ] `TX-5662` Cryptographic agility review
- [x] `TX-5663` Cryptographic bill of materials (CBOM)
- [x] `TX-5664` Quantum-vulnerable algorithm inventory
- [ ] `TX-5665` Post-quantum downgrade detection **(U)**

### Cryptography misuse and implementation tests

1 covered, 1 partial, 8 missing. Input: source tree, signatures, timing samples.
Modules: `agent_tool_audit`, `zeroize_scan`.

- [ ] `TX-1578` Timing side-channel analysis
- [ ] `TX-4934` Length extension attack
- [ ] `TX-4944` Timing attack
- [ ] `TX-5542` Symmetric cipher implementation with test vectors
- [ ] `TX-5543` Hash and MAC implementation with test vectors
- [ ] `TX-5544` Public-key primitive implementation with test vectors
- [ ] `TX-5545` Secure random number generation *(partial)*
- [ ] `TX-5549` One-time password implementation (HOTP, TOTP)
- [ ] `TX-5670` ECDSA nonce leakage and lattice key recovery **(U)**
- [x] `TX-5724` Secret zeroization in source code

### TLS and certificate audit

2 covered, 1 partial, 16 missing. Input: host, certificates.
Modules: `cert_chain_audit`, `ssl_tls_analyzer`, `tls_cipher_suites_checker`, `tls_heartbeat_overread`.

- [x] `TX-2036` Downgrade attack
- [ ] `TX-3742` Padding oracle
- [ ] `TX-3750` Padding oracle on RSA PKCS#1 v1.5 (Bleichenbacher) **(U)**
- [ ] `TX-3751` Padding oracle on CBC (Vaudenay) **(U)**
- [ ] `TX-3752` Lucky Thirteen attack (CBC MAC timing) **(U)**
- [ ] `TX-3753` POODLE attack (SSL 3.0 CBC padding) **(U)**
- [ ] `TX-3754` BEAST attack (TLS 1.0 CBC IV chaining) **(U)**
- [ ] `TX-3755` CRIME attack (TLS compression) **(U)**
- [ ] `TX-3756` BREACH attack (HTTP compression) **(U)**
- [ ] `TX-3757` TIME attack (compression with timing) **(U)**
- [ ] `TX-3759` RC4 NOMORE attack **(U)**
- [ ] `TX-3760` Sweet32 attack (64-bit block ciphers) **(U)**
- [ ] `TX-3762` Logjam attack (export-grade DH) **(U)**
- [ ] `TX-3763` FREAK attack (export-grade RSA) **(U)**
- [ ] `TX-3764` DROWN attack (SSLv2 cross-protocol) **(U)**
- [x] `TX-5243` TLS and network service weakness hunting
- [ ] `TX-5546` TLS handshake and certificate parser *(partial)*
- [ ] `TX-5667` Marvin attack (RSA decryption timing) **(U)**
- [ ] `TX-5669` Raccoon attack (TLS-DH timing) **(U)**

### Password hash and policy audit

1 covered, 0 partial, 1 missing. Input: hash list from own systems.
Modules: `password_hash_audit`.

- [ ] `TX-1279` Weak credential testing
- [x] `TX-3697` Hash identification

## Web3

### Smart contract audit

3 covered, 1 partial, 0 missing. Input: contract source.
Modules: `solidity_static_audit`, `token_rug_scan`.

- [x] `TX-1840` Smart contract audit
- [ ] `TX-1841` Cross-chain bridge assessment *(partial)*
- [x] `TX-5271` Meme-coin / token risk audit
- [x] `TX-5299` Token contract scan

## Wireless

### Wi-Fi capture audit

0 covered, 2 partial, 10 missing. Input: 802.11 capture.
Modules: `deauth_pcap_scan`.

- [ ] `TX-0250` Rogue AP detection
- [ ] `TX-0251` Wireless IDS/IPS *(partial)*
- [ ] `TX-0252` WPA3 enforcement
- [ ] `TX-0768` Wireless reconnaissance
- [ ] `TX-1609` WPA3 security assessment
- [ ] `TX-1611` Evil twin detection
- [ ] `TX-1612` Karma attack analysis
- [ ] `TX-3787` WPA2 handshake capture
- [ ] `TX-3788` WPA2 PMKID attack
- [ ] `TX-3789` WPA2 deauth *(partial)*
- [ ] `TX-3794` WPA2 enterprise
- [ ] `TX-5564` WPA3 transition mode downgrade **(U)**

### Bluetooth log audit

0 covered, 4 partial, 2 missing. Input: scan log, HCI capture.
Modules: `ble_tracker_triage`.

- [ ] `TX-0254` Bluetooth security monitoring *(partial)*
- [ ] `TX-0769` Bluetooth reconnaissance *(partial)*
- [ ] `TX-1597` Bluetooth Low Energy analysis *(partial)*
- [ ] `TX-3827` BLE enumeration *(partial)*
- [ ] `TX-3828` BLE sniffing
- [ ] `TX-5512` Bluetooth HCI capture and analysis

### IoT radio capture audit

0 covered, 0 partial, 3 missing. Input: 802.15.4 and LoRaWAN capture.

- [ ] `TX-0255` Zigbee security monitoring
- [ ] `TX-1598` Zigbee analysis
- [ ] `TX-1600` LoRaWAN analysis

## ICS

### Industrial protocol capture audit

0 covered, 0 partial, 12 missing. Input: capture.

- [ ] `TX-0766` OT device discovery
- [ ] `TX-0767` ICS protocol discovery
- [ ] `TX-1473` ICS asset discovery
- [ ] `TX-1474` ICS protocol analysis (Modbus)
- [ ] `TX-1475` ICS protocol analysis (DNP3)
- [ ] `TX-1476` ICS protocol analysis (IEC 61850)
- [ ] `TX-1477` ICS protocol analysis (IEC 60870-5-104)
- [ ] `TX-1478` ICS protocol analysis (PROFINET)
- [ ] `TX-1479` ICS protocol analysis (EtherNet/IP)
- [ ] `TX-1480` ICS protocol analysis (BACnet)
- [ ] `TX-1481` ICS protocol analysis (OPC UA)
- [ ] `TX-1500` ICS anomaly detection

## Automotive

### Vehicle network log triage

1 covered, 3 partial, 2 missing. Input: CAN log.
Modules: `can_log_triage`.

- [x] `TX-1755` CAN bus analysis
- [ ] `TX-1758` CAN bus reverse engineering
- [ ] `TX-1767` OBD-II analysis *(partial)*
- [ ] `TX-1768` Diagnostic protocol analysis *(partial)*
- [ ] `TX-1769` UDS protocol analysis *(partial)*
- [ ] `TX-1770` DoIP analysis

## Healthcare

### Health data protocol audit

0 covered, 0 partial, 3 missing. Input: DICOM, HL7, FHIR files.

- [ ] `TX-1793` Medical imaging protocol analysis (DICOM)
- [ ] `TX-1794` HL7 protocol analysis
- [ ] `TX-1795` FHIR security assessment

## Data

### Sensitive data discovery

1 covered, 0 partial, 0 missing. Input: files.
Modules: `data_class_scan`.

- [x] `TX-0592` Cloud data classification

## Governance

### Access entitlement analysis

4 covered, 2 partial, 3 missing. Input: access export.
Modules: `entitlement_review`.

- [ ] `TX-0044` Role mining and role engineering
- [ ] `TX-0045` Entitlement normalization
- [x] `TX-0046` Toxic combination analysis
- [x] `TX-0047` SoD conflict detection
- [ ] `TX-0124` Service account inventory *(partial)*
- [ ] `TX-0143` Entitlement drift detection
- [x] `TX-0144` Orphaned account detection
- [x] `TX-0145` Dormant account detection
- [ ] `TX-0194` Entitlement graph analysis *(partial)*

### Finding to control mapping

0 covered, 2 partial, 9 missing. Input: findings.json.

- [ ] `TX-0005` STIG compliance mapping
- [ ] `TX-0006` NIST CSF 2.0 profile mapping
- [ ] `TX-0007` ISO 27001 control mapping *(partial: depends on an external tool)*
- [ ] `TX-0008` SOC 2 control mapping *(partial: depends on an external tool)*
- [ ] `TX-0010` HIPAA safeguard mapping
- [ ] `TX-0048` Policy-as-code enforcement
- [ ] `TX-0049` Compliance-as-code scanning
- [ ] `TX-4335` MITRE D3FEND defensive technique mapping **(U)**
- [ ] `TX-5654` MITRE ATLAS mapping
- [ ] `TX-5655` OWASP Top 10 for LLM Applications mapping
- [ ] `TX-5656` OWASP Top 10 for Agentic Applications mapping

### Asset inventory reconciliation

1 covered, 0 partial, 0 missing. Input: two inventories.
Modules: `asset_inventory_diff`.

- [x] `TX-0002` Asset inventory reconciliation

### Risk scoring

5 covered, 0 partial, 2 missing. Input: risk register.
Modules: `owasp_risk_rating`, `risk_matrix_80030`.

- [x] `TX-0017` Risk register normalization
- [ ] `TX-0018` Quantitative risk analysis
- [ ] `TX-0019` FAIR risk modeling
- [x] `TX-0632` Risk scoring model design
- [x] `TX-4187` Risk assessment
- [x] `TX-4211` Risk prioritization
- [x] `TX-4216` Risk matrix

## Vulnerability management

### Vulnerability scoring, SLA and retest

33 covered, 2 partial, 3 missing. Input: finding list.
Modules: `asset_criticality_score`, `chain_planner`, `cve_matcher`, `cvss_score`, `dependency_cve`, `exploit_engine`, `exploit_playbooks`, `intel_sync`, `merge_findings`, `patch_proof`, `retest_ledger`, `sarif_ingest`, `ssvc_triage`, `verify_findings`, `vuln_exception_check`, `vuln_sla_aging`.

- [x] `TX-0086` Security exception management
- [x] `TX-0087` Risk acceptance workflow
- [ ] `TX-0340` Vulnerability scanning *(partial)*
- [x] `TX-0343` Exposure prioritization
- [ ] `TX-0344` CVSS v4.0 contextual scoring
- [x] `TX-0345` EPSS prioritization
- [x] `TX-0346` KEV catalog tracking
- [x] `TX-0347` Patch verification
- [x] `TX-0634` Alert deduplication
- [x] `TX-0677` Vulnerability intelligence
- [x] `TX-0678` Exploit intelligence
- [x] `TX-0679` Zero-day monitoring
- [x] `TX-0801` Vulnerability validation
- [ ] `TX-1002` Unauthenticated vulnerability scanning *(partial)*
- [x] `TX-1005` Vulnerability deduplication
- [x] `TX-1006` Vulnerability normalization
- [x] `TX-1008` Exploit maturity scoring
- [x] `TX-1010` Attack path-based prioritization
- [x] `TX-1011` Business context scoring
- [x] `TX-1012` False positive validation
- [x] `TX-1014` Vulnerability verification workflow
- [x] `TX-1016` Proof-of-concept validation
- [x] `TX-1018` Mitigation verification
- [x] `TX-1019` Compensating control validation
- [x] `TX-1020` Vulnerability exception review
- [x] `TX-1021` Vulnerability aging analysis
- [x] `TX-1022` SLA breach tracking
- [x] `TX-1023` Reopened vulnerability detection
- [x] `TX-1024` Regression vulnerability detection
- [x] `TX-1318` Exploit chaining
- [x] `TX-5275` Regression hunting (what changed since the last run)
- [x] `TX-5276` Exploit research (turn scanner/CVE output into a scoped working proof)
- [x] `TX-5277` Exploit completion (confirm the payload actually landed)
- [x] `TX-5287` Bug chaining
- [x] `TX-5692` SSVC vulnerability decision model **(U)**
- [ ] `TX-5693` European Vulnerability Database (EUVD) tracking **(U)**
- [ ] `TX-5694` Likely Exploited Vulnerabilities (LEV) metric **(U)**
- [x] `TX-5730` CVSS v3.1 scoring

## Workflow

### Bug bounty workflow

20 covered, 0 partial, 2 missing. Input: scope, findings.
Modules: `antidup_check`, `brocards_triage`, `coverage_ledger`, `impact_narrative`, `intel_sync`, `nightrun`, `novelty_check`, `payload_lab`, `program_discovery`, `redact`, `scope_aggregate`, `scope_gate`, `session_ledger`, `submission_gate`, `submission_report`, `vdp_pipeline`.

- [x] `TX-1699` Bug bounty triage
- [x] `TX-5272` End-to-end bug bounty workflow (recon, research, testing, validation, reporting)
- [x] `TX-5279` Payload, bypass table and wordlist arsenal
- [x] `TX-5280` Local payload and wordlist path lookup
- [x] `TX-5281` Finding validation gates before reporting
- [x] `TX-5282` Evidence hygiene and PoC redaction
- [x] `TX-5283` Report writing
- [x] `TX-5284` Report formatting per bounty platform
- [ ] `TX-5285` Red-team report template
- [x] `TX-5286` Autonomous hunt loop
- [x] `TX-5288` Target diffing between runs
- [x] `TX-5290` Targeted hunt
- [x] `TX-5291` Threat intelligence lookup
- [x] `TX-5293` Resume a previous hunt
- [x] `TX-5295` Store notes
- [x] `TX-5297` Scope parsing
- [ ] `TX-5439` Finding notification dispatcher
- [x] `TX-5725` Contribution duplicate check
- [x] `TX-5726` Duplicate risk of a finding
- [x] `TX-5727` Bounty program discovery
- [x] `TX-5728` Scope conflict check across programs
- [x] `TX-5729` Impact statement checklist
