# Skill roadmap

Which skills to build next, based on the coverage in
[TAXONOMY.md](TAXONOMY.md). The order is a judgement, not a formula:
value for bug bounty and defence first, then the size of the gap, then
effort. Everything here can be built with the Python standard library
and tested on one laptop.

## Rules for every new skill

1. Check the skill's section in the taxonomy first. When a module
   already covers part of it, extend that module.
2. Own code only: no third-party tool, wrapper or bundled binary.
3. Ship a control that must stay silent, and a test for it.
4. Active checks need an authorised target, a request budget and the
   lab gate. Offline checks come first where both are possible.
5. After merging, set the entries to `covered` or `partial` in
   `taxonomy.json` and run `python tools/_render_taxonomy.py`.

## Wave 1: bug bounty and supply chain

| # | Build | What it does | Must stay silent on | Gap | Effort |
|---:|---|---|---|---:|---|
| 1 | `ssrf_filter_matrix`<br>[SSRF filter bypass and protocol matrix](TAXONOMY.md#ssrf-filter-bypass-and-protocol-matrix) | Address, parser and scheme variants for one authorised fetch parameter, confirmed with an own callback marker. | An endpoint with a strict allowlist. | 46 | medium |
| 2 | `csrf_prover`<br>[CSRF prover (token, SameSite, content type)](TAXONOMY.md#csrf-prover-token-samesite-content-type) | Replays one captured state-changing request without the token, with another user's token, and with a changed method or content type. | An endpoint that checks token and origin. | 19 | medium |
| 3 | `account_recovery_audit`<br>[Password reset and recovery flow audit](TAXONOMY.md#password-reset-and-recovery-flow-audit) | Reset token entropy, reuse, expiry and Referer leak, plus skipped or replayed MFA steps, on own test accounts. Covers the MFA skill too. | A correct flow with single-use tokens and server-side MFA state. | 11 | medium |
| 4 | `saml_response_audit`<br>[SAML response signature and parser checks](TAXONOMY.md#saml-response-signature-and-parser-checks) | Offline check of a captured SAML response: unsigned assertions, signature wrapping shapes, comments in identifiers, audience, recipient and expiry. | A correctly signed response. | 14 | medium |
| 5 | `graphql_active_check`<br>[GraphQL active checks](TAXONOMY.md#graphql-active-checks) | Batching, aliasing, GET and form requests, cost limits, and schema recovery from error suggestions. Bounded requests. | A hardened schema with limits and suggestions off. | 20 | medium |
| 6 | `upload_validation_matrix`<br>[File upload validation tests](TAXONOMY.md#file-upload-validation-tests) | Extension, content type, magic byte, archive and SVG variants with a harmless canary file and guaranteed cleanup. | An allowlisting endpoint that re-encodes images. | 20 | medium |
| 7 | `cache_key_prober`<br>[Cache poisoning and deception prober](TAXONOMY.md#cache-poisoning-and-deception-prober) | Finds unkeyed headers, parameters and path delimiters with an own cache key, then proves the stored response. | A cache that keys every input. | 27 | medium |
| 8 | `ci_trust_audit`<br>[CI/CD pipeline audit](TAXONOMY.md#cicd-pipeline-audit) | Cache and artifact poisoning paths, self-hosted runners, reusable workflows and OIDC trust policies. Extends the workflow audit. | A pinned, least-privilege workflow with a bound OIDC subject. | 10 | medium |
| 9 | `driver_hash_audit`<br>[Vulnerable driver check](TAXONOMY.md#vulnerable-driver-check) | Compares installed driver hashes and signers with a list of known vulnerable drivers. | A clean driver list. | 5 | small |
| 10 | `check_engine`<br>[Declarative check engine with our own template format](TAXONOMY.md#declarative-check-engine-with-our-own-template-format) | Our own declarative check format and bounded runner, so secai no longer needs an external template engine. | The non-matching response that every check must ship with. | 1 | large |

## Wave 2: detection, forensics and hygiene

| # | Build | What it does | Must stay silent on | Gap | Effort |
|---:|---|---|---|---:|---|
| 11 | `idp_signin_triage`<br>[Identity sign-in log triage](TAXONOMY.md#identity-sign-in-log-triage) | Impossible travel, MFA fatigue, device code, token replay and break-glass use from identity provider sign-in logs. | A normal week of sign-ins. | 13 | medium |
| 12 | `adcs_template_audit`<br>[Certificate services template audit](TAXONOMY.md#certificate-services-template-audit) | Certificate template and CA settings checked for the ESC1 to ESC17 conditions from an export. | A hardened template set. | 20 | medium |
| 13 | `ad_change_triage`<br>[Directory change and ticket attack detection](TAXONOMY.md#directory-change-and-ticket-attack-detection) | ACL, GPO, trust, shadow credential and dMSA changes, plus Kerberoasting bursts, from Windows Security logs. | Planned administrator changes on an allowlist. | 38 | medium |
| 14 | `win_exec_artifacts`<br>[Windows execution and activity artifacts](TAXONOMY.md#windows-execution-and-activity-artifacts) | Own parsers for Prefetch, AmCache, ShimCache, UserAssist and SRUM. | A clean profile. Truncated files count as unreadable, never as clean. | 8 | large |
| 15 | `timeline_builder`<br>[Unified timeline builder](TAXONOMY.md#unified-timeline-builder) | Merges the output of every triage tool into one sorted timeline with source references. | Not a detector. Records without a timestamp are listed, not dropped. | 6 | medium |
| 16 | `rule_convert`<br>[Detection rule tooling and conversion](TAXONOMY.md#detection-rule-tooling-and-conversion) | Converts Sigma rules to KQL, SPL, EQL and Lucene, and runs a rule against sample events. | Sample events that do not match. Unsupported modifiers fail loudly. | 17 | medium |
| 17 | `cloud_audit_triage`<br>[Cloud audit log triage beyond CloudTrail](TAXONOMY.md#cloud-audit-log-triage-beyond-cloudtrail) | Entra ID, Azure Activity and Google Cloud audit logs with the same checks as the CloudTrail tool. | Routine administrator activity. | 60 | large |
| 18 | `sbom_gen`<br>[Dependency, lockfile and SBOM analysis](TAXONOMY.md#dependency-lockfile-and-sbom-analysis) | Builds an SBOM from lockfiles and installed packages, with licence and lockfile integrity checks. | A lockfile whose hashes and licences are all in order. | 4 | medium |
| 19 | `model_file_scan`<br>[Model file and AI inventory audit](TAXONOMY.md#model-file-and-ai-inventory-audit) | Finds code execution in pickle, archive and template parts of model files, and writes an AI bill of materials. | Plain weight files. | 2 | medium |
| 20 | `file_integrity_baseline`<br>[Linux hardening and kernel audit](TAXONOMY.md#linux-hardening-and-kernel-audit) | Own file integrity baseline and comparison, so no external integrity checker is needed. | An unchanged tree. | 10 | medium |

*Gap* counts the missing and partial entries of the skill.

## Parts of secai that still depend on third-party tools

These modules read another tool's output or run one, so they do not
count as coverage on their own.

| Module | Why | Replace with |
|---|---|---|
| `nuclei_runner` | runs an external template engine | check_engine |
| `intel_sync` | downloads an external template corpus | check_engine |
| `kev_gap` | compares against that template corpus | check_engine |
| `report_pdf` | needs an external typesetting binary | own PDF writer |
| `aide_change_triage` | reads a file integrity checker's report | file_integrity_baseline |
| `bh_ingest_triage` | reads a directory graph export | own directory collector (Active Directory posture audit) |
| `pingcastle_report_triage` | reads an Active Directory health report | own posture checks (Active Directory posture audit) |
| `seatbelt_output_triage` | reads host enumeration output | own host collector (Host evidence collector) |
| `snaffler_log_triage` | reads a share scanner's output | own share review (Service exposure audit) |
| `cme_log_triage` | reads a lateral movement tool's log | keep only as incident evidence |
| `nessus_report_triage` | reads a vulnerability scanner's report | own patch checks (Windows hardening audit) |
| `kubebench_ingest` | reads a benchmark tool's output | own benchmark checks (Kubernetes configuration checks) |
| `cspm_finding_ingest` | reads cloud scanner findings | own cloud checks (Cloud configuration audit) |
| `secret_report_ingest` | reads secret scanner reports | repo_secret_scan already covers this |
| `canary_alert_triage` | reads alerts of an external canary service | own canary kit (Canary token kit) |
| `androidqf_triage` | reads an external acquisition folder | own acquisition step (Mobile device triage) |
| `zeek_beacon_scan` | reads an external network sensor's logs | own capture parser (Packet capture protocol analysis) |
| `zeek_front_scan` | reads an external network sensor's logs | own capture parser (Packet capture protocol analysis) |
| `zeek_lateral_scan` | reads an external network sensor's logs | own capture parser (Packet capture protocol analysis) |

## All skills

| Skill | Area | Value | Effort | Covered | Partial | Missing |
|---|---|---:|---|---:|---:|---:|
| [Vulnerability scoring, SLA and retest](TAXONOMY.md#vulnerability-scoring-sla-and-retest) | Vulnerability management | 5 | small | 33 | 2 | 3 |
| [Vulnerable driver check](TAXONOMY.md#vulnerable-driver-check) | Windows | 5 | small | 0 | 0 | 5 |
| [Bug bounty workflow](TAXONOMY.md#bug-bounty-workflow) | Workflow | 5 | small | 20 | 0 | 2 |
| [Secret scanning](TAXONOMY.md#secret-scanning) | Code | 5 | small | 9 | 2 | 0 |
| [SSRF filter bypass and protocol matrix](TAXONOMY.md#ssrf-filter-bypass-and-protocol-matrix) | Web | 5 | medium | 13 | 2 | 44 |
| [Directory change and ticket attack detection](TAXONOMY.md#directory-change-and-ticket-attack-detection) | Active Directory | 5 | medium | 5 | 5 | 33 |
| [XSS and client-side sink analysis](TAXONOMY.md#xss-and-client-side-sink-analysis) | Web | 5 | medium | 10 | 3 | 30 |
| [Serialized object parser and gadget surface](TAXONOMY.md#serialized-object-parser-and-gadget-surface) | Web | 5 | medium | 6 | 0 | 31 |
| [Cache poisoning and deception prober](TAXONOMY.md#cache-poisoning-and-deception-prober) | Web | 5 | medium | 7 | 4 | 23 |
| [Authorization and object access tests](TAXONOMY.md#authorization-and-object-access-tests) | Web | 5 | medium | 16 | 12 | 11 |
| [SQL, NoSQL, command and header injection checks](TAXONOMY.md#sql-nosql-command-and-header-injection-checks) | Web | 5 | medium | 25 | 0 | 22 |
| [Certificate services template audit](TAXONOMY.md#certificate-services-template-audit) | Active Directory | 5 | medium | 0 | 0 | 20 |
| [File upload validation tests](TAXONOMY.md#file-upload-validation-tests) | Web | 5 | medium | 5 | 0 | 20 |
| [GraphQL active checks](TAXONOMY.md#graphql-active-checks) | API | 5 | medium | 4 | 4 | 16 |
| [CSRF prover (token, SameSite, content type)](TAXONOMY.md#csrf-prover-token-samesite-content-type) | Web | 5 | medium | 4 | 6 | 13 |
| [Detection rule tooling and conversion](TAXONOMY.md#detection-rule-tooling-and-conversion) | Detection | 5 | medium | 8 | 2 | 15 |
| [SAML response signature and parser checks](TAXONOMY.md#saml-response-signature-and-parser-checks) | Web | 5 | medium | 1 | 5 | 9 |
| [Identity sign-in log triage](TAXONOMY.md#identity-sign-in-log-triage) | Detection | 5 | medium | 0 | 1 | 12 |
| [DNS record, history and brute force discovery](TAXONOMY.md#dns-record-history-and-brute-force-discovery) | Recon | 5 | medium | 7 | 5 | 7 |
| [Malicious package and extension analysis](TAXONOMY.md#malicious-package-and-extension-analysis) | Supply chain | 5 | medium | 3 | 6 | 6 |
| [Agent and MCP security](TAXONOMY.md#agent-and-mcp-security) | AI | 5 | medium | 8 | 2 | 9 |
| [Password reset and recovery flow audit](TAXONOMY.md#password-reset-and-recovery-flow-audit) | Web | 5 | medium | 3 | 3 | 8 |
| [Windows logon, relay and lateral movement detection](TAXONOMY.md#windows-logon-relay-and-lateral-movement-detection) | Windows | 5 | medium | 20 | 4 | 7 |
| [CI/CD pipeline audit](TAXONOMY.md#cicd-pipeline-audit) | Supply chain | 5 | medium | 4 | 2 | 8 |
| [Windows hardening audit](TAXONOMY.md#windows-hardening-audit) | Windows | 5 | medium | 7 | 5 | 5 |
| [Host evidence collector](TAXONOMY.md#host-evidence-collector) | Forensics | 5 | medium | 1 | 5 | 4 |
| [MFA and passkey flow audit](TAXONOMY.md#mfa-and-passkey-flow-audit) | Web | 5 | medium | 0 | 0 | 7 |
| [Content, parameter and virtual host discovery](TAXONOMY.md#content-parameter-and-virtual-host-discovery) | Web | 5 | medium | 9 | 3 | 3 |
| [LLM application tests](TAXONOMY.md#llm-application-tests) | AI | 5 | medium | 8 | 2 | 4 |
| [OAuth and OpenID Connect live checks](TAXONOMY.md#oauth-and-openid-connect-live-checks) | Web | 5 | medium | 7 | 2 | 4 |
| [Race condition sender](TAXONOMY.md#race-condition-sender) | Web | 5 | medium | 4 | 1 | 5 |
| [Unified timeline builder](TAXONOMY.md#unified-timeline-builder) | Forensics | 5 | medium | 0 | 0 | 6 |
| [Dependency, lockfile and SBOM analysis](TAXONOMY.md#dependency-lockfile-and-sbom-analysis) | Supply chain | 5 | medium | 11 | 1 | 3 |
| [Post-quantum readiness](TAXONOMY.md#post-quantum-readiness) | Crypto | 5 | medium | 3 | 0 | 3 |
| [Model file and AI inventory audit](TAXONOMY.md#model-file-and-ai-inventory-audit) | AI | 5 | medium | 0 | 0 | 2 |
| [Out-of-band interaction server for blind bugs](TAXONOMY.md#out-of-band-interaction-server-for-blind-bugs) | Web | 5 | medium | 0 | 1 | 1 |
| [Cloud audit log triage beyond CloudTrail](TAXONOMY.md#cloud-audit-log-triage-beyond-cloudtrail) | Cloud | 5 | large | 7 | 14 | 46 |
| [Cloud configuration audit (AWS, Azure, GCP)](TAXONOMY.md#cloud-configuration-audit-aws-azure-gcp) | Cloud | 5 | large | 17 | 12 | 32 |
| [Active Directory posture audit](TAXONOMY.md#active-directory-posture-audit) | Active Directory | 5 | large | 3 | 21 | 22 |
| [Mobile app static analysis](TAXONOMY.md#mobile-app-static-analysis) | Mobile | 5 | large | 0 | 12 | 18 |
| [Entra and SaaS identity policy audit](TAXONOMY.md#entra-and-saas-identity-policy-audit) | Cloud | 5 | large | 4 | 6 | 23 |
| [Packet capture protocol analysis](TAXONOMY.md#packet-capture-protocol-analysis) | Network | 5 | large | 13 | 8 | 21 |
| [IAM privilege path and policy simulation](TAXONOMY.md#iam-privilege-path-and-policy-simulation) | Cloud | 5 | large | 12 | 11 | 15 |
| [HTTP desync prober](TAXONOMY.md#http-desync-prober) | Web | 5 | large | 9 | 3 | 19 |
| [Source code taint analysis](TAXONOMY.md#source-code-taint-analysis) | Code | 5 | large | 4 | 3 | 16 |
| [Business logic test planner](TAXONOMY.md#business-logic-test-planner) | Web | 5 | large | 0 | 3 | 13 |
| [Router, switch and firewall configuration audit](TAXONOMY.md#router-switch-and-firewall-configuration-audit) | Network | 5 | large | 0 | 4 | 12 |
| [Windows execution and activity artifacts](TAXONOMY.md#windows-execution-and-activity-artifacts) | Forensics | 5 | large | 6 | 0 | 8 |
| [Container image scanning and SBOM](TAXONOMY.md#container-image-scanning-and-sbom) | Containers | 5 | large | 0 | 1 | 5 |
| [Declarative check engine with our own template format](TAXONOMY.md#declarative-check-engine-with-our-own-template-format) | Web | 5 | large | 0 | 0 | 1 |
| [Path traversal and file inclusion](TAXONOMY.md#path-traversal-and-file-inclusion) | Web | 4 | small | 10 | 8 | 13 |
| [Rate limit bypass matrix](TAXONOMY.md#rate-limit-bypass-matrix) | Web | 4 | small | 4 | 1 | 18 |
| [TLS and certificate audit](TAXONOMY.md#tls-and-certificate-audit) | Crypto | 4 | small | 2 | 1 | 16 |
| [API key placement audit](TAXONOMY.md#api-key-placement-audit) | API | 4 | small | 5 | 3 | 13 |
| [CORS policy checks](TAXONOMY.md#cors-policy-checks) | Web | 4 | small | 5 | 1 | 10 |
| [Finding to control mapping](TAXONOMY.md#finding-to-control-mapping) | Governance | 4 | small | 0 | 2 | 9 |
| [DNS abuse detection](TAXONOMY.md#dns-abuse-detection) | Network | 4 | small | 0 | 2 | 6 |
| [JWT and JOSE checks](TAXONOMY.md#jwt-and-jose-checks) | Web | 4 | small | 5 | 6 | 0 |
| [Canary token kit](TAXONOMY.md#canary-token-kit) | Detection | 4 | small | 0 | 3 | 2 |
| [CSP bypass analysis](TAXONOMY.md#csp-bypass-analysis) | Web | 4 | small | 1 | 2 | 2 |
| [Indicator handling](TAXONOMY.md#indicator-handling) | Threat intelligence | 4 | small | 9 | 1 | 3 |
| [Template and expression language injection](TAXONOMY.md#template-and-expression-language-injection) | Web | 4 | small | 5 | 1 | 3 |
| [API inventory, versions and specification audit](TAXONOMY.md#api-inventory-versions-and-specification-audit) | API | 4 | small | 18 | 1 | 2 |
| [Shadow SaaS and AI discovery](TAXONOMY.md#shadow-saas-and-ai-discovery) | Detection | 4 | small | 0 | 0 | 2 |
| [Leak and exposure triage](TAXONOMY.md#leak-and-exposure-triage) | Threat intelligence | 4 | small | 4 | 0 | 1 |
| [Phishing lure and mail analysis](TAXONOMY.md#phishing-lure-and-mail-analysis) | Detection | 4 | small | 8 | 0 | 1 |
| [Subdomain and asset takeover checks](TAXONOMY.md#subdomain-and-asset-takeover-checks) | Recon | 4 | small | 2 | 1 | 0 |
| [Cloud credential discovery](TAXONOMY.md#cloud-credential-discovery) | Cloud | 4 | small | 3 | 0 | 0 |
| [Local network poisoning and rogue service detection](TAXONOMY.md#local-network-poisoning-and-rogue-service-detection) | Network | 4 | medium | 7 | 1 | 18 |
| [Malware static triage](TAXONOMY.md#malware-static-triage) | Malware | 4 | medium | 32 | 8 | 11 |
| [Linux privilege escalation audit](TAXONOMY.md#linux-privilege-escalation-audit) | Linux | 4 | medium | 18 | 5 | 12 |
| [Bounded port, service and TLS fingerprinting](TAXONOMY.md#bounded-port-service-and-tls-fingerprinting) | Recon | 4 | medium | 5 | 3 | 12 |
| [Kubernetes configuration and audit log checks](TAXONOMY.md#kubernetes-configuration-and-audit-log-checks) | Containers | 4 | medium | 16 | 6 | 6 |
| [Wi-Fi capture audit](TAXONOMY.md#wi-fi-capture-audit) | Wireless | 4 | medium | 0 | 2 | 10 |
| [Linux hardening and kernel audit](TAXONOMY.md#linux-hardening-and-kernel-audit) | Linux | 4 | medium | 0 | 7 | 3 |
| [Session and cookie security](TAXONOMY.md#session-and-cookie-security) | Web | 4 | medium | 5 | 2 | 8 |
| [Access entitlement analysis](TAXONOMY.md#access-entitlement-analysis) | Governance | 4 | medium | 0 | 0 | 9 |
| [Process, script and exploit behaviour detection](TAXONOMY.md#process-script-and-exploit-behaviour-detection) | Detection | 4 | medium | 16 | 4 | 4 |
| [VPN and remote access appliance posture](TAXONOMY.md#vpn-and-remote-access-appliance-posture) | Recon | 4 | medium | 0 | 1 | 7 |
| [Covert channel and tunnel detection](TAXONOMY.md#covert-channel-and-tunnel-detection) | Network | 4 | medium | 1 | 3 | 4 |
| [Framework, CMS and console posture](TAXONOMY.md#framework-cms-and-console-posture) | Web | 4 | medium | 31 | 6 | 0 |
| [Container runtime and escape posture](TAXONOMY.md#container-runtime-and-escape-posture) | Containers | 4 | medium | 20 | 2 | 3 |
| [Similarity hashing and clustering](TAXONOMY.md#similarity-hashing-and-clustering) | Malware | 4 | medium | 1 | 0 | 5 |
| [DLL hijack and side-loading checks](TAXONOMY.md#dll-hijack-and-side-loading-checks) | Windows | 4 | medium | 0 | 3 | 1 |
| [Mobile device triage](TAXONOMY.md#mobile-device-triage) | Mobile | 4 | medium | 2 | 1 | 3 |
| [WebSocket live message tests](TAXONOMY.md#websocket-live-message-tests) | Web | 4 | medium | 6 | 2 | 2 |
| [Baseline and anomaly detection](TAXONOMY.md#baseline-and-anomaly-detection) | Detection | 4 | medium | 5 | 3 | 0 |
| [Threat model generator](TAXONOMY.md#threat-model-generator) | Code | 4 | medium | 2 | 1 | 2 |
| [Windows persistence detection](TAXONOMY.md#windows-persistence-detection) | Windows | 4 | medium | 11 | 1 | 1 |
| [Code signature and certificate checks](TAXONOMY.md#code-signature-and-certificate-checks) | Malware | 4 | medium | 1 | 0 | 1 |
| [Memory image analysis](TAXONOMY.md#memory-image-analysis) | Forensics | 4 | large | 5 | 3 | 26 |
| [Service exposure audit (SMB, LDAP, SNMP, SSH, database, mail)](TAXONOMY.md#service-exposure-audit-smb-ldap-snmp-ssh-database-mail) | Recon | 4 | large | 0 | 0 | 21 |
| [macOS triage and persistence audit](TAXONOMY.md#macos-triage-and-persistence-audit) | macOS | 4 | large | 0 | 2 | 15 |
| [Firmware image audit](TAXONOMY.md#firmware-image-audit) | Firmware | 4 | large | 1 | 3 | 11 |
| [Linux and service log triage](TAXONOMY.md#linux-and-service-log-triage) | Detection | 4 | large | 4 | 6 | 7 |
| [Disk, partition and file recovery](TAXONOMY.md#disk-partition-and-file-recovery) | Forensics | 4 | large | 6 | 4 | 8 |
| [Cryptography misuse and implementation tests](TAXONOMY.md#cryptography-misuse-and-implementation-tests) | Crypto | 4 | large | 1 | 1 | 8 |
| [Scoped crawler and HTTP request workbench](TAXONOMY.md#scoped-crawler-and-http-request-workbench) | Web | 4 | large | 4 | 2 | 5 |
| [NTFS metadata parsers](TAXONOMY.md#ntfs-metadata-parsers) | Forensics | 4 | large | 3 | 0 | 6 |
| [Signature, provenance and rebuild verification](TAXONOMY.md#signature-provenance-and-rebuild-verification) | Supply chain | 4 | large | 4 | 3 | 3 |
| [Pattern rule engine](TAXONOMY.md#pattern-rule-engine) | Detection | 4 | large | 1 | 0 | 2 |
| [ASN, IP range and route origin checks](TAXONOMY.md#asn-ip-range-and-route-origin-checks) | Recon | 3 | small | 0 | 0 | 9 |
| [Brand impersonation and lookalike domains](TAXONOMY.md#brand-impersonation-and-lookalike-domains) | Recon | 3 | small | 11 | 1 | 1 |
| [Asset inventory reconciliation](TAXONOMY.md#asset-inventory-reconciliation) | Governance | 3 | small | 0 | 0 | 1 |
| [Cross-site leak and frame isolation checks](TAXONOMY.md#cross-site-leak-and-frame-isolation-checks) | Web | 3 | small | 0 | 0 | 1 |
| [Blocklists and sinkholes](TAXONOMY.md#blocklists-and-sinkholes) | Network | 3 | small | 2 | 0 | 0 |
| [Host header trust checks](TAXONOMY.md#host-header-trust-checks) | Web | 3 | small | 1 | 0 | 0 |
| [Open redirect checks](TAXONOMY.md#open-redirect-checks) | Web | 3 | small | 1 | 0 | 0 |
| [Sensitive data discovery](TAXONOMY.md#sensitive-data-discovery) | Data | 3 | small | 1 | 0 | 0 |
| [Behaviour trace triage](TAXONOMY.md#behaviour-trace-triage) | Malware | 3 | medium | 0 | 2 | 5 |
| [Bluetooth log audit](TAXONOMY.md#bluetooth-log-audit) | Wireless | 3 | medium | 0 | 4 | 2 |
| [File metadata extraction](TAXONOMY.md#file-metadata-extraction) | Recon | 3 | medium | 0 | 1 | 1 |
| [Password hash and policy audit](TAXONOMY.md#password-hash-and-policy-audit) | Crypto | 3 | medium | 0 | 0 | 2 |
| [HTTP/2 and HTTP/3 behaviour audit](TAXONOMY.md#http2-and-http3-behaviour-audit) | Web | 3 | medium | 1 | 0 | 1 |
| [Smart contract audit](TAXONOMY.md#smart-contract-audit) | Web3 | 3 | medium | 3 | 1 | 0 |
| [Industrial protocol capture audit](TAXONOMY.md#industrial-protocol-capture-audit) | ICS | 3 | large | 0 | 0 | 12 |
| [Secure Boot and UEFI checks](TAXONOMY.md#secure-boot-and-uefi-checks) | Firmware | 3 | large | 0 | 0 | 11 |
| [Bytecode parsers (.NET, JVM, Python, Go)](TAXONOMY.md#bytecode-parsers-net-jvm-python-go) | Malware | 3 | large | 0 | 0 | 10 |
| [Local fuzz harness for parsers and protocols](TAXONOMY.md#local-fuzz-harness-for-parsers-and-protocols) | Code | 3 | large | 0 | 3 | 6 |
| [Disassembly and control flow](TAXONOMY.md#disassembly-and-control-flow) | Reverse engineering | 3 | large | 0 | 0 | 6 |
| [gRPC reflection client and auth check](TAXONOMY.md#grpc-reflection-client-and-auth-check) | API | 3 | large | 0 | 0 | 4 |
| [Patch and binary diffing](TAXONOMY.md#patch-and-binary-diffing) | Code | 3 | large | 3 | 0 | 2 |
| [SOAP and WSDL surface](TAXONOMY.md#soap-and-wsdl-surface) | API | 2 | small | 0 | 0 | 3 |
| [Risk scoring](TAXONOMY.md#risk-scoring) | Governance | 2 | small | 5 | 0 | 2 |
| [VoIP signalling audit](TAXONOMY.md#voip-signalling-audit) | Network | 2 | small | 0 | 0 | 1 |
| [Security header and clickjacking posture](TAXONOMY.md#security-header-and-clickjacking-posture) | Web | 2 | small | 8 | 0 | 0 |
| [Vehicle network log triage](TAXONOMY.md#vehicle-network-log-triage) | Automotive | 2 | medium | 0 | 0 | 6 |
| [Health data protocol audit](TAXONOMY.md#health-data-protocol-audit) | Healthcare | 2 | medium | 0 | 0 | 3 |
| [IoT radio capture audit](TAXONOMY.md#iot-radio-capture-audit) | Wireless | 2 | medium | 0 | 0 | 3 |

*Value* runs from 1 to 5. *Effort* is for the open part of
the skill.
