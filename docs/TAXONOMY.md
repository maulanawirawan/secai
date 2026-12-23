# secai taxonomy

A single, de-duplicated catalogue of security techniques and capabilities. It is a
coverage map for learning, research, authorised labs and building from scratch:
**names only, no procedures or payloads**. Last reviewed: December 2026.

Machine-readable copy: [`taxonomy.json`](taxonomy.json) (same IDs).

## Built from scratch

- No third-party tool, framework or vendor product is listed as something to use.
  Each entry names the capability itself, so secai can build it with its own code.
- A product or platform is named only when it is the thing being examined: a target
  (AWS, Kubernetes, SharePoint), a log source or a file format. Standards, laws,
  certifications and communities keep their names.
- Rule and query formats that secai reads or writes itself (Sigma, YARA, KQL, SPL,
  EQL) are formats, not tools, and stay.
- Part F lists the engines to build where a capability had no entry of its own.

## How to read it

- Every entry has a stable ID (`TX-0001` ...). IDs are never reused. Use the ID when
  you map an entry to a secai skill later.
- Each name appears **once**. When the same name also belongs in another part,
  `taxonomy.json` lists those places under `also_in`.
- **(U)** marks an *underrated* entry: rarely discussed, often decisive in real
  engagements.
- *Legacy* means replaced or closed to new users but still found in the field.
  *Discontinued* means shut down or retired. Other notes record a recent change.
- Mapping to secai skills, coverage status and gaps are **not done yet**; this file is
  the list that later work builds on.

## Contents

| Part | Entries |
|---|---:|
| [A. Domain taxonomy](#a-domain-taxonomy) | 990 |
| [B. Access tiers](#b-access-tiers) | 793 |
| [C. Extended catalogue](#c-extended-catalogue) | 1,691 |
| [D. Bug hunting capability inventory](#d-bug-hunting-capability-inventory) | 66 |
| [E. Certifications and communities](#e-certifications-and-communities) | 116 |
| [F. Engines to build from scratch](#f-engines-to-build-from-scratch) | 120 |
| **Total** | **3,776** |

## Curation notes

The December 2026 review read all 5,429 earlier entries, retired 1,919 and added
266. Where a new name, edition or shutdown was looked up, the source is linked next
to the entry. An entry without a note was judged still valid by reading, not looked up.
`taxonomy.json` lists every retired ID under `retired`, with the reason and the entries
that cover it now.

| Reason for retiring | Entries |
|---|---:|
| Named a third-party tool, product or library | 1,029 |
| Same meaning as another entry | 602 |
| Generated filler (templated series without a real technique behind them) | 226 |
| No evidence that it exists | 38 |
| Wrong label | 24 |

- Testing, exploiting and detecting the same weakness are separate entries, because
  they need different skills.
- Part D describes capability areas of the public Claude-BugHunter project in our own
  words; no text was copied. Areas already covered by Parts A to C are not repeated.

## A. Domain taxonomy

### Governance, Risk, Compliance & Architecture

- `TX-0001` Security policy hierarchy mapping
- `TX-0002` Asset inventory reconciliation
- `TX-0003` Configuration baseline enforcement
- `TX-0004` CIS benchmark hardening
- `TX-0005` STIG compliance mapping
- `TX-0006` NIST CSF 2.0 profile mapping
- `TX-0007` ISO 27001 control mapping
- `TX-0008` SOC 2 control mapping
- `TX-0009` PCI DSS scope reduction
- `TX-0010` HIPAA safeguard mapping
- `TX-0011` GDPR data protection impact assessment
- `TX-0012` Threat modeling with STRIDE
- `TX-0013` Threat modeling with PASTA
- `TX-0014` Threat modeling with LINDDUN
- `TX-0015` Attack surface management
- `TX-0016` Business impact analysis
- `TX-0017` Risk register normalization
- `TX-0018` Quantitative risk analysis
- `TX-0019` FAIR risk modeling
- `TX-0020` Control effectiveness testing
- `TX-0021` Defense-in-depth architecture review
- `TX-0022` Zero Trust architecture assessment
- `TX-0023` Microsegmentation policy design
- `TX-0024` Least privilege architecture review
- `TX-0025` Secure by design review
- `TX-0026` Privacy by design review
- `TX-0027` Data classification scheme
- `TX-0028` Data retention policy design
- `TX-0029` Data minimization review
- `TX-0030` Backup and restore policy design
- `TX-0031` Disaster recovery plan validation
- `TX-0032` Business continuity tabletop exercise
- `TX-0033` Incident response plan maintenance
- `TX-0034` Crisis communication plan
- `TX-0035` Vendor risk assessment
- `TX-0036` Supply chain risk assessment
- `TX-0037` Fourth-party risk mapping
- `TX-0038` Software bill of materials governance
- `TX-0039` Hardware bill of materials governance
- `TX-0040` Change management control
- `TX-0041` Segregation of duties review
- `TX-0042` Privileged access governance
- `TX-0043` Access review campaign
- `TX-0044` Role mining and role engineering
- `TX-0045` Entitlement normalization
- `TX-0046` Toxic combination analysis
- `TX-0047` SoD conflict detection
- `TX-0048` Policy-as-code enforcement
- `TX-0049` Compliance-as-code scanning
- `TX-0050` Infrastructure-as-code policy review
- `TX-0051` Secure configuration drift detection
- `TX-0052` Golden image governance
- `TX-0053` Patch management policy design
- `TX-0054` Vulnerability management policy design
- `TX-0055` Exposure management governance
- `TX-0056` Bug bounty program governance
- `TX-0057` Responsible disclosure policy
- `TX-0058` Red team rules of engagement
- `TX-0059` Purple team exercise governance
- `TX-0060` Tabletop cyber exercise design
- `TX-0061` Control assurance testing
- `TX-0062` Audit log retention design
- `TX-0063` Evidence collection workflow
- `TX-0064` Chain-of-custody procedure
- `TX-0065` Legal hold readiness
- `TX-0066` eDiscovery readiness
- `TX-0067` Data loss prevention policy design
- `TX-0068` Acceptable use policy design
- `TX-0069` Remote work security policy
- `TX-0070` BYOD policy design
- `TX-0071` Mobile device policy design
- `TX-0072` Cloud usage policy design
- `TX-0073` Shadow IT discovery governance
- `TX-0074` SaaS approval workflow
- `TX-0075` API governance
- `TX-0076` Cryptographic policy design
- `TX-0077` Key management policy design
- `TX-0078` Certificate lifecycle policy
- `TX-0079` Secrets management policy
- `TX-0080` Identity lifecycle policy
- `TX-0081` Joiner-mover-leaver process
- `TX-0082` Offboarding assurance
- `TX-0083` Third-party access governance
- `TX-0084` Break-glass procedure design
- `TX-0085` Emergency change procedure
- `TX-0086` Security exception management
- `TX-0087` Risk acceptance workflow
- `TX-0088` Security metrics definition
- `TX-0089` KRIs and KPIs design
- `TX-0090` Board-level cyber reporting
- `TX-0091` Cyber insurance readiness
- `TX-0092` M&A cyber due diligence
- `TX-0093` Post-merger security integration
- `TX-0094` OT/IT convergence governance
- `TX-0095` ICS security policy design
- `TX-0096` Critical infrastructure resilience review
- `TX-0097` National regulation mapping
- `TX-0098` Cross-border data transfer review
- `TX-0099` Security architecture decision records
- `TX-0100` Control catalog rationalization

### Identity, Access & Secrets Defense

- `TX-0101` Passwordless authentication rollout
- `TX-0102` FIDO2/WebAuthn enforcement
- `TX-0103` Passkey lifecycle management
- `TX-0104` MFA phishing resistance
- `TX-0105` Number matching MFA
- `TX-0106` Conditional access policy design
- `TX-0107` Risk-based authentication
- `TX-0108` Impossible travel detection
- `TX-0109` Device trust evaluation
- `TX-0110` Identity proofing
- `TX-0111` Identity verification workflow
- `TX-0112` Identity lifecycle automation
- `TX-0113` SCIM provisioning
- `TX-0114` Just-in-time access
- `TX-0115` Just-enough access
- `TX-0116` Privileged access management
- `TX-0117` Privileged session recording
- `TX-0118` Privileged session brokering
- `TX-0119` Secret rotation automation
- `TX-0120` Vault-based secret storage
- `TX-0121` Dynamic secrets issuance
- `TX-0122` Short-lived credential issuance
- `TX-0123` Workload identity federation
- `TX-0124` Service account inventory
- `TX-0125` Service account least privilege
- `TX-0126` Machine identity management
- `TX-0127` Certificate-based authentication
- `TX-0128` SSH certificate authority
- `TX-0129` SSH key rotation
- `TX-0130` SSH bastion access
- `TX-0131` Kerberos ticket hardening
- `TX-0132` Kerberos delegation review
- `TX-0133` NTLM restriction
- `TX-0134` LDAP signing enforcement
- `TX-0135` LDAP channel binding
- `TX-0136` Active Directory tiering
- `TX-0137` Administrative tier model
- `TX-0138` Privileged access workstation
- `TX-0139` Jump host isolation
- `TX-0140` Break-glass account monitoring
- `TX-0141` Emergency access review
- `TX-0142` Access recertification
- `TX-0143` Entitlement drift detection
- `TX-0144` Orphaned account detection
- `TX-0145` Dormant account detection
- `TX-0146` Shared account elimination
- `TX-0147` Local admin password management
- `TX-0148` Windows LAPS deployment
- `TX-0149` Credential hygiene monitoring
- `TX-0150` Password spraying detection
- `TX-0151` Credential stuffing detection
- `TX-0152` Brute-force detection
- `TX-0153` Account lockout tuning
- `TX-0154` Session token binding
- `TX-0155` Session revocation
- `TX-0156` Refresh token rotation
- `TX-0157` OAuth consent governance
- `TX-0158` OAuth token theft detection
- `TX-0159` SAML assertion validation
- `TX-0160` SAML signing certificate rotation
- `TX-0161` IdP metadata validation
- `TX-0162` SSO misconfiguration detection
- `TX-0163` Federation trust review
- `TX-0164` Cross-tenant access review
- `TX-0165` Guest access governance
- `TX-0166` External identity governance
- `TX-0167` B2B collaboration controls
- `TX-0168` B2C identity controls
- `TX-0169` API key governance
- `TX-0170` API key rotation
- `TX-0171` API key scope reduction
- `TX-0172` Token scope minimization
- `TX-0173` Consent phishing detection
- `TX-0174` Device code phishing detection
- `TX-0175` MFA fatigue detection
- `TX-0176` Adversary-in-the-middle detection
- `TX-0177` Session cookie theft detection
- `TX-0178` Pass-the-hash detection
- `TX-0179` Pass-the-ticket detection
- `TX-0180` Golden ticket detection
- `TX-0181` Silver ticket detection
- `TX-0182` Kerberoasting detection
- `TX-0183` AS-REP roasting detection
- `TX-0184` DCSync detection
- `TX-0185` DCShadow detection
- `TX-0186` AdminSDHolder monitoring
- `TX-0187` ACL abuse monitoring
- `TX-0188` GPO abuse monitoring
- `TX-0189` Trust relationship monitoring
- `TX-0190` SID history monitoring
- `TX-0191` Identity threat detection and response
- `TX-0192` Identity attack path analysis
- `TX-0193` Identity graph analysis
- `TX-0194` Entitlement graph analysis
- `TX-0195` Privilege escalation path analysis
- `TX-0196` Access policy simulation
- `TX-0197` Access policy testing
- `TX-0198` Identity honeytoken deployment
- `TX-0199` Credential canary deployment
- `TX-0200` Identity incident playbook

### Network Defense & Segmentation

- `TX-0201` Network asset discovery
- `TX-0202` Network topology mapping
- `TX-0203` Network flow analysis
- `TX-0204` East-west traffic monitoring
- `TX-0205` North-south traffic inspection
- `TX-0206` Microsegmentation enforcement
- `TX-0207` VLAN segmentation
- `TX-0208` VRF segmentation
- `TX-0209` Network ACL hardening
- `TX-0210` Firewall rule review
- `TX-0211` Firewall rule optimization
- `TX-0212` Deny-by-default egress
- `TX-0213` Egress filtering
- `TX-0214` DNS filtering
- `TX-0215` DNS sinkholing
- `TX-0216` DNS over HTTPS monitoring **(U)**
- `TX-0217` DNS over TLS monitoring
- `TX-0218` DNS tunneling detection
- `TX-0219` DGA detection
- `TX-0220` NXDOMAIN monitoring
- `TX-0221` Passive DNS analysis
- `TX-0222` BGP route monitoring
- `TX-0223` BGP hijack detection
- `TX-0224` RPKI validation
- `TX-0225` Route leak detection
- `TX-0226` DDoS mitigation
- `TX-0227` SYN flood mitigation
- `TX-0228` Amplification attack mitigation
- `TX-0229` Anycast scrubbing
- `TX-0230` Rate limiting
- `TX-0231` Connection limiting
- `TX-0232` Protocol anomaly detection
- `TX-0233` Deep packet inspection
- `TX-0234` TLS inspection
- `TX-0235` TLS fingerprinting
- `TX-0236` JA3/JA4 fingerprinting **(U)**
- `TX-0237` Certificate transparency monitoring
- `TX-0238` Certificate pinning
- `TX-0239` mTLS enforcement
- `TX-0240` Network access control
- `TX-0241` 802.1X enforcement
- `TX-0242` NAC posture assessment
- `TX-0243` Port security
- `TX-0244` DHCP snooping
- `TX-0245` Dynamic ARP inspection
- `TX-0246` IP source guard
- `TX-0247` ARP spoofing detection
- `TX-0248` MAC spoofing detection
- `TX-0249` Rogue device detection
- `TX-0250` Rogue AP detection
- `TX-0251` Wireless IDS/IPS
- `TX-0252` WPA3 enforcement
- `TX-0253` WIPS policy tuning
- `TX-0254` Bluetooth security monitoring
- `TX-0255` Zigbee security monitoring
- `TX-0256` RFID access monitoring
- `TX-0257` VPN hardening
- `TX-0258` IPsec policy review
- `TX-0259` WireGuard key management
- `TX-0260` SSL VPN posture check
- `TX-0261` Split tunneling control
- `TX-0262` Remote access gateway hardening
- `TX-0263` Bastion host hardening
- `TX-0264` Jump server monitoring
- `TX-0265` Proxy allowlisting
- `TX-0266` Web proxy categorization
- `TX-0267` URL filtering
- `TX-0268` File download inspection
- `TX-0269` File upload inspection
- `TX-0270` Data exfiltration monitoring
- `TX-0271` Covert channel detection
- `TX-0272` ICMP tunneling detection
- `TX-0273` DNS exfiltration detection
- `TX-0274` HTTP exfiltration detection
- `TX-0275` HTTPS exfiltration detection
- `TX-0276` SMTP exfiltration detection
- `TX-0277` FTP exfiltration detection
- `TX-0278` USB network tethering detection
- `TX-0279` Hotspot detection
- `TX-0280` Network honeypot deployment
- `TX-0281` Honeynet deployment
- `TX-0282` Tarpit deployment
- `TX-0283` Canary token deployment
- `TX-0284` Network deception grid
- `TX-0285` Lateral movement detection
- `TX-0286` SMB traffic monitoring
- `TX-0287` RDP traffic monitoring
- `TX-0288` SSH traffic monitoring
- `TX-0289` WinRM traffic monitoring
- `TX-0290` WMI traffic monitoring
- `TX-0291` Remote service execution traffic detection
- `TX-0292` SMB relay detection
- `TX-0293` LLMNR/NBT-NS poisoning detection
- `TX-0294` mDNS poisoning detection
- `TX-0295` WPAD abuse detection
- `TX-0296` IPv6 security monitoring
- `TX-0297` IPv6 RA guard
- `TX-0298` DHCPv6 monitoring
- `TX-0299` Tunneling protocol detection
- `TX-0300` Network incident playbook

### Endpoint & Host Defense

- `TX-0301` Endpoint inventory
- `TX-0302` EDR deployment
- `TX-0303` EDR policy tuning
- `TX-0304` EDR alert triage
- `TX-0305` EDR telemetry enrichment
- `TX-0306` XDR correlation
- `TX-0307` Host firewall hardening
- `TX-0308` Host-based IPS
- `TX-0309` Application allowlisting
- `TX-0310` Application control policy
- `TX-0311` Script block logging
- `TX-0312` PowerShell logging
- `TX-0313` AMSI integration
- `TX-0314` AMSI bypass detection
- `TX-0315` LOLBin monitoring
- `TX-0316` Living-off-the-land script detection
- `TX-0317` Living-off-the-land behavior analytics
- `TX-0318` Process lineage analysis
- `TX-0319` Parent-child process anomaly detection
- `TX-0320` Command-line telemetry
- `TX-0321` File integrity monitoring
- `TX-0322` Registry integrity monitoring
- `TX-0323` Boot integrity monitoring
- `TX-0324` Secure Boot enforcement
- `TX-0325` Measured Boot attestation
- `TX-0326` TPM-backed attestation
- `TX-0327` UEFI secure boot audit
- `TX-0328` Driver blocklist
- `TX-0329` Vulnerable driver detection
- `TX-0330` BYOVD detection
- `TX-0331` Kernel module monitoring
- `TX-0332` Rootkit detection
- `TX-0333` Bootkit detection
- `TX-0334` Firmware integrity monitoring
- `TX-0335` BIOS/UEFI password policy
- `TX-0336` Host hardening baseline
- `TX-0337` CIS host benchmark
- `TX-0338` STIG host benchmark
- `TX-0339` Patch compliance scanning
- `TX-0340` Vulnerability scanning
- `TX-0341` Authenticated vulnerability scanning
- `TX-0342` Agentless vulnerability scanning
- `TX-0343` Exposure prioritization
- `TX-0344` CVSS v4.0 contextual scoring
- `TX-0345` EPSS prioritization
- `TX-0346` KEV catalog tracking
- `TX-0347` Patch verification
- `TX-0348` Reboot orchestration
- `TX-0349` Endpoint isolation
- `TX-0350` Network quarantine
- `TX-0351` Host containment playbook
- `TX-0352` Memory forensics readiness
- `TX-0353` Disk forensics readiness
- `TX-0354` Live response toolkit
- `TX-0355` Volatile data collection
- `TX-0356` Timeline generation
- `TX-0357` Artifact triage
- `TX-0358` Prefetch analysis
- `TX-0359` ShimCache analysis
- `TX-0360` AmCache analysis
- `TX-0361` UserAssist analysis
- `TX-0362` MFT analysis
- `TX-0363` USN journal analysis
- `TX-0364` Event log analysis
- `TX-0365` Endpoint system activity event collection
- `TX-0366` System activity event filter tuning
- `TX-0367` Windows event forwarding
- `TX-0368` Audit policy hardening
- `TX-0369` Advanced audit policy
- `TX-0370` Linux auditd tuning **(U)**
- `TX-0371` eBPF telemetry **(U)**
- `TX-0372` eBPF security monitoring
- `TX-0373` Container runtime rule tuning
- `TX-0375` Host IDS tuning
- `TX-0376` Fileless malware detection
- `TX-0377` In-memory execution detection
- `TX-0378` Reflective DLL injection detection
- `TX-0379` Process hollowing detection
- `TX-0380` Process doppelganging detection
- `TX-0381` Process herpaderping detection
- `TX-0382` Thread injection detection
- `TX-0383` APC injection detection
- `TX-0384` Atom bombing detection
- `TX-0385` Hook injection detection
- `TX-0386` DLL sideloading detection
- `TX-0387` DLL search order hijacking detection
- `TX-0388` COM hijacking detection
- `TX-0389` WMI persistence detection
- `TX-0390` Scheduled task persistence detection
- `TX-0391` Service persistence detection
- `TX-0392` Registry run key monitoring
- `TX-0393` Startup folder monitoring
- `TX-0394` Logon script monitoring
- `TX-0395` Browser extension monitoring
- `TX-0396` Credential dumping detection
- `TX-0397` LSASS protection
- `TX-0398` Credential Guard enforcement
- `TX-0399` Hypervisor-protected code integrity enforcement (HVCI)
- `TX-0400` Endpoint incident playbook

### Application & Supply Chain Defense

- `TX-0401` Secure SDLC review
- `TX-0402` Threat modeling per feature
- `TX-0403` Abuse case modeling
- `TX-0404` Security requirements definition
- `TX-0405` Secure coding standard
- `TX-0406` Static application security testing
- `TX-0407` SAST rule tuning
- `TX-0408` Dynamic application security testing
- `TX-0409` DAST authentication handling
- `TX-0410` Interactive application security testing
- `TX-0411` Software composition analysis
- `TX-0412` Dependency confusion detection
- `TX-0413` Typosquatting dependency detection
- `TX-0414` Malicious package detection
- `TX-0415` Package provenance verification
- `TX-0416` Keyless artifact signature verification
- `TX-0417` SLSA level assessment
- `TX-0418` Reproducible build verification
- `TX-0419` Build pipeline hardening
- `TX-0420` CI/CD secret scanning
- `TX-0421` CI/CD permission review
- `TX-0422` CI/CD runner isolation
- `TX-0423` Ephemeral build runners
- `TX-0424` Artifact signing
- `TX-0425` Artifact verification
- `TX-0426` SBOM generation
- `TX-0427` SBOM ingestion
- `TX-0428` SBOM vulnerability correlation
- `TX-0429` VEX document management
- `TX-0430` Supply chain attack surface mapping
- `TX-0431` Vendor code review
- `TX-0432` Third-party library review
- `TX-0433` Open-source license review
- `TX-0434` Open-source maintainer risk review
- `TX-0435` Dependency pinning
- `TX-0436` Lockfile integrity verification
- `TX-0437` Private registry governance
- `TX-0438` Package allowlisting
- `TX-0439` Container image scanning
- `TX-0440` Container image signing
- `TX-0441` Admission controller policy
- `TX-0442` Kubernetes pod security standards
- `TX-0443` Kubernetes RBAC review
- `TX-0444` Kubernetes network policy review
- `TX-0445` Kubernetes secrets encryption
- `TX-0446` Kubernetes audit logging
- `TX-0447` Service mesh mTLS
- `TX-0448` API inventory
- `TX-0449` API schema validation
- `TX-0450` API authentication review
- `TX-0451` API authorization testing
- `TX-0452` BOLA detection
- `TX-0453` BFLA detection
- `TX-0454` Mass assignment detection
- `TX-0455` Rate limit testing
- `TX-0456` GraphQL security review
- `TX-0457` GraphQL introspection control
- `TX-0458` gRPC security review
- `TX-0459` WebSocket security review
- `TX-0460` OAuth flow review
- `TX-0461` Open redirect testing
- `TX-0462` SSRF testing
- `TX-0463` CSRF testing
- `TX-0464` XSS testing
- `TX-0465` SQL injection testing
- `TX-0466` NoSQL injection testing
- `TX-0467` Command injection testing
- `TX-0468` Template injection testing
- `TX-0469` Deserialization testing
- `TX-0470` XXE testing
- `TX-0471` File upload testing
- `TX-0472` Path traversal testing
- `TX-0473` IDOR testing
- `TX-0474` Race condition testing
- `TX-0475` Business logic abuse testing
- `TX-0476` Session management testing
- `TX-0477` Cookie security review
- `TX-0478` CSP enforcement
- `TX-0479` CORS policy review
- `TX-0480` Security header review
- `TX-0481` WAF rule tuning
- `TX-0482` WAF false positive reduction
- `TX-0483` Virtual patching
- `TX-0484` RASP deployment
- `TX-0485` Runtime application self-protection tuning
- `TX-0486` API gateway hardening
- `TX-0487` Bot management
- `TX-0488` CAPTCHA abuse detection
- `TX-0489` Account takeover detection
- `TX-0490` Fraud detection integration
- `TX-0491` Payment security review
- `TX-0492` PCI scope isolation
- `TX-0493` Mobile app hardening
- `TX-0494` Mobile app certificate pinning
- `TX-0495` Mobile app root detection
- `TX-0496` Mobile app jailbreak detection
- `TX-0497` Mobile app tamper detection
- `TX-0498` Mobile app secure storage review
- `TX-0499` Mobile app API security review
- `TX-0500` Application incident playbook

### Cloud, Container & Virtualization Defense

- `TX-0501` Cloud asset inventory
- `TX-0502` Cloud configuration scanning
- `TX-0503` CSPM deployment
- `TX-0504` CIEM deployment
- `TX-0505` CWPP deployment
- `TX-0506` Cloud attack path analysis
- `TX-0507` Cloud IAM least privilege
- `TX-0508` Cloud role review
- `TX-0509` Cloud policy guardrails
- `TX-0510` Service control policy design
- `TX-0511` Organization policy enforcement
- `TX-0512` Cloud landing zone review
- `TX-0513` Multi-account strategy review
- `TX-0514` Cloud network segmentation
- `TX-0515` VPC flow log analysis
- `TX-0516` Security group review
- `TX-0517` NACL review
- `TX-0518` Private endpoint enforcement
- `TX-0519` Public storage exposure detection
- `TX-0520` Storage bucket policy review
- `TX-0521` Cloud encryption review
- `TX-0522` KMS key policy review
- `TX-0523` Cloud secret scanning
- `TX-0524` Cloud workload identity
- `TX-0525` Cloud metadata service hardening
- `TX-0526` IMDSv2 enforcement
- `TX-0527` SSRF-to-metadata detection
- `TX-0528` Cloud audit log monitoring
- `TX-0529` CloudTrail anomaly detection
- `TX-0530` Cloud threat detection tuning
- `TX-0531` Cloud security finding aggregation
- `TX-0532` Cloud SIEM ingestion
- `TX-0533` Cloud DLP
- `TX-0534` Cloud CASB
- `TX-0535` SaaS security posture management
- `TX-0536` SSPM policy tuning
- `TX-0537` Shadow SaaS discovery
- `TX-0538` OAuth app governance
- `TX-0539` Cloud tenant isolation review
- `TX-0540` Cross-account trust review
- `TX-0541` Cloud backup immutability
- `TX-0542` Cloud ransomware protection
- `TX-0543` Cloud incident containment
- `TX-0544` Cloud forensics readiness
- `TX-0545` Cloud log retention
- `TX-0546` Container registry scanning
- `TX-0547` Container runtime security
- `TX-0548` Container escape detection
- `TX-0549` Privileged container detection
- `TX-0550` Host namespace isolation
- `TX-0551` Seccomp profile enforcement
- `TX-0552` AppArmor profile enforcement
- `TX-0553` SELinux enforcement
- `TX-0554` Pod security admission
- `TX-0555` Kubernetes admission policies
- `TX-0556` Kubernetes RBAC least privilege
- `TX-0557` Kubernetes service account review
- `TX-0558` Kubernetes token automation
- `TX-0559` Kubernetes secrets management
- `TX-0560` Kubernetes audit policy
- `TX-0561` Kubernetes runtime detection
- `TX-0563` Kubernetes egress policy
- `TX-0564` Service mesh authorization
- `TX-0565` Service mesh policy review
- `TX-0566` Container image provenance
- `TX-0567` Container SBOM
- `TX-0568` Container vulnerability prioritization
- `TX-0569` Container drift detection
- `TX-0570` Container immutability
- `TX-0571` Serverless function security review
- `TX-0572` Serverless IAM review
- `TX-0573` Serverless event injection detection
- `TX-0574` Serverless secret management
- `TX-0575` Serverless dependency scanning
- `TX-0576` Serverless runtime monitoring
- `TX-0577` Lambda layer review
- `TX-0578` API gateway cloud hardening
- `TX-0579` Cloud WAF tuning
- `TX-0580` Cloud DDoS protection
- `TX-0581` Cloud firewall policy
- `TX-0582` Cloud NAT monitoring
- `TX-0583` Cloud DNS security
- `TX-0584` Cloud DNS logging
- `TX-0585` Cloud load balancer hardening
- `TX-0586` Cloud CDN security
- `TX-0587` Cloud cache poisoning detection
- `TX-0588` Cloud queue security
- `TX-0589` Cloud messaging security
- `TX-0590` Cloud database security
- `TX-0591` Cloud database audit logging
- `TX-0592` Cloud data classification
- `TX-0593` Cloud data residency review
- `TX-0594` Cloud key rotation
- `TX-0595` Cloud certificate management
- `TX-0596` Cloud patch management
- `TX-0597` Cloud image hardening
- `TX-0598` Cloud golden image pipeline
- `TX-0599` Cloud incident playbook
- `TX-0600` Cloud control plane monitoring

### Detection, Monitoring, Threat Intel & IR

- `TX-0601` SIEM architecture review
- `TX-0602` Log source inventory
- `TX-0603` Log pipeline normalization
- `TX-0604` Log enrichment
- `TX-0605` Detection-as-code
- `TX-0606` Detection rule lifecycle
- `TX-0607` Sigma rule conversion
- `TX-0608` YARA rule deployment
- `TX-0614` Detection coverage mapping
- `TX-0615` MITRE ATT&CK mapping **(U)**
- `TX-0616` ATT&CK coverage layer generation
- `TX-0617` Detection gap analysis
- `TX-0618` Purple team validation
- `TX-0619` Atomic technique test validation
- `TX-0620` Automated adversary emulation
- `TX-0621` Threat hunting hypothesis design
- `TX-0622` Hypothesis-driven hunting
- `TX-0623` Hunt maturity assessment
- `TX-0624` Hunt playbook development
- `TX-0625` Hunt query library
- `TX-0626` Behavioral analytics
- `TX-0627` UEBA tuning
- `TX-0628` Anomaly baseline tuning
- `TX-0629` Peer group analysis
- `TX-0630` Time-series anomaly detection
- `TX-0631` Statistical outlier detection
- `TX-0632` Risk scoring model design
- `TX-0633` Alert triage workflow
- `TX-0634` Alert deduplication
- `TX-0635` Alert correlation
- `TX-0636` Alert suppression tuning
- `TX-0637` False positive reduction
- `TX-0638` Alert fatigue management
- `TX-0639` SOC playbook automation
- `TX-0640` SOAR playbook design
- `TX-0641` SOAR integration testing
- `TX-0642` Automated enrichment
- `TX-0643` Automated containment approval
- `TX-0644` Case management workflow
- `TX-0645` Incident severity matrix
- `TX-0646` Incident classification
- `TX-0647` Incident escalation matrix
- `TX-0648` On-call rotation design
- `TX-0649` Incident commander role
- `TX-0650` Crisis communication drill
- `TX-0651` Tabletop exercise
- `TX-0652` Red-blue-purple exercise
- `TX-0653` Adversary emulation planning
- `TX-0654` Threat intelligence collection plan
- `TX-0655` OSINT collection
- `TX-0656` HUMINT collection governance
- `TX-0657` SIGINT collection governance
- `TX-0658` Dark web monitoring
- `TX-0659` Paste site monitoring
- `TX-0660` Forum monitoring
- `TX-0661` Threat actor profiling
- `TX-0662` Campaign tracking
- `TX-0663` IOC lifecycle management
- `TX-0664` IOC enrichment
- `TX-0665` IOC aging
- `TX-0666` TTP intelligence
- `TX-0667` Diamond model analysis
- `TX-0668` Kill chain analysis
- `TX-0669` MITRE ATT&CK group tracking
- `TX-0670` Threat intel platform tuning
- `TX-0671` Threat intelligence sharing platform design
- `TX-0672` STIX/TAXII integration
- `TX-0673` Indicator confidence scoring
- `TX-0674` Indicator sharing governance
- `TX-0675` ISAC participation
- `TX-0676` CERT coordination
- `TX-0677` Vulnerability intelligence
- `TX-0678` Exploit intelligence
- `TX-0679` Zero-day monitoring
- `TX-0680` Ransomware intelligence
- `TX-0681` Botnet intelligence
- `TX-0682` Credential leak monitoring
- `TX-0683` Data leak monitoring
- `TX-0684` Brand impersonation monitoring
- `TX-0685` Domain squatting monitoring
- `TX-0686` Phishing kit monitoring
- `TX-0687` Malware sample handling
- `TX-0688` Malware sandbox tuning
- `TX-0689` Dynamic malware analysis
- `TX-0690` Static malware analysis
- `TX-0691` Reverse engineering workflow
- `TX-0692` Memory forensics
- `TX-0693` Disk forensics
- `TX-0694` Network forensics
- `TX-0695` Cloud forensics
- `TX-0696` Mobile forensics
- `TX-0697` Container forensics
- `TX-0698` Timeline reconstruction
- `TX-0699` Root cause analysis
- `TX-0700` Lessons learned process

### Offensive Recon & Initial Access

- `TX-0701` Passive reconnaissance
- `TX-0702` Active reconnaissance
- `TX-0703` OSINT asset discovery
- `TX-0704` Subdomain enumeration
- `TX-0705` Certificate transparency enumeration
- `TX-0706` DNS enumeration (A, AAAA, MX, TXT, NS, SOA, CNAME, SRV, CAA, PTR)
- `TX-0707` Zone transfer testing
- `TX-0708` Reverse DNS mapping
- `TX-0709` ASN mapping
- `TX-0710` IP range discovery
- `TX-0711` Service fingerprinting
- `TX-0712` Banner grabbing
- `TX-0713` Technology fingerprinting
- `TX-0714` CMS fingerprinting
- `TX-0715` Web server fingerprinting
- `TX-0716` WAF fingerprinting
- `TX-0717` CDN origin discovery (DNS history, email headers, certificates, subdomains)
- `TX-0718` Cloud bucket enumeration
- `TX-0719` Public repository secret hunting
- `TX-0720` Code repository reconnaissance
- `TX-0721` Paste site reconnaissance
- `TX-0722` Social media reconnaissance
- `TX-0723` Employee enumeration
- `TX-0724` Email format discovery
- `TX-0725` Email validation
- `TX-0726` Breach data lookup
- `TX-0727` Credential leak reconnaissance
- `TX-0728` Dark web reconnaissance
- `TX-0729` Domain squatting reconnaissance
- `TX-0730` Typosquatting reconnaissance **(U)**
- `TX-0731` Brand impersonation reconnaissance
- `TX-0732` Supply chain reconnaissance
- `TX-0733` Vendor reconnaissance
- `TX-0734` Third-party reconnaissance
- `TX-0735` Mobile app reconnaissance
- `TX-0736` API endpoint discovery
- `TX-0737` JavaScript endpoint extraction
- `TX-0738` Parameter discovery
- `TX-0739` Hidden directory discovery
- `TX-0740` Content discovery
- `TX-0741` Virtual host discovery **(U)**
- `TX-0742` DNS history analysis
- `TX-0743` Passive DNS pivoting
- `TX-0744` WHOIS pivoting
- `TX-0745` Favicon hash pivoting **(U)**
- `TX-0746` TLS certificate pivoting
- `TX-0747` JARM fingerprinting
- `TX-0748` HTTP fingerprinting
- `TX-0749` TCP fingerprinting
- `TX-0750` Network service discovery
- `TX-0751` SNMP enumeration
- `TX-0752` SMB enumeration
- `TX-0753` LDAP enumeration
- `TX-0754` Kerberos enumeration
- `TX-0755` RPC enumeration
- `TX-0756` NFS enumeration
- `TX-0757` FTP enumeration
- `TX-0758` SSH enumeration
- `TX-0759` SMTP enumeration
- `TX-0760` VPN portal discovery
- `TX-0761` Remote desktop discovery
- `TX-0762` Citrix discovery
- `TX-0763` VMware discovery
- `TX-0764` Hypervisor discovery
- `TX-0765` IoT device discovery
- `TX-0766` OT device discovery
- `TX-0767` ICS protocol discovery
- `TX-0768` Wireless reconnaissance
- `TX-0769` Bluetooth reconnaissance
- `TX-0770` RFID reconnaissance
- `TX-0771` Physical reconnaissance
- `TX-0772` Tailgating assessment
- `TX-0773` Badge cloning assessment
- `TX-0774` Lock bypass assessment
- `TX-0775` Dumpster diving assessment
- `TX-0776` Shoulder surfing assessment
- `TX-0777` Eavesdropping assessment
- `TX-0778` Wi-Fi evil twin assessment
- `TX-0779` Rogue AP assessment
- `TX-0780` Captive portal assessment
- `TX-0781` Phishing simulation
- `TX-0782` Spear phishing simulation
- `TX-0783` Whaling simulation
- `TX-0784` Vishing simulation
- `TX-0785` Smishing simulation
- `TX-0786` Pretexting assessment
- `TX-0787` Business email compromise simulation
- `TX-0788` Credential harvesting simulation
- `TX-0789` MFA phishing simulation
- `TX-0790` Device code phishing simulation
- `TX-0791` Consent phishing simulation
- `TX-0792` QR code phishing simulation **(U)**
- `TX-0793` Calendar invite phishing simulation
- `TX-0794` File sharing phishing simulation
- `TX-0795` Cloud notification phishing simulation
- `TX-0796` OAuth app phishing simulation
- `TX-0797` Supply chain phishing simulation
- `TX-0798` USB drop assessment
- `TX-0799` Physical badge assessment
- `TX-0800` Initial access playbook

### Exploitation, Post-Exploitation & Evasion

- `TX-0801` Vulnerability validation
- `TX-0802` Exploit development
- `TX-0803` Exploit reliability testing
- `TX-0804` Fuzzing
- `TX-0805` Coverage-guided fuzzing
- `TX-0806` Mutation-based fuzzing
- `TX-0807` Generation-based fuzzing
- `TX-0808` Protocol fuzzing
- `TX-0809` File format fuzzing
- `TX-0810` API fuzzing
- `TX-0811` Web fuzzing
- `TX-0812` Kernel fuzzing
- `TX-0813` Driver fuzzing
- `TX-0814` Firmware fuzzing
- `TX-0815` Hardware fuzzing
- `TX-0816` Crash triage
- `TX-0817` Exploitability assessment
- `TX-0818` Heap exploitation
- `TX-0819` Stack exploitation
- `TX-0820` Use-after-free exploitation
- `TX-0821` Type confusion exploitation
- `TX-0822` Integer overflow exploitation
- `TX-0823` Race condition exploitation
- `TX-0824` Deserialization exploitation
- `TX-0825` Memory corruption exploitation
- `TX-0826` ROP chain construction
- `TX-0827` JOP chain construction
- `TX-0828` SROP construction
- `TX-0829` Heap grooming
- `TX-0830` ASLR bypass
- `TX-0831` DEP bypass
- `TX-0832` CFG bypass
- `TX-0833` CET bypass
- `TX-0834` Stack canary bypass
- `TX-0835` Sandbox escape
- `TX-0836` Browser exploitation
- `TX-0837` JavaScript engine exploitation
- `TX-0838` PDF exploitation
- `TX-0839` Office document exploitation
- `TX-0840` Macro exploitation
- `TX-0841` LNK exploitation
- `TX-0842` Archive exploitation
- `TX-0843` Image parser exploitation
- `TX-0844` Media parser exploitation
- `TX-0845` Font parser exploitation
- `TX-0846` Network stack exploitation
- `TX-0847` SMB exploitation
- `TX-0848` RDP exploitation
- `TX-0849` SSH exploitation
- `TX-0850` VPN exploitation
- `TX-0851` Web exploitation
- `TX-0852` SQL injection exploitation
- `TX-0853` XSS exploitation
- `TX-0854` SSRF exploitation
- `TX-0855` CSRF exploitation
- `TX-0856` XXE exploitation
- `TX-0857` File upload exploitation
- `TX-0858` Path traversal exploitation
- `TX-0859` Command injection exploitation
- `TX-0860` Template injection exploitation
- `TX-0861` LDAP injection exploitation
- `TX-0862` NoSQL injection exploitation
- `TX-0864` Business logic exploitation
- `TX-0866` Authentication bypass
- `TX-0867` Authorization bypass
- `TX-0868` Session fixation **(U)**
- `TX-0869` Session hijacking
- `TX-0870` Token replay
- `TX-0871` Credential replay
- `TX-0872` Pass-the-hash
- `TX-0873` Pass-the-ticket
- `TX-0874` Kerberoasting **(U)**
- `TX-0875` AS-REP roasting **(U)**
- `TX-0876` DCSync
- `TX-0877` DCShadow
- `TX-0878` Golden ticket
- `TX-0879` Silver ticket
- `TX-0880` Skeleton key
- `TX-0881` ACL abuse
- `TX-0882` GPO abuse
- `TX-0883` Trust abuse
- `TX-0884` SID history abuse
- `TX-0885` Local privilege escalation
- `TX-0886` Domain privilege escalation
- `TX-0887` Cloud privilege escalation
- `TX-0888` Container privilege escalation
- `TX-0889` Kubernetes privilege escalation
- `TX-0890` Hypervisor escape
- `TX-0891` Lateral movement
- `TX-0892` SMB lateral movement
- `TX-0893` RDP lateral movement
- `TX-0894` SSH lateral movement
- `TX-0895` WinRM lateral movement
- `TX-0896` WMI lateral movement
- `TX-0898` Scheduled task lateral movement
- `TX-0899` Remote service execution lateral movement
- `TX-0900` Post-exploitation playbook

### Specialized, Weaponized Access & Advanced Tradecraft

- `TX-0901` Firmware implant persistence
- `TX-0902` UEFI DXE driver persistence
- `TX-0903` Bootkit persistence
- `TX-0904` Hypervisor-level persistence
- `TX-0905` Kernel-level persistence
- `TX-0906` Driver-level persistence
- `TX-0907` PCIe DMA attack
- `TX-0908` Thunderbolt DMA attack
- `TX-0909` Rowhammer bit flip
- `TX-0910` Cold boot memory recovery
- `TX-0911` JTAG debug access
- `TX-0912` SWD debug access
- `TX-0913` SPI flash dump
- `TX-0914` TPM attestation bypass
- `TX-0915` Secure Boot bypass
- `TX-0916` Measured Boot bypass
- `TX-0917` Intel ME exploitation
- `TX-0918` AMD PSP exploitation
- `TX-0919` BMC exploitation
- `TX-0920` IPMI exploitation
- `TX-0921` Redfish exploitation
- `TX-0922` PXE boot attack
- `TX-0923` Network boot implant
- `TX-0924` UEFI variable abuse
- `TX-0925` ACPI table abuse
- `TX-0926` SMM exploitation
- `TX-0927` Microcode attack
- `TX-0928` Side-channel attack
- `TX-0929` Spectre-class attack
- `TX-0930` Meltdown-class attack
- `TX-0931` Cache timing attack
- `TX-0932` Branch predictor attack
- `TX-0933` Power side-channel attack
- `TX-0934` Electromagnetic side-channel attack
- `TX-0935` Acoustic side-channel attack
- `TX-0936` TEMPEST assessment
- `TX-0937` Fault injection attack
- `TX-0938` Glitching attack
- `TX-0939` Laser fault injection
- `TX-0940` Voltage fault injection
- `TX-0941` Clock glitching
- `TX-0942` Chip decapsulation
- `TX-0943` Die imaging
- `TX-0944` Microprobing
- `TX-0945` Hardware Trojan assessment
- `TX-0946` Supply chain implant assessment
- `TX-0947` Rogue hardware implant
- `TX-0948` USB implant
- `TX-0949` BadUSB
- `TX-0950` Cable implant
- `TX-0951` Keyboard implant
- `TX-0952` Mouse implant
- `TX-0953` Monitor implant
- `TX-0954` Printer implant
- `TX-0955` Network tap implant
- `TX-0956` Optical tap
- `TX-0957` Covert listening device
- `TX-0958` RF implant
- `TX-0959` Cellular implant
- `TX-0960` Satellite link attack
- `TX-0961` GNSS spoofing
- `TX-0962` GNSS jamming
- `TX-0963` AIS spoofing
- `TX-0964` ADS-B spoofing
- `TX-0965` RF replay attack
- `TX-0966` RollJam attack
- `TX-0967` Key fob relay attack
- `TX-0968` NFC relay attack
- `TX-0969` RFID cloning
- `TX-0970` Magnetic stripe skimming
- `TX-0971` EMV skimming
- `TX-0972` ATM skimming
- `TX-0973` POS malware
- `TX-0974` Carding infrastructure
- `TX-0975` Botnet command and control
- `TX-0976` Domain fronting<br>*Legacy.* Most large CDNs now reject a mismatched SNI and Host header, so it only works on providers that do not check.
- `TX-0977` Fast flux
- `TX-0978` DGA C2
- `TX-0979` DNS tunneling C2
- `TX-0980` ICMP tunneling C2
- `TX-0981` HTTPS C2
- `TX-0982` WebSocket C2
- `TX-0983` Social media C2
- `TX-0984` Cloud service C2
- `TX-0985` Peer-to-peer C2
- `TX-0986` Mesh C2
- `TX-0987` Covert channel C2
- `TX-0988` Steganographic C2
- `TX-0989` Dead drop C2
- `TX-0990` Malleable C2 profile
- `TX-0991` Beaconing detection evasion
- `TX-0992` Traffic encryption
- `TX-0993` Protocol tunneling
- `TX-0994` Domain shadowing
- `TX-0995` Subdomain takeover
- `TX-0996` DNS hijacking
- `TX-0997` BGP hijacking
- `TX-0998` Router implant
- `TX-0999` Switch implant
- `TX-1000` Supply chain access implant

## B. Access tiers

### Defense access

#### Vulnerability Management & Triage

- `TX-1001` Asset discovery & inventory reconciliation
- `TX-1002` Unauthenticated vulnerability scanning
- `TX-1003` Credentialed scan tuning
- `TX-1004` Scan policy optimization
- `TX-1005` Vulnerability deduplication
- `TX-1006` Vulnerability normalization
- `TX-1008` Exploit maturity scoring
- `TX-1009` Reachability analysis
- `TX-1010` Attack path-based prioritization
- `TX-1011` Business context scoring
- `TX-1012` False positive validation
- `TX-1013` False negative hunting
- `TX-1014` Vulnerability verification workflow
- `TX-1015` Manual vulnerability reproduction
- `TX-1016` Proof-of-concept validation
- `TX-1018` Mitigation verification
- `TX-1019` Compensating control validation
- `TX-1020` Vulnerability exception review
- `TX-1021` Vulnerability aging analysis
- `TX-1022` SLA breach tracking
- `TX-1023` Reopened vulnerability detection
- `TX-1024` Regression vulnerability detection
- `TX-1025` Dependency vulnerability correlation
- `TX-1026` SBOM vulnerability mapping
- `TX-1028` Container vulnerability triage
- `TX-1029` Cloud vulnerability triage
- `TX-1030` Firmware vulnerability triage
- `TX-1031` OT vulnerability triage
- `TX-1032` Mobile vulnerability triage
- `TX-1033` API vulnerability triage
- `TX-1034` Configuration vulnerability triage
- `TX-1035` Misconfiguration triage

#### Malware Analysis

- `TX-1036` Behavioral malware analysis
- `TX-1037` Sandbox detonation
- `TX-1038` Sandbox evasion detection
- `TX-1039` Anti-VM detection analysis
- `TX-1040` Anti-debug detection analysis
- `TX-1041` Packer identification
- `TX-1042` Unpacking analysis
- `TX-1043` Obfuscation analysis
- `TX-1044` String extraction
- `TX-1045` Import/export table analysis
- `TX-1046` PE header analysis
- `TX-1047` ELF header analysis
- `TX-1048` Mach-O header analysis
- `TX-1049` Section entropy analysis
- `TX-1050` Resource section analysis
- `TX-1051` Digital signature verification
- `TX-1052` YARA rule authoring **(U)**
- `TX-1053` YARA rule testing
- `TX-1054` IOC extraction
- `TX-1055` Network IOC extraction
- `TX-1056` Host IOC extraction
- `TX-1057` File hash correlation
- `TX-1058` Fuzzy hashing
- `TX-1059` Imphash analysis
- `TX-1060` Malware family classification
- `TX-1061` Malware clustering
- `TX-1062` Malware similarity analysis
- `TX-1063` Malware lineage tracking
- `TX-1064` C2 protocol analysis
- `TX-1065` C2 infrastructure mapping
- `TX-1066` Beacon analysis
- `TX-1067` Encryption routine analysis
- `TX-1068` Decryption routine analysis
- `TX-1069` Config extraction
- `TX-1070` Payload extraction
- `TX-1071` Dropper analysis
- `TX-1072` Loader analysis
- `TX-1073` Stager analysis
- `TX-1074` Persistence mechanism analysis
- `TX-1075` Privilege escalation mechanism analysis
- `TX-1076` Lateral movement mechanism analysis
- `TX-1077` Exfiltration mechanism analysis
- `TX-1078` Anti-analysis technique identification
- `TX-1079` Rootkit behavior analysis
- `TX-1080` Bootkit behavior analysis
- `TX-1081` Fileless malware analysis
- `TX-1082` In-memory malware analysis
- `TX-1083` Document malware analysis
- `TX-1084` Macro malware analysis
- `TX-1085` Script malware analysis
- `TX-1086` PowerShell malware analysis
- `TX-1087` JavaScript malware analysis
- `TX-1088` VBScript malware analysis
- `TX-1089` Shellcode analysis
- `TX-1090` Ransomware analysis
- `TX-1091` Wiper analysis
- `TX-1092` Info-stealer analysis
- `TX-1093` RAT analysis
- `TX-1094` Banking trojan analysis
- `TX-1095` Cryptominer analysis
- `TX-1096` Botnet client analysis
- `TX-1097` Ransomware negotiation artifact analysis
- `TX-1098` Ransomware encryption routine analysis

#### Reverse Engineering

- `TX-1099` Disassembly analysis
- `TX-1100` Decompilation analysis
- `TX-1101` Control flow graph analysis
- `TX-1102` Call graph analysis
- `TX-1103` Cross-reference analysis
- `TX-1104` Function identification
- `TX-1105` Function renaming
- `TX-1106` Type reconstruction
- `TX-1107` Struct reconstruction
- `TX-1108` Debugger-based analysis
- `TX-1109` Kernel debugger analysis
- `TX-1110` Remote debugging
- `TX-1111` Patch diffing
- `TX-1112` Binary diffing
- `TX-1113` Version comparison analysis
- `TX-1114` Symbol resolution
- `TX-1115` Debug symbol recovery
- `TX-1116` RTTI analysis
- `TX-1117` Exception handler analysis
- `TX-1118` Anti-disassembly technique identification
- `TX-1120` Control flow obfuscation analysis
- `TX-1121` Data flow obfuscation analysis
- `TX-1122` VM-based obfuscation analysis
- `TX-1123` Code virtualization analysis
- `TX-1124` Protocol reverse engineering
- `TX-1125` File format reverse engineering
- `TX-1126` Firmware reverse engineering
- `TX-1127` Driver reverse engineering
- `TX-1128` Kernel module reverse engineering
- `TX-1129` UEFI module reverse engineering
- `TX-1130` BIOS reverse engineering
- `TX-1132` JTAG-based firmware extraction
- `TX-1134` Bootloader analysis
- `TX-1135` Crypto routine reverse engineering
- `TX-1136` Licensing routine analysis
- `TX-1137` Vulnerability discovery in binaries
- `TX-1138` Patch analysis for root cause
- `TX-1139` 0-day patch diffing
- `TX-1140` Exploit primitive identification
- `TX-1141` Mitigation bypass identification
- `TX-1142` Symbolic execution analysis
- `TX-1143` Concolic execution analysis
- `TX-1144` Taint analysis
- `TX-1145` Emulation-based analysis
- `TX-1146` CPU-level code emulation
- `TX-1147` OS-level binary emulation
- `TX-1148` Firmware emulation
- `TX-1149` Hardware-in-the-loop RE
- `TX-1150` Protocol fuzzing from RE
- `TX-1151` Format fuzzing from RE
- `TX-1152` Mobile app RE
- `TX-1153` Android APK RE
- `TX-1154` iOS IPA RE
- `TX-1155` .NET assembly RE
- `TX-1156` Java bytecode RE
- `TX-1157` Python bytecode RE
- `TX-1158` Go binary RE
- `TX-1159` Rust binary RE
- `TX-1160` C++ vtable RE
- `TX-1162` Malware unpacking via debugger
- `TX-1163` Manual unpacking
- `TX-1164` Dump-and-rebuild
- `TX-1165` Import reconstruction
- `TX-1166` Section reconstruction
- `TX-1167` Rebuild from memory
- `TX-1168` Rebuild from dump

#### Detection Engineering

- `TX-1170` Sigma rule authoring **(U)**
- `TX-1171` YARA-L rule authoring **(U)**
- `TX-1172` KQL detection authoring **(U)**
- `TX-1173` SPL detection authoring **(U)**
- `TX-1174` EQL detection authoring **(U)**
- `TX-1176` Correlation rule tuning
- `TX-1179` Detection validation testing
- `TX-1181` Detection rule regression testing
- `TX-1182` Detection rule performance tuning
- `TX-1184` Detection false negative hunting
- `TX-1185` Alert enrichment
- `TX-1187` Behavioral detection authoring
- `TX-1192` IOC-based hunting
- `TX-1193` TTP-based hunting
- `TX-1194` Behavioral hunting
- `TX-1195` Anomaly hunting
- `TX-1196` Baseline deviation hunting
- `TX-1197` Log source onboarding
- `TX-1199` Log parsing rule authoring

#### Forensics & Incident Response

- `TX-1201` Firmware forensics
- `TX-1202` Live response triage
- `TX-1203` Jump list analysis
- `TX-1204` LNK file analysis
- `TX-1205` Registry hive analysis
- `TX-1206` System activity event log analysis
- `TX-1209` Journald analysis
- `TX-1211` macOS unified log analysis
- `TX-1212` Browser artifact analysis
- `TX-1213` Email artifact analysis
- `TX-1214` Cloud audit log analysis
- `TX-1215` Container runtime log analysis
- `TX-1216` Kubernetes audit log analysis
- `TX-1217` Evidence integrity verification
- `TX-1218` Forensic imaging workflow
- `TX-1219` Forensic acquisition validation
- `TX-1220` Anti-forensic detection
- `TX-1221` Timestomping detection
- `TX-1222` Log tampering detection
- `TX-1225` IR playbook authoring
- `TX-1227` Containment playbook authoring
- `TX-1228` Eradication playbook authoring
- `TX-1229` Recovery playbook authoring
- `TX-1230` Post-incident review
- `TX-1231` Evidence preservation workflow

#### Hardening & Configuration

- `TX-1239` Network device hardening

### Red team access

#### Vulnerability Discovery

- `TX-1255` Web application scanning
- `TX-1256` Network service scanning
- `TX-1257` API scanning
- `TX-1258` GraphQL scanning
- `TX-1259` Mobile app scanning
- `TX-1260` Container scanning
- `TX-1261` Kubernetes scanning
- `TX-1262` Serverless scanning
- `TX-1263` Active Directory scanning
- `TX-1264` SMB scanning
- `TX-1265` RDP scanning
- `TX-1266` SSH scanning
- `TX-1267` VPN scanning
- `TX-1268` Database scanning
- `TX-1269` Middleware scanning
- `TX-1270` Web server scanning
- `TX-1271` CMS scanning
- `TX-1272` Framework scanning
- `TX-1273` JavaScript library scanning
- `TX-1274` Dependency scanning
- `TX-1275` Secret scanning
- `TX-1276` Credential scanning
- `TX-1277` Misconfiguration scanning
- `TX-1278` Default credential testing
- `TX-1279` Weak credential testing
- `TX-1280` Password spraying
- `TX-1281` Credential stuffing
- `TX-1282` Brute-force testing
- `TX-1283` Username enumeration
- `TX-1284` Account lockout testing
- `TX-1285` Session token testing
- `TX-1286` JWT testing
- `TX-1287` OAuth testing
- `TX-1288` SAML testing
- `TX-1289` SSO testing
- `TX-1290` MFA bypass testing
- `TX-1291` Captcha bypass testing
- `TX-1292` Input validation testing
- `TX-1293` Output encoding testing
- `TX-1295` BOLA testing
- `TX-1296` BFLA testing
- `TX-1297` Mass assignment testing
- `TX-1298` LDAP injection testing
- `TX-1299` XPath injection testing
- `TX-1300` Clickjacking testing
- `TX-1301` CORS misconfiguration testing
- `TX-1302` CSP bypass testing
- `TX-1303` HTTP request smuggling testing
- `TX-1305` Cache poisoning testing
- `TX-1306` Host header injection testing
- `TX-1307` WebSocket testing
- `TX-1308` gRPC testing
- `TX-1309` API versioning testing
- `TX-1310` Mobile API testing
- `TX-1311` Mobile storage testing
- `TX-1312` Mobile transport testing
- `TX-1313` Mobile crypto testing
- `TX-1314` Mobile platform interaction testing
- `TX-1315` Mobile code quality testing
- `TX-1316` Mobile resilience testing

#### Exploitation

- `TX-1317` Exploit weaponization
- `TX-1318` Exploit chaining

#### Active Directory & Enterprise

- `TX-1319` Overpass-the-hash
- `TX-1320` AdminSDHolder abuse
- `TX-1321` Unconstrained delegation abuse
- `TX-1322` Constrained delegation abuse
- `TX-1323` Resource-based constrained delegation abuse
- `TX-1324` PrinterBug abuse (MS-RPRN coercion) **(U)**
- `TX-1325` PetitPotam abuse (MS-EFSRPC coercion) **(U)**
- `TX-1326` Zerologon exploitation
- `TX-1327` NoPac exploitation
- `TX-1328` PrintNightmare exploitation
- `TX-1329` AD CS abuse (ESC1-ESC17)
- `TX-1331` Shadow credentials
- `TX-1332` DPAPI abuse
- `TX-1333` LAPS abuse
- `TX-1334` GMSA abuse
- `TX-1335` Domain enumeration
- `TX-1336` Forest enumeration
- `TX-1337` Trust enumeration
- `TX-1338` Session enumeration
- `TX-1339` Active Directory attack path graph analysis
- `TX-1340` Attack path mapping
- `TX-1341` UAC bypass
- `TX-1342` Token impersonation
- `TX-1343` Named pipe impersonation
- `TX-1344` Service abuse
- `TX-1345` Scheduled task abuse
- `TX-1346` WMI abuse
- `TX-1347` WinRM abuse
- `TX-1348` Remote service execution abuse
- `TX-1349` Remote registry abuse

#### Cloud & Container Pentesting

- `TX-1350` Cloud IAM privilege escalation
- `TX-1351` Cloud role chaining
- `TX-1352` Cross-account trust abuse
- `TX-1353` Cloud metadata service abuse
- `TX-1354` Cloud storage abuse
- `TX-1355` Cloud function abuse
- `TX-1356` Cloud secret extraction
- `TX-1357` Cloud token theft
- `TX-1358` Cloud service principal abuse
- `TX-1359` Cloud managed identity abuse
- `TX-1360` Cloud workload identity abuse
- `TX-1361` Cloud audit log evasion
- `TX-1362` Cloud logging bypass
- `TX-1363` Cloud resource hijacking
- `TX-1364` Cloud persistence
- `TX-1365` Cloud lateral movement
- `TX-1366` Cloud data exfiltration
- `TX-1367` Container escape
- `TX-1368` Kubernetes RBAC abuse
- `TX-1369` Kubernetes service account abuse
- `TX-1370` Kubernetes token theft
- `TX-1371` Kubernetes secrets extraction
- `TX-1372` Kubernetes persistence
- `TX-1373` Kubernetes lateral movement
- `TX-1374` Kubernetes admission controller bypass
- `TX-1375` Serverless function abuse
- `TX-1376` Serverless event injection
- `TX-1377` Serverless persistence
- `TX-1378` Serverless lateral movement

#### Post-Exploitation

- `TX-1379` Credential dumping
- `TX-1380` LSASS dumping
- `TX-1381` SAM dumping
- `TX-1382` NTDS dumping
- `TX-1383` DPAPI secret extraction
- `TX-1384` Browser credential extraction
- `TX-1385` Keylogging
- `TX-1386` Screen capture
- `TX-1387` Clipboard capture
- `TX-1388` File collection
- `TX-1389` Email collection
- `TX-1390` Chat collection
- `TX-1391` Database collection
- `TX-1392` Cloud data collection
- `TX-1393` Data staging
- `TX-1394` Data compression
- `TX-1395` Data encryption for exfil
- `TX-1396` Data exfiltration
- `TX-1397` DNS exfiltration
- `TX-1398` HTTP exfiltration
- `TX-1399` HTTPS exfiltration
- `TX-1400` SMTP exfiltration
- `TX-1401` FTP exfiltration
- `TX-1402` Cloud storage exfiltration
- `TX-1403` Covert channel exfiltration
- `TX-1404` Steganographic exfiltration
- `TX-1405` Persistence
- `TX-1406` Registry persistence
- `TX-1407` Scheduled task persistence
- `TX-1408` Service persistence
- `TX-1409` WMI persistence
- `TX-1410` COM hijacking persistence
- `TX-1411` Startup folder persistence
- `TX-1412` Logon script persistence
- `TX-1413` Browser extension persistence
- `TX-1414` Account persistence
- `TX-1415` Container persistence
- `TX-1416` Firmware persistence (red team scope)

#### Evasion & C2

- `TX-1417` AV evasion
- `TX-1418` EDR evasion
- `TX-1419` AMSI bypass
- `TX-1420` ETW bypass
- `TX-1421` Script block logging bypass
- `TX-1422` PowerShell logging bypass
- `TX-1423` Command-line obfuscation
- `TX-1424` Payload obfuscation
- `TX-1425` Packer usage
- `TX-1426` Crypter usage
- `TX-1427` Loader development
- `TX-1428` Stager development
- `TX-1429` Reflective loading
- `TX-1430` Process injection
- `TX-1431` Process hollowing
- `TX-1432` Process doppelganging
- `TX-1433` Process herpaderping
- `TX-1434` Thread injection
- `TX-1435` APC injection
- `TX-1436` Atom bombing
- `TX-1437` Hook injection
- `TX-1438` DLL sideloading
- `TX-1439` DLL search order hijacking
- `TX-1440` COM hijacking
- `TX-1441` LOLBin abuse
- `TX-1442` Living-off-the-land script abuse
- `TX-1443` Living-off-the-land behavior
- `TX-1444` Fileless execution
- `TX-1445` In-memory execution
- `TX-1446` Signed binary proxy execution
- `TX-1447` Trusted installer abuse
- `TX-1448` WMI event subscription abuse
- `TX-1449` C2 infrastructure design
- `TX-1450` C2 profile design
- `TX-1451` Beaconing
- `TX-1452` Jitter configuration
- `TX-1453` Sleep obfuscation

#### Adversary Emulation

- `TX-1454` Threat actor emulation
- `TX-1456` Ransomware emulation
- `TX-1457` Insider threat emulation
- `TX-1458` Supply chain attack emulation
- `TX-1460` MITRE ATT&CK technique emulation
- `TX-1461` Purple team exercise design
- `TX-1463` Detection validation via emulation
- `TX-1464` Control validation via emulation
- `TX-1465` Assumed breach exercise
- `TX-1466` Full-scope red team engagement
- `TX-1467` Objective-based red team
- `TX-1469` Continuous red team
- `TX-1470` Automated red team
- `TX-1471` Attack simulation
- `TX-1472` Breach and attack simulation

### Specialized access

#### Critical Infrastructure / ICS / SCADA

- `TX-1473` ICS asset discovery
- `TX-1474` ICS protocol analysis (Modbus)
- `TX-1475` ICS protocol analysis (DNP3)
- `TX-1476` ICS protocol analysis (IEC 61850)
- `TX-1477` ICS protocol analysis (IEC 60870-5-104)
- `TX-1478` ICS protocol analysis (PROFINET)
- `TX-1479` ICS protocol analysis (EtherNet/IP)
- `TX-1480` ICS protocol analysis (BACnet)
- `TX-1481` ICS protocol analysis (OPC UA)
- `TX-1482` ICS protocol analysis (HART)
- `TX-1483` ICS protocol analysis (Foundation Fieldbus)
- `TX-1484` PLC firmware analysis
- `TX-1485` PLC logic analysis
- `TX-1486` PLC programming software analysis
- `TX-1487` HMI analysis
- `TX-1488` SCADA server analysis
- `TX-1489` Historian analysis
- `TX-1490` RTU analysis
- `TX-1491` IED analysis
- `TX-1492` DCS analysis
- `TX-1493` SIS analysis
- `TX-1494` Safety instrumented system assessment
- `TX-1495` ICS network segmentation review
- `TX-1496` ICS DMZ design review
- `TX-1497` ICS firewall rule review
- `TX-1498` ICS protocol-aware firewall tuning
- `TX-1499` ICS IDS/IPS tuning
- `TX-1500` ICS anomaly detection
- `TX-1501` ICS process anomaly detection
- `TX-1502` ICS physics-based detection
- `TX-1503` ICS command injection testing
- `TX-1504` ICS replay attack testing
- `TX-1505` ICS MITM testing
- `TX-1506` ICS firmware modification testing
- `TX-1507` ICS logic modification testing
- `TX-1508` ICS ladder logic backdoor analysis
- `TX-1509` ICS HMI input validation testing
- `TX-1510` ICS authentication bypass testing
- `TX-1511` ICS default credential testing
- `TX-1512` ICS hardcoded credential discovery
- `TX-1513` ICS remote access assessment
- `TX-1514` ICS jump host assessment
- `TX-1515` ICS vendor access assessment
- `TX-1516` ICS wireless assessment
- `TX-1517` ICS cellular backhaul assessment
- `TX-1518` ICS satellite backhaul assessment
- `TX-1519` ICS supply chain assessment
- `TX-1520` ICS incident response planning
- `TX-1521` ICS tabletop exercise
- `TX-1522` ICS forensics readiness
- `TX-1523` ICS recovery planning
- `TX-1524` ICS safety impact analysis
- `TX-1525` ICS availability impact analysis
- `TX-1526` ICS consequence modeling
- `TX-1527` ICS resilience testing
- `TX-1528` ICS red team engagement
- `TX-1529` ICS purple team engagement
- `TX-1530` ICS adversary emulation

#### Firmware & Hardware

- `TX-1531` Firmware extraction
- `TX-1532` Firmware unpacking
- `TX-1533` Firmware diffing
- `TX-1534` Firmware patching analysis
- `TX-1535` UEFI analysis
- `TX-1536` UEFI module analysis
- `TX-1537` UEFI DXE driver analysis
- `TX-1539` BIOS analysis
- `TX-1540` SMM analysis
- `TX-1541` ACPI table analysis
- `TX-1542` Intel ME analysis
- `TX-1543` AMD PSP analysis
- `TX-1544` BMC analysis
- `TX-1545` IPMI analysis
- `TX-1546` Redfish analysis
- `TX-1549` Chip-off extraction
- `TX-1551` EMFI
- `TX-1552` Rogue hardware implant detection
- `TX-1568` TPM firmware analysis
- `TX-1569` Microcode analysis
- `TX-1570` Silicon errata analysis
- `TX-1571` Chip-level vulnerability research

#### Side Channel

- `TX-1572` MDS-class attack
- `TX-1573` Optical side-channel attack
- `TX-1574` Differential power analysis
- `TX-1575` Simple power analysis
- `TX-1576` Correlation power analysis
- `TX-1577` Fault side-channel analysis
- `TX-1578` Timing side-channel analysis
- `TX-1579` Speculative execution analysis
- `TX-1580` Microarchitectural leakage analysis
- `TX-1581` Covert channel analysis
- `TX-1582` Emission security assessment

#### RF / Wireless / GNSS Specialized

- `TX-1583` RF signal analysis
- `TX-1585` Satellite uplink analysis
- `TX-1586` Satellite downlink analysis
- `TX-1587` VSAT security assessment
- `TX-1588` Cellular protocol analysis
- `TX-1589` 2G security assessment
- `TX-1590` 3G security assessment
- `TX-1591` 4G security assessment
- `TX-1592` 5G security assessment
- `TX-1593` IMSI catcher analysis
- `TX-1594` Baseband analysis
- `TX-1595` SIM card analysis
- `TX-1596` eSIM analysis
- `TX-1597` Bluetooth Low Energy analysis
- `TX-1598` Zigbee analysis
- `TX-1599` Z-Wave analysis
- `TX-1600` LoRaWAN analysis
- `TX-1601` Sigfox analysis
- `TX-1602` NB-IoT analysis
- `TX-1603` DECT analysis
- `TX-1604` TETRA analysis
- `TX-1605` P25 analysis
- `TX-1606` DMR analysis
- `TX-1607` NXDN analysis
- `TX-1608` Wireless IDS/IPS tuning
- `TX-1609` WPA3 security assessment
- `TX-1610` Wi-Fi 6/7 security assessment
- `TX-1611` Evil twin detection
- `TX-1612` Karma attack analysis
- `TX-1613` Rogue wireless audit device analysis

#### Advanced Persistence & Implant

- `TX-1614` BMC persistence
- `TX-1615` Intel ME persistence
- `TX-1616` AMD PSP persistence
- `TX-1617` ACPI table persistence
- `TX-1618` SMM persistence
- `TX-1619` Microcode persistence
- `TX-1620` TPM persistence
- `TX-1621` Secure Boot bypass persistence
- `TX-1622` Measured Boot bypass persistence
- `TX-1623` Router implant persistence
- `TX-1624` Switch implant persistence
- `TX-1625` Firewall implant persistence
- `TX-1626` Load balancer implant persistence
- `TX-1627` Hypervisor implant persistence
- `TX-1628` Container host implant persistence
- `TX-1629` Cloud hypervisor persistence
- `TX-1630` Cloud control plane persistence
- `TX-1632` Build system implant
- `TX-1633` CI/CD implant
- `TX-1634` Package repository implant
- `TX-1635` Update mechanism implant
- `TX-1636` Signed update abuse
- `TX-1637` Certificate authority compromise simulation
- `TX-1638` Code signing key compromise simulation
- `TX-1639` Hardware root of trust compromise simulation

#### Supply Chain & Software Weaponization

- `TX-1640` Build system compromise simulation
- `TX-1641` CI/CD compromise simulation
- `TX-1642` Package repository compromise simulation
- `TX-1643` Dependency confusion attack
- `TX-1644` Typosquatting attack
- `TX-1645` Malicious package publishing
- `TX-1646` Maintainer account compromise simulation
- `TX-1647` Source code injection simulation
- `TX-1648` Backdoored library simulation
- `TX-1649` Compiler backdoor simulation
- `TX-1650` Reproducible build bypass
- `TX-1651` Artifact tampering simulation
- `TX-1652` Update channel hijacking simulation
- `TX-1653` Code signing abuse simulation
- `TX-1654` Certificate compromise simulation
- `TX-1655` SBOM forgery simulation
- `TX-1656` VEX forgery simulation
- `TX-1657` Provenance forgery simulation
- `TX-1658` SLSA bypass simulation
- `TX-1659` Keyless signing bypass simulation
- `TX-1660` Container image tampering simulation
- `TX-1661` Registry poisoning simulation
- `TX-1662` Admission controller bypass simulation
- `TX-1663` Kubernetes supply chain attack simulation
- `TX-1664` Cloud marketplace attack simulation
- `TX-1665` Firmware update attack simulation
- `TX-1666` Hardware supply chain attack simulation
- `TX-1667` Vendor remote access abuse simulation
- `TX-1668` MSP attack simulation
- `TX-1669` MSSP attack simulation
- `TX-1670` Fourth-party attack simulation

#### Zero-Day & Advanced Vulnerability Research

- `TX-1671` Zero-day vulnerability research
- `TX-1673` N-day exploit development
- `TX-1674` Fuzzing campaign design
- `TX-1675` Hypervisor fuzzing
- `TX-1676` Browser fuzzing
- `TX-1677` JavaScript engine fuzzing
- `TX-1678` PDF parser fuzzing
- `TX-1679` Image parser fuzzing
- `TX-1680` Media parser fuzzing
- `TX-1681` Font parser fuzzing
- `TX-1682` Network stack fuzzing
- `TX-1683` SMB fuzzing
- `TX-1684` RDP fuzzing
- `TX-1685` SSH fuzzing
- `TX-1686` VPN fuzzing
- `TX-1687` TLS fuzzing
- `TX-1688` DNS fuzzing
- `TX-1689` BGP fuzzing
- `TX-1690` Differential fuzzing
- `TX-1691` Grammar-based fuzzing
- `TX-1692` Structure-aware fuzzing
- `TX-1693` Snapshot fuzzing
- `TX-1694` Persistent fuzzing
- `TX-1695` Distributed fuzzing
- `TX-1696` Continuous fuzzing
- `TX-1699` Bug bounty triage
- `TX-1700` CVE assignment workflow
- `TX-1701` Coordinated disclosure workflow
- `TX-1702` Embargo management
- `TX-1703` Exploit reliability engineering
- `TX-1704` Exploit chain engineering
- `TX-1705` Mitigation bypass research
- `TX-1706` Sandbox escape research
- `TX-1707` Hypervisor escape research
- `TX-1708` Kernel exploit research
- `TX-1709` Browser exploit research
- `TX-1710` Mobile exploit research
- `TX-1711` Baseband exploit research
- `TX-1712` Wi-Fi exploit research
- `TX-1713` Bluetooth exploit research
- `TX-1714` NFC exploit research
- `TX-1715` USB exploit research
- `TX-1716` Thunderbolt exploit research
- `TX-1717` PCIe exploit research
- `TX-1718` DMA exploit research
- `TX-1719` Rowhammer exploit research
- `TX-1720` Speculative execution exploit research
- `TX-1721` Side-channel exploit research
- `TX-1722` Fault injection exploit research
- `TX-1723` Hardware exploit research
- `TX-1724` Firmware exploit research
- `TX-1725` Bootloader exploit research
- `TX-1726` UEFI exploit research
- `TX-1727` SMM exploit research
- `TX-1728` BMC exploit research
- `TX-1729` Intel ME exploit research
- `TX-1730` AMD PSP exploit research
- `TX-1731` TPM exploit research
- `TX-1732` Secure Boot exploit research
- `TX-1733` Measured Boot exploit research
- `TX-1734` Microcode exploit research

#### Physical & Covert Specialized

- `TX-1735` Physical penetration testing
- `TX-1736` Covert entry assessment
- `TX-1737` Safe cracking assessment
- `TX-1738` Alarm bypass assessment
- `TX-1739` CCTV bypass assessment
- `TX-1740` Access control bypass assessment
- `TX-1741` Biometric bypass assessment
- `TX-1742` Piggybacking assessment
- `TX-1743` Covert listening device deployment
- `TX-1744` Covert camera deployment
- `TX-1745` Covert GPS tracker deployment
- `TX-1746` Covert network tap deployment
- `TX-1747` Covert RF transmitter deployment
- `TX-1748` Covert cellular transmitter deployment
- `TX-1749` Covert powerline communication analysis
- `TX-1750` Covert acoustic channel analysis
- `TX-1751` Covert thermal channel analysis
- `TX-1752` Covert magnetic channel analysis
- `TX-1753` Covert optical channel analysis
- `TX-1754` Covert ultrasonic channel analysis

#### Automotive & Transportation

- `TX-1755` CAN bus analysis
- `TX-1756` CAN bus fuzzing
- `TX-1757` CAN bus injection
- `TX-1758` CAN bus reverse engineering
- `TX-1759` LIN bus analysis
- `TX-1760` FlexRay analysis
- `TX-1761` MOST bus analysis
- `TX-1762` Automotive Ethernet analysis
- `TX-1763` ECU firmware analysis
- `TX-1764` ECU firmware extraction
- `TX-1765` ECU firmware modification
- `TX-1766` ECU flashing abuse
- `TX-1767` OBD-II analysis
- `TX-1768` Diagnostic protocol analysis
- `TX-1769` UDS protocol analysis
- `TX-1770` DoIP analysis
- `TX-1771` Keyless entry analysis
- `TX-1772` Immobilizer analysis
- `TX-1773` Telematics unit analysis
- `TX-1774` Infotainment analysis
- `TX-1775` V2X security analysis
- `TX-1776` Automotive supply chain assessment
- `TX-1777` Automotive red team engagement
- `TX-1778` Railway signaling analysis
- `TX-1779` Railway control system assessment
- `TX-1780` Aviation avionics analysis
- `TX-1781` Aviation ADS-B analysis
- `TX-1782` Aviation ACARS analysis
- `TX-1783` Aviation FMS analysis
- `TX-1784` Maritime AIS analysis
- `TX-1785` Maritime ECDIS analysis
- `TX-1786` Maritime VDR analysis

#### Medical & Life Sciences

- `TX-1787` Medical device security assessment
- `TX-1788` Implantable device analysis
- `TX-1789` Infusion pump analysis
- `TX-1790` MRI/CT scanner analysis
- `TX-1791` Pacemaker analysis
- `TX-1792` Insulin pump analysis
- `TX-1793` Medical imaging protocol analysis (DICOM)
- `TX-1794` HL7 protocol analysis
- `TX-1795` FHIR security assessment
- `TX-1796` Medical device firmware analysis
- `TX-1797` Medical device wireless analysis
- `TX-1798` Medical device cloud analysis
- `TX-1799` Medical device supply chain assessment
- `TX-1800` Medical device red team engagement

#### Nuclear / Power / Water / Telecom

- `TX-1801` Nuclear I&C system assessment
- `TX-1802` Nuclear safety system analysis
- `TX-1803` Power grid SCADA assessment
- `TX-1804` Substation automation assessment
- `TX-1805` Smart meter analysis
- `TX-1806` AMI infrastructure assessment
- `TX-1807` Synchrophasor analysis
- `TX-1808` Water treatment SCADA assessment
- `TX-1809` Water distribution control assessment
- `TX-1810` Oil & gas SCADA assessment
- `TX-1811` Pipeline control system assessment
- `TX-1812` Refinery DCS assessment
- `TX-1813` Telecom core network assessment
- `TX-1814` Telecom signaling analysis (SS7)
- `TX-1815` Telecom signaling analysis (Diameter)
- `TX-1816` Telecom signaling analysis (SIP)
- `TX-1817` Telecom RAN assessment
- `TX-1818` Telecom OSS/BSS assessment
- `TX-1819` Telecom lawful intercept assessment
- `TX-1820` Telecom emergency services assessment
- `TX-1821` Submarine cable infrastructure assessment
- `TX-1822` Internet exchange infrastructure assessment
- `TX-1823` DNS root infrastructure assessment
- `TX-1824` BGP infrastructure assessment
- `TX-1825` Certificate authority infrastructure assessment
- `TX-1826` NTP infrastructure assessment
- `TX-1827` RPKI infrastructure assessment

#### Financial & Payment Specialized

- `TX-1828` Payment card infrastructure assessment
- `TX-1829` HSM security assessment
- `TX-1830` Payment switch assessment
- `TX-1831` ATM network assessment
- `TX-1832` POS network assessment
- `TX-1833` SWIFT infrastructure assessment
- `TX-1834` Clearing house assessment
- `TX-1835` Settlement system assessment
- `TX-1836` Trading platform assessment
- `TX-1837` Market data infrastructure assessment
- `TX-1838` Crypto exchange infrastructure assessment
- `TX-1839` Blockchain node assessment
- `TX-1840` Smart contract audit
- `TX-1841` Cross-chain bridge assessment
- `TX-1842` Wallet infrastructure assessment
- `TX-1843` Custody infrastructure assessment

#### Advanced Tradecraft & Weaponized Access

- `TX-1844` Advanced implant development
- `TX-1845` Multi-stage loader development
- `TX-1846` Modular implant development
- `TX-1847` Rootkit development
- `TX-1848` Bootkit development
- `TX-1849` Hypervisor rootkit development
- `TX-1850` Kernel rootkit development
- `TX-1851` Firmware rootkit development
- `TX-1852` Hardware implant development
- `TX-1853` Supply chain implant development
- `TX-1854` Covert channel development
- `TX-1855` Steganographic channel development
- `TX-1856` Covert C2 development
- `TX-1857` Mesh C2 development
- `TX-1858` P2P C2 development
- `TX-1859` Domain fronting infrastructure
- `TX-1860` Fast flux infrastructure
- `TX-1861` DGA infrastructure
- `TX-1862` Bulletproof hosting infrastructure
- `TX-1863` Botnet infrastructure
- `TX-1864` Ransomware-as-a-service infrastructure
- `TX-1865` Initial access broker infrastructure
- `TX-1866` Credential marketplace infrastructure
- `TX-1867` Exploit marketplace infrastructure
- `TX-1868` Zero-day broker infrastructure
- `TX-1869` Advanced phishing infrastructure
- `TX-1870` Advanced credential harvesting infrastructure
- `TX-1871` Advanced MFA bypass infrastructure
- `TX-1872` Adversary infrastructure emulation

## C. Extended catalogue

### Reconnaissance & OSINT

#### Passive Recon

- `TX-1874` Passive subdomain enumeration
- `TX-1876` Web archive mining
- `TX-1877` Public code search dorking
- `TX-1879` Search engine dorking<br>Google removed the cache: operator in 2024; use a web archive for old copies. ([source](https://searchengineland.com/google-search-completely-kills-the-cache-feature-446904))
- `TX-1881` Internet-wide scan data querying
- `TX-1884` Favicon hash fingerprinting (MurmurHash3)
- `TX-1888` Reverse WHOIS lookup
- `TX-1889` Reverse IP lookup
- `TX-1890` Email address harvesting
- `TX-1894` Username enumeration across platforms
- `TX-1895` Face recognition OSINT
- `TX-1896` Image geolocation
- `TX-1897` EXIF metadata extraction
- `TX-1898` Document metadata mining
- `TX-1899` Job posting mining for tech stack and internal tool names **(U)**
- `TX-1902` Organizational chart reconstruction
- `TX-1904` Secret scanning in CI logs
- `TX-1906` Azure blob enumeration
- `TX-1908` Firebase database enumeration
- `TX-1909` Cloud storage misconfig discovery
- `TX-1911` Package registry reconnaissance
- `TX-1913` Domain similarity scoring
- `TX-1914` Homoglyph / IDN homograph detection
- `TX-1917` Telegram channel OSINT
- `TX-1918` Discord server OSINT
- `TX-1919` Mastodon / Fediverse OSINT
- `TX-1920` RSS / Atom feed mining
- `TX-1921` Sitemap.xml / robots.txt analysis
- `TX-1922` Security.txt / humans.txt analysis
- `TX-1923` Well-known URI enumeration (/.well-known/*)
- `TX-1927` JARM hash clustering to find shared infrastructure **(U)**
- `TX-1928` Certificate transparency + SAN extraction to find non-proxied subdomains **(U)**
- `TX-1929` Origin IP discovery through DNS history **(U)**
- `TX-1930` Web archive replay to find removed endpoints that still respond **(U)**
- `TX-1931` Commit history mining for reverted secrets **(U)**
- `TX-1932` Package registry typosquat monitoring **(U)**
- `TX-1933` Reverse image search **(U)**
- `TX-1935` Target page change monitoring through feeds **(U)**

#### Active Recon

- `TX-1936` Port scanning
- `TX-1937` Service version detection
- `TX-1938` OS fingerprinting
- `TX-1940` TCP SYN scan, ACK scan, FIN scan, NULL scan, XMAS scan
- `TX-1941` UDP scanning
- `TX-1942` Idle scan (zombie host) **(U)**
- `TX-1943` Decoy scan
- `TX-1944` Fragment scan
- `TX-1945` Firewall rule inference
- `TX-1946` Traceroute (TCP, UDP, ICMP, Paris)
- `TX-1947` Path latency and loss tracing
- `TX-1948` Path MTU discovery
- `TX-1949` ICMP type enumeration
- `TX-1955` NetBIOS enumeration
- `TX-1956` mDNS enumeration
- `TX-1957` SSDP enumeration
- `TX-1958` UPnP enumeration
- `TX-1959` WSD enumeration
- `TX-1960` SMB share enumeration
- `TX-1963` Telnet enumeration
- `TX-1965` IMAP/POP3 enumeration
- `TX-1967` DNS brute force
- `TX-1968` DNS permutation **(U)**
- `TX-1971` Recursive content discovery **(U)**
- `TX-1974` GraphQL introspection
- `TX-1976` WADL discovery
- `TX-1978` JavaScript file enumeration
- `TX-1979` Source map discovery (.map files) **(U)**
- `TX-1983` Parameter mining from JavaScript bundles **(U)**
- `TX-1986` HTTP/2 rapid reset fingerprinting **(U)**
- `TX-1987` TLS ALPN negotiation fingerprinting **(U)**
- `TX-1988` Favicon hash brute-forcing to find hidden admin panels **(U)**

### Network & Infrastructure

#### Network Attack Techniques

- `TX-2009` ARP spoofing
- `TX-2011` MAC flooding
- `TX-2012` VLAN hopping (double tagging, switch spoofing) **(U)**
- `TX-2013` STP manipulation
- `TX-2014` DHCP starvation
- `TX-2015` DHCP spoofing / rogue DHCP
- `TX-2016` DNS spoofing / cache poisoning
- `TX-2017` DNS rebinding
- `TX-2018` LLMNR poisoning
- `TX-2019` NBT-NS poisoning
- `TX-2020` mDNS poisoning
- `TX-2021` WPAD hijacking **(U)**
- `TX-2022` SMB relay
- `TX-2023` NTLM relay
- `TX-2024` Kerberos relay
- `TX-2025` LDAP relay
- `TX-2026` IPv6 router advertisement spoofing **(U)**
- `TX-2027` IPv6 neighbor discovery spoofing
- `TX-2028` SLAAC attack
- `TX-2029` ICMP redirect
- `TX-2030` TCP hijacking
- `TX-2031` MITM via ARP
- `TX-2032` MITM via rogue AP
- `TX-2033` MITM via proxy
- `TX-2034` SSL stripping
- `TX-2035` HSTS bypass
- `TX-2036` Downgrade attack
- `TX-2038` Route injection
- `TX-2039` DHCPv6 spoofing with NTLM relay against Active Directory **(U)**
- `TX-2040` LLMNR poisoning with SMB-to-LDAP relay **(U)**
- `TX-2045` STP root bridge takeover **(U)**
- `TX-2046` DHCP option 121 injection (classless static route) **(U)**
- `TX-2048` NTLM relay to LDAP to create a machine account **(U)**

#### Network Defense

- `TX-2067` Network segmentation
- `TX-2072` BPDU guard
- `TX-2073` Root guard
- `TX-2074` Private VLAN
- `TX-2075` VPN protocol design (IPsec, WireGuard)
- `TX-2076` Inline traffic inspection design (firewall, WAF, IDS/IPS)
- `TX-2081` Network IDS rule tuning for false positive reduction **(U)**
- `TX-2084` Encrypted Client Hello (ECH) visibility impact **(U)**
- `TX-2085` BGP FlowSpec for DDoS mitigation **(U)**

### Web Application

#### Injection

- `TX-2086` SQL injection (union, blind boolean, blind time, error-based, stacked, out-of-band)
- `TX-2087` NoSQL injection (MongoDB, CouchDB, Redis)
- `TX-2090` Command injection (OS command)
- `TX-2091` Argument injection
- `TX-2092` Code injection
- `TX-2093` Expression language injection (SpEL, OGNL, MVEL, JEXL)
- `TX-2094` SSTI (Jinja2, Twig, Freemarker, Velocity, Smarty, Pebble, Thymeleaf, ERB, Handlebars, Mustache, Pug)
- `TX-2095` Template injection in email
- `TX-2096` Log injection
- `TX-2097` CRLF injection
- `TX-2098` Header injection
- `TX-2099` Email header injection
- `TX-2100` SMTP injection
- `TX-2101` IMAP injection
- `TX-2102` XQuery injection
- `TX-2103` ORM injection
- `TX-2104` HQL injection
- `TX-2105` JPQL injection
- `TX-2106` GraphQL injection
- `TX-2107` Second-order SQLi (payload stored, triggered elsewhere) **(U)**
- `TX-2108` SQLi via ORDER BY column name **(U)**
- `TX-2109` SQLi via LIMIT/OFFSET **(U)**
- `TX-2110` SQLi via JSON path **(U)**
- `TX-2111` SQLi via XML **(U)**
- `TX-2112` SQLi via HTTP header (User-Agent, Referer, X-Forwarded-For) **(U)**
- `TX-2113` SQLi via cookie **(U)**
- `TX-2114` SQLi via filename (upload) **(U)**
- `TX-2115` NoSQL injection via $where, $regex, $ne **(U)**
- `TX-2116` NoSQL injection via JSON body **(U)**
- `TX-2117` LDAP injection via wildcard **(U)**
- `TX-2118` XPath injection via boolean **(U)**
- `TX-2119` SSTI via sandbox escape (Jinja2 __class__.__mro__) **(U)**
- `TX-2120` SSTI via filter bypass **(U)**
- `TX-2121` Expression language injection via Spring **(U)**
- `TX-2122` OGNL injection via Struts2 **(U)**
- `TX-2123` Log injection for XSS via a log viewer **(U)**
- `TX-2124` CRLF injection for response splitting **(U)**
- `TX-2125` CRLF injection for cache poisoning **(U)**

#### XSS

- `TX-2126` Reflected XSS
- `TX-2127` Stored XSS
- `TX-2128` DOM-based XSS
- `TX-2129` Blind XSS
- `TX-2130` Mutation XSS (mXSS)
- `TX-2131` Self-XSS
- `TX-2132` Universal XSS (UXSS)
- `TX-2133` Stored XSS via SVG
- `TX-2134` Stored XSS via Markdown
- `TX-2135` Stored XSS via PDF
- `TX-2136` Stored XSS via filename
- `TX-2137` XSS via JSONP
- `TX-2138` XSS via CORS misconfig
- `TX-2139` XSS via postMessage
- `TX-2140` XSS via WebSocket **(U)**
- `TX-2141` XSS via Flash<br>*Legacy.* Flash reached end of life on 2020-12-31; only relevant to archived content.
- `TX-2142` XSS via CSS injection
- `TX-2143` XSS via iframe srcdoc
- `TX-2144` XSS via data URI
- `TX-2145` XSS via javascript URI
- `TX-2146` XSS via base tag injection **(U)**
- `TX-2147` XSS via meta refresh **(U)**
- `TX-2148` XSS via form action hijack
- `TX-2150` XSS via prototype pollution **(U)**
- `TX-2151` XSS via AngularJS sandbox escape
- `TX-2152` XSS via React dangerouslySetInnerHTML
- `TX-2153` XSS via Vue v-html
- `TX-2154` XSS filter bypass (encoding, case, tag variation, event handler)
- `TX-2155` CSP bypass (JSONP, Angular, base-uri, unsafe-eval)
- `TX-2156` DOM clobbering **(U)**
- `TX-2158` Mutation XSS via HTML sanitizer bypass **(U)**
- `TX-2159` XSS via postMessage origin check bypass **(U)**
- `TX-2161` XSS via CSS exfiltration (keylogger via CSS) **(U)**
- `TX-2162` XSS via SVG use element **(U)**
- `TX-2163` XSS via MathML **(U)**
- `TX-2164` XSS via XML namespace confusion **(U)**
- `TX-2165` XSS via iframe srcdoc + sandbox escape **(U)**
- `TX-2166` XSS via formaction attribute **(U)**
- `TX-2167` XSS via details/summary ontoggle **(U)**
- `TX-2168` XSS via marquee onstart **(U)**
- `TX-2169` XSS via video/audio onerror **(U)**
- `TX-2170` XSS via object data **(U)**
- `TX-2171` XSS via embed src **(U)**
- `TX-2172` XSS via link rel=stylesheet **(U)**
- `TX-2175` XSS via script src with data URI **(U)**
- `TX-2176` XSS via import() in module **(U)**
- `TX-2177` XSS via WebAssembly **(U)**
- `TX-2178` XSS via Trusted Types bypass **(U)**

#### CSRF

- `TX-2179` Classic CSRF
- `TX-2180` CSRF via GET
- `TX-2181` CSRF via POST
- `TX-2182` CSRF token bypass (missing, predictable, weak)
- `TX-2183` CSRF token fixation
- `TX-2184` CSRF via JSON (content-type confusion)
- `TX-2185` CSRF via form enctype
- `TX-2186` CSRF via multipart
- `TX-2187` CSRF via CORS misconfig
- `TX-2188` CSRF via SameSite bypass
- `TX-2189` CSRF via subdomain
- `TX-2190` CSRF via cookie tossing
- `TX-2191` Login CSRF
- `TX-2192` Logout CSRF
- `TX-2193` SameSite=None + no Secure **(U)**
- `TX-2194` SameSite=Lax bypass via top-level GET **(U)**
- `TX-2195` Cookie tossing via subdomain **(U)**
- `TX-2196` CSRF via JSONP endpoint **(U)**
- `TX-2197` CSRF via Flash **(U)**<br>*Legacy.* Flash reached end of life on 2020-12-31; only relevant to archived content.
- `TX-2198` CSRF via 307 redirect preserving POST **(U)**
- `TX-2199` CSRF via form action override **(U)**
- `TX-2200` CSRF via method override (_method=POST) **(U)**

#### SSRF

- `TX-2201` Basic SSRF
- `TX-2202` Blind SSRF (out-of-band)
- `TX-2203` SSRF via URL parser confusion
- `TX-2204` SSRF via DNS rebinding **(U)**
- `TX-2205` SSRF via redirect
- `TX-2206` SSRF via gopher
- `TX-2207` SSRF via dict
- `TX-2208` SSRF via file **(U)**
- `TX-2209` SSRF via ftp
- `TX-2210` SSRF via LDAP
- `TX-2211` SSRF via SMTP
- `TX-2212` SSRF to cloud metadata (169.254.169.254, metadata.google.internal)
- `TX-2213` SSRF to internal services
- `TX-2214` SSRF to Redis
- `TX-2215` SSRF to Memcached
- `TX-2216` SSRF to Elasticsearch
- `TX-2217` SSRF to Docker API
- `TX-2218` SSRF to Kubernetes API
- `TX-2219` SSRF to AWS ECS metadata
- `TX-2220` SSRF to Azure IMDS
- `TX-2221` SSRF to GCP metadata
- `TX-2222` SSRF to Alibaba metadata
- `TX-2223` SSRF to DigitalOcean metadata
- `TX-2224` SSRF via IPv6 (::1, ::ffff:127.0.0.1)
- `TX-2225` SSRF via decimal IP (2130706433) **(U)**
- `TX-2226` SSRF via octal IP (0177.0.0.1) **(U)**
- `TX-2227` SSRF via hex IP (0x7f.0.0.1) **(U)**
- `TX-2228` SSRF via IPv4-mapped IPv6
- `TX-2229` SSRF via wildcard DNS names that resolve to loopback **(U)**
- `TX-2230` SSRF via @ in URL
- `TX-2231` SSRF via fragment
- `TX-2232` SSRF via semicolon
- `TX-2233` SSRF via backslash
- `TX-2234` SSRF via URL encoding
- `TX-2235` SSRF via double encoding
- `TX-2236` SSRF via unicode
- `TX-2237` SSRF via CRLF in URL
- `TX-2238` SSRF via host header
- `TX-2239` SSRF via X-Forwarded-Host
- `TX-2240` SSRF via Referer
- `TX-2241` SSRF via webhook
- `TX-2242` SSRF via PDF generator
- `TX-2243` SSRF via image fetcher
- `TX-2244` SSRF via XML parser
- `TX-2245` SSRF via SVG
- `TX-2247` SSRF via gopher + Redis → RCE **(U)**
- `TX-2248` SSRF via gopher + FastCGI → RCE **(U)**
- `TX-2249` SSRF via dict + Memcached **(U)**
- `TX-2251` SSRF via redirect chain to bypass an allowlist **(U)**
- `TX-2252` SSRF via IPv6 zone ID **(U)**
- `TX-2253` SSRF via 0.0.0.0 **(U)**
- `TX-2254` SSRF via [::] **(U)**
- `TX-2255` SSRF via shortened loopback address (127.1, 127.0.1) **(U)**

#### File Upload

- `TX-2263` Unrestricted file upload
- `TX-2264` Extension bypass (.php, .phtml, .php3, .php4, .php5, .php7, .phar, .pht, .phps)
- `TX-2265` Double extension (.jpg.php, .php.jpg)
- `TX-2266` Null byte injection (.php%00.jpg) **(U)**
- `TX-2267` Content-type bypass
- `TX-2268` Magic bytes bypass (GIF89a, JPEG header)
- `TX-2269` Polyglot file (image + PHP) **(U)**
- `TX-2270` .htaccess upload **(U)**
- `TX-2271` .user.ini upload **(U)**
- `TX-2272` web.config upload
- `TX-2273` Filename injection
- `TX-2274` Path traversal via filename
- `TX-2275` Race condition upload **(U)**
- `TX-2276` Zip slip via upload **(U)**
- `TX-2277` SVG upload → XSS **(U)**
- `TX-2278` PDF upload → XSS **(U)**
- `TX-2280` Exif injection
- `TX-2282` Polyglot GIF+JS **(U)**
- `TX-2290` ImageTragick (CVE-2016-3714) **(U)**
- `TX-2291` Ghostscript RCE via upload **(U)**

#### File Inclusion

- `TX-2292` LFI
- `TX-2293` RFI
- `TX-2294` LFI via path traversal
- `TX-2295` LFI via PHP wrappers (php://filter, php://input, data://, expect://) **(U)**
- `TX-2296` LFI via /proc/self/environ **(U)**
- `TX-2297` LFI via /proc/self/fd **(U)**
- `TX-2298` LFI via log poisoning
- `TX-2299` LFI via session file **(U)**
- `TX-2300` LFI via SSH auth log **(U)**
- `TX-2301` LFI via Apache access log **(U)**
- `TX-2302` LFI via mail log **(U)**
- `TX-2303` LFI via FTP log
- `TX-2304` LFI via /etc/passwd
- `TX-2305` LFI via /etc/shadow (needs root)
- `TX-2306` LFI via /proc/self/cmdline
- `TX-2307` LFI via /proc/self/maps
- `TX-2308` LFI via /proc/self/cwd
- `TX-2310` LFI via upload + include
- `TX-2311` LFI via phpinfo **(U)**
- `TX-2312` LFI via pearcmd **(U)**
- `TX-2313` LFI via /proc/sys/kernel/core_pattern **(U)**
- `TX-2316` LFI via /var/log/nginx/access.log
- `TX-2318` LFI via /var/log/mysql/error.log
- `TX-2319` LFI via Windows event log
- `TX-2320` LFI to RCE via php://filter conversion chain **(U)**
- `TX-2322` LFI via php://filter + dechunk
- `TX-2335` LFI via zip:// wrapper **(U)**
- `TX-2336` LFI via phar:// wrapper **(U)**

#### Authentication & Session

- `TX-2339` Session prediction **(U)**
- `TX-2340` Session cookie tampering
- `TX-2341` JWT attacks (alg none, weak secret, key confusion, kid injection, jku, jwk, x5u, x5c)
- `TX-2342` JWT replay
- `TX-2343` JWT confusion (RS256 → HS256) **(U)**
- `TX-2344` OAuth misconfig (redirect_uri, state, scope, PKCE)
- `TX-2345` OAuth token leakage
- `TX-2346` OAuth implicit flow issues<br>*Legacy.* RFC 9700 (January 2025) advises clients against the implicit grant; authorization code with PKCE replaces it. ([source](https://www.rfc-editor.org/rfc/rfc9700.html))
- `TX-2348` SAML signature bypass
- `TX-2349` SAML replay
- `TX-2350` SAML XML signature wrapping **(U)**
- `TX-2351` SAML comment injection **(U)**
- `TX-2352` SAML XXE **(U)**
- `TX-2353` SAML relay
- `TX-2354` SAML to XSS
- `TX-2355` SSO bypass
- `TX-2357` MFA fatigue
- `TX-2359` MFA rate limit bypass
- `TX-2360` Password reset poisoning (Host header) **(U)**
- `TX-2361` Password reset token prediction
- `TX-2362` Password reset token leakage (Referer) **(U)**
- `TX-2363` Password reset race condition **(U)**
- `TX-2364` Remember-me token forgery
- `TX-2366` Cookie jar overflow **(U)**
- `TX-2367` Cookie parsing quirks
- `TX-2368` JWT kid injection (path traversal, SQLi) **(U)**
- `TX-2369` JWT jku injection **(U)**
- `TX-2370` JWT jwk injection **(U)**
- `TX-2371` JWT x5u injection **(U)**
- `TX-2373` JWT secret brute force **(U)**
- `TX-2375` OAuth redirect_uri bypass via open redirect **(U)**
- `TX-2376` OAuth state parameter bypass **(U)**
- `TX-2377` OAuth PKCE downgrade **(U)**
- `TX-2378` OAuth token leakage via Referer **(U)**
- `TX-2384` MFA bypass via response manipulation **(U)**
- `TX-2385` MFA bypass via race condition **(U)**
- `TX-2386` MFA bypass via backup code brute **(U)**
- `TX-5587` SAML parser differential **(U)**

#### Access Control

- `TX-2387` IDOR (Insecure Direct Object Reference)
- `TX-2391` Privilege escalation (horizontal, vertical)
- `TX-2392` Forced browsing
- `TX-2394` IDOR via UUID
- `TX-2395` IDOR via sequential ID
- `TX-2396` IDOR via hash
- `TX-2397` IDOR via filename
- `TX-2398` IDOR via email
- `TX-2399` IDOR via username
- `TX-2400` IDOR via phone number
- `TX-2401` IDOR via token
- `TX-2402` IDOR via UUID v1 (timestamp-based) **(U)**
- `TX-2403` IDOR via base64-encoded ID **(U)**
- `TX-2404` IDOR via hash length extension **(U)**
- `TX-2405` IDOR via GraphQL node ID **(U)**
- `TX-2406` IDOR via nested resource **(U)**
- `TX-2407` IDOR via HTTP method override **(U)**
- `TX-2408` IDOR via JSON patch **(U)**
- `TX-2409` IDOR via bulk endpoint **(U)**
- `TX-2410` IDOR via export endpoint **(U)**
- `TX-2411` IDOR via PDF generation endpoint **(U)**
- `TX-2412` IDOR via email template **(U)**
- `TX-2413` IDOR via webhook **(U)**
- `TX-2414` Mass assignment via JSON **(U)**
- `TX-2415` Mass assignment via XML **(U)**
- `TX-2416` Mass assignment via form **(U)**
- `TX-2417` Mass assignment via GraphQL **(U)**
- `TX-2418` Mass assignment via YAML **(U)**
- `TX-2419` Mass assignment via prototype pollution **(U)**

#### Business Logic

- `TX-2420` Race condition (TOCTOU)
- `TX-2421` Race condition via parallel requests
- `TX-2422` Race condition via HTTP/2 single-packet attack **(U)**
- `TX-2423` Race condition via last-byte sync **(U)**
- `TX-2424` Race condition via connection warming **(U)**
- `TX-2425` Payment logic bypass
- `TX-2426` Price manipulation
- `TX-2427` Quantity manipulation
- `TX-2428` Currency manipulation
- `TX-2429` Coupon abuse
- `TX-2430` Referral abuse
- `TX-2431` Discount stacking
- `TX-2432` Cart manipulation
- `TX-2433` Order manipulation
- `TX-2434` Refund abuse
- `TX-2435` Chargeback abuse
- `TX-2436` Subscription abuse
- `TX-2437` Trial abuse
- `TX-2438` Feature flag bypass
- `TX-2439` Rate limit bypass (IP rotation, X-Forwarded-For, header injection)
- `TX-2440` Rate limit bypass via case sensitivity **(U)**
- `TX-2441` Rate limit bypass via path normalization
- `TX-2442` Rate limit bypass via parameter pollution **(U)**
- `TX-2443` Rate limit bypass via method override
- `TX-2444` Rate limit bypass via HTTP/2 **(U)**
- `TX-2445` Rate limit bypass via IPv6 rotation **(U)**
- `TX-2449` Race condition via HTTP/3 **(U)**
- `TX-2450` Race condition via WebSocket **(U)**
- `TX-2451` Rate limit bypass via X-Forwarded-For spoofing **(U)**
- `TX-2452` Rate limit bypass via X-Real-IP **(U)**
- `TX-2453` Rate limit bypass via X-Originating-IP **(U)**
- `TX-2454` Rate limit bypass via X-Remote-IP **(U)**
- `TX-2455` Rate limit bypass via X-Client-IP **(U)**
- `TX-2456` Rate limit bypass via X-Host **(U)**
- `TX-2457` Rate limit bypass via X-Forwarded-Host **(U)**
- `TX-2459` Rate limit bypass via trailing slash **(U)**
- `TX-2460` Rate limit bypass via URL encoding **(U)**
- `TX-2461` Rate limit bypass via double encoding **(U)**
- `TX-2462` Rate limit bypass via unicode normalization **(U)**
- `TX-2464` Rate limit bypass via proxy rotation **(U)**

#### Deserialization

- `TX-2465` Java deserialization gadget chains
- `TX-2466` PHP deserialization gadget chains
- `TX-2467` Python pickle deserialization **(U)**
- `TX-2468` Python yaml deserialization **(U)**
- `TX-2469` Ruby Marshal deserialization **(U)**
- `TX-2470` .NET deserialization
- `TX-2471` Node.js deserialization **(U)**
- `TX-2472` JSON deserialization
- `TX-2473` XML deserialization
- `TX-2474` Hessian deserialization
- `TX-2475` Kryo deserialization
- `TX-2476` AMF deserialization
- `TX-2477` Java deserialization via JRMP **(U)**
- `TX-2478` Java deserialization via RMI **(U)**
- `TX-2479` Java deserialization via JNDI **(U)**
- `TX-2482` Java deserialization via JNDI + LDAP **(U)**
- `TX-2483` Java deserialization via JNDI + RMI **(U)**
- `TX-2484` Java deserialization via JNDI + CORBA **(U)**
- `TX-2485` Java deserialization via JNDI + DNS **(U)**
- `TX-2486` Java deserialization via JNDI + IIOP **(U)**
- `TX-2487` Java deserialization via JNDI + LDAPS **(U)**
- `TX-2490` PHP deserialization via phar **(U)**
- `TX-2491` PHP deserialization via session **(U)**
- `TX-2492` PHP deserialization via cookie **(U)**
- `TX-2493` PHP deserialization via __wakeup **(U)**
- `TX-2494` PHP deserialization via __destruct **(U)**
- `TX-2495` PHP deserialization via __toString **(U)**
- `TX-2499` Ruby YAML.load **(U)**
- `TX-2500` .NET BinaryFormatter **(U)**<br>*Legacy.* Removed from the runtime in .NET 9, where it always throws; .NET Framework still includes it. ([source](https://learn.microsoft.com/en-us/dotnet/standard/serialization/binaryformatter-migration-guide/))
- `TX-2501` .NET LosFormatter **(U)**
- `TX-2502` .NET ObjectStateFormatter **(U)**
- `TX-2503` .NET NetDataContractSerializer **(U)**
- `TX-2504` .NET SoapFormatter **(U)**
- `TX-5581` React Server Components deserialization (CVE-2025-55182)

#### HTTP Request Smuggling

- `TX-2508` CL.TE
- `TX-2509` TE.CL
- `TX-2510` TE.TE
- `TX-2511` CL.CL
- `TX-2512` H2.CL **(U)**
- `TX-2513` H2.TE **(U)**
- `TX-2516` HTTP/2 downgrade smuggling **(U)**
- `TX-2517` Request smuggling via chunked encoding
- `TX-2518` Request smuggling via content-length
- `TX-2519` Request smuggling via transfer-encoding
- `TX-2520` Request smuggling via obfuscation
- `TX-2521` Request smuggling via whitespace
- `TX-2522` Request smuggling via header injection
- `TX-2523` Request smuggling via CRLF **(U)**
- `TX-2524` Client-side desync (CSD) **(U)**
- `TX-2525` Pause-based desync **(U)**
- `TX-2526` HTTP/2 header injection **(U)**
- `TX-2527` HTTP/2 pseudo-header smuggling **(U)**
- `TX-2528` Request smuggling via chunk extension **(U)**
- `TX-2529` Request smuggling via trailer **(U)**
- `TX-2530` Request smuggling via obs-fold **(U)**
- `TX-2532` Request smuggling via space before colon **(U)**
- `TX-2533` Request smuggling via tab before colon **(U)**
- `TX-2534` Request smuggling via double colon **(U)**
- `TX-2535` Request smuggling via unicode **(U)**
- `TX-2536` Request smuggling via null byte **(U)**
- `TX-5577` 0.CL desync **(U)**
- `TX-5578` CL.0 desync **(U)**
- `TX-5579` TE.0 desync **(U)**
- `TX-5580` Expect header desync **(U)**

#### Cache Poisoning

- `TX-2538` Web cache poisoning
- `TX-2539` Web cache deception
- `TX-2540` Cache key confusion
- `TX-2541` Cache key injection
- `TX-2542` Cache poisoning via unkeyed header **(U)**
- `TX-2543` Cache poisoning via unkeyed query **(U)**
- `TX-2544` Cache poisoning via unkeyed cookie **(U)**
- `TX-2545` Cache poisoning via unkeyed method **(U)**
- `TX-2546` Cache poisoning via unkeyed body **(U)**
- `TX-2547` Cache poisoning via host header
- `TX-2548` Cache poisoning via X-Forwarded-Host **(U)**
- `TX-2549` Cache poisoning via X-Forwarded-Scheme **(U)**
- `TX-2550` Cache poisoning via X-Original-URL **(U)**
- `TX-2551` Cache poisoning via X-Rewrite-URL **(U)**
- `TX-2552` Cache poisoning via X-Forwarded-For **(U)**
- `TX-2553` Cache poisoning via Referer
- `TX-2554` Cache poisoning via User-Agent
- `TX-2555` Cache poisoning via Accept-Encoding
- `TX-2556` Cache poisoning via Accept-Language
- `TX-2558` Cache poisoning via fat GET **(U)**
- `TX-2559` Cache poisoning via parameter cloaking **(U)**
- `TX-2560` Cache poisoning via HTTP/2
- `TX-2561` Cache poisoning via CDN-specific headers **(U)**
- `TX-2565` Cache poisoning via reverse-proxy cache quirks
- `TX-2569` Web cache deception via path confusion **(U)**
- `TX-2570` Web cache deception via extension **(U)**
- `TX-2571` Web cache deception via delimiter **(U)**
- `TX-2577` Web cache deception via semicolon **(U)**
- `TX-2578` Web cache deception via dot **(U)**
- `TX-2579` Web cache deception via slash **(U)**
- `TX-2580` Web cache deception via backslash **(U)**
- `TX-2581` Web cache deception via encoded slash **(U)**
- `TX-2582` Web cache deception via encoded dot **(U)**

#### CORS

- `TX-2583` CORS misconfig (wildcard)
- `TX-2584` CORS misconfig (origin reflection) **(U)**
- `TX-2585` CORS misconfig (null origin) **(U)**
- `TX-2586` CORS misconfig (subdomain trust) **(U)**
- `TX-2587` CORS misconfig (regex bypass) **(U)**
- `TX-2588` CORS misconfig (prefix/suffix match) **(U)**
- `TX-2589` CORS misconfig (protocol downgrade) **(U)**
- `TX-2590` CORS misconfig (port bypass) **(U)**
- `TX-2591` CORS misconfig (unicode bypass) **(U)**
- `TX-2592` CORS misconfig (backslash bypass) **(U)**
- `TX-2593` CORS misconfig (trailing dot) **(U)**
- `TX-2594` CORS misconfig (trailing slash) **(U)**
- `TX-2595` CORS misconfig (case sensitivity) **(U)**
- `TX-2596` CORS misconfig (null byte) **(U)**

#### WebSocket

- `TX-2613` WebSocket injection **(U)**
- `TX-2614` WebSocket authentication bypass
- `TX-2615` WebSocket origin check bypass **(U)**
- `TX-2617` WebSocket DoS
- `TX-2618` WebSocket CSRF (cross-site WebSocket hijacking) **(U)**
- `TX-2619` WebSocket authentication bypass via subprotocol **(U)**
- `TX-2620` WebSocket authentication bypass via cookie **(U)**
- `TX-2621` WebSocket authentication bypass via token **(U)**

#### GraphQL

- `TX-2622` GraphQL batching
- `TX-2623` GraphQL aliasing
- `TX-2624` GraphQL depth limit bypass **(U)**
- `TX-2625` GraphQL rate limit bypass
- `TX-2626` GraphQL field suggestion **(U)**
- `TX-2627` GraphQL IDOR
- `TX-2629` GraphQL DoS (deep query, alias bomb, circular query) **(U)**
- `TX-2630` GraphQL CSRF
- `TX-2631` GraphQL XSS
- `TX-2632` GraphQL introspection via GET **(U)**
- `TX-2633` GraphQL introspection via POST **(U)**
- `TX-2634` GraphQL introspection via WebSocket **(U)**
- `TX-2638` GraphQL rate limit bypass via batching **(U)**
- `TX-2639` GraphQL rate limit bypass via aliasing **(U)**
- `TX-2640` GraphQL rate limit bypass via fragment **(U)**
- `TX-2641` GraphQL rate limit bypass via directive **(U)**

#### Client-Side & Prototype Attacks

- `TX-5582` Client-side path traversal **(U)**
- `TX-5583` Server-side prototype pollution
- `TX-5584` Cross-site leaks (XS-Leaks) **(U)**
- `TX-5585` Cookie sandwich attack **(U)**
- `TX-5586` DoubleClickjacking **(U)**

### API Security

#### API Techniques

- `TX-2746` REST API enumeration
- `TX-2747` GraphQL enumeration
- `TX-2748` gRPC enumeration
- `TX-2749` SOAP enumeration
- `TX-2750` WSDL enumeration
- `TX-2751` Swagger/OpenAPI enumeration
- `TX-2752` Public API collection discovery
- `TX-2753` API versioning bypass
- `TX-2754` API version downgrade
- `TX-2755` API key leakage
- `TX-2756` API key brute
- `TX-2757` API key in URL
- `TX-2758` API key in header
- `TX-2759` API key in cookie
- `TX-2760` API key in body
- `TX-2762` API key in path
- `TX-2763` API key in Referer
- `TX-2764` API key in User-Agent
- `TX-2765` API key in error message
- `TX-2766` API key in JavaScript
- `TX-2767` API key in mobile app
- `TX-2768` API key in public repository
- `TX-2769` API key in shared API collection
- `TX-2770` API key in API specification
- `TX-2771` API key in documentation
- `TX-2772` API key in log
- `TX-2773` API key in cache
- `TX-2774` API key in CDN
- `TX-2775` API key in analytics
- `TX-2776` API key in third-party
- `TX-2777` API key in webhook

### Mobile

#### Android

- `TX-2807` APK decompilation
- `TX-2808` APK repackaging
- `TX-2809` APK signing
- `TX-2810` APK signature bypass
- `TX-2811` APK tampering
- `TX-2812` Dynamic instrumentation of mobile apps
- `TX-2813` Runtime method hooking
- `TX-2814` Instrumentation script injection
- `TX-2815` Instrumentation library injection for apps on non-rooted devices **(U)**
- `TX-2816` ART method hooking framework
- `TX-2818` Systemless root management
- `TX-2819` Systemless root modules
- `TX-2820` Root detection bypass
- `TX-2821` SSL/TLS certificate pinning bypass
- `TX-2822` Pinning bypass via runtime hooking
- `TX-2823` Pinning bypass via ART method hooking
- `TX-2824` Pinning bypass via systemless module
- `TX-2826` Pinning bypass via APK repackaging
- `TX-2827` Pinning bypass via smali patch
- `TX-2835` Root detection bypass via runtime hooking
- `TX-2836` Root detection bypass via ART method hooking
- `TX-2837` Root detection bypass via systemless module
- `TX-2839` Root detection bypass via APK repackaging
- `TX-2840` Root detection bypass via smali patch
- `TX-2841` Emulator detection bypass
- `TX-2842` Emulator detection bypass via runtime hooking
- `TX-2843` Emulator detection bypass via ART method hooking
- `TX-2844` Emulator detection bypass via systemless module
- `TX-2846` Emulator detection bypass via APK repackaging
- `TX-2847` Emulator detection bypass via smali patch
- `TX-2848` Debug detection bypass
- `TX-2849` Debug detection bypass via runtime hooking
- `TX-2850` Debug detection bypass via ART method hooking
- `TX-2851` Debug detection bypass via systemless module
- `TX-2853` Debug detection bypass via APK repackaging
- `TX-2854` Debug detection bypass via smali patch
- `TX-5594` Kernel-based Android root detection
- `TX-5596` NFC relay malware analysis **(U)**

#### iOS

- `TX-2878` IPA decryption
- `TX-2879` IPA repackaging
- `TX-2880` IPA signing
- `TX-2881` IPA signature bypass
- `TX-2882` iOS method swizzling and hooking framework
- `TX-2885` Jailbreak detection bypass
- `TX-2886` iOS certificate pinning bypass via runtime hooking
- `TX-2891` Jailbreak detection bypass via runtime hooking
- `TX-2931` Checkm8 bootrom vulnerability **(U)**

#### Cross-Platform Mobile

- `TX-5592` Flutter app reverse engineering
- `TX-5593` React Native Hermes bytecode analysis
- `TX-5595` App and device attestation verification

### Cloud

#### AWS

- `TX-3017` AWS credential discovery
- `TX-3018` AWS credential exfiltration
- `TX-3019` AWS IAM enumeration
- `TX-3020` AWS IAM privilege escalation
- `TX-3021` AWS IAM role chaining
- `TX-3022` AWS IAM role assumption
- `TX-3023` AWS IAM trust policy abuse
- `TX-3024` AWS IAM user enumeration
- `TX-3025` AWS IAM group enumeration
- `TX-3026` AWS IAM policy enumeration
- `TX-3027` AWS IAM permission boundary bypass
- `TX-3028` AWS IAM SCP bypass
- `TX-3029` AWS STS token abuse
- `TX-3030` AWS STS AssumeRole abuse
- `TX-3031` AWS STS GetSessionToken abuse
- `TX-3032` AWS STS GetFederationToken abuse
- `TX-3033` AWS STS AssumeRoleWithWebIdentity abuse
- `TX-3034` AWS STS AssumeRoleWithSAML abuse
- `TX-3035` AWS S3 bucket enumeration
- `TX-3036` AWS S3 bucket misconfig
- `TX-3037` AWS S3 bucket ACL abuse
- `TX-3038` AWS S3 bucket policy abuse
- `TX-3039` AWS S3 bucket takeover
- `TX-3040` AWS S3 bucket hijacking
- `TX-3041` AWS S3 bucket squatting
- `TX-3042` AWS S3 bucket phishing
- `TX-3043` AWS S3 bucket data exfiltration
- `TX-3044` AWS S3 bucket data destruction
- `TX-3045` AWS S3 bucket ransomware
- `TX-3046` AWS S3 bucket versioning bypass
- `TX-3047` AWS S3 bucket MFA delete bypass
- `TX-3048` AWS S3 bucket object lock bypass
- `TX-3049` AWS S3 bucket replication abuse
- `TX-3050` AWS S3 bucket notification abuse
- `TX-3051` AWS S3 bucket lambda abuse
- `TX-3052` AWS S3 bucket event abuse
- `TX-3053` AWS S3 bucket access point abuse
- `TX-3054` AWS S3 bucket multi-region access point abuse
- `TX-3055` AWS S3 bucket object lambda abuse<br>*Legacy.* S3 Object Lambda has been closed to new customers since 2025-11-07; existing customers keep it. ([source](https://aws.amazon.com/about-aws/whats-new/2025/10/aws-service-availability))

#### Azure

- `TX-3091` Entra ID enumeration
- `TX-3092` Entra ID privilege escalation
- `TX-3093` Entra ID role abuse
- `TX-3094` Entra ID application abuse
- `TX-3095` Entra ID service principal abuse
- `TX-3096` Entra ID managed identity abuse
- `TX-3097` Entra ID consent grant abuse
- `TX-3098` Entra ID device join abuse
- `TX-3099` Entra ID hybrid identity abuse
- `TX-3100` Entra ID password spray
- `TX-3101` Entra ID token theft
- `TX-3102` Entra ID token abuse
- `TX-3103` Entra ID PRT abuse
- `TX-3104` Entra ID device code phishing
- `TX-3105` Entra ID OAuth abuse
- `TX-3106` Entra ID SAML abuse
- `TX-3107` Azure AD B2C abuse<br>*Legacy.* No longer sold to new customers since 2025-05-01; Microsoft Entra External ID replaces it. Existing tenants keep running. ([source](https://learn.microsoft.com/en-us/entra/fundamentals/whats-new-archive))
- `TX-3108` Entra ID B2B collaboration abuse
- `TX-3109` Entra Connect abuse
- `TX-3110` Entra Connect MSOL account abuse
- `TX-3111` Entra Connect ADSync account abuse
- `TX-3112` Entra Connect SQL account abuse
- `TX-3113` Entra Connect DCSync abuse
- `TX-3114` Entra Connect password hash extraction
- `TX-3115` Entra Connect credential extraction
- `TX-3116` Entra Connect misconfiguration
- `TX-3117` Entra Connect sync rule abuse
- `TX-3118` Entra Connect staging mode abuse
- `TX-3119` Entra Connect hybrid writeback abuse
- `TX-3120` Entra Connect password writeback abuse
- `TX-3121` Entra Connect group writeback abuse
- `TX-3122` Entra Connect device writeback abuse
- `TX-3123` Entra Connect directory extension abuse
- `TX-3126` Entra Connect provisioning abuse
- `TX-5557` nOAuth mutable claim account takeover **(U)**
- `TX-5558` Family of client IDs refresh token abuse **(U)**
- `TX-5559` Cross-tenant synchronization abuse **(U)**
- `TX-5560` Entra External ID abuse

#### GCP

- `TX-3159` GCP IAM enumeration
- `TX-3160` GCP IAM privilege escalation
- `TX-3161` GCP service account abuse
- `TX-3162` GCP service account key abuse
- `TX-3163` GCP service account impersonation
- `TX-3164` GCP metadata abuse
- `TX-3166` GCP bucket enumeration
- `TX-3167` GCP bucket misconfig
- `TX-3168` GCP bucket takeover
- `TX-3169` GCP bucket data exfiltration
- `TX-3170` GCP compute abuse
- `TX-3171` GCP Cloud Run functions abuse<br>Cloud Functions was renamed Cloud Run functions in August 2024. ([source](https://cloud.google.com/blog/products/serverless/google-cloud-functions-is-now-cloud-run-functions))
- `TX-3172` GCP Cloud Run abuse
- `TX-3173` GCP App Engine abuse
- `TX-3174` GCP GKE abuse
- `TX-3175` GCP Cloud SQL abuse
- `TX-3176` GCP BigQuery abuse
- `TX-3177` GCP Cloud Storage abuse
- `TX-3178` GCP Secret Manager abuse
- `TX-3179` GCP KMS abuse
- `TX-3180` GCP Cloud Build abuse
- `TX-3181` GCP Cloud Deploy abuse
- `TX-3182` GCP Cloud Scheduler abuse
- `TX-3183` GCP Cloud Tasks abuse
- `TX-3184` GCP Cloud Pub/Sub abuse
- `TX-3185` GCP Cloud Spanner abuse
- `TX-3186` GCP Cloud Bigtable abuse
- `TX-3187` GCP Firestore in Datastore mode abuse
- `TX-3188` GCP Firestore abuse
- `TX-3189` GCP Cloud Memorystore abuse
- `TX-3190` GCP Cloud Filestore abuse
- `TX-3191` GCP Cloud DNS abuse
- `TX-3192` GCP Cloud CDN abuse
- `TX-3193` GCP Cloud Armor abuse
- `TX-3194` GCP Cloud NAT abuse
- `TX-3195` GCP Cloud VPN abuse
- `TX-3196` GCP Cloud Interconnect abuse
- `TX-3197` GCP Cloud Router abuse
- `TX-3198` GCP Cloud Load Balancing abuse
- `TX-3199` GCP Cloud Monitoring abuse
- `TX-3200` GCP Cloud Logging abuse
- `TX-3201` GCP Cloud Trace abuse
- `TX-3202` GCP Cloud Profiler abuse
- `TX-3203` GCP Cloud Error Reporting abuse
- `TX-3204` GCP Cloud Debugger abuse<br>*Discontinued.* Google shut Cloud Debugger down on 2023-05-31. ([source](https://docs.cloud.google.com/stackdriver/docs/deprecations/debugger-deprecation))
- `TX-3205` GCP Cloud Source Repositories abuse<br>*Legacy.* Closed to organisations that had not used it before 2024-06-17; existing users keep it. ([source](https://docs.cloud.google.com/source-repositories/docs/release-notes))
- `TX-3206` GCP Artifact Registry abuse
- `TX-3207` GCP Container Registry abuse<br>*Discontinued.* Shut down on 2025-03-18; gcr.io names are now served by Artifact Registry. ([source](https://docs.cloud.google.com/container-registry/docs/deprecations/container-registry-deprecation))
- `TX-3208` GCP Artifact Analysis abuse

#### Cloud General

- `TX-3227` Cloud metadata exfiltration
- `TX-3228` Cloud credential exfiltration
- `TX-3229` Cloud credential discovery
- `TX-3230` Cloud credential rotation abuse
- `TX-3231` Cloud credential persistence
- `TX-3232` Cloud credential backdoor
- `TX-3233` Cloud credential theft
- `TX-3235` Cloud credential stuffing
- `TX-3236` Cloud credential spraying
- `TX-3237` Cloud credential brute
- `TX-3239` Cloud credential leakage
- `TX-3241` Cloud credential misconfig
- `TX-3242` Cloud credential hardcoding

### Active Directory & Windows

#### AD Enumeration

- `TX-3258` AD ACL analysis
- `TX-3262` AD user enumeration
- `TX-3263` AD group enumeration
- `TX-3264` AD computer enumeration
- `TX-3265` AD OU enumeration
- `TX-3266` AD GPO enumeration
- `TX-3267` AD site enumeration
- `TX-3268` AD subnet enumeration
- `TX-3269` AD site link enumeration
- `TX-3270` AD bridgehead enumeration
- `TX-3271` AD replication enumeration
- `TX-3272` AD FSMO role enumeration
- `TX-3273` AD schema enumeration
- `TX-3274` AD class enumeration
- `TX-3275` AD attribute enumeration
- `TX-3276` AD ACL enumeration
- `TX-3277` AD ACE enumeration
- `TX-3278` AD SID enumeration
- `TX-3279` AD RID enumeration
- `TX-3280` AD SPN enumeration
- `TX-3281` AD delegation enumeration
- `TX-3282` AD unconstrained delegation enumeration
- `TX-3283` AD constrained delegation enumeration
- `TX-3284` AD resource-based constrained delegation enumeration
- `TX-3287` AD Kerberoastable user enumeration
- `TX-3288` AD ASREPRoastable user enumeration
- `TX-3289` AD password policy enumeration
- `TX-3290` AD password history enumeration
- `TX-3291` AD password never expire enumeration
- `TX-3292` AD password not required enumeration
- `TX-3293` AD password reversible encryption enumeration

#### AD Attack Techniques

- `TX-3302` Diamond Ticket
- `TX-3303` Sapphire Ticket
- `TX-3304` Pass-the-Key
- `TX-3305` Pass-the-Cookie
- `TX-3306` Pass-the-Cert
- `TX-3307` Pass-the-PRT
- `TX-3312` ShadowCoerce (MS-FSRVP coercion) **(U)**
- `TX-3313` DFSCoerce (MS-DFSNM coercion) **(U)**
- `TX-3318` MS-PAR coercion **(U)**
- `TX-3319` MS-EVEN coercion **(U)**
- `TX-3321` NTLM relay to LDAP
- `TX-3322` NTLM relay to LDAPS
- `TX-3324` NTLM relay to HTTP
- `TX-3325` NTLM relay to MSSQL
- `TX-3326` NTLM relay to Exchange
- `TX-3327` NTLM relay to WSUS
- `TX-3328` NTLM relay to SCCM
- `TX-3329` NTLM relay to MDT<br>*Discontinued.* Microsoft retired the Microsoft Deployment Toolkit in January 2026; old deployment shares remain a target. ([source](https://learn.microsoft.com/en-us/troubleshoot/mem/configmgr/mdt/mdt-retirement))
- `TX-3330` NTLM relay to RDP
- `TX-3331` NTLM relay to WinRM
- `TX-3332` NTLM relay to WMI
- `TX-3333` NTLM relay to DCOM
- `TX-3334` LDAP signing bypass in NTLM relay
- `TX-3335` LDAP channel binding bypass in NTLM relay
- `TX-3336` SMB signing bypass in NTLM relay
- `TX-3337` Extended Protection for Authentication (EPA) bypass in NTLM relay
- `TX-3341` AD CS ESC1 (template misconfig)
- `TX-3342` AD CS ESC2 (any purpose)
- `TX-3343` AD CS ESC3 (enrollment agent)
- `TX-3344` AD CS ESC4 (template ACL)
- `TX-3345` AD CS ESC5 (PKI object ACL)
- `TX-3346` AD CS ESC6 (EDITF_ATTRIBUTESUBJECTALTNAME2)
- `TX-3347` AD CS ESC7 (CA access control)
- `TX-3348` AD CS ESC8 (NTLM relay to HTTP enrollment) **(U)**
- `TX-3349` AD CS ESC9 (no security extension)
- `TX-3350` AD CS ESC10 (weak certificate mapping)
- `TX-3351` AD CS ESC11 (NTLM relay to ICPR) **(U)**
- `TX-3352` AD CS ESC12 (shell access to CA)
- `TX-3353` AD CS ESC13 (issuance policy)
- `TX-3354` AD CS ESC14 (explicit mapping)
- `TX-3355` AD CS ESC15 (v1 template)
- `TX-3356` AD CS ESC16 (security extension disabled)
- `TX-3357` AD CS ESC17 (server authentication template, WSUS spoofing)<br>Published in 2026; the earlier label "CA officer" was wrong. ([source](https://troopers.de/troopers26/talks/wdatrc))
- `TX-5550` Configuration Manager (SCCM) abuse
- `TX-5551` WSUS abuse
- `TX-5552` BadSuccessor dMSA abuse (CVE-2025-53779) **(U)**
- `TX-5553` Golden dMSA attack **(U)**
- `TX-5554` Timeroasting **(U)**
- `TX-5555` Kerberos authentication reflection (CVE-2025-33073) **(U)**
- `TX-5556` Golden certificate forgery **(U)**

### Linux / UNIX

#### Linux Techniques

- `TX-3425` Linux privilege escalation enumeration
- `TX-3426` SUID abuse
- `TX-3427` SGID abuse
- `TX-3428` Capabilities abuse
- `TX-3429` Sudo abuse
- `TX-3430` Sudo misconfig
- `TX-3431` Sudo CVE **(U)**
- `TX-3432` Sudo Baron Samedit (CVE-2021-3156) **(U)**
- `TX-3433` Cron abuse
- `TX-3434` Cron hijack
- `TX-3435` Cron PATH abuse
- `TX-3436` Cron wildcard abuse
- `TX-3437` Cron file overwrite
- `TX-3438` Cron directory overwrite
- `TX-3439` Cron symlink abuse
- `TX-3440` Cron race condition
- `TX-3441` Systemd abuse
- `TX-3442` Systemd unit hijack
- `TX-3443` Systemd timer abuse
- `TX-3444` Systemd path abuse
- `TX-3445` Systemd service abuse
- `TX-3446` Systemd socket abuse
- `TX-3447` Systemd mount abuse
- `TX-3448` Systemd automount abuse
- `TX-3453` Systemd generator abuse
- `TX-3454` Systemd tmpfiles abuse
- `TX-3489` systemd-run abuse
- `TX-5588` Sudo --chroot escalation (CVE-2025-32463)
- `TX-5589` io_uring system call monitoring blind spot **(U)**
- `TX-5590` eBPF rootkit **(U)**

#### Linux Tools

- `TX-3510` DirtyPipe (CVE-2022-0847) **(U)**
- `TX-3511` PwnKit (CVE-2021-4034) **(U)**
- `TX-3513` OverlayFS (CVE-2021-3493) **(U)**
- `TX-3514` DirtyCow (CVE-2016-5195) **(U)**
- `TX-3516` snapd dirty_sock (CVE-2019-7304) **(U)**
- `TX-3517` Sudo user ID -1 bypass (CVE-2019-14287)

### macOS

#### macOS Techniques

- `TX-3519` macOS enumeration
- `TX-3520` macOS privilege escalation
- `TX-3521` macOS TCC bypass
- `TX-3522` macOS SIP bypass
- `TX-3523` macOS Gatekeeper bypass
- `TX-3524` macOS notarization bypass
- `TX-3525` macOS sandbox escape
- `TX-3526` macOS keychain extraction
- `TX-3528` macOS keychain cracking
- `TX-3529` macOS FileVault bypass
- `TX-3530` macOS FileVault cracking
- `TX-3531` macOS Secure Enclave abuse
- `TX-3532` macOS biometric authentication abuse
- `TX-3534` macOS Apple Silicon exploit (M-series)
- `TX-5591` Apple Silicon data memory-dependent prefetcher side channel **(U)**

### Containers & Kubernetes

#### Container Techniques

- `TX-3565` Docker API abuse
- `TX-3566` Docker socket abuse
- `TX-3568` Docker privileged container escape
- `TX-3570` Docker image escape
- `TX-3571` Docker layer escape
- `TX-3572` Docker volume escape
- `TX-3573` Docker network escape
- `TX-3574` Docker cgroup escape
- `TX-3575` Docker namespace escape
- `TX-3576` Docker capability escape
- `TX-3577` Docker seccomp escape
- `TX-3578` Docker apparmor escape
- `TX-3579` Docker selinux escape
- `TX-3580` Docker user namespace escape
- `TX-3581` Docker rootless escape
- `TX-3582` Docker buildkit escape
- `TX-3583` Docker containerd escape
- `TX-3584` Docker runc escape

### IoT / OT / ICS

#### IoT

- `TX-3586` IoT firmware analysis
- `TX-3588` IoT firmware rehosting
- `TX-3590` IoT hardware analysis (JTAG, SPI, I2C, UART, SWD)
- `TX-3591` IoT hardware interface discovery
- `TX-3592` IoT hardware debug port
- `TX-3593` IoT hardware flash dump
- `TX-3594` IoT hardware flash write

### Hardware / Physical

#### Hardware

- `TX-3604` JTAG
- `TX-3605` SPI
- `TX-3606` I2C
- `TX-3607` UART
- `TX-3608` SWD
- `TX-3609` SWIM
- `TX-3610` BDM
- `TX-3611` PDI
- `TX-3612` TPI
- `TX-3613` ISP
- `TX-3614` ICSP
- `TX-3616` In-circuit flash reading
- `TX-3617` Logic analyzer capture analysis
- `TX-3618` Oscilloscope trace analysis
- `TX-3619` Spectrum analyzer trace analysis
- `TX-3620` Bus protocol capture analysis
- `TX-3624` ATtiny
- `TX-3625` AVR
- `TX-3626` Arduino
- `TX-3627` Raspberry Pi
- `TX-3628` ESP32
- `TX-3629` ESP8266
- `TX-3630` nRF52
- `TX-3631` STM32
- `TX-3632` PIC
- `TX-3633` MSP430
- `TX-3634` ARM
- `TX-3635` RISC-V
- `TX-3636` MIPS
- `TX-3637` x86
- `TX-3638` x64
- `TX-3639` ARM64
- `TX-3641` Thumb
- `TX-3642` ARM Cortex
- `TX-3643` NEON
- `TX-3644` SVE
- `TX-3645` SME
- `TX-3651` Shadow Stack
- `TX-3652` CFI
- `TX-3654` Intel CET (shadow stack and indirect branch tracking)
- `TX-3655` AMD shadow stack
- `TX-3656` ARM pointer authentication (PAC)
- `TX-3657` ARM branch target identification (BTI)
- `TX-3658` ARM memory tagging (MTE)
- `TX-3660` RISC-V shadow stack (Zicfiss)
- `TX-3661` RISC-V landing pads (Zicfilp)
- `TX-5609` Transient execution attacks of 2022-2025 (Retbleed, Downfall, Inception, ITS, TSA, VMScape)
- `TX-5610` Memory bus interposition against confidential computing (TEE.fail, WireTap, Battering RAM) **(U)**
- `TX-5611` Rowhammer on DDR5 and GPU memory (Phoenix, GPUHammer) **(U)**

#### Physical

- `TX-3662` Lock picking
- `TX-3664` Lock impressioning
- `TX-3665` Lock bumping
- `TX-3666` Lock raking
- `TX-3667` Lock shimming
- `TX-3668` Lock decoding
- `TX-3680` NFC cloning
- `TX-3681` MIFARE classic attack
- `TX-3682` MIFARE DESFire attack
- `TX-3684` EM4100
- `TX-3685` EM4102
- `TX-3686` HID Prox
- `TX-3687` HID iCLASS
- `TX-3688` HID Seos
- `TX-3689` HID Corporate 1000
- `TX-3690` HID Indala
- `TX-3691` HID Casi Rusco

### Cryptography

#### Crypto Techniques

- `TX-3696` Hash cracking
- `TX-3697` Hash identification

#### Crypto Attacks

- `TX-3742` Padding oracle
- `TX-3749` Padding oracle on RSA-OAEP (Manger)
- `TX-3750` Padding oracle on RSA PKCS#1 v1.5 (Bleichenbacher) **(U)**
- `TX-3751` Padding oracle on CBC (Vaudenay) **(U)**
- `TX-3752` Lucky Thirteen attack (CBC MAC timing) **(U)**
- `TX-3753` POODLE attack (SSL 3.0 CBC padding) **(U)**
- `TX-3754` BEAST attack (TLS 1.0 CBC IV chaining) **(U)**
- `TX-3755` CRIME attack (TLS compression) **(U)**
- `TX-3756` BREACH attack (HTTP compression) **(U)**
- `TX-3757` TIME attack (compression with timing) **(U)**
- `TX-3758` HEIST attack (TCP window timing) **(U)**
- `TX-3759` RC4 NOMORE attack **(U)**
- `TX-3760` Sweet32 attack (64-bit block ciphers) **(U)**
- `TX-3761` SLOTH attack (transcript collision) **(U)**
- `TX-3762` Logjam attack (export-grade DH) **(U)**
- `TX-3763` FREAK attack (export-grade RSA) **(U)**
- `TX-3764` DROWN attack (SSLv2 cross-protocol) **(U)**
- `TX-4934` Length extension attack
- `TX-4935` Collision attack
- `TX-4936` Birthday attack
- `TX-4937` Meet-in-the-middle
- `TX-4938` Chosen plaintext attack
- `TX-4939` Chosen ciphertext attack
- `TX-4940` Known plaintext attack
- `TX-4941` Ciphertext-only attack
- `TX-4942` Adaptive chosen ciphertext
- `TX-4943` Adaptive chosen plaintext
- `TX-4944` Timing attack
- `TX-4951` Differential fault analysis
- `TX-4956` Body bias injection
- `TX-5667` Marvin attack (RSA decryption timing) **(U)**
- `TX-5668` Terrapin attack (SSH prefix truncation) **(U)**
- `TX-5669` Raccoon attack (TLS-DH timing) **(U)**
- `TX-5670` ECDSA nonce leakage and lattice key recovery **(U)**

### Wireless / RF

#### WiFi

- `TX-3783` WEP cracking
- `TX-3784` WPA cracking
- `TX-3785` WPA2 cracking
- `TX-3786` WPA3 cracking
- `TX-3787` WPA2 handshake capture
- `TX-3788` WPA2 PMKID attack
- `TX-3789` WPA2 deauth
- `TX-3790` WPA2 evil twin
- `TX-3791` WPA2 karma
- `TX-3792` WPA2 rogue AP
- `TX-3793` WPA2 captive portal
- `TX-3794` WPA2 enterprise
- `TX-3795` WPA2 EAP
- `TX-3796` WPA2 PEAP
- `TX-3797` WPA2 EAP-TLS
- `TX-3798` WPA2 EAP-TTLS
- `TX-3800` WPA2 EAP-MSCHAPv2
- `TX-3801` WPA2 EAP-FAST
- `TX-3802` WPA2 EAP-SIM
- `TX-3803` WPA2 EAP-AKA
- `TX-3804` WPA2 EAP-PWD
- `TX-3805` WPA2 EAP-EKE
- `TX-3806` WPA2 EAP-TEAP
- `TX-5561` WPS PIN brute force
- `TX-5562` WPS Pixie Dust attack
- `TX-5564` WPA3 transition mode downgrade **(U)**

#### Bluetooth

- `TX-3827` BLE enumeration
- `TX-3828` BLE sniffing
- `TX-3829` BLE MITM
- `TX-3830` BLE spoofing
- `TX-3831` BLE jamming
- `TX-3832` BLE fuzzing
- `TX-3833` Bluetooth classic enumeration
- `TX-3834` Bluetooth classic sniffing
- `TX-3835` Bluetooth classic MITM
- `TX-3836` Bluetooth classic spoofing
- `TX-3837` Bluetooth classic jamming
- `TX-3838` Bluetooth classic fuzzing
- `TX-5563` BLE legacy pairing key recovery

#### RF

- `TX-3840` SDR (Software Defined Radio)
- `TX-3843` RF jamming
- `TX-3844` RF spoofing
- `TX-3845` RF fuzzing
- `TX-3846` RF signal capture
- `TX-3847` RF signal decode
- `TX-3848` RF signal encode
- `TX-3849` RF signal modulation
- `TX-3850` RF signal demodulation
- `TX-3852` RF signal protocol analysis
- `TX-3853` RF signal protocol reverse engineering
- `TX-3858` RF signal protocol MITM

### Social Engineering

#### Social Engineering Techniques

- `TX-3871` Angler phishing **(U)**
- `TX-3872` Clone phishing **(U)**
- `TX-3873` Domain spoofing
- `TX-3874` Email spoofing
- `TX-3875` Display name spoofing **(U)**
- `TX-3876` Homoglyph / IDN homograph attack **(U)**
- `TX-3879` Combosquatting **(U)**
- `TX-3880` Bitsquatting **(U)**
- `TX-3881` Homophone attack **(U)**
- `TX-3883` Baiting
- `TX-3889` Impersonation
- `TX-3890` Authority
- `TX-3891` Urgency
- `TX-3892` Scarcity
- `TX-3893` Social proof
- `TX-3894` Reciprocity
- `TX-3895` Commitment
- `TX-3896` Liking
- `TX-3897` Fear
- `TX-3898` Greed
- `TX-3899` Curiosity
- `TX-3900` Trust
- `TX-3901` Reverse social engineering
- `TX-3902` Watering hole
- `TX-5565` Adversary-in-the-middle phishing proxy
- `TX-5566` ClickFix lure (paste-and-run)
- `TX-5567` FileFix lure (file dialog address bar) **(U)**
- `TX-5568` ConsentFix lure (pasted OAuth authorization code) **(U)**
- `TX-5569` Fake CAPTCHA lure
- `TX-5570` Browser-in-the-browser window **(U)**
- `TX-5571` Callback phishing
- `TX-5572` Help desk impersonation for account recovery
- `TX-5573` AI voice cloning impersonation
- `TX-5574` Deepfake video meeting impersonation
- `TX-5575` Passkey and phishing-resistant MFA downgrade **(U)**
- `TX-5576` Fraudulent remote worker infiltration **(U)**

### Malware Analysis & Reverse Engineering

#### Static Analysis

- `TX-3970` Bytecode analysis
- `TX-3980` Manifest analysis
- `TX-3982` Certificate analysis
- `TX-3983` Version analysis
- `TX-3984` Timestamp analysis
- `TX-3985` Compiler analysis
- `TX-3992` Anti-emulator detection
- `TX-3993` Anti-dump detection
- `TX-3994` Anti-hook detection
- `TX-3995` Anti-instrumentation detection
- `TX-3997` Anti-decompilation detection
- `TX-3998` Anti-reversing detection
- `TX-3999` Anti-tampering detection
- `TX-4000` Anti-patching detection

#### Dynamic Analysis

- `TX-4006` Malware network traffic monitoring
- `TX-4007` File system activity monitoring
- `TX-4008` Registry activity monitoring

### Exploit Development

#### Exploit Dev Techniques

- `TX-4089` Buffer overflow
- `TX-4090` Stack buffer overflow
- `TX-4091` Heap buffer overflow
- `TX-4093` Format string
- `TX-4095` Double free
- `TX-4098` Null pointer dereference
- `TX-4099` Out-of-bounds read
- `TX-4100` Out-of-bounds write
- `TX-4101` Off-by-one
- `TX-4102` Off-by-null
- `TX-4103` Off-by-many
- `TX-4104` Uninitialized memory
- `TX-4105` Dangling pointer
- `TX-4106` Wild pointer
- `TX-4108` Memory leak
- `TX-4109` Memory disclosure
- `TX-4110` Memory spraying
- `TX-4111` Heap spraying
- `TX-4112` Stack spraying
- `TX-4113` JIT spraying
- `TX-4116` COP (Call Oriented Programming)
- `TX-4118` BROP (Blind ROP)
- `TX-4119` Ret2libc
- `TX-4120` Ret2plt
- `TX-4121` Ret2dlresolve
- `TX-4122` Ret2csu
- `TX-4123` Ret2vdso
- `TX-4124` Ret2syscall
- `TX-4125` Ret2text
- `TX-4126` Ret2data
- `TX-4127` Ret2bss
- `TX-4128` Ret2heap
- `TX-4129` Ret2stack
- `TX-4130` Ret2reg
- `TX-4131` Ret2esp

### Blue Team / Defense

#### Defense Techniques

- `TX-4178` Defense in depth
- `TX-4179` Zero trust
- `TX-4180` Least privilege
- `TX-4181` Separation of duties
- `TX-4182` Need to know
- `TX-4183` Assume breach
- `TX-4184` Attack surface reduction
- `TX-4185` Attack surface analysis
- `TX-4186` Threat modeling with VAST, OCTAVE, Trike and DREAD
- `TX-4187` Risk assessment
- `TX-4188` Risk management
- `TX-4190` Risk appetite
- `TX-4191` Risk tolerance
- `TX-4192` Risk treatment
- `TX-4193` Risk transfer
- `TX-4194` Risk acceptance
- `TX-4195` Risk avoidance
- `TX-4196` Risk mitigation
- `TX-4197` Risk monitoring
- `TX-4198` Risk reporting
- `TX-4199` Risk communication
- `TX-4200` Risk governance
- `TX-4201` Risk culture
- `TX-4202` Risk awareness
- `TX-4206` Risk audit
- `TX-4209` Risk evaluation
- `TX-4210` Risk identification
- `TX-4211` Risk prioritization
- `TX-4213` Risk modeling
- `TX-4214` Risk simulation
- `TX-4215` Risk scenario
- `TX-4216` Risk matrix
- `TX-4218` Risk dashboard
- `TX-4219` Risk scorecard

#### Defense Tools

- `TX-4227` Security information and event management (SIEM)
- `TX-4228` Endpoint detection and response (EDR)
- `TX-4229` Extended detection and response (XDR)
- `TX-4230` Network detection and response (NDR)
- `TX-4231` Security orchestration, automation and response (SOAR)
- `TX-4242` ETW telemetry collection **(U)**

### Detection Engineering

#### Detection Techniques

- `TX-4265` Network IDS rule authoring **(U)**
- `TX-4267` Protocol-aware network detection scripting **(U)**
- `TX-4270` Lucene detection query authoring **(U)**
- `TX-4272` SQL detection query authoring **(U)**
- `TX-4273` Script-based detection logic **(U)**

### Incident Response & DFIR

#### IR Techniques

- `TX-4316` Incident response lifecycle (NIST SP 800-61r3) **(U)**<br>Revision 3 (April 2025) replaced the 2012 handling guide and is written as a CSF 2.0 profile. ([source](https://csrc.nist.gov/pubs/sp/800/61/r3/final))
- `TX-4317` Preparation
- `TX-4318` Detection
- `TX-4319` Analysis
- `TX-4320` Containment
- `TX-4321` Eradication
- `TX-4322` Recovery
- `TX-4325` Playbook
- `TX-4326` Runbook
- `TX-4327` Red team exercise
- `TX-4329` Blue team exercise
- `TX-4330` War game
- `TX-4331` Simulation
- `TX-4333` SANS PICERL incident response process **(U)**
- `TX-4335` MITRE D3FEND defensive technique mapping **(U)**
- `TX-4336` MITRE Engage adversary engagement planning **(U)**
- `TX-5599` Infostealer log and exposure triage
- `TX-5600` Session and token revocation after identity compromise

#### Log Analysis

- `TX-4416` Windows Event Log (Security, System, Application, PowerShell, WMI, Task Scheduler, Terminal Services, DNS Server, DHCP Server, File Replication, Directory Service, DFS Replication)
- `TX-4417` Linux logs (/var/log/syslog, /var/log/auth.log, /var/log/secure, /var/log/messages, /var/log/kern.log, /var/log/dmesg, /var/log/cron, /var/log/audit/audit.log, /var/log/nginx/, /var/log/apache2/, /var/log/mysql/)
- `TX-4418` macOS logs (/var/log/system.log, /var/log/install.log, /var/log/unified, /Library/Logs/, ~/Library/Logs/, Unified Log)
- `TX-4419` Application logs
- `TX-4420` Web server access and error logs
- `TX-4421` Database logs
- `TX-4422` Firewall logs
- `TX-4423` IDS/IPS logs
- `TX-4424` Proxy logs
- `TX-4425` VPN logs
- `TX-4426` Mail server logs
- `TX-4427` DNS server logs
- `TX-4428` DHCP logs
- `TX-4429` Authentication logs (SSO, LDAP, Kerberos, RADIUS, TACACS+)

#### Timeline Analysis

- `TX-4471` Super timeline
- `TX-4472` Bodyfile
- `TX-4473` MACB (Modified, Accessed, Changed, Birth)
- `TX-4476` $LogFile
- `TX-4477` $Bitmap
- `TX-4478` $Extend
- `TX-4479` $UsnJrnl
- `TX-4480` $MFTMirr
- `TX-4481` $Volume
- `TX-4482` $AttrDef
- `TX-4483` $Boot
- `TX-4484` $Secure
- `TX-4485` $UpCase
- `TX-4486` $ObjId
- `TX-4487` $Quota
- `TX-4488` $Reparse

#### Memory Forensics

- `TX-4509` Memory acquisition
- `TX-4511` Process enumeration
- `TX-4512` Process injection detection
- `TX-4513` Process ghosting detection
- `TX-4514` Process masquerading detection
- `TX-4515` DLL injection detection
- `TX-4516` DLL hijacking detection
- `TX-4517` DLL proxying detection
- `TX-4518` API hooking detection
- `TX-4519` Inline hooking detection
- `TX-4520` IAT hooking detection
- `TX-4521` SSDT hooking detection
- `TX-4522` IDT hooking detection
- `TX-4523` IRP hooking detection
- `TX-4524` Kernel callback detection
- `TX-4525` DKOM (Direct Kernel Object Manipulation) detection
- `TX-4529` GDT hook detection
- `TX-4530` LDT hook detection
- `TX-4531` MSR hook detection

#### Disk Forensics

- `TX-4543` Disk imaging
- `TX-4546` File system analysis (NTFS, FAT, exFAT, ext2/3/4, XFS, Btrfs, ZFS, APFS, HFS+, ReFS)
- `TX-4547` Partition analysis (MBR, GPT, APM)
- `TX-4548` Boot sector analysis
- `TX-4549` MBR analysis
- `TX-4550` GPT analysis
- `TX-4551` Volume shadow copy analysis
- `TX-4553` VSSAdmin abuse detection
- `TX-4554` Volume shadow copy deletion detection
- `TX-4555` File carving
- `TX-4556` File recovery
- `TX-4558` Slack space analysis
- `TX-4559` Unallocated space analysis
- `TX-4560` Metadata analysis
- `TX-4561` Timestamp analysis (MACB)
- `TX-4562` Journal analysis (USN, $LogFile)
- `TX-4563` Alternate data stream analysis (ADS)
- `TX-4564` Extended attribute analysis (xattr)
- `TX-4565` Resource fork analysis
- `TX-4566` HFS+ catalog analysis
- `TX-4567` APFS snapshot analysis
- `TX-4568` APFS encryption analysis
- `TX-4569` FileVault analysis
- `TX-4570` BitLocker analysis
- `TX-4571` VeraCrypt analysis
- `TX-4572` LUKS analysis
- `TX-4573` TrueCrypt analysis<br>*Legacy.* TrueCrypt was abandoned in 2014; old containers still turn up in cases.
- `TX-5597` Run dialog history (RunMRU) analysis **(U)**
- `TX-5598` System Resource Usage Monitor (SRUM) analysis **(U)**
- `TX-5601` Apple Biome and knowledgeC activity analysis **(U)**

#### Network Forensics

- `TX-4604` PCAP analysis
- `TX-4605` PCAP capture
- `TX-4606` PCAP carving
- `TX-4607` PCAP reconstruction
- `TX-4608` TCP stream reconstruction
- `TX-4609` UDP stream reconstruction
- `TX-4610` HTTP stream reconstruction
- `TX-4612` TLS decryption (with key)
- `TX-4613` SSL keylog
- `TX-4615` NetFlow analysis
- `TX-4616` IPFIX analysis
- `TX-4617` sFlow analysis
- `TX-4618` DNS analysis
- `TX-4619` HTTP analysis
- `TX-4620` HTTPS analysis
- `TX-4621` SMB analysis
- `TX-4622` SMB3 encryption analysis
- `TX-4623` Kerberos analysis
- `TX-4624` LDAP analysis
- `TX-4625` SMTP analysis
- `TX-4626` IMAP analysis
- `TX-4627` POP3 analysis
- `TX-4628` FTP analysis
- `TX-4629` SSH analysis
- `TX-4630` RDP analysis
- `TX-4631` VNC analysis
- `TX-4632` NTLM relay detection
- `TX-4633` DNS spoofing detection
- `TX-4634` HTTP tunneling detection
- `TX-4635` HTTPS tunneling detection
- `TX-4636` Beacon detection
- `TX-4637` C2 detection

#### Cloud Forensics

- `TX-4666` AWS CloudTrail analysis **(U)**
- `TX-4667` AWS CloudWatch Logs analysis
- `TX-4668` AWS VPC Flow Logs analysis
- `TX-4669` AWS GuardDuty findings **(U)**
- `TX-4670` AWS Security Hub findings **(U)**<br>AWS now names the posture part Security Hub CSPM and uses Security Hub for the newer unified service. ([source](https://docs.aws.amazon.com/securityhub/latest/userguide/doc-history.html))
- `TX-4671` AWS Config analysis **(U)**
- `TX-4672` AWS S3 access logs
- `TX-4673` AWS CloudFront logs
- `TX-4674` AWS Route53 logs
- `TX-4675` AWS ELB logs
- `TX-4676` AWS ALB logs
- `TX-4677` AWS NLB logs
- `TX-4678` AWS WAF logs
- `TX-4679` AWS Shield logs
- `TX-4680` AWS Lambda logs
- `TX-4681` AWS ECS logs
- `TX-4682` AWS EKS logs
- `TX-4683` AWS RDS logs
- `TX-4684` AWS Aurora logs
- `TX-4685` AWS DynamoDB logs
- `TX-4686` AWS Kinesis logs
- `TX-4687` AWS SQS logs
- `TX-4688` AWS SNS logs
- `TX-4689` AWS EventBridge logs
- `TX-4690` AWS Step Functions logs
- `TX-4691` AWS API Gateway logs
- `TX-4692` AWS AppSync logs
- `TX-4693` AWS Cognito logs
- `TX-4694` AWS IAM logs
- `TX-4695` AWS STS logs
- `TX-4696` AWS KMS logs
- `TX-4697` AWS Secrets Manager logs
- `TX-4698` AWS Systems Manager logs
- `TX-4699` AWS Inspector findings
- `TX-4700` AWS Macie findings
- `TX-4701` AWS Detective findings
- `TX-4702` AWS Audit Manager evidence<br>*Legacy.* Closed to new customers; existing customers keep it. ([source](https://docs.aws.amazon.com/audit-manager/latest/userguide/control-data-sources-ash.html))
- `TX-4703` Azure Activity Log
- `TX-4704` Entra ID sign-in logs
- `TX-4705` Entra ID audit logs
- `TX-4706` Entra ID provisioning logs
- `TX-4707` Entra ID risk detections
- `TX-4710` Microsoft Defender for Cloud alerts **(U)**<br>Merges the former Azure Security Center and Azure Defender.
- `TX-4712` Azure Log Analytics workspace data
- `TX-4713` Azure Monitor logs
- `TX-4714` Azure Application Insights telemetry
- `TX-4715` Azure Key Vault logs
- `TX-4716` Azure Storage logs
- `TX-4717` Azure SQL logs
- `TX-4718` Azure Cosmos DB logs
- `TX-4719` Azure Functions logs
- `TX-4720` Azure App Service logs
- `TX-4721` Azure Kubernetes Service logs
- `TX-4722` Azure Container Instances logs
- `TX-4723` Azure Firewall logs
- `TX-4724` Azure Application Gateway logs
- `TX-4725` Azure Front Door logs
- `TX-4726` Azure WAF logs
- `TX-4727` Azure DDoS logs
- `TX-4728` Azure VPN logs
- `TX-4729` Azure ExpressRoute logs
- `TX-4730` Azure Network Watcher data
- `TX-4731` Azure virtual network flow logs<br>NSG flow logs retire on 2027-09-30 and cannot be created since 2025-06-30; virtual network flow logs replace them. ([source](https://learn.microsoft.com/en-us/azure/network-watcher/nsg-flow-logs-migrate))
- `TX-4732` GCP Cloud Audit Logs **(U)**
- `TX-4733` GCP Admin Activity audit logs
- `TX-4734` GCP Data Access audit logs
- `TX-4735` GCP System Event audit logs
- `TX-4736` GCP Policy Denied audit logs
- `TX-4737` GCP Access Transparency logs
- `TX-4738` GCP Cloud Logging data
- `TX-4739` GCP Cloud Monitoring data
- `TX-4740` GCP Cloud Trace data
- `TX-4741` GCP Cloud Profiler data
- `TX-4742` GCP Error Reporting data
- `TX-4743` GCP Security Command Center findings **(U)**
- `TX-4744` GCP Cloud Armor logs
- `TX-4745` GCP Cloud Identity logs
- `TX-4746` GCP IAM logs
- `TX-4747` GCP Cloud KMS logs
- `TX-4748` GCP Cloud Storage logs
- `TX-4749` GCP Cloud SQL logs
- `TX-4750` GCP Cloud Spanner logs
- `TX-4751` GCP Cloud Bigtable logs
- `TX-4752` GCP Firestore in Datastore mode logs
- `TX-4753` GCP Firestore logs
- `TX-4754` GCP Cloud Run functions logs
- `TX-4755` GCP Cloud Run logs
- `TX-4756` GCP GKE logs
- `TX-4757` GCP Cloud Build logs
- `TX-4758` GCP Cloud Deploy logs
- `TX-4759` GCP Cloud Scheduler logs
- `TX-4760` GCP Cloud Tasks logs
- `TX-4761` GCP Cloud Pub/Sub logs

#### Threat Hunting

- `TX-4779` Intelligence-driven hunting
- `TX-4780` Analytics-driven hunting
- `TX-4781` Situational-awareness hunting
- `TX-4782` Entity analytics hunting
- `TX-4783` Crown jewel analysis
- `TX-4784` Attack tree analysis
- `TX-4791` ATT&CK detection strategies and analytics<br>Replaced the free-text detection notes in ATT&CK v18 (October 2025). ([source](https://attack.mitre.org/resources/updates/updates-october-2025/))
- `TX-4792` ATT&CK mitigation
- `TX-4793` ATT&CK data source<br>*Legacy.* Data sources were deprecated in ATT&CK v18; use detection strategies, analytics and data components. ([source](https://attack.mitre.org/datasources/))
- `TX-4794` ATT&CK data component
- `TX-4795` ATT&CK procedure
- `TX-4796` ATT&CK technique
- `TX-4797` ATT&CK tactic<br>ATT&CK v19 (April 2026) split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112). ([source](https://attack.mitre.org/resources/updates/updates-april-2026/))
- `TX-4798` ATT&CK group
- `TX-4799` ATT&CK software
- `TX-4800` ATT&CK campaign

#### Threat Intelligence

- `TX-4802` Strategic intelligence
- `TX-4803` Operational intelligence
- `TX-4804` Tactical intelligence
- `TX-4805` Technical intelligence
- `TX-4806` Indicator of Compromise (IoC)
- `TX-4807` Indicator of Attack (IoA)
- `TX-4808` TTP (Tactics, Techniques, Procedures)
- `TX-4809` IOC vs IOA vs TTP
- `TX-4810` Threat actor attribution
- `TX-4812` Threat actor naming
- `TX-4813` Threat actor aliasing
- `TX-4815` Threat actor infrastructure tracking
- `TX-4816` Threat actor infrastructure pivot
- `TX-4819` Threat actor tooling
- `TX-4821` Threat actor malware
- `TX-4823` Threat actor malware family
- `TX-4824` Threat actor malware variant
- `TX-4825` Threat actor malware sample
- `TX-4827` Threat actor malware attribution
- `TX-4828` Threat actor malware evolution
- `TX-4829` Threat actor malware TTP

### Password Attacks

#### Password Techniques

- `TX-4836` Dictionary attack
- `TX-4837` Rule-based attack
- `TX-4838` Mask attack
- `TX-4839` Hybrid attack
- `TX-4840` Combinator attack
- `TX-4841` PRINCE attack
- `TX-4842` Markov attack
- `TX-4843` Toggle attack
- `TX-4844` Permutation attack
- `TX-4845` Table-lookup cracking
- `TX-4846` Cracking candidate deduplication
- `TX-4847` Distributed cracking
- `TX-4848` Cloud-based cracking
- `TX-4849` GPU cracking
- `TX-4850` CPU cracking
- `TX-4851` FPGA cracking
- `TX-4852` ASIC cracking
- `TX-4853` Rainbow table
- `TX-4854` Lookup table
- `TX-4858` Password reuse
- `TX-4859` Password history
- `TX-4860` Password policy bypass
- `TX-4861` Password complexity bypass
- `TX-4862` Password length bypass
- `TX-4863` Password expiration bypass
- `TX-4864` Password lockout bypass
- `TX-4865` Password reset abuse
- `TX-4868` Password reset enumeration
- `TX-4871` Password reset via email
- `TX-4872` Password reset via SMS
- `TX-4873` Password reset via voice
- `TX-4874` Password reset via security question
- `TX-4875` Password reset via backup code
- `TX-4876` Password reset via recovery email
- `TX-4877` Password reset via recovery phone
- `TX-4878` Password reset via recovery key
- `TX-4879` Password reset via recovery code
- `TX-4880` Password reset via recovery link

### Compliance & Governance

#### Frameworks

- `TX-4992` NIST CSF 2.0 **(U)**
- `TX-4993` NIST SP 800-53r5 (Security and Privacy Controls) **(U)**<br>Release 5.2.0 of 2025-08-27 added controls on software updates and patches. ([source](https://csrc.nist.gov/news/2025/nist-releases-revision-to-sp-800-53-controls))
- `TX-4994` NIST SP 800-171r3 (CUI Protection) **(U)**<br>Revision 3 is the current NIST text; CMMC Level 2 still assesses against revision 2. ([source](https://dodcio.defense.gov/cmmc/About))
- `TX-4996` NIST SP 800-37r2 (Risk Management Framework) **(U)**
- `TX-4997` NIST SP 800-30r1 (Risk Assessment) **(U)**
- `TX-4998` NIST SP 800-39 (Managing Information Security Risk) **(U)**
- `TX-4999` NIST SP 800-137 (Continuous Monitoring) **(U)**
- `TX-5000` NIST SP 800-207 (Zero Trust) **(U)**
- `TX-5001` NIST SP 800-190 (Container Security) **(U)**
- `TX-5002` NIST SP 800-204 (Microservices) **(U)**
- `TX-5003` NIST SP 800-207A (Zero Trust) **(U)**
- `TX-5004` NIST SP 800-213 (IoT) **(U)**
- `TX-5005` NIST SP 800-82r3 (Operational Technology) **(U)**
- `TX-5006` NIST SP 800-183 (IoT) **(U)**
- `TX-5007` NIST SP 800-160v1r1 (Systems Security Engineering) **(U)**
- `TX-5008` NIST SP 800-154 (Data-Centric Threat Modeling) **(U)**<br>Still the 2016 public draft; NIST said in January 2025 that it plans to finalize it. ([source](https://csrc.nist.gov/pubs/sp/800/154/ipd))
- `TX-5009` NIST SP 800-115 (Security Testing) **(U)**
- `TX-5010` NIST SP 800-41r1 (Firewall) **(U)**
- `TX-5011` NIST SP 800-77r1 (IPsec) **(U)**
- `TX-5012` NIST SP 800-52r2 (TLS) **(U)**
- `TX-5013` NIST SP 800-131Ar2 (Crypto Transitions) **(U)**<br>Revision 3 has been a draft since October 2024. ([source](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd))
- `TX-5014` NIST SP 800-57 Part 1 r5 (Key Management) **(U)**<br>Revision 6 has been a draft since December 2025. ([source](https://csrc.nist.gov/pubs/sp/800/57/pt1/r6/ipd))
- `TX-5015` NIST SP 800-108r1 (KDF) **(U)**
- `TX-5016` NIST SP 800-132 (Password-Based) **(U)**
- `TX-5017` NIST SP 800-63-4 (Digital Identity) **(U)**<br>Revision 4 is final since 2025-07-31 and replaced 800-63-3. ([source](https://csrc.nist.gov/pubs/sp/800/63/4/final))
- `TX-5018` NIST SP 800-63A-4 (Identity Proofing and Enrollment) **(U)**
- `TX-5019` NIST SP 800-63B-4 (Authentication) **(U)**
- `TX-5020` NIST SP 800-63C-4 (Federation) **(U)**
- `TX-5021` NIST SP 800-162 (ABAC) **(U)**
- `TX-5022` NIST SP 800-178 (ABAC) **(U)**
- `TX-5023` NIST SP 800-205 (ABAC) **(U)**
- `TX-5024` NIST SP 800-204D (DevSecOps) **(U)**
- `TX-5025` NIST SP 800-218 (SSDF) **(U)**
- `TX-5026` NIST SP 800-218A (SSDF Profile for Generative AI) **(U)**
- `TX-5028` NIST SP 800-161r1 (Supply Chain) **(U)**
- `TX-5029` NIST SP 800-172r3 (Enhanced Security Requirements) **(U)**<br>Final since May 2026. ([source](https://csrc.nist.gov/pubs/sp/800/172/r3/final))
- `TX-5030` NIST SP 800-172Ar3 (Assessing Enhanced Security Requirements) **(U)**<br>Final since May 2026. ([source](https://csrc.nist.gov/pubs/sp/800/172/a/r3/final))
- `TX-5040` ISO/IEC 27001:2022 (ISMS) **(U)**
- `TX-5041` ISO/IEC 27002:2022 (security controls) **(U)**
- `TX-5042` ISO/IEC 27005:2022 (risk management) **(U)**
- `TX-5043` ISO/IEC 27017:2026 (cloud security) **(U)**<br>Second edition, July 2026; replaced the 2015 edition. ([source](https://www.iso.org/standard/82878.html))
- `TX-5044` ISO/IEC 27018:2025 (PII in public clouds) **(U)**<br>Third edition, August 2025; replaced the 2019 edition. ([source](https://www.iso.org/standard/27018))
- `TX-5045` ISO/IEC 27032:2023 (Internet security guidelines) **(U)**
- `TX-5046` ISO/IEC 27035 series (incident management) **(U)**
- `TX-5047` ISO/IEC 27036 series (supplier relationships) **(U)**
- `TX-5048` ISO/IEC 27037 (digital evidence collection) **(U)**
- `TX-5049` ISO/IEC 27040:2024 (storage security) **(U)**
- `TX-5050` ISO/IEC 27041 (investigation method assurance) **(U)**
- `TX-5051` ISO/IEC 27042 (evidence analysis and interpretation) **(U)**
- `TX-5052` ISO/IEC 27043 (investigation principles and processes) **(U)**
- `TX-5053` ISO/IEC 27050 series (eDiscovery) **(U)**
- `TX-5054` ISO/IEC 27701:2025 (privacy information management) **(U)**<br>Stand-alone since the October 2025 edition; ISO 27001 is no longer a prerequisite. ([source](https://www.dnv.com/news/2025/iso-iec-27701-standard-update-release/))
- `TX-5055` ISO 22301 (business continuity) **(U)**
- `TX-5056` ISO 31000 (risk management) **(U)**
- `TX-5057` ISO 9001:2026 (quality) **(U)**<br>Published 2026-09-16; replaced the 2015 edition. ([source](https://www.iso.org/news/2026/09/ISO9001-2026))
- `TX-5058` ISO/IEC 20000-1 (IT service management) **(U)**
- `TX-5059` ISO/IEC 38500:2024 (IT governance) **(U)**
- `TX-5060` SOC 2 — trust services **(U)**
- `TX-5061` SOC 1 — financial **(U)**
- `TX-5062` SOC 3 — public **(U)**
- `TX-5063` PCI DSS v4.0.1 (payment card) **(U)**
- `TX-5064` HIPAA — healthcare **(U)**
- `TX-5065` HITRUST — healthcare **(U)**
- `TX-5066` GDPR — EU privacy **(U)**
- `TX-5067` CCPA as amended by the CPRA (California privacy) **(U)**
- `TX-5069` LGPD — Brazil privacy **(U)**
- `TX-5070` PIPL — China privacy **(U)**
- `TX-5071` POPIA — South Africa privacy **(U)**
- `TX-5072` PDPA — Singapore privacy **(U)**
- `TX-5073` PDPA — Malaysia privacy **(U)**
- `TX-5074` PDPA — Thailand privacy **(U)**
- `TX-5076` UU PDP, Law 27/2022 (Indonesia personal data protection) **(U)**
- `TX-5077` UU ITE, Law 11/2008 as last amended by Law 1/2024 (Indonesia electronic transactions) **(U)**<br>Law 1/2024 of 2024-01-02 is the second amendment. ([source](https://peraturan.bpk.go.id/Details/274494/uu-no-1-tahun-2024))
- `TX-5078` PP 71/2019 (Indonesia electronic systems and transactions) **(U)**
- `TX-5079` Permenkominfo 5/2020 as amended by 10/2021 (Indonesia private electronic system operators) **(U)**
- `TX-5080` BSSN regulations (Indonesia national cyber agency) **(U)**
- `TX-5081` SNI adoptions of ISO security standards (Indonesia) **(U)**
- `TX-5685` EU NIS2 Directive
- `TX-5686` EU Digital Operational Resilience Act (DORA)
- `TX-5687` EU Cyber Resilience Act (CRA)
- `TX-5688` EU AI Act
- `TX-5689` CMMC 2.0
- `TX-5690` ISO/IEC 42001 (AI management system)
- `TX-5691` NIST AI Risk Management Framework
- `TX-5692` SSVC vulnerability decision model **(U)**
- `TX-5693` European Vulnerability Database (EUVD) tracking **(U)**
- `TX-5694` Likely Exploited Vulnerabilities (LEV) metric **(U)**

### Endpoint Evasion

- `TX-5602` EDR killer analysis
- `TX-5603` Call stack spoofing **(U)**
- `TX-5604` Indirect system calls
- `TX-5605` Threadless process injection **(U)**
- `TX-5606` In-memory object file execution
- `TX-5607` App-bound browser encryption bypass **(U)**
- `TX-5608` Security process suspension **(U)**

### AI & Agent Security

- `TX-5612` Direct prompt injection
- `TX-5613` Indirect prompt injection
- `TX-5614` Multimodal prompt injection **(U)**
- `TX-5615` Safety policy jailbreak testing
- `TX-5616` System prompt leakage
- `TX-5617` Insecure model output handling
- `TX-5618` Data exfiltration through rendered markdown and links **(U)**
- `TX-5619` Agent goal hijack
- `TX-5620` Agent tool misuse
- `TX-5621` Agent identity and privilege abuse
- `TX-5622` Unexpected code execution by agents
- `TX-5623` Agent memory and context poisoning **(U)**
- `TX-5624` Insecure inter-agent communication **(U)**
- `TX-5625` Cascading multi-agent failure **(U)**
- `TX-5626` Human approval fatigue and trust exploitation **(U)**
- `TX-5627` Rogue agent detection
- `TX-5628` MCP tool description poisoning **(U)**
- `TX-5629` MCP tool redefinition after approval (rug pull) **(U)**
- `TX-5630` MCP server shadowing **(U)**
- `TX-5631` MCP token passthrough and confused deputy **(U)**
- `TX-5632` MCP local server command execution review
- `TX-5633` MCP server inventory and allowlisting
- `TX-5634` Coding agent configuration and rules file backdoor **(U)**
- `TX-5635` Agent skill and plugin supply chain review
- `TX-5636` Slopsquatting (hallucinated package names) **(U)**
- `TX-5637` Retrieval corpus poisoning
- `TX-5638` Embedding inversion **(U)**
- `TX-5639` Vector store tenant isolation review
- `TX-5640` Malicious model file deserialization
- `TX-5641` Model backdoor detection **(U)**
- `TX-5642` Training data poisoning
- `TX-5643` Model extraction
- `TX-5644` Model inversion
- `TX-5645` Membership inference **(U)**
- `TX-5646` Adversarial example testing
- `TX-5647` Unbounded consumption (denial of wallet)
- `TX-5648` AI bill of materials
- `TX-5649` AI red teaming methodology
- `TX-5650` Guardrail bypass and robustness evaluation
- `TX-5651` Agent sandboxing and egress control
- `TX-5652` Agent action audit logging
- `TX-5653` Shadow AI discovery
- `TX-5654` MITRE ATLAS mapping
- `TX-5655` OWASP Top 10 for LLM Applications mapping
- `TX-5656` OWASP Top 10 for Agentic Applications mapping

### Post-Quantum Cryptography

- `TX-5657` ML-KEM key encapsulation (FIPS 203)
- `TX-5658` ML-DSA signatures (FIPS 204)
- `TX-5659` SLH-DSA hash-based signatures (FIPS 205)
- `TX-5660` Hybrid key exchange in TLS (X25519MLKEM768)
- `TX-5661` Harvest-now-decrypt-later exposure assessment
- `TX-5662` Cryptographic agility review
- `TX-5663` Cryptographic bill of materials (CBOM)
- `TX-5664` Quantum-vulnerable algorithm inventory
- `TX-5665` Post-quantum downgrade detection **(U)**
- `TX-5666` Side-channel review of lattice implementations **(U)**

### Software Supply Chain

- `TX-5671` Privileged pull request workflow abuse (pwn request) **(U)**
- `TX-5672` CI workflow expression injection **(U)**
- `TX-5673` CI cache poisoning **(U)**
- `TX-5674` Mutable action tag hijack **(U)**
- `TX-5675` CI OIDC trust policy misconfiguration **(U)**
- `TX-5676` Trusted publishing review
- `TX-5677` Self-hosted CI runner takeover **(U)**
- `TX-5678` CI artifact poisoning **(U)**
- `TX-5679` Self-propagating package worm analysis
- `TX-5680` Package install script analysis
- `TX-5681` IDE extension supply chain review
- `TX-5682` Browser extension takeover analysis
- `TX-5683` Repository name reuse hijack **(U)**
- `TX-5684` Invisible Unicode code injection detection **(U)**

## D. Bug hunting capability inventory

### Vulnerability-class hunting

- `TX-5205` DOM-based vulnerability hunting
- `TX-5206` HTML injection hunting
- `TX-5210` Local/remote file inclusion and path traversal hunting
- `TX-5211` Remote code execution (RCE) hunting
- `TX-5218` Open redirect hunting (including OAuth token theft chains)
- `TX-5228` Password reset and account recovery flaw hunting
- `TX-5229` Account takeover path mapping and chaining
- `TX-5237` API misconfiguration hunting
- `TX-5238` Shadow, zombie and undocumented API discovery (OWASP API9)
- `TX-5239` Single-page-app hidden backend API discovery from JS bundles
- `TX-5240` Source code and build artifact leakage (source maps, .git, .env, OpenAPI)
- `TX-5241` Exceptional-condition handling (fail-open on malformed input, verbose errors)
- `TX-5242` NTLM/Negotiate information disclosure on IIS, SharePoint and Exchange
- `TX-5243` TLS and network service weakness hunting
- `TX-5245` CI/CD pipeline weakness hunting
- `TX-5246` Cloud misconfiguration hunting
- `TX-5247` Kubernetes misconfiguration hunting
- `TX-5248` LLM / AI application vulnerability hunting (prompt injection, tool abuse)
- `TX-5249` RAG pipeline and vector store attack hunting
- `TX-5250` Miscellaneous vulnerability classes

### Framework and product specific hunting

- `TX-5251` ASP.NET (ViewState, machineKey, trace/elmah exposure)
- `TX-5252` Laravel (debug mode, Telescope/Horizon, Ignition)
- `TX-5253` Next.js
- `TX-5254` Node.js (prototype pollution, child_process, template engines)
- `TX-5255` Spring Boot (actuator and framework issues)
- `TX-5256` Microsoft SharePoint Server on-prem farms
- `TX-5257` Fintech GraphQL APIs

### Enterprise platform attack chains

- `TX-5258` Cloud IAM attack chains across AWS, Azure and GCP
- `TX-5259` Microsoft 365 / Entra ID attack chain
- `TX-5260` Okta-as-IdP attack chain
- `TX-5261` VMware vSphere / vCenter external attack matrix
- `TX-5262` Enterprise VPN appliance attack surface

### Mobile red-team pipelines

- `TX-5263` Android APK end-to-end red-team pipeline
- `TX-5264` iOS IPA end-to-end red-team pipeline

### Recon and OSINT

- `TX-5265` Web application recon
- `TX-5266` Offensive OSINT
- `TX-5267` OSINT planning methodology
- `TX-5268` Recon ownership triage (separate real assets from namespace collisions)
- `TX-5269` Software supply-chain attack surface recon (namespace squatting, dependency confusion, CI injection)

### Web3

- `TX-5271` Meme-coin / token risk audit

### Methodology and discipline

- `TX-5272` End-to-end bug bounty workflow (recon, research, testing, validation, reporting)
- `TX-5273` Engagement intake interview before any probe
- `TX-5274` Red-team operator mindset
- `TX-5275` Regression hunting (what changed since the last run)
- `TX-5276` Exploit research (turn scanner/CVE output into a scoped working proof)
- `TX-5277` Exploit completion (confirm the payload actually landed)
- `TX-5278` Mid-engagement detection of client patches and SOC activity
- `TX-5279` Payload, bypass table and wordlist arsenal
- `TX-5280` Local payload and wordlist path lookup

### Validation and reporting

- `TX-5281` Finding validation gates before reporting
- `TX-5282` Evidence hygiene and PoC redaction
- `TX-5283` Report writing
- `TX-5284` Bugcrowd report formatting
- `TX-5285` Red-team report template

### Workflow commands

- `TX-5286` Autonomous hunt loop
- `TX-5287` Bug chaining
- `TX-5288` Target diffing between runs
- `TX-5290` Targeted hunt
- `TX-5291` Threat intelligence lookup
- `TX-5292` Memory pruning
- `TX-5293` Resume a previous hunt
- `TX-5294` Recon run
- `TX-5295` Store notes
- `TX-5297` Scope parsing
- `TX-5298` Attack surface listing
- `TX-5299` Token contract scan

## E. Certifications and communities

### Certifications

- `TX-5302` OSCP and OSCP+ — penetration testing **(U)**<br>Since 2024-11-01 the exam awards both; only the plus expires, after three years. ([source](https://help.offsec.com/hc/en-us/articles/29840452210580))
- `TX-5303` OSCE³ — expert bundle (OSWE, OSEP, OSED) **(U)**<br>The original OSCE is retired; OSCE³ is awarded for its three component exams. ([source](https://www.offsec.com/offsec/osce3-certification/))
- `TX-5304` OSWE — web exploitation **(U)**
- `TX-5305` OSEP — evasion **(U)**
- `TX-5306` OSED — exploit development **(U)**
- `TX-5307` OSMR — macOS security research **(U)**<br>*Discontinued.* No new exams since 2025-11-02 (on hiatus); existing holders keep it. ([source](https://help.offsec.com/hc/en-us/articles/41591722499604-OSMR-Certification-Exam-Changes-FAQ))
- `TX-5308` OSEE — exploit development **(U)**
- `TX-5309` OSWP — wireless **(U)**
- `TX-5310` OSTH — threat hunting **(U)**
- `TX-5314` GPEN — pentest **(U)**
- `TX-5315` GWAPT — web **(U)**
- `TX-5316` GXPN — exploit **(U)**
- `TX-5317` GMOB — mobile **(U)**
- `TX-5318` GAWN — wireless **(U)**
- `TX-5319` GCIA — intrusion analysis **(U)**
- `TX-5320` GCIH — incident handler **(U)**
- `TX-5321` GCFA — forensic analyst **(U)**
- `TX-5322` GCFE — forensic examiner **(U)**
- `TX-5323` GNFA — network forensic **(U)**
- `TX-5324` GREM — reverse engineering **(U)**
- `TX-5325` GSE — security expert **(U)**
- `TX-5326` GSEC — security essentials **(U)**
- `TX-5327` GISF — security fundamentals **(U)**
- `TX-5328` GSLC — security leadership **(U)**
- `TX-5329` GSTRT — strategy **(U)**
- `TX-5330` GCPM — project management **(U)**
- `TX-5331` GPCS — public cloud security **(U)**
- `TX-5332` GCLD — cloud **(U)**
- `TX-5333` GCDA — detection analyst **(U)**
- `TX-5334` GCTI — threat intelligence **(U)**
- `TX-5335` GDSA — defensible security architecture **(U)**
- `TX-5336` GCCC — critical controls **(U)**
- `TX-5337` GICSP — ICS **(U)**
- `TX-5338` GRID — ICS **(U)**
- `TX-5339` GCIP — ICS **(U)**
- `TX-5340` CEH — ethical hacker **(U)**
- `TX-5341` CPENT — pentest **(U)**
- `TX-5342` CHFI — forensic **(U)**
- `TX-5343` ECSA — security analyst **(U)**<br>*Discontinued.* EC-Council lists ECSA as retired; CPENT took its place. ([source](https://www.eccouncil.org/train-certify/certified-penetration-testing-professional-cpent/))
- `TX-5344` LPT — pentest **(U)**<br>No separate exam any more: awarded for a CPENT score of 90 percent or higher. ([source](https://www.eccouncil.org/train-certify/certified-penetration-testing-professional-cpent/))
- `TX-5345` CND — network defense **(U)**
- `TX-5346` CSA — SOC analyst **(U)**
- `TX-5347` CTIA — threat intelligence **(U)**
- `TX-5351` CCISO — CISO **(U)**
- `TX-5352` CISM — security manager **(U)**
- `TX-5353` CISA — IS auditor **(U)**
- `TX-5354` CRISC — risk **(U)**
- `TX-5355` CGEIT — governance **(U)**
- `TX-5356` CISSP — security professional **(U)**
- `TX-5357` CCSP — cloud security **(U)**
- `TX-5358` CSSLP — secure lifecycle **(U)**
- `TX-5359` ISSAP — architecture **(U)**<br>CISSP is no longer required; seven years of relevant experience also qualifies. ([source](https://www.isc2.org/Insights/2025/08/ISC2-Updates-Advanced-Certifications))
- `TX-5360` ISSEP — engineering **(U)**<br>CISSP is no longer required; seven years of relevant experience also qualifies. ([source](https://www.isc2.org/Insights/2025/08/ISC2-Updates-Advanced-Certifications))
- `TX-5361` ISSMP — management **(U)**<br>CISSP is no longer required; seven years of relevant experience also qualifies. ([source](https://www.isc2.org/Insights/2025/08/ISC2-Updates-Advanced-Certifications))
- `TX-5362` HCISPP — healthcare **(U)**<br>*Discontinued.* Last exam 2023-12-01; inactive since 2026-12-01. ([source](https://www.isc2.org/Certifications/HCISPP))
- `TX-5363` SSCP — security practitioner **(U)**
- `TX-5364` CGRC — governance, risk and compliance **(U)**<br>Renamed from CAP on 2023-02-15. ([source](https://www.isc2.org/Insights/2023/02/ISC2-Launches-Certified-in-Governance-Risk-and-Compliance-CGRC-Certification))
- `TX-5365` SecurityX — advanced security **(U)**<br>Renamed from CASP+ on 2024-12-17. ([source](https://www.comptia.org/en/blog/introducing-comptia-securityx/))
- `TX-5366` Security+ — security **(U)**
- `TX-5367` CySA+ — analyst **(U)**
- `TX-5368` PenTest+ — pentest **(U)**
- `TX-5369` Cloud+ — cloud **(U)**
- `TX-5370` Network+ — network **(U)**
- `TX-5371` A+ — IT **(U)**
- `TX-5372` Linux+ — Linux **(U)**
- `TX-5373` Server+ — server **(U)**
- `TX-5374` Project+ — project **(U)**
- `TX-5375` CTT+ — trainer **(U)**<br>*Discontinued.* Retired on 2023-10-31. ([source](https://en.wikipedia.org/wiki/CompTIA))
- `TX-5376` Data+ — data **(U)**
- `TX-5377` DataSys+ — data **(U)**
- `TX-5378` DataAI — data science and AI **(U)**<br>Renamed from DataX in January 2026. ([source](https://www.comptia.org/en-au/blog/comptia-dataai-the-reimagined-datax-certification-for-the-advanced-data-and-ai-workforce/))
- `TX-5695` SecAI+ — AI security

### Communities

- `TX-5379` OWASP — web security **(U)**
- `TX-5380` OWASP Top 10:2025 — web risks **(U)**<br>Adds software supply chain failures (A03) and mishandling of exceptional conditions (A10). ([source](https://owasp.org/Top10/2025/0x00_2025-Introduction/))
- `TX-5381` OWASP ASVS 5.0 — verification **(U)**<br>Released 2025-05-30. ([source](https://owasp.org/www-project-application-security-verification-standard/))
- `TX-5382` OWASP SAMM — maturity **(U)**
- `TX-5383` OWASP MASVS — mobile **(U)**
- `TX-5384` OWASP MASTG — mobile testing **(U)**<br>Renamed from MSTG in 2022. ([source](https://github.com/OWASP/owasp-mastg))
- `TX-5385` OWASP WSTG — web testing **(U)**
- `TX-5386` OWASP Cheat Sheets — cheat sheets **(U)**
- `TX-5393` PortSwigger Web Security Academy **(U)**
- `TX-5394` PortSwigger Research **(U)**
- `TX-5395` PortSwigger Daily Swig **(U)**<br>*Discontinued.* PortSwigger closed The Daily Swig in 2023. ([source](https://portswigger.net/daily-swig/were-going-teetotal-its-goodbye-to-the-daily-swig))
- `TX-5396` HackTheBox **(U)**
- `TX-5397` TryHackMe **(U)**
- `TX-5398` VulnHub **(U)**
- `TX-5399` PentesterLab **(U)**
- `TX-5400` Root-Me **(U)**
- `TX-5401` OverTheWire **(U)**
- `TX-5402` picoCTF **(U)**
- `TX-5403` CTFtime **(U)**
- `TX-5404` DEF CON **(U)**
- `TX-5405` Black Hat **(U)**
- `TX-5406` RSAC Conference **(U)**<br>Renamed from RSA Conference in 2025. ([source](https://www.onersac.com/about-us/press-releases/rsac-unveils-expanded-vision))
- `TX-5407` BSides **(U)**
- `TX-5408` OWASP Global AppSec **(U)**
- `TX-5409` Nullcon **(U)**
- `TX-5410` HITB **(U)**
- `TX-5411` Hack.lu **(U)**
- `TX-5412` Chaos Communication Congress **(U)**
- `TX-5413` Chaos Communication Camp **(U)**
- `TX-5414` Pwn2Own **(U)**
- `TX-5415` TianfuCup **(U)**
- `TX-5416` GeekPwn **(U)**
- `TX-5418` Zer0Con **(U)**
- `TX-5419` OffensiveCon **(U)**
- `TX-5420` BlueHat **(U)**
- `TX-5421` SecTor **(U)**
- `TX-5422` HackerOne **(U)**
- `TX-5423` Bugcrowd **(U)**
- `TX-5424` Intigriti **(U)**
- `TX-5425` YesWeHack **(U)**
- `TX-5426` Synack **(U)**
- `TX-5427` Cobalt **(U)**
- `TX-5428` Zerocopter **(U)**
- `TX-5429` Open Bug Bounty **(U)**

## F. Engines to build from scratch

### Recon engines

- `TX-5430` Bulk HTTP probing engine
- `TX-5431` Web page screenshot capture
- `TX-5432` Web crawler and link extractor
- `TX-5433` High-speed DNS resolver with wildcard filtering
- `TX-5434` Template-driven vulnerability check engine
- `TX-5435` OSINT entity graph builder
- `TX-5436` URL list parsing and deduplication
- `TX-5437` Query string value replacement for fuzzing
- `TX-5438` Out-of-band interaction server (DNS, HTTP, SMTP)
- `TX-5439` Finding notification dispatcher

### Network engines

- `TX-5440` Protocol dissector
- `TX-5441` PCAP rewrite and replay
- `TX-5442` Full packet capture storage and index
- `TX-5443` Packet crafting engine
- `TX-5444` Bidirectional socket relay
- `TX-5445` TCP/UDP port forwarder
- `TX-5446` SOCKS proxy chaining
- `TX-5447` Reverse tunnel for authorised pivoting
- `TX-5448` Layer 3 tunnel over SSH
- `TX-5449` Windows protocol library (SMB, MSRPC, LDAP, Kerberos)

### Web engines

- `TX-5450` Intercepting HTTP proxy
- `TX-5451` Proxy extension and filter scripting interface
- `TX-5452` HTTP request replay and editing
- `TX-5453` Session handling and login macro automation
- `TX-5454` Authorization matrix replay testing
- `TX-5455` Synchronised request sender for race testing
- `TX-5456` DOM source and sink tracing
- `TX-5457` Encoding and transformation workbench
- `TX-5458` Token signing and tampering workbench
- `TX-5459` Template engine fingerprinting and SSTI probing
- `TX-5460` Serialized object parser and inspector
- `TX-5461` Deliberately vulnerable training application

### API engines

- `TX-5462` API collection runner
- `TX-5463` Specification-driven stateful API fuzzer
- `TX-5464` GraphQL schema recovery without introspection
- `TX-5465` gRPC reflection client

### Mobile engines

- `TX-5466` Android binary manifest and resource decoder
- `TX-5467` APK packer and protector fingerprinting
- `TX-5468` App package secret scanner
- `TX-5469` Android IPC attack surface enumerator
- `TX-5470` Objective-C and Swift class metadata extractor
- `TX-5471` iOS UI hierarchy inspection
- `TX-5472` iOS device service client
- `TX-5473` iOS backup parser
- `TX-5474` iOS device traffic capture
- `TX-5475` Mobile traffic interception
- `TX-5476` Mobile device acquisition workflow
- `TX-5477` iOS jailbreak state assessment

### Cloud engines

- `TX-5478` Cloud asset relationship graph
- `TX-5479` Cloud credential permission enumerator
- `TX-5480` IAM privilege path graph
- `TX-5481` IAM policy linter and least-privilege advisor
- `TX-5482` Leaked cloud credential validity check
- `TX-5483` Local cloud credential vault
- `TX-5484` Console session from temporary credentials
- `TX-5485` Lab account cleanup automation
- `TX-5486` Kubernetes configuration benchmark checker

### Host and directory engines

- `TX-5487` Directory object graph collector
- `TX-5488` Active Directory posture scoring
- `TX-5489` Group Policy misconfiguration auditor
- `TX-5490` Credential validity check across network services
- `TX-5491` Kerberos pre-authentication username check
- `TX-5492` Windows host privilege escalation auditor
- `TX-5493` Kernel vulnerability applicability checker
- `TX-5494` Unix binary abuse knowledge base
- `TX-5495` Vulnerable driver knowledge base
- `TX-5496` Unprivileged Linux process monitor
- `TX-5497` Endpoint state query engine
- `TX-5498` macOS persistence enumerator
- `TX-5499` macOS persistence change monitor
- `TX-5500` macOS outbound connection monitor
- `TX-5501` macOS keyboard event tap detector
- `TX-5502` macOS camera and microphone use monitor
- `TX-5503` macOS physical access detector
- `TX-5504` macOS ransomware behaviour monitor
- `TX-5505` macOS installer package inspector
- `TX-5506` macOS code signature inspector
- `TX-5507` macOS process tree reconstruction
- `TX-5508` macOS dynamic tracing

### Wireless and hardware engines

- `TX-5509` Wi-Fi handshake extraction and conversion
- `TX-5510` 802.11 monitor-mode capture
- `TX-5511` 802.11 frame injection for lab testing
- `TX-5512` Bluetooth HCI capture and analysis
- `TX-5513` RFID and NFC reader interface
- `TX-5514` Multi-protocol hardware bus interface
- `TX-5515` Debug pin identification

### Reverse engineering engines

- `TX-5516` Multi-architecture disassembler
- `TX-5517` Native code decompiler
- `TX-5518` .NET IL decompiler
- `TX-5519` JVM bytecode decompiler
- `TX-5520` Python bytecode decompiler
- `TX-5521` Go symbol and type recovery
- `TX-5522` Debugger engine (breakpoints, stepping, memory view)
- `TX-5523` API and system call monitor
- `TX-5524` File type, compiler and packer signature engine
- `TX-5525` Binary capability detection
- `TX-5526` Obfuscated string recovery
- `TX-5527` In-memory code anomaly scanner
- `TX-5528` Exploit scripting library for labs
- `TX-5529` Code-reuse gadget finder
- `TX-5530` C library version identification
- `TX-5531` Binary mitigation checker
- `TX-5532` Heap and stack state visualiser

### Forensics and detection engines

- `TX-5533` Forensic artifact collector
- `TX-5534` Evidence image reader (E01, AFF4, raw)
- `TX-5535` Memory image parser
- `TX-5536` Windows event log parser and rule matcher
- `TX-5537` Timeline viewer
- `TX-5538` Log shipping agent
- `TX-5539` Log indexing and search engine
- `TX-5540` Log visualisation dashboard
- `TX-5541` Purple team result tracker

### Cryptography engines

- `TX-5542` Symmetric cipher implementation with test vectors
- `TX-5543` Hash and MAC implementation with test vectors
- `TX-5544` Public-key primitive implementation with test vectors
- `TX-5545` Secure random number generation
- `TX-5546` TLS handshake and certificate parser
- `TX-5547` JOSE and JWT implementation
- `TX-5548` OAuth and OpenID Connect client implementation
- `TX-5549` One-time password implementation (HOTP, TOTP)
