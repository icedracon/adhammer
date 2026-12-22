# ADhammer — Vector Coverage & Roadmap

Status key:

| Symbol | Meaning |
|--------|---------|
| ✅ | Closed — implemented and live-validated (or unit-tested where passive-only) |
| 🔶 | Partial — detection, handler, or trigger exists, but the full exploit chain or live validation is still owed |
| ❌ | Open — not implemented |
| 🚫 | Out of scope — requires different tooling or active relay not in passive audit |

Last updated: 2026-08-30 · 1.4.8 (capability-expansion release)

---

## Quick summary

| Area | Closed | Partial | Open |
|------|--------|---------|------|
| Audit checks (41 rules) | 39 | 2 | 0 |
| AD CS ESC (17/17) | ESC1/2/3/4/5/9/13/14/15/17 passive + ESC8 active + ESC6/7/10/11/12/16 via MS-RRP (`enum esc`) | ESC12 (surface + forge live-validated) | — |
| Offensive CLI | 33+ modes (roast·spray·abuse·coerce·rbcd·constrained·dcsync·exec·wmiexec·atexec·winrm·secretsdump·gmsa·laps·esc1·icpr-esc1·esc4·adcs-relay·golden·**diamond**·**unpac**·silver·ptt·asktgt·capture·poison·relay·unconstrained·badsuccessor·mssql·zerologon·dcshadow·shadowcred·rbcd·**enum krb-users**) | 1 chain (WS-DELEGATION-CAPTURE, listener owed) | see [open vectors](#open-vectors-not-yet-closed) |
| Protocol stack | NDR·RPC·NTLM·SMB2·Kerberos (AS/TGS/S4U/PKINIT + from-scratch PAC + RC4-HMAC) | DRSUAPI single-object | SVCCTL✅·TSCH·RRPM·NETLOGON… |

This file tracks current per-vector status and future workstreams. [docs/VALIDATION.md](docs/VALIDATION.md) is the release truth source for
what is unit-tested, offline-tested, live-validated, or still owed.

See [Open vectors](#open-vectors-not-yet-closed) for the full backlog.

---

## Audit — Privileged Accounts

| ID | Check | Status | Notes |
|----|-------|--------|-------|
| P-AsrepRoast | AS-REP roastable (DONT_REQ_PREAUTH) | ✅ | `checks/privileged.rs` |
| P-KerberoastAdmin | Privileged + SPN | ✅ | adminCount=1 filter |
| P-UnconstrainedDelegation | TRUSTED_FOR_DELEGATION on non-DC | ✅ | Excludes primaryGroup 516 |
| P-DcsyncPath | Control path to Tier-0 (cost ≤1) | ✅ | Graph-backed |
| P-ShadowCred | AddKeyCredential write on Tier-0 | ✅ | Graph-backed (`direct_edges_to_tier0`) |
| P-SensitiveGroups | Operators / Schema Admins membership | ✅ | `privileged_extra.rs` |
| P-GmsaBroadRead | gMSA password readable by broad principals | ✅ | LDAP ACL parse |
| P-SidHistory | sIDHistory with privileged SID | ✅ | |
| P-Rbcd | msDS-AllowedToActOnBehalfOfOtherIdentity set | ✅ | Config detection only |
| P-Laps | Computers without LAPS | ✅ | ms-Mcs-AdmPwd absent |
| P-PasswdNotReqd | PASSWD_NOTREQD accounts | ✅ | |
| P-PrimaryGroupPriv | Privileged via primaryGroupID (hidden membership) | ✅ | Stealth Domain-Admin persistence; live-validated |
| P-DormantPrivileged | adminCount=1 accounts inactive > 90d | ✅ | |
| P-DefaultAdminActive | Built-in Administrator (RID 500) in active use | ✅ | Break-glass hygiene; live-validated |

---

## Audit — Stale Objects

| ID | Check | Status | Notes |
|----|-------|--------|-------|
| S-Inactive | Inactive users/computers | ✅ | lastLogon threshold |
| S-UnsupportedOs | EOL operatingSystem | ✅ | |
| S-PasswordNeverChanged | pwdLastSet never set | ✅ | |
| S-StaleComputers | Stale computer accounts | ✅ | |
| S-MachinePasswordAge | Old machine password | ✅ | |
| S-DuplicateSpn | Duplicate servicePrincipalName | ✅ | |
| S-DisabledInPrivGroup | Disabled accounts still stamped adminCount=1 | ✅ | AdminSDHolder residue; live-validated (krbtgt) |
| S-NeverLoggedOn | Enabled accounts created long ago, never logged on | ✅ | |

---

## Audit — Trusts

| ID | Check | Status | Notes |
|----|-------|--------|-------|
| T-SidFiltering | SID filtering disabled on trust | ✅ | |
| T-SelectiveAuth | Selective authentication off | ✅ | |
| T-TgtDelegation | TGT delegation across trust | ✅ | |
| T-Rc4Trust | RC4 inter-realm trust keys | ✅ | |
| T-TransitiveExternal | Transitive external trust | ✅ | |

---

## Audit — Anomalies

| ID | Check | Status | Notes |
|----|-------|--------|-------|
| A-MachineAccountQuota | ms-DS-MachineAccountQuota > 0 | ✅ | |
| A-KrbtgtAge | krbtgt password age | ✅ | |
| A-ReversibleEncryption | ENCRYPTED_TEXT_PWD_ALLOWED | ✅ | |
| A-Rc4Kerberos | RC4 on service accounts | ✅ | |
| A-PrivPwdNeverExpires | Privileged accounts with non-expiring passwords | ✅ | live-validated (svc_sql) |
| A-DesOnly | Accounts restricted to DES Kerberos keys | ✅ | |
| A-FunctionalLevel | Domain functional level < 2016 | ✅ | msDS-Behavior-Version |
| A-BadSuccessor | dMSA objects present | 🔶 | **Partial** — flags presence only; does not yet walk OU ACLs for CreateChild/Write delegation |
| A-WeakPasswordPolicy | Domain password policy | ✅ | minPwdLength / complexity |
| A-DsHeuristics | Anonymous LDAP bind allowed | ✅ | |
| A-PreWin2000 | Pre-Windows 2000 Compatible Access | ✅ | |
| A-ProtectedUsers | Protected Users group unused | ✅ | |
| A-Guest | Guest account enabled | ✅ | |
| A-GppCpassword | GPP cpassword in SYSVOL | ✅ | Requires `--sysvol` on scan |
| A-GptTmpl | LM/NTLM/signing from GptTmpl.inf | ✅ | Requires `--sysvol` |

---

## Audit — AD Certificate Services (ESC)

Passive LDAP-only detection in `checks/adcs.rs`. Templates must be **published** on a CA.

| ESC | Description | Status | Blocker |
|-----|-------------|--------|---------|
| ESC1 | Enrollee-supplies-subject + auth EKU, low-priv enroll | ✅ | |
| ESC2 | Any-Purpose / SubCA, low-priv enroll | ✅ | |
| ESC3 | Enrollment Agent template, low-priv enroll | ✅ | |
| ESC4 | Template ACL writable by low-priv | ✅ | |
| ESC5 | Vulnerable PKI object ACL (CA server) | ✅ | Broad-principal Write/Owner over `pKIEnrollmentService`/`certificationAuthority` objects (reuses the template ACL walk) |
| ESC6 | EDITF_ATTRIBUTESUBJECTALTNAME2 on CA | ✅ | `enum esc` reads the policy-module `EditFlags` over MS-RRP (live-validated, Server 2022) |
| ESC7 | Vulnerable CA ACL (ManageCa / ManageCertificates) | ✅ | `enum esc` parses the CA `Security` SD over MS-RRP; flags non-Tier-0 ManageCA/ManageCertificates (live-validated, Server 2022) |
| ESC8 | Web Enrollment HTTP relay | 🔶 | Detection done (`enum adcs`), and `attack relay --target adcs-http` has a client path; end-to-end live validation is still owed |
| ESC9 | CT_FLAG_NO_SECURITY_EXTENSION + auth EKU | ✅ | |
| ESC10 | Weak certificate mapping on DC | ✅ | `enum esc` reads the DC `Kdc\StrongCertificateBindingEnforcement` over MS-RRP (live-validated, Server 2022) |
| ESC11 | ICPR RPC relay | 🔶 | Detection done (`enum esc`), and `attack relay --target icpr` is wired; matrix validation is still owed because CA auth-level policy decides the real outcome |
| ESC12 | YubiHSM2-backed CA key (shell-on-CA forge surface) | ✅ | Detection: `enum esc` reads the CA `CSP\Provider` over MS-RRP and flags a YubiHSM KSP (Medium surface finding). Offense: `attack forge` mints + CA-signs a cert for any principal from a recovered CA cert+key (the post-host-compromise step; offline — live-validated: the forged cert PKINIT-authenticated as Administrator and received a TGT). Out of scope: the host-local YubiHSM-auth-key extraction itself |
| ESC13 | Issuance policy → privileged group link | ✅ | |
| ESC14 | Weak explicit cert mapping (`altSecurityIdentities`) | ✅ | Flags Subject-only / Issuer+Subject / RFC822 X509 mappings; live-validated |
| ESC15 / EKUwu | Schema v1 + application-policy injection (CVE-2024-49019) | ✅ | Any enrollable v1 template; live-validated on the lab |
| ESC16 | Security extension globally disabled on CA | ✅ | `enum esc` reads the policy-module `DisableExtensionList` over MS-RRP (live-validated, Server 2022) |
| ESC17 | Enrollee-supplies-subject + Server-Authentication EKU (TLS impersonation) | ✅ | Passive LDAP detection in `checks/adcs.rs` (same template walk as ESC1/9); offensive `attack esc17` enrolls a dNSName-SAN server-auth cert via MS-ICPR (live-validated: issued against a lab enterprise CA) |

**Offensive AD CS:** ✅ **ESC1** enrollment end-to-end (`attack esc1`: PKCS#10 + spoofed-UPN SAN over
MS-ICPR → client-auth cert → PKINIT TGT; live-validated low-priv → Administrator on Server 2022).
✅ **ESC17** (`attack esc17`: dNSName-SAN CSR → server-auth cert via MS-ICPR → TLS-service
impersonation, e.g. WSUS; live-validated: issued against a lab CA). ✅ **ESC12 forge** (`attack forge`: a recovered CA cert+key → a
locally-signed client-auth cert for any principal, offline — the certipy-forge equivalent; chains
into `attack unpac` / `attack ptt`; live-validated: PKINIT → Administrator TGT). Detection now covers
ESC1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/16/17.

---

## Offensive — Closed vectors

### 1.4.8 additions (capability-expansion release, 2026-08-30)

| Vector | CLI | Status | Crate / path |
|--------|-----|--------|--------------|
| WS-KERBRUTE (Kerberos user enum, RFC 4120 §7.5.9) | `enum krb-users` | ✅ | cli/enums/krb + kerberos/tgs |
| WS-DIAMOND-TICKET (inherits real KDC timestamps) | `attack diamond` | ✅ | cli/attacks/diamond + kerberos/tgs::forge_diamond_tgt |
| WS-SID-HISTORY-INJECT (cross-forest) | `attack golden --sid-history <SID>` | ✅ | ms-pac-forge + golden.rs |
| WS-ESC1-EXPLOIT (6-stage checklist + KB5014754) | `attack esc1` | ✅ | attacks/esc1 (checklist-wrapped) |
| WS-ESC3-CHAIN (Enrollment Agent chain) | `attack icpr-esc1` variants | ✅ | ms-icpr + attacks/icpr_esc1 |
| WS-UNPAC-FULL (PKINIT → NT hash from PAC_CREDENTIAL_INFO) | `attack unpac` | ✅ | kerberos/unpac (new module) |
| WS-PSEXEC (SVCCTL LocalSystem service) | `attack exec` | ✅ | dcerpc/svcctl + attacks/exec_pack |
| WS-WMIEXEC (DCOM Win32_Process.Create, ex-SEALED) | `attack wmiexec` | ✅ | dcerpc/dcom_wmi + attacks/exec_pack |
| WS-ATEXEC (MS-TSCH scheduled task) | `attack atexec` | ✅ | dcerpc/tsch + attacks/exec_pack |
| WS-EVIL-WINRM (WSMan 5985 + NTLM + MS-NLMP) | `attack winrm` | ✅ | cli/winrm + attacks/winrm_exec |
| WS-SAM-SECURITY-DUMP (RRP fast path + hive fallback) | `attack secretsdump` | ✅ | dcerpc/rrp + adhammer-secrets |
| WS-NTLMRELAYX-SMB-LDAP (listener → LDAP/CA/ICPR) | `attack relay` | ✅ | smb2-client/server + attacks/relay |
| WS-COERCE-SENDER (RPRN/EFSR/DFSNM/FSRVP) | `attack coerce` | ✅ | dcerpc/{rprn,efsr,dfsnm,fsrvp} |
| WS-LLMNR-POISON (LLMNR + NBT-NS lure) | `attack poison` | ✅ | cli/poison |
| WS-ESC8-END-TO-END (NTLM-over-HTTP → CA Web Enrollment) | `attack adcs-relay` | ✅ | attacks/adcs_relay |
| WS-DCSHADOW-DRSR (DRSUAPI push, 2019+) | `attack dcshadow` | ✅ | dcerpc/drsuapi + cli/dcshadow |

| WS-DPAPI-MASTER-KEY (offline masterkey decrypt, all 3 pre-key paths) | `attack dpapi-master-key` | ✅ | dpapi-offline 0.1.1 + attacks/dpapi_mk |

**Partial in 1.4.8:** WS-DELEGATION-CAPTURE (`attack unconstrained`) — LDAP recon of `TRUSTED_FOR_DELEGATION` hosts shipped; AP-REQ-parse capture listener is documented as follow-up.

**Deferred to 1.4.9:** WS-NTDS-OFFLINE was blocked on sibling ese-parser shipping v0.2 — B-tree walk + catalog + row decode.

**Dropped from plan permanently:** WS-SKELETON-KEY (persistence duplicated by WS-GOLDEN-TICKET, worse AV surface, per-Windows-version binary shim). Plan denominator 20 → 19.

### Pre-1.4.8

| Vector | CLI | Status | Crate / path |
|--------|-----|--------|--------------|
| Passive domain audit | `scan` / interactive | ✅ | collector → graph → checks → report |
| Kerberoast (RC4 + AES) | `attack roast` | ✅ | kerberos |
| AS-REP roast | `attack roast` + `--kdc` | ✅ | kerberos |
| Targeted Kerberoast | `attack abuse --action add-spn` | ✅ | collector LDAP write |
| Password spray | `attack spray` | ✅ | kerberos |
| SAMR user enum | `enum samr` | ✅ | dcerpc/samr over SMB |
| LSAT name→SID | `enum lsa` | ✅ | dcerpc/lsat |
| Network sweep + deep checks | `enum net [--deep]` | ✅ | cli/main.rs |
| LDAP add-spn / add-member / set-password | `attack abuse` | ✅ | collector |
| Shadow Credentials phase 1 | `attack abuse --action add-keycred` | ✅ | kerberos/shadowcred + LDAP |
| Shadow Credentials phase 2 (PKINIT) | `attack abuse --action pkinit` | ✅ | kerberos/pkinit (Server 2025 paChecksum2) |
| RBCD write + S4U chain | `attack abuse write-rbcd` + `attack rbcd` | ✅ | sddl + kerberos/tgs |
| PetitPotam / MS-EFSR | `attack coerce --pipe lsarpc\|efsrpc` | ✅ | dcerpc/efsr |
| PrinterBug / MS-RPRN | `attack coerce --pipe spoolss` | ✅ | dcerpc/rprn |
| DCSync (single object) | `attack dcsync --target` | ✅ | dcerpc/drsuapi sealed |
| NTLM capture listener | `attack capture` | ✅ | smb/server |
| LLMNR/NBT-NS poison | `attack poison` | ✅ | cli/poison |
| NTLM relay → LDAP keycred | `attack relay` | ✅ | smb/server + ldap |
| GPP cpassword decrypt | `scan --sysvol` | ✅ | sysvol/gpp |

---

## Offensive — Partial vectors

| Vector | Status | What's missing |
|--------|--------|----------------|
| **WS-DELEGATION-CAPTURE** | 🔶 | Recon (LDAP `TRUSTED_FOR_DELEGATION` sweep) shipped in 1.4.8; AP-REQ capture listener + forwarded-TGT extraction owed |
| **Coerce → relay chain** | 🔶 | `attack coerce`, `attack poison`, and `attack relay` are three verbs; no single `attack chain coerce+relay+shadowcred` orchestrator |
| **DCSync** | 🔶 | EXOP_REPL_OBJ per target only — no full domain replication / NTDS.dit (WS-NTDS-OFFLINE deferred pending ese-parser v0.2) |
| **Kerberoast without creds** | 🔶 | AS-REP needs no creds; Kerberoast needs authenticated TGT |
| **badSuccessor exploit** | 🔶 | Audit flags dMSA presence; no OU ACL graph or dMSA takeover primitive |
| **Net deep checks** | 🔶 | FTP/SMTP/Redis/VNC/WinRM/RPC surface only — no auto-exploit |
| **EPM RPC surface** | 🔶 | `enum net --deep` reports DRSUAPI/SVCCTL/TSCH/EFSR/RPRN registered — no follow-up exploits except coerce/dcsync |

---

## Open vectors — not yet closed

### Kerberos & credentials

| Vector | Priority | Notes |
|--------|----------|-------|
| Pass-the-ticket (Kerberos AP-REQ over SMB) | ✅ | `attack pth` — forge golden/silver → service ticket → SMB AP-REQ → SYSTEM RCE (live Server 2025) |
| Pass-the-hash (SMB) | ✅ | `--nt-hash` on exec/secretsdump/samr/lsa (live-validated) |
| Overpass-the-hash (RC4→TGT) | ✅ | `attack asktgt --nt-hash` — from-scratch RC4-HMAC AS-exchange; NT hash → TGT (live-validated) |
| Constrained delegation abuse | ✅ | `attack constrained` (S4U2Self/S4U2Proxy) |
| Unconstrained delegation TGT capture | Medium | No `monitor` / `delegate` mode on coerced auth |
| Golden ticket forge | ✅ | `attack golden` — from-scratch PAC (KERB_VALIDATION_INFO + SERVER/KDC sigs + PAC_REQUESTOR/ATTRIBUTES); forged DA TGT **accepted by patched Server 2025 KDC (KB5020805)** |
| Silver ticket forge | ✅ | `attack silver` — service-key TGS; live SYSTEM RCE via `attack pth` |
| RC4 golden/silver forge | ✅ | `--rc4` on golden/silver/pth — KERB_CHECKSUM_HMAC_MD5 PAC sigs; forge byte-verified (offline round-trip); live golden→TGS needs an RC4-service DC (≤2022) |
| DCSync Kerberos keys | ✅ | `attack dcsync` dumps AES256/128 + RC4 from supplementalCredentials (incl. RFC 8009 AES-SHA2) |
| noPac (CVE-2021-42278/87) | Medium | MAQ check exists; no samAccountName rename chain (target: 1.4.2 WS-A1) |
| Zerologon (CVE-2020-1472) | Medium | Netlogon AES-CFB8 zero-IV auth bypass (target: 1.4.2 WS-A2) |
| UnPAC-the-hash (PKINIT → NT hash) | Medium | Post-PKINIT TGT decrypt → recover NT hash from PAC (target: 1.4.4) |
| Golden gMSA (KDS RootKey forge) | Medium | Extract RootKey → forge gMSA passwords cross-forest / beyond time window (target: 1.4.4) |
| KeyList attack (MS-KILE) | Low | `KERB-KEY-LIST-REQ` — Server 2016+ optional feature (target: 1.4.4) |
| Legacy DCC1 (MSCACHEV1) offline decrypt | Low | Pre-Vista credential cache format (target: 1.4.4) |
| AS-REP roast AES-only accounts | Low | Bails on non-RC4 AS-REP (`kerberos/lib.rs`) |

### LDAP / AD object abuse

| Vector | Priority | Notes |
|--------|----------|-------|
| DCSync via pure LDAP (WS2025 hybrid) | Medium | DRSUAPI path done; LDAP-only replication path not implemented |
| GMSA password read | ✅ | `attack gmsa` reads msDS-ManagedPassword → NT hash (live-validated) |
| LAPS password read | ✅ | `attack laps` reads legacy `ms-Mcs-AdmPwd`, Windows LAPS JSON, and decrypts `msLAPS-EncryptedPassword` via GKDI / DPAPI-NG when the bind identity is authorized |
| AdminSDHolder / ACL backdoor write | Medium | Graph detects paths; no `attack dacl` helper |
| ADIDNS enumeration (adidnsdump-style) | ✅ | `enum dns` — reads all zones/records from DomainDnsZones/ForestDnsZones over LDAP, parses `dnsRecord` (A/AAAA/CNAME/NS/SOA/SRV/MX/TXT/PTR), flags wildcard nodes; live-validated |
| ADIDNS record write / mitm6 spoofing | ❌ | enumeration + wildcard detection done; no record-write primitive yet |
| Group Policy abuse (GPO edit) | Low | SYSVOL read only |

### Relay & coercion

| Vector | Priority | Notes |
|--------|----------|-------|
| ESC8 — relay to Web Enrollment | High | Needs HTTP client + cert request template |
| ESC11 — relay to ICPR `\cert` | High | Cert RPC not in dcerpc crate |
| SMB → LDAPS relay (EPA/channel binding bypass) | Medium | Relay targets LDAP :389 only |
| IPv6 DNS takeover | Low | Poison is IPv4 LLMNR/NBT-NS only |
| DCOM / WMI coercion | Low | No DCOM stack |
| DFSCoerce (MS-DFSNM) | Medium | Coerce family completion (target: 1.4.4) |
| ShadowCoerce (MS-FSRVP) | Medium | VSS-based coerce variant (target: 1.4.4) |
| MITM6 / DHCPv6 spoof | Medium | IPv6 auto-config takeover — Windows resolves IPv6 first when advertised (target: 1.4.4) |
| KrbRelay family | Medium | Cross-protocol Kerberos AP-REQ relay (SMB → LDAP via ticket rewriting) (target: 1.4.4) |
| Enterprise WiFi (EAP) RADIUS relay | Low | User cred capture via 802.1X mis-config (target: 1.4.4) |

### RPC / remote execution (detected via EPM, not exploited)

| Vector | Priority | MS-RPC | Status |
|--------|----------|--------|--------|
| Remote service creation | High | SVCCTL | ✅ `attack exec` (SYSTEM + C$ output) |
| Scheduled task | High | TSCH | ❌ |
| Remote Registry | Medium | RRPM | ❌ |
| Print spooler (beyond PrinterBug) | Low | RPRN | 🔶 coerce only |
| Workstation / user enum | Low | WKST / SAMR | 🔶 SAMR users only |

### AD CS offensive

| Vector | Priority | Notes |
|--------|----------|-------|
| Cert enrollment (ESC1/2/3) | High | AD CS abuse via `ms-icpr` |
| ESC6 EDITF_ATTRIBUTESUBJECTALTNAME2 | Medium | CA flag + request |
| ESC7 ManageCertificates takeover | Medium | |
| ESC10 certificate mapping bypass | Medium | DC-side |

### Protocol stack gaps

| Component | Status | Notes |
|-----------|--------|-------|
| NDR encode/decode | ✅ | `dcerpc/ndr.rs` |
| RPC bind / sign+seal (NTLM) | ✅ | `dcerpc/pdu.rs`, `ntlm` |
| SMB2 client | ✅ | Minimal — IPC$ + pipes |
| SMB2 server (capture/relay) | ✅ | `smb/server.rs` |
| EPM port mapping | ✅ | TCP |
| SAMR / LSAT / EFSR / DRSUAPI / RPRN | ✅ | |
| Kerberos AS/TGS/S4U/PKINIT | ✅ | picky-krb |
| LDAP (ldap3 TLS + custom NTLM SASL) | ✅ | collector + ldap crate |
| GSSAPI / Kerberos LDAP bind | 🔶 | `--gssapi` feature off by default |
| LDAP channel binding | ❌ | Relay mitigations not implemented |
| SMB3 encryption | ❌ | Signing probe only |
| SCHRPC / SVCCTL / TSCH / RRPM | ❌ | |
| NETLOGON / Zerologon | ❌ | |
| WINRM / WS-MAN | ✅ | `attack winrm` — NTLM + MS-NLMP message encryption over 5985, full shell lifecycle, PtH; live-validated |
| Full DRS replication (GetNCChanges bulk) | ❌ | Single-object EXOP only |

### Graph / analysis gaps

| Feature | Status | Notes |
|---------|--------|-------|
| Deny-ACE aware pathing | ❌ | Allow-only model (`graph/lib.rs` comment) |
| Cross-domain / forest trust paths | 🔶 | Trust *checks* exist; graph is single-domain |
| Tier model customization | ❌ | Hardcoded Tier-0 RIDs |
| BloodHound export (JSON) | ✅ | `scan --bloodhound out.zip` (BloodHound CE v5 ingest format) |
| BloodHound OpenGraph custom edges | Low | Custom node types + shipped Cypher queries for adhammer-specific findings (future standalone crate) |
| Historical diff (scan over time) | ❌ | |

### UX / product

| Item | Status | Notes |
|------|--------|-------|
| Interactive mode | ✅ | `adhammer` / `adhammer --old` |
| Power-user subcommands | ✅ | `scan`, `enum`, `attack` preserved |
| Release static binary (musl) | ❌ | No CI release |
| DC integration test in CI | ❌ | Unit tests only |
| HTML report polish | 🔶 | Basic template in `report/` |
| MITRE mapping completeness | 🔶 | Per-finding tags; no ATT&CK navigator export |

### Persistence (post-DA)

| Vector | Priority | Notes |
|--------|----------|-------|
| DPAPI backup key extraction | Medium | One DA moment → domain-wide DPAPI decryption capability (target: 1.4.5) |
| SID history injection | Medium | Cross-forest DA stealth (target: 1.4.5) |
| Skeleton Key (LSASS patch on DC) | Low | Universal-password memory-resident patch; trivially detected (target: 1.4.5) |
| DSRM sync backdoor | Low | DSRM password → local admin on DC (target: 1.4.5) |
| msDS-KeyCredentialLink implant tracker | Low | Track planted shadow creds as audit + persistence primitive (target: 1.4.5) |

### Post-DA product pivot

| Vector | Priority | Notes |
|--------|----------|-------|
| MSSQL impersonation chain (deep) | Medium | Beyond basic exec — `EXECUTE AS`, linked-server, `xp_cmdshell`, cross-DB ownership chains (future work). Basic MSSQL exec is supported. |
| Exchange RPC-over-HTTP pillage | Low | Autodiscover secret leak + mailbox enum (future work) |
| Group Policy full-decrypt pack | Low | Beyond `cpassword` — `Registry.xml` / `Drives.xml` / full `Groups.xml` (future work) |

### Standalone tools (outside adhammer scope, separate crates)

| Vector | Priority | Notes |
|--------|----------|-------|
| `icedracon/ntds-parse` — offline `NTDS.dit` + `SYSTEM` hive parser | Medium | Ese-parser + hive decrypt → dump domain from a stolen backup. Standalone binary + library. |
| BloodHound OpenGraph plugin | Low | Custom node types + Cypher queries for adhammer findings. |

### Explicitly out of scope (won't ship in adhammer)

- **Entra ID / hybrid AD** (PRT abuse, AAD Connect MSOL_ extract, Seamless SSO abuse, Cross-Tenant Sync) — cloud-hybrid attack surface belongs in a separate tool.
- **AD FS Golden SAML** — federation-side attack, out of on-prem AD scope.
- **Azure / GCP resource enumeration**.
- **vSphere / hypervisor Directory attacks** — data-center pivot, not AD.
- **Non-AD post-exploit** (screenshot / clipboard capture, C2 primitives).

---

## Close order (roadmap)

Pass-the-ticket, constrained delegation, GMSA read, SVCCTL exec, cert enrollment (ESC1) and
full-domain DCSync from the original list are **shipped in v1.0.0**. Everything previously
slotted for v1.5.x has been absorbed into the **1.4.x family** — the entire remaining
backlog is evaluated incrementally against validation capacity and operator safety.

- **v1.0** (shipped) — from-scratch DCE/RPC · Kerberos · SMB2 · NTLM stack · roasting, DCSync,
  golden/silver tickets, PtH/PtT/OtH, shadow creds/PKINIT, ADCS ESC1, SVCCTL exec, coerce.
- **v1.1–v1.3** (shipped) — LAPS · WinRM · WMI · atexec · session-hunting · BadSuccessor
  (Server 2025 dMSA) · ADCS ESC1/3/4/6/15 · DCShadow-prep (LDAP path — dead on 2019+) · fuzz.
- **Current release** — see the versioned changelog and release notes for the supported surface.
- **Future work** — additional protocol coverage, deeper reporting, and post-DA research remain
  exploratory until they have tests, documented limits, and authorized lab validation.

---

## References

- [README.md](README.md) — build, architecture, live-validated flows
- [lab/README.md](lab/README.md) — WS2025 lab setup
- SpecterOps AD CS ESC definitions
- MS-ADTS / MITRE ATT&CK for the hygiene rule taxonomy

Authorized research / authorized-engagement use only.
